//! Contract-aware SemVer diff (`maraca diff`) and vacuous-contract detection.
//!
//! Solves upstream `anthropics/rattle#24` ("Problems around reviewing specs"):
//! compares two versions of a Rattle package and classifies every public function
//! and AnTT spec change as:
//! - `Weakened` / `Breaking` (removed `pub fn`, removed/modified `ensures`,
//!   added/modified `requires`, or newly introduced `unsafe` / `extern` / `#[unconfined]` / `axiom`)
//! - `Strengthened` / `Added` (new `ensures` clause, new verified `pub fn`, removed trust risk)
//! - `Unchanged`
//!
//! Also detects vacuous/trivial contracts (`ensures { true }`, `ensures { ⊤ }`,
//! `requires { false }`, `requires { ⊥ }`) so verification tiers cannot be gamed.
//!
//! `maraca diff --prove` (R3) goes one step further and asks the AnTT kernel itself
//! whether a *syntactic* contract change is a *semantic* refinement. Credit for the
//! kernel-level refinement gate goes to `Zdgsd/rattle-pm` (package-manager side of
//! proof-checked refinement) and `dhruvildarji/rattle-audit` (contract-review side):
//! instead of only reading the two versions' clauses as text, maraca synthesizes one
//! self-contained AnTT refinement-obligation module per changed `pub fn` and hands it
//! to the active toolchain's `antt` binary:
//!
//! - **Precondition weakening (contravariant):** `old_requires => new_requires`
//!   — every caller the *old* version allowed is still allowed by the *new* one.
//! - **Postcondition strengthening (covariant):** `old_requires /\ new_ensures => old_ensures`
//!   — every output the *new* version promises still satisfies what the *old* version
//!   promised.
//!
//! A change the diff flags as `weakened`/`breaking` at the text level may still be
//! proved a sound refinement (e.g. `requires { x >= 10 }` relaxed to `requires { x >= 5 }`,
//! or `ensures { result <= 100 }` tightened to `ensures { result <= 50 }`), in which case
//! `--fail-on-weakening` lets the upgrade through.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FnContractSpec {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub signature: String,
    pub is_total: bool,
    pub is_unconfined: bool,
    pub is_unsafe: bool,
    pub requires: Vec<String>,
    pub ensures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VacuousFinding {
    pub fn_name: String,
    pub file: String,
    pub line: usize,
    pub clause_kind: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageContractSnapshot {
    pub functions: BTreeMap<String, FnContractSpec>,
    pub specs: BTreeMap<String, String>,
    pub axioms: BTreeSet<String>,
    pub foreign_count: usize,
    pub unsafe_count: usize,
    pub vacuous: Vec<VacuousFinding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractChange {
    pub severity: String, // "weakened" | "breaking" | "strengthened" | "added" | "changed"
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractDiffReport {
    pub name: String,
    pub old_label: String,
    pub new_label: String,
    pub has_weakening: bool,
    pub changes: Vec<ContractChange>,
    pub new_vacuous: Vec<VacuousFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refinement: Option<RefinementReport>,
}

/// Extract a full contract snapshot from a package directory (`src/**/*.rt` + `specs/**/*.antt`).
pub fn snapshot_package_dir(dir: &Path) -> Result<PackageContractSnapshot> {
    let mut rt_files = Vec::new();
    collect_ext(&dir.join("src"), "rt", &mut rt_files);
    rt_files.sort();

    let mut functions = BTreeMap::new();
    let mut vacuous = Vec::new();
    let mut foreign_count = 0usize;
    let mut unsafe_count = 0usize;

    for path in rt_files {
        let rel = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .display()
            .to_string();
        if let Ok(text) = fs::read_to_string(&path) {
            let parsed = parse_rt_contracts(&rel, &text);
            foreign_count += parsed.foreign_count;
            unsafe_count += parsed.unsafe_count;
            for f in parsed.functions {
                for req in &f.requires {
                    if is_vacuous_requires(req) {
                        vacuous.push(VacuousFinding {
                            fn_name: f.name.clone(),
                            file: f.file.clone(),
                            line: f.line,
                            clause_kind: "requires".to_string(),
                            body: req.clone(),
                        });
                    }
                }
                for ens in &f.ensures {
                    if is_vacuous_ensures(ens) {
                        vacuous.push(VacuousFinding {
                            fn_name: f.name.clone(),
                            file: f.file.clone(),
                            line: f.line,
                            clause_kind: "ensures".to_string(),
                            body: ens.clone(),
                        });
                    }
                }
                functions.insert(f.name.clone(), f);
            }
        }
    }

    let mut specs = BTreeMap::new();
    let mut spec_files = Vec::new();
    collect_ext(&dir.join("specs"), "antt", &mut spec_files);
    spec_files.sort();
    for path in spec_files {
        let rel = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .display()
            .to_string();
        if let Ok(text) = fs::read_to_string(&path) {
            specs.insert(rel, normalize_ws(&text));
        }
    }

    let mut axioms = BTreeSet::new();
    for sub in ["src", "specs", "proofs"] {
        let mut antt_files = Vec::new();
        collect_ext(&dir.join(sub), "antt", &mut antt_files);
        collect_ext(&dir.join(sub), "rt", &mut antt_files);
        for path in antt_files {
            if let Ok(text) = fs::read_to_string(&path) {
                for line in text.lines() {
                    let t = line.trim();
                    if t.starts_with("--") || t.starts_with("//") {
                        continue;
                    }
                    if let Some(rest) = t.strip_prefix("axiom ") {
                        let name: String = rest
                            .trim()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                            .collect();
                        if !name.is_empty() {
                            axioms.insert(name);
                        }
                    }
                }
            }
        }
    }

    Ok(PackageContractSnapshot {
        functions,
        specs,
        axioms,
        foreign_count,
        unsafe_count,
        vacuous,
    })
}

/// Compare two snapshots of a package and detect weakened contracts or expanded trust surface.
pub fn diff_snapshots(
    name: &str,
    old_label: &str,
    new_label: &str,
    old: &PackageContractSnapshot,
    new: &PackageContractSnapshot,
) -> ContractDiffReport {
    let mut changes = Vec::new();
    let mut has_weakening = false;

    // 1. Trust surface regressions
    for ax in new.axioms.difference(&old.axioms) {
        has_weakening = true;
        changes.push(ContractChange {
            severity: "weakened".to_string(),
            target: format!("axiom {}", ax),
            detail: "newly introduced axiom".to_string(),
        });
    }
    if new.foreign_count > old.foreign_count {
        has_weakening = true;
        changes.push(ContractChange {
            severity: "weakened".to_string(),
            target: "foreign FFI".to_string(),
            detail: format!(
                "extern occurrences increased ({} -> {})",
                old.foreign_count, new.foreign_count
            ),
        });
    }
    if new.unsafe_count > old.unsafe_count {
        has_weakening = true;
        changes.push(ContractChange {
            severity: "weakened".to_string(),
            target: "unsafe blocks".to_string(),
            detail: format!(
                "unsafe occurrences increased ({} -> {})",
                old.unsafe_count, new.unsafe_count
            ),
        });
    }

    // 2. Public function contract changes
    for (fn_name, old_fn) in &old.functions {
        match new.functions.get(fn_name) {
            None => {
                has_weakening = true;
                changes.push(ContractChange {
                    severity: "breaking".to_string(),
                    target: fn_name.clone(),
                    detail: "public function removed".to_string(),
                });
            }
            Some(new_fn) => {
                if old_fn.signature != new_fn.signature {
                    has_weakening = true;
                    changes.push(ContractChange {
                        severity: "breaking".to_string(),
                        target: fn_name.clone(),
                        detail: format!(
                            "signature changed: `{}` -> `{}`",
                            old_fn.signature, new_fn.signature
                        ),
                    });
                }
                if old_fn.is_total && !new_fn.is_total {
                    has_weakening = true;
                    changes.push(ContractChange {
                        severity: "weakened".to_string(),
                        target: fn_name.clone(),
                        detail: "lost #[total] termination guarantee".to_string(),
                    });
                }
                if !old_fn.is_unconfined && new_fn.is_unconfined {
                    has_weakening = true;
                    changes.push(ContractChange {
                        severity: "weakened".to_string(),
                        target: fn_name.clone(),
                        detail: "became #[unconfined] (gained OS/IO effects)".to_string(),
                    });
                }
                // Check removed or altered ensures clauses (weakening!)
                for ens in &old_fn.ensures {
                    if !new_fn.ensures.contains(ens) {
                        has_weakening = true;
                        changes.push(ContractChange {
                            severity: "weakened".to_string(),
                            target: fn_name.clone(),
                            detail: format!("ensures clause removed or changed: `ensures {{ {} }}`", ens),
                        });
                    }
                }
                // Check newly added ensures clauses (strengthening!)
                for ens in &new_fn.ensures {
                    if !old_fn.ensures.contains(ens) {
                        changes.push(ContractChange {
                            severity: "strengthened".to_string(),
                            target: fn_name.clone(),
                            detail: format!("ensures clause added: `ensures {{ {} }}`", ens),
                        });
                    }
                }
                // Check newly added requires clauses (stronger precondition = breaking/weakening!)
                for req in &new_fn.requires {
                    if !old_fn.requires.contains(req) {
                        has_weakening = true;
                        changes.push(ContractChange {
                            severity: "weakened".to_string(),
                            target: fn_name.clone(),
                            detail: format!(
                                "new or modified requires precondition: `requires {{ {} }}`",
                                req
                            ),
                        });
                    }
                }
                for req in &old_fn.requires {
                    if !new_fn.requires.contains(req) {
                        changes.push(ContractChange {
                            severity: "strengthened".to_string(),
                            target: fn_name.clone(),
                            detail: format!("requires precondition relaxed/removed: `requires {{ {} }}`", req),
                        });
                    }
                }
            }
        }
    }

    // 3. Newly added public functions
    for (fn_name, new_fn) in &new.functions {
        if !old.functions.contains_key(fn_name) {
            let note = if new_fn.ensures.is_empty() {
                "new public function (no ensures contract)".to_string()
            } else {
                format!(
                    "new public function ({} ensures clause(s))",
                    new_fn.ensures.len()
                )
            };
            changes.push(ContractChange {
                severity: "added".to_string(),
                target: fn_name.clone(),
                detail: note,
            });
        }
    }

    // 4. Spec file diffs (changes in specs/*.antt can alter meaning of unchanged ensures!)
    for (spec_file, old_body) in &old.specs {
        match new.specs.get(spec_file) {
            None => {
                has_weakening = true;
                changes.push(ContractChange {
                    severity: "weakened".to_string(),
                    target: spec_file.clone(),
                    detail: "spec file removed".to_string(),
                });
            }
            Some(new_body) if new_body != old_body => {
                has_weakening = true;
                changes.push(ContractChange {
                    severity: "changed".to_string(),
                    target: spec_file.clone(),
                    detail: "AnTT specification definitions modified (review spec diff)".to_string(),
                });
            }
            _ => {}
        }
    }
    for spec_file in new.specs.keys() {
        if !old.specs.contains_key(spec_file) {
            changes.push(ContractChange {
                severity: "added".to_string(),
                target: spec_file.clone(),
                detail: "new AnTT spec file".to_string(),
            });
        }
    }

    if !new.vacuous.is_empty() {
        has_weakening = true;
    }

    // Cross-check verdict with the formally verified `maraca_planner` Rattle ELF when installed.
    let removed_ensures = changes
        .iter()
        .any(|c| c.detail.starts_with("ensures clause removed"));
    let added_requires = changes
        .iter()
        .any(|c| c.detail.starts_with("new or modified requires"));
    let lost_total = changes
        .iter()
        .any(|c| c.detail.contains("lost #[total]"));
    let gained_unconfined = changes
        .iter()
        .any(|c| c.detail.contains("became #[unconfined]"));
    let added_trust_risk = !new.axioms.difference(&old.axioms).next().is_none()
        || new.foreign_count > old.foreign_count
        || new.unsafe_count > old.unsafe_count;
    if let Some(true) = crate::planner::verified_diff_weakened(
        removed_ensures,
        added_requires,
        lost_total,
        gained_unconfined,
        added_trust_risk,
    ) {
        has_weakening = true;
    }

    ContractDiffReport {
        name: name.to_string(),
        old_label: old_label.to_string(),
        new_label: new_label.to_string(),
        has_weakening,
        changes,
        new_vacuous: new.vacuous.clone(),
        refinement: None,
    }
}

pub fn print_diff_report(report: &ContractDiffReport) {
    println!("==================================================================");
    println!(
        "  MARACA CONTRACT DIFF: {}  ({} -> {})",
        report.name, report.old_label, report.new_label
    );
    println!("==================================================================");
    if report.changes.is_empty() && report.new_vacuous.is_empty() {
        println!("  No contract or spec changes detected.");
    } else {
        for c in &report.changes {
            let badge = match c.severity.as_str() {
                "weakened" => "WEAKENED ✘",
                "breaking" => "BREAKING ✘",
                "changed" => "SPEC DIFF !",
                "strengthened" => "STRENGTHENED ✓",
                "added" => "ADDED +",
                _ => "INFO",
            };
            println!("  [{}] {}: {}", badge, c.target, c.detail);
        }
        for v in &report.new_vacuous {
            println!(
                "  [VACUOUS !] {} ({}:{}): trivial `{} {{ {} }}`",
                v.fn_name, v.file, v.line, v.clause_kind, v.body
            );
        }
    }
    if let Some(ref r) = report.refinement {
        println!("------------------------------------------------------------------");
        println!(
            "  ANTT KERNEL REFINEMENT PROOFS (--prove)  [proved={}, disproved={}, skipped={}, trivial={}]",
            r.proved, r.disproved, r.skipped, r.trivial
        );
        if !r.kernel_ran {
            println!("  [WARN] Local `antt` toolchain not found; kernel check skipped.");
        }
        for rec in &r.functions {
            let badge = match rec.verdict {
                RefinementVerdict::ProvedRefinement => "PROVED REFINEMENT ✓",
                RefinementVerdict::DisprovedOrUnproved => "DISPROVED / UNPROVED ✘",
                RefinementVerdict::SkippedExternalSymbols => "SKIPPED (crate-local)",
                RefinementVerdict::TrivialUnchanged => "UNCHANGED",
            };
            println!("  [{}] {}: {}", badge, rec.fn_name, rec.reason);
            for ob in &rec.obligations {
                let mark = if ob.discharged { "✓" } else { "✘" };
                let first_line = ob.statement.lines().next().unwrap_or(&ob.statement);
                println!("      {} [{}] {}", mark, ob.kind, first_line);
                if let Some(ref diag) = ob.diagnostic {
                    if !ob.discharged {
                        println!("          kernel: {}", diag);
                    }
                }
            }
        }
    }
    println!("==================================================================");
    if report.has_weakening {
        println!("  Verdict: CONTRACT WEAKENING / BREAKING CHANGE DETECTED ✘");
    } else if report
        .refinement
        .as_ref()
        .is_some_and(|r| r.proved > 0 && !r.has_unsound_refinement)
    {
        println!("  Verdict: KERNEL-PROVED SEMANTIC REFINEMENT ✓");
    } else {
        println!("  Verdict: COMPATIBLE / NO CONTRACT WEAKENING ✓");
    }
    println!("==================================================================");
}

// ---------------------------------------------------------------------------
// R3: `maraca diff --prove` — kernel-checked AnTT refinement obligations
// (credit: Zdgsd/rattle-pm and dhruvildarji/rattle-audit)
// ---------------------------------------------------------------------------

/// How the AnTT kernel (or maraca's own syntactic pre-check) resolved one function's
/// refinement obligation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefinementVerdict {
    /// The AnTT kernel discharged every refinement obligation for this function.
    ProvedRefinement,
    /// An obligation was synthesized and rejected (or unproved) by the AnTT kernel.
    DisprovedOrUnproved,
    /// The contract text is byte-identical to the old version: nothing to prove.
    TrivialUnchanged,
    /// A clause names crate-local vocabulary (`specs.*`, `types.*`, …) or non-numeric types
    /// that only the owning crate can resolve; manual or crate-level verification is needed.
    SkippedExternalSymbols,
}

impl RefinementVerdict {
    #[allow(dead_code)]
    pub fn is_sound(self) -> bool {
        matches!(
            self,
            RefinementVerdict::ProvedRefinement | RefinementVerdict::TrivialUnchanged
        )
    }
}

/// One synthesized refinement obligation checked by the AnTT kernel.
#[derive(Debug, Clone, Serialize)]
pub struct RefinementObligation {
    /// AnTT declaration name, e.g. `maraca_pre_inc`.
    pub decl: String,
    /// `"precondition"` (contravariant) or `"postcondition"` (covariant).
    pub kind: String,
    /// The AnTT obligation declaration + proof tactic written to the scratch module.
    pub statement: String,
    /// Whether the AnTT kernel admitted the obligation with 0 holes and 0 errors.
    pub discharged: bool,
    /// Compact AnTT kernel diagnostic / counterexample when not discharged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Per-function refinement verdict recorded in [`RefinementReport`].
#[derive(Debug, Clone, Serialize)]
pub struct RefinementVerdictRecord {
    pub fn_name: String,
    pub verdict: RefinementVerdict,
    pub reason: String,
    pub obligations: Vec<RefinementObligation>,
}

/// Aggregate `maraca diff --prove` result.
#[derive(Debug, Clone, Serialize)]
pub struct RefinementReport {
    /// `true` when the local `antt` binary was found and invoked.
    pub kernel_ran: bool,
    /// Path of the `antt` binary used, when found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub antt_binary: Option<String>,
    pub proved: usize,
    pub disproved: usize,
    pub trivial: usize,
    pub skipped: usize,
    /// `true` when at least one changed contract was refuted/unproved by the kernel.
    pub has_unsound_refinement: bool,
    pub functions: Vec<RefinementVerdictRecord>,
}

/// Run kernel-checked AnTT refinement proofs for every common function whose contract
/// changed between `old` and `new`, and update `report.refinement` and `report.has_weakening`.
pub fn prove_refinements(
    report: &mut ContractDiffReport,
    old: &PackageContractSnapshot,
    new: &PackageContractSnapshot,
    rattle_dir: Option<&Path>,
) -> Result<()> {
    let layout = rattle_dir.and_then(crate::native::detect_layout);
    let antt_info = layout
        .as_ref()
        .filter(|l| l.antt_bin.is_file() && l.antt_root.join("lib").is_dir())
        .map(|l| {
            (
                l.antt_bin.clone(),
                l.antt_root.join("lib"),
                l.tc_dir.join("native-cache/antt-root-cache"),
            )
        });

    let mut records = Vec::new();
    let mut proved = 0usize;
    let mut disproved = 0usize;
    let mut trivial = 0usize;
    let mut skipped = 0usize;
    let mut proved_fns: BTreeSet<String> = BTreeSet::new();
    let specs_changed = report.changes.iter().any(|c| c.severity == "changed");

    for (fn_name, old_fn) in &old.functions {
        let Some(new_fn) = new.functions.get(fn_name) else {
            continue;
        };
        if old_fn.requires == new_fn.requires && old_fn.ensures == new_fn.ensures {
            if specs_changed {
                skipped += 1;
                records.push(RefinementVerdictRecord {
                    fn_name: fn_name.clone(),
                    verdict: RefinementVerdict::SkippedExternalSymbols,
                    reason: "contract clauses textually identical, but package specs/*.antt changed (spec edit not kernel-proved)".to_string(),
                    obligations: Vec::new(),
                });
            } else {
                trivial += 1;
                records.push(RefinementVerdictRecord {
                    fn_name: fn_name.clone(),
                    verdict: RefinementVerdict::TrivialUnchanged,
                    reason: "contract clauses identical".to_string(),
                    obligations: Vec::new(),
                });
            }
            continue;
        }

        let Some(params) = extract_nat_params(&old_fn.signature) else {
            skipped += 1;
            records.push(RefinementVerdictRecord {
                fn_name: fn_name.clone(),
                verdict: RefinementVerdict::SkippedExternalSymbols,
                reason: "signature uses non-unsigned/non-scalar parameter types".to_string(),
                obligations: Vec::new(),
            });
            continue;
        };

        let mut all_raw: Vec<&str> = Vec::new();
        for c in old_fn
            .requires
            .iter()
            .chain(new_fn.requires.iter())
            .chain(old_fn.ensures.iter())
            .chain(new_fn.ensures.iter())
        {
            all_raw.push(c.as_str());
        }
        if has_crate_local_or_unsupported(&all_raw) {
            skipped += 1;
            records.push(RefinementVerdictRecord {
                fn_name: fn_name.clone(),
                verdict: RefinementVerdict::SkippedExternalSymbols,
                reason: "clauses reference crate-local specs/types or unsupported constructs"
                    .to_string(),
                obligations: Vec::new(),
            });
            continue;
        }

        let mut obligations = Vec::new();
        let mut translation_failed = false;

        // 1. Contravariant precondition refinement: old_requires -> new_requires
        if old_fn.requires != new_fn.requires {
            match build_nat_obligations(
                fn_name,
                "pre",
                &params,
                false,
                &old_fn.requires,
                &new_fn.requires,
            ) {
                Some(obs) => obligations.extend(obs),
                None => translation_failed = true,
            }
        }

        // 2. Covariant postcondition refinement: old_requires /\ new_ensures -> old_ensures
        if !translation_failed && old_fn.ensures != new_fn.ensures {
            let mut hyps = old_fn.requires.clone();
            hyps.extend(new_fn.ensures.iter().cloned());
            match build_nat_obligations(
                fn_name,
                "post",
                &params,
                true,
                &hyps,
                &old_fn.ensures,
            ) {
                Some(obs) => obligations.extend(obs),
                None => translation_failed = true,
            }
        }

        if translation_failed {
            skipped += 1;
            records.push(RefinementVerdictRecord {
                fn_name: fn_name.clone(),
                verdict: RefinementVerdict::SkippedExternalSymbols,
                reason: "clause syntax outside linear-arithmetic Nat refinement fragment"
                    .to_string(),
                obligations: Vec::new(),
            });
            continue;
        }

        if obligations.is_empty() {
            // e.g., new removed all requires (vacuously true goal) or old had no ensures
            proved += 1;
            proved_fns.insert(fn_name.clone());
            records.push(RefinementVerdictRecord {
                fn_name: fn_name.clone(),
                verdict: RefinementVerdict::ProvedRefinement,
                reason: "sound refinement (preconditions only relaxed or postconditions only added)"
                    .to_string(),
                obligations: Vec::new(),
            });
            continue;
        }

        if let Some((ref antt_bin, ref std_lib, ref cache_dir)) = antt_info {
            let mut all_ok = true;
            for ob in &mut obligations {
                let (ok, diag) = run_antt_obligation(antt_bin, std_lib, cache_dir, &ob.statement)?;
                ob.discharged = ok;
                ob.diagnostic = diag;
                if !ok {
                    all_ok = false;
                }
            }
            if all_ok {
                proved += 1;
                proved_fns.insert(fn_name.clone());
                records.push(RefinementVerdictRecord {
                    fn_name: fn_name.clone(),
                    verdict: RefinementVerdict::ProvedRefinement,
                    reason: format!(
                        "AnTT kernel discharged {}/{} refinement obligation(s)",
                        obligations.len(),
                        obligations.len()
                    ),
                    obligations,
                });
            } else {
                disproved += 1;
                let failed_cnt = obligations.iter().filter(|o| !o.discharged).count();
                records.push(RefinementVerdictRecord {
                    fn_name: fn_name.clone(),
                    verdict: RefinementVerdict::DisprovedOrUnproved,
                    reason: format!(
                        "AnTT kernel rejected {}/{} refinement obligation(s)",
                        failed_cnt,
                        obligations.len()
                    ),
                    obligations,
                });
            }
        } else {
            skipped += 1;
            records.push(RefinementVerdictRecord {
                fn_name: fn_name.clone(),
                verdict: RefinementVerdict::SkippedExternalSymbols,
                reason: "local `antt` binary not installed; cannot check obligations".to_string(),
                obligations,
            });
        }
    }

    // Reconcile syntactic `has_weakening` with kernel-proved semantic refinements:
    // If every syntactic weakening belonged to a function that the AnTT kernel PROVED
    // to be a sound refinement (and no breaking/trust/vacuous issues remain), allow upgrade.
    let mut still_has_weakening = !report.new_vacuous.is_empty() || disproved > 0;
    if !still_has_weakening {
        for c in &mut report.changes {
            if c.severity == "breaking" || c.severity == "changed" {
                still_has_weakening = true;
            } else if c.severity == "weakened" {
                if proved_fns.contains(&c.target) {
                    c.severity = "strengthened".to_string();
                    c.detail = format!("{} [PROVED REFINEMENT by AnTT kernel]", c.detail);
                } else {
                    still_has_weakening = true;
                }
            }
        }
    }
    report.has_weakening = still_has_weakening;

    report.refinement = Some(RefinementReport {
        kernel_ran: antt_info.is_some(),
        antt_binary: antt_info.as_ref().map(|(b, _, _)| b.display().to_string()),
        proved,
        disproved,
        trivial,
        skipped,
        has_unsound_refinement: disproved > 0,
        functions: records,
    });
    Ok(())
}

fn extract_nat_params(sig: &str) -> Option<Vec<String>> {
    let open = sig.find('(')?;
    let close = sig[open + 1..].find(')')? + open + 1;
    let inner = sig[open + 1..close].trim();
    let mut names = Vec::new();
    if inner.is_empty() {
        return Some(names);
    }
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (raw_name, raw_ty) = part.split_once(':')?;
        let name = raw_name.trim().trim_start_matches("mut ").trim();
        let ty = raw_ty.trim();
        if !matches!(ty, "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "ℕ") {
            return None;
        }
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || name.is_empty() {
            return None;
        }
        names.push(name.to_string());
    }
    Some(names)
}

fn has_crate_local_or_unsupported(clauses: &[&str]) -> bool {
    const BANNED: &[&str] = &[
        "specs.",
        "types.",
        "contracts.",
        "elim ",
        "match ",
        "λ",
        "self.",
        ".len",
        ".now",
        ".old",
        ".new",
        "Some",
        "None",
        "Ok",
        "Err",
        "||",
        "∨",
        "!",
        "¬",
    ];
    clauses.iter().any(|c| BANNED.iter().any(|b| c.contains(b)))
}

fn split_conjuncts(clauses: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for c in clauses {
        for piece in c.split("&&") {
            for sub in piece.split('∧') {
                let t = normalize_ws(sub);
                if !t.is_empty() && !matches!(t.as_str(), "true" | "⊤" | "True") {
                    out.push(t);
                }
            }
        }
    }
    out
}

fn translate_atom_to_antt_nat(atom: &str) -> Option<String> {
    let s = atom.trim();
    if matches!(s, "false" | "⊥" | "False") {
        return Some("⊥".to_string());
    }
    // Check 2-char and Unicode comparison operators in longest-first order.
    let ops: &[(&str, &str, bool)] = &[
        (">=", "≤", true),
        ("≥", "≤", true),
        ("<=", "≤", false),
        ("≤", "≤", false),
        ("==", "≡", false),
        ("≡", "≡", false),
        ("!=", "≢", false),
        ("≢", "≢", false),
        (">", "<", true),
        ("<", "<", false),
    ];
    for &(src_op, dst_op, flip) in ops {
        if let Some((lhs, rhs)) = s.split_once(src_op) {
            let l = format_nat_expr(lhs.trim())?;
            let r = format_nat_expr(rhs.trim())?;
            return if flip {
                Some(format!("{r} {dst_op} {l}"))
            } else {
                Some(format!("{l} {dst_op} {r}"))
            };
        }
    }
    None
}

fn format_nat_expr(expr: &str) -> Option<String> {
    if expr.is_empty() {
        return None;
    }
    // Allow identifiers, decimal digits, whitespace, parens, and +, -, *
    let mut out = String::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else if c == '(' || c == ')' {
            out.push(c);
        } else if matches!(c, '+' | '-' | '*') {
            if !out.ends_with(' ') {
                out.push(' ');
            }
            out.push(c);
            out.push(' ');
        } else if c.is_whitespace() {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            return None;
        }
        i += 1;
    }
    let clean = normalize_ws(&out);
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn build_nat_obligations(
    fn_name: &str,
    kind_slug: &str,
    params: &[String],
    include_result: bool,
    hyps_raw: &[String],
    goals_raw: &[String],
) -> Option<Vec<RefinementObligation>> {
    let goals_atoms = split_conjuncts(goals_raw);
    if goals_atoms.is_empty() {
        return Some(Vec::new());
    }
    let hyps_atoms = split_conjuncts(hyps_raw);
    let mut hyps_antt = Vec::new();
    for h in &hyps_atoms {
        hyps_antt.push(translate_atom_to_antt_nat(h)?);
    }
    let mut goals_antt = Vec::new();
    for g in &goals_atoms {
        goals_antt.push(translate_atom_to_antt_nat(g)?);
    }

    let mut binders = params.to_vec();
    if include_result && !binders.iter().any(|b| b == "result") {
        let uses_result = hyps_antt.iter().chain(goals_antt.iter()).any(|s| {
            s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|tok| tok == "result")
        });
        if uses_result {
            binders.push("result".to_string());
        }
    }

    let slug: String = fn_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let kind_label = if kind_slug == "pre" {
        "precondition"
    } else {
        "postcondition"
    };

    let mut out = Vec::new();
    for (idx, goal) in goals_antt.iter().enumerate() {
        let decl = format!("maraca_{kind_slug}_{slug}_{idx}");
        let mut sig_parts = Vec::new();
        let mut arg_names = Vec::new();
        for b in &binders {
            sig_parts.push(format!("({b} : ℕ)"));
            arg_names.push(b.clone());
        }
        for (hi, h) in hyps_antt.iter().enumerate() {
            sig_parts.push(h.clone());
            arg_names.push(format!("h{hi}"));
        }
        sig_parts.push(goal.clone());
        let lhs = if arg_names.is_empty() {
            decl.clone()
        } else {
            format!("{decl} {}", arg_names.join(" "))
        };
        let statement = format!("{decl} : {}\n{lhs} = omega", sig_parts.join(" → "));
        out.push(RefinementObligation {
            decl,
            kind: kind_label.to_string(),
            statement,
            discharged: false,
            diagnostic: None,
        });
    }
    Some(out)
}

fn render_antt_module(statement: &str) -> String {
    let mut nat_syms = vec!["ℕ"];
    if statement.contains('≤') {
        nat_syms.push("◌≤◌");
    }
    if statement.contains('<') {
        nat_syms.push("◌<◌");
    }
    if statement.contains(" + ") {
        nat_syms.push("◌+◌");
    }
    if statement.contains(" - ") {
        nat_syms.push("◌-◌");
    }
    if statement.contains(" * ") {
        nat_syms.push("◌*◌");
    }
    let mut lines = vec![format!("from Prim.Native.Nat use {}", nat_syms.join(", "))];
    if statement.contains('≡') || statement.contains('≢') {
        let mut p_syms = Vec::new();
        if statement.contains('≡') {
            p_syms.push("◌≡◌");
        }
        if statement.contains('≢') {
            p_syms.push("◌≢◌");
        }
        lines.push(format!("from std.Path use {}", p_syms.join(", ")));
    }
    if statement.contains('⊥') {
        lines.push("from std.Empty use ⊥".to_string());
    }
    lines.push(String::new());
    lines.push(statement.to_string());
    lines.push(String::new());
    lines.join("\n")
}

fn run_antt_obligation(
    antt_bin: &Path,
    std_lib: &Path,
    cache_dir: &Path,
    statement: &str,
) -> Result<(bool, Option<String>)> {
    let tmp = std::env::temp_dir().join(format!(
        "maraca-refine-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let src = tmp.join("src");
    fs::create_dir_all(&src)?;
    let _ = fs::create_dir_all(cache_dir);

    let proj = serde_json::json!({
        "name": "MaracaRefine",
        "mounts": {
            "std": std_lib.display().to_string()
        },
        "native-extensions": ["nat"]
    });
    fs::write(tmp.join("antt-project.json"), serde_json::to_string_pretty(&proj)?)?;
    fs::write(src.join("Lib.antt"), "mod Check\n")?;
    let check_file = src.join("Check.antt");
    fs::write(&check_file, render_antt_module(statement))?;

    let out = Command::new(antt_bin)
        .args(["check", &check_file.display().to_string()])
        .env("ANTT_CACHE_DIR", cache_dir)
        .output();

    let _ = fs::remove_dir_all(&tmp);

    let out = out?;
    let mut merged = String::from_utf8_lossy(&out.stdout).into_owned();
    merged.push_str(&String::from_utf8_lossy(&out.stderr));
    let ok = out.status.success() && merged.contains("0 rejected") && merged.contains("0 with holes");
    if ok {
        Ok((true, None))
    } else {
        let summary = merged
            .lines()
            .find(|l| l.contains("TacticRefused:") || l.contains("NoProofFound:") || l.contains("Error"))
            .or_else(|| merged.lines().next())
            .unwrap_or("AnTT kernel did not admit obligation")
            .trim()
            .to_string();
        Ok((false, Some(summary)))
    }
}

/// Returns true if an `ensures` clause is trivially vacuous (`true`, `⊤`, `()`, `x ≡ x`).
pub fn is_vacuous_ensures(body: &str) -> bool {
    let t = normalize_ws(body);
    matches!(t.as_str(), "" | "true" | "⊤" | "()" | "True" | "0 ≡ 0" | "0 == 0")
}

/// Returns true if a `requires` clause is unsatisfiable (`false`, `⊥`), making any `ensures` vacuously true.
pub fn is_vacuous_requires(body: &str) -> bool {
    let t = normalize_ws(body);
    matches!(t.as_str(), "false" | "⊥" | "False" | "0 ≡ 1" | "0 == 1")
}

struct ParsedRt {
    functions: Vec<FnContractSpec>,
    foreign_count: usize,
    unsafe_count: usize,
}

fn parse_rt_contracts(rel_file: &str, src: &str) -> ParsedRt {
    let mut out = ParsedRt {
        functions: Vec::new(),
        foreign_count: 0,
        unsafe_count: 0,
    };
    let lines: Vec<&str> = src.lines().collect();
    let crate_total = src.contains("#![total]");

    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("//") {
            i += 1;
            continue;
        }
        if trimmed.contains("extern ") {
            out.foreign_count += 1;
        }
        if trimmed.contains("unsafe ") || trimmed.contains("unsafe{") {
            out.unsafe_count += 1;
        }

        if let Some(fn_name) = parse_pub_fn_name(trimmed) {
            // Look back up to 5 lines for attributes (#[total], #[unconfined], #[test])
            let mut is_total = crate_total;
            let mut is_unconfined = false;
            let mut is_test = false;
            let back_start = i.saturating_sub(5);
            for attr_line in &lines[back_start..i] {
                let a = attr_line.trim();
                if a.contains("#[total]") {
                    is_total = true;
                }
                if a.contains("#[unconfined]") {
                    is_unconfined = true;
                }
                if a.contains("#[test]") {
                    is_test = true;
                }
            }
            if is_test {
                i += 1;
                continue;
            }
            let is_unsafe = trimmed.contains("pub unsafe fn");

            // Collect full header up to body `{`
            let (sig, requires, ensures, end_idx) = extract_fn_header(&lines, i);
            out.functions.push(FnContractSpec {
                name: fn_name,
                file: rel_file.to_string(),
                line: i + 1,
                signature: normalize_ws(&sig),
                is_total,
                is_unconfined,
                is_unsafe,
                requires,
                ensures,
            });
            i = end_idx.max(i + 1);
            continue;
        }
        i += 1;
    }
    out
}

fn parse_pub_fn_name(line: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.first().copied() != Some("pub") {
        return None;
    }
    let fn_pos = tokens.iter().position(|t| *t == "fn")?;
    for q in &tokens[1..fn_pos] {
        if !matches!(*q, "async" | "unsafe" | "const" | "extern") && !q.starts_with('"') {
            return None;
        }
    }
    let after = tokens.get(fn_pos + 1)?;
    let name: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn extract_fn_header(lines: &[&str], start: usize) -> (String, Vec<String>, Vec<String>, usize) {
    let mut header = String::new();
    let mut end_line = start;
    for (offset, raw) in lines.iter().skip(start).take(50).enumerate() {
        let code = raw.split("//").next().unwrap_or("");
        header.push_str(code);
        header.push('\n');
        end_line = start + offset;
        if found_body_brace(&header) {
            break;
        }
    }

    let mut sig = String::new();
    let mut requires = Vec::new();
    let mut ensures = Vec::new();

    let chars: Vec<char> = header.chars().collect();
    let mut i = 0;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut seen_lparen = false;
    let mut in_clauses = false;

    while i < chars.len() {
        let c = chars[i];
        if !in_clauses {
            if c == '(' {
                seen_lparen = true;
                paren += 1;
            } else if c == ')' {
                paren -= 1;
            } else if c == '[' {
                bracket += 1;
            } else if c == ']' {
                bracket -= 1;
            }
            if seen_lparen && paren == 0 && bracket == 0 {
                let rest: String = chars[i..].iter().collect();
                if starts_with_kw(&rest, "requires") || starts_with_kw(&rest, "ensures") {
                    in_clauses = true;
                    continue;
                }
                if c == '{' || c == ';' {
                    break;
                }
            }
            sig.push(c);
            i += 1;
        } else {
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }
            let rest: String = chars[i..].iter().collect();
            let kw = if starts_with_kw(&rest, "requires") {
                Some(("requires", 8))
            } else if starts_with_kw(&rest, "ensures") {
                Some(("ensures", 7))
            } else {
                None
            };
            if let Some((kind, len)) = kw {
                i += len;
                while i < chars.len() && chars[i].is_whitespace() {
                    i += 1;
                }
                if i < chars.len() && chars[i] == '{' {
                    i += 1;
                    let mut depth = 1i32;
                    let mut body = String::new();
                    while i < chars.len() && depth > 0 {
                        if chars[i] == '{' {
                            depth += 1;
                            body.push('{');
                        } else if chars[i] == '}' {
                            depth -= 1;
                            if depth > 0 {
                                body.push('}');
                            }
                        } else {
                            body.push(chars[i]);
                        }
                        i += 1;
                    }
                    let clean = normalize_ws(&body);
                    if kind == "requires" {
                        requires.push(clean);
                    } else {
                        ensures.push(clean);
                    }
                }
            } else if chars[i] == '{' || chars[i] == ';' {
                break;
            } else {
                i += 1;
            }
        }
    }

    (sig, requires, ensures, end_line)
}

fn found_body_brace(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut seen_lparen = false;
    let mut clause_brace = 0i32;
    while i < chars.len() {
        let c = chars[i];
        if clause_brace > 0 {
            if c == '{' {
                clause_brace += 1;
            } else if c == '}' {
                clause_brace -= 1;
            }
            i += 1;
            continue;
        }
        if c == '(' {
            seen_lparen = true;
            paren += 1;
        } else if c == ')' {
            paren -= 1;
        } else if c == '[' {
            bracket += 1;
        } else if c == ']' {
            bracket -= 1;
        } else if seen_lparen && paren == 0 && bracket == 0 {
            let rest: String = chars[i..].iter().collect();
            if starts_with_kw(&rest, "requires") || starts_with_kw(&rest, "ensures") {
                i += if starts_with_kw(&rest, "requires") { 8 } else { 7 };
                while i < chars.len() && chars[i].is_whitespace() {
                    i += 1;
                }
                if i < chars.len() && chars[i] == '{' {
                    clause_brace = 1;
                    i += 1;
                }
                continue;
            }
            if c == '{' || c == ';' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn starts_with_kw(s: &str, kw: &str) -> bool {
    if !s.starts_with(kw) {
        return false;
    }
    match s.as_bytes().get(kw.len()) {
        None => true,
        Some(&b) => !(b.is_ascii_alphanumeric() || b == b'_'),
    }
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn collect_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_ext(&p, ext, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap_from(rt: &str) -> PackageContractSnapshot {
        let d = std::env::temp_dir().join(format!(
            "maraca-test-diff-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(d.join("src")).unwrap();
        fs::write(d.join("src/lib.rt"), rt).unwrap();
        let snap = snapshot_package_dir(&d).unwrap();
        let _ = fs::remove_dir_all(&d);
        snap
    }

    #[test]
    fn detects_weakened_ensures_and_vacuous_contracts() {
        let v1 = snap_from(
            r#"
#[total]
pub fn checked_add(a: u64, b: u64) -> Option<u64>
    ensures { elim result [ | Some r ↦ r ≡ a + b | None ↦ a + b ≥ 2 ^ 64 ] }
{ None }
"#,
        );
        let v2_weakened = snap_from(
            r#"
#[total]
pub fn checked_add(a: u64, b: u64) -> Option<u64>
    ensures { ⊤ }
{ None }
"#,
        );
        assert!(v1.vacuous.is_empty());
        assert_eq!(v2_weakened.vacuous.len(), 1);
        let rep = diff_snapshots("demo", "0.1.0", "0.2.0", &v1, &v2_weakened);
        assert!(rep.has_weakening);
        assert!(rep.changes.iter().any(|c| c.severity == "weakened"));
    }

    #[test]
    fn allows_strengthened_contracts_and_new_verified_functions() {
        let v1 = snap_from(
            r#"
#[total]
pub fn inc(x: u64) -> u64
    requires { x < 100 }
    ensures { result ≡ x + 1 }
{ x + 1 }
"#,
        );
        let v2 = snap_from(
            r#"
#[total]
pub fn inc(x: u64) -> u64
    ensures { result ≡ x + 1 }
    ensures { result > x }
{ x + 1 }

#[total]
pub fn dec(x: u64) -> u64
    requires { x > 0 }
    ensures { result + 1 ≡ x }
{ x - 1 }
"#,
        );
        let rep = diff_snapshots("demo", "0.1.0", "0.2.0", &v1, &v2);
        assert!(!rep.has_weakening, "unexpected weakening: {:?}", rep.changes);
        assert!(rep.changes.iter().any(|c| c.severity == "strengthened"));
        assert!(rep.changes.iter().any(|c| c.severity == "added" && c.target == "dec"));
    }

    #[test]
    fn prove_refinements_accepts_sound_and_rejects_unsound_with_live_antt() {
        let v1 = snap_from(
            r#"
#[total]
pub fn clamp_in(x: u64) -> u64
    requires { x >= 10 }
    ensures { result <= 100 }
{ x }

#[total]
pub fn tighten_pre(x: u64) -> u64
    requires { x >= 5 }
    ensures { result <= 50 }
{ x }

#[total]
pub fn custom_spec(x: u64) -> u64
    ensures { specs.valid x }
{ x }
"#,
        );
        // Sound upgrade for clamp_in: pre relaxed (x>=10 -> x>=5), post tightened (<=100 -> <=50)
        // Unsound upgrade for tighten_pre: pre tightened (x>=5 -> x>=10), post weakened (<=50 -> <=100)
        // Crate-local for custom_spec: specs.valid -> specs.stronger
        let v2 = snap_from(
            r#"
#[total]
pub fn clamp_in(x: u64) -> u64
    requires { x >= 5 }
    ensures { result <= 50 }
{ x }

#[total]
pub fn tighten_pre(x: u64) -> u64
    requires { x >= 10 }
    ensures { result <= 100 }
{ x }

#[total]
pub fn custom_spec(x: u64) -> u64
    ensures { specs.stronger x }
{ x }
"#,
        );

        let tc = crate::toolchain::active_toolchain_dir();
        let mut rep = diff_snapshots("demo", "0.1.0", "0.2.0", &v1, &v2);
        prove_refinements(&mut rep, &v1, &v2, tc.as_deref()).unwrap();

        let ref_rep = rep.refinement.as_ref().expect("refinement report populated");
        let json_val = serde_json::to_value(&rep).unwrap();
        assert!(json_val.get("refinement").is_some());

        let custom = ref_rep
            .functions
            .iter()
            .find(|f| f.fn_name == "custom_spec")
            .unwrap();
        assert_eq!(custom.verdict, RefinementVerdict::SkippedExternalSymbols);

        if ref_rep.kernel_ran {
            let sound = ref_rep
                .functions
                .iter()
                .find(|f| f.fn_name == "clamp_in")
                .unwrap();
            assert_eq!(sound.verdict, RefinementVerdict::ProvedRefinement);
            assert!(sound.verdict.is_sound());
            assert!(sound.obligations.iter().all(|o| o.discharged));

            let unsound = ref_rep
                .functions
                .iter()
                .find(|f| f.fn_name == "tighten_pre")
                .unwrap();
            assert_eq!(unsound.verdict, RefinementVerdict::DisprovedOrUnproved);
            assert!(!unsound.verdict.is_sound());
            assert!(ref_rep.has_unsound_refinement);
            assert!(rep.has_weakening);
        }
    }

    #[test]
    fn prove_refinements_clears_syntactic_weakening_when_all_changes_proved() {
        let v1 = snap_from(
            r#"
#[total]
pub fn bounded(x: u64) -> u64
    requires { x >= 10 }
    ensures { result <= 100 }
{ x }
"#,
        );
        let v2 = snap_from(
            r#"
#[total]
pub fn bounded(x: u64) -> u64
    requires { x >= 5 }
    ensures { result <= 50 }
{ x }
"#,
        );
        let tc = crate::toolchain::active_toolchain_dir();
        let mut rep = diff_snapshots("demo", "0.1.0", "0.2.0", &v1, &v2);
        // Syntactically, replacing a requires/ensures clause looks like a weakening!
        assert!(rep.has_weakening);
        prove_refinements(&mut rep, &v1, &v2, tc.as_deref()).unwrap();
        let ref_rep = rep.refinement.as_ref().unwrap();
        if ref_rep.kernel_ran {
            assert_eq!(ref_rep.proved, 1);
            assert_eq!(ref_rep.disproved, 0);
            assert!(!rep.has_weakening, "kernel-proved refinement should clear weakening flag");
        }
    }

    #[test]
    fn prove_refinements_blocks_weakened_spec_file_with_identical_ensures() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let old_dir = std::env::temp_dir().join(format!("maraca-diff-spec-old-{}", ts));
        let new_dir = std::env::temp_dir().join(format!("maraca-diff-spec-new-{}", ts));
        fs::create_dir_all(old_dir.join("src")).unwrap();
        fs::create_dir_all(old_dir.join("specs")).unwrap();
        fs::create_dir_all(new_dir.join("src")).unwrap();
        fs::create_dir_all(new_dir.join("specs")).unwrap();

        let src = r#"
#[total]
pub fn clamp_u32(x: u32, lo: u32, hi: u32) -> u32
    requires { lo <= hi }
    ensures { result == clamp_spec x lo hi }
{
    if x < lo { lo } else if x > hi { hi } else { x }
}
"#;
        fs::write(old_dir.join("src/lib.rt"), src).unwrap();
        fs::write(new_dir.join("src/lib.rt"), src).unwrap();
        fs::write(
            old_dir.join("specs/Lib.antt"),
            "abbrev pub clamp_spec x lo hi = cond (ltb x lo) lo (cond (ltb hi x) hi x)\n",
        )
        .unwrap();
        fs::write(
            new_dir.join("specs/Lib.antt"),
            "abbrev pub clamp_spec x lo hi = cond (ltb hi x) hi x\n",
        )
        .unwrap();

        let old_snap = snapshot_package_dir(&old_dir).unwrap();
        let new_snap = snapshot_package_dir(&new_dir).unwrap();
        let mut report = diff_snapshots("clamp", "0.1.0", "0.2.0", &old_snap, &new_snap);
        assert!(report.has_weakening, "plain diff must flag modified spec file");

        prove_refinements(&mut report, &old_snap, &new_snap, None).unwrap();
        assert!(
            report.has_weakening,
            "prove_refinements must keep has_weakening=true when specs/*.antt changed"
        );
        let ref_rep = report.refinement.as_ref().unwrap();
        assert_eq!(ref_rep.trivial, 0, "must not stamp functions as trivial_unchanged when specs changed");
        assert!(
            ref_rep.functions.iter().any(|f| f.fn_name == "clamp_u32" && f.verdict == RefinementVerdict::SkippedExternalSymbols),
            "expected clamp_u32 to be marked SkippedExternalSymbols, got {:?}",
            ref_rep.functions
        );

        let _ = fs::remove_dir_all(&old_dir);
        let _ = fs::remove_dir_all(&new_dir);
    }
}
