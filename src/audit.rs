//! Zero-trust dependency audit & policy enforcement (`[policy]` / `[audit]` in `Seed.toml`).
//!
//! Enforces configurable trust tiers across all resolved dependencies (direct and
//! transitive), always ignoring any `[policy]` declared inside a dependency itself:
//!
//! - `strict`: 0 axioms, 0 holes, 0 unproved, 0 foreign, 0 unsafe, 0 unconfined,
//!   and 100% of every dependency's public functions carry functional AnTT contracts.
//! - `full_functional`: 0 axioms, 0 holes, 0 unproved, 0 foreign, and 100% of every
//!   dependency's public functions carry functional AnTT contracts.
//! - `used_functional`: 0 axioms, 0 holes, 0 unproved, 0 foreign, and every dependency
//!   function actually called by the root crate (scanned from `src/**/*.rt`) carries
//!   machine-checked functional AnTT contracts (`requires`/`ensures`). Partially
//!   verified crates are allowed as long as the functions you call are functionally verified.
//! - `proved` (default): 0 axioms, 0 holes, 0 unproved, 0 foreign (Rattle-proved memory safe).
//! - `permissive`: allows unproved/compiled-only deps while still reporting all trust items.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::Serialize;

use crate::diff;
use crate::lockfile::Resolution;
use crate::manifest::{AuditPolicy, Manifest, SeedKind, TrustLevel};
use crate::registry::{Registry, SeedAdvisory};
use crate::verify;

/// One security advisory matched against an audited dependency's locked version.
///
/// Populated by `maraca audit --online` from the registry's OSV-style
/// `GET /api/v1/seeds/{name}/advisories` endpoint. Surfaced in both the
/// human-readable report and `--json` output under `dependencies[].advisories`.
#[derive(Debug, Clone, Serialize)]
pub struct DepAdvisory {
    pub id: String,
    pub severity: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    pub affected_versions: String,
    pub patched_versions: String,
    pub summary: String,
    /// True when this advisory actively gates the audit result (active + severity
    /// high/critical, or any active advisory under the strict policy).
    pub blocking: bool,
}

/// A single function call site inside the root crate targeting a dependency function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallSite {
    pub dep_name: String,
    pub fn_name: String,
    pub file: String,
    pub line: usize,
    pub functionally_verified: bool,
}

/// Static trust findings extracted from a single dependency crate's source tree.
#[derive(Debug, Clone, Serialize)]
pub struct DepAuditFacts {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub source_dir: String,
    /// License the dependency declares in its own `maraca.toml` / `Seed.toml`
    /// (trimmed). Empty when undeclared. Enforced by `[policy].allowed_licenses`.
    pub license: String,
    pub proved: bool,
    pub axioms: Vec<String>,
    pub proof_holes: usize,
    pub unproved_modules: usize,
    pub foreign_count: usize,
    pub unsafe_count: usize,
    pub unconfined_count: usize,
    pub pub_fns: Vec<String>,
    pub contract_fns: Vec<String>,
    pub tier: String,
    pub compiler_sha256: Option<String>,
    pub called_fns: Vec<CallSite>,
    pub vacuous_contracts: Vec<diff::VacuousFinding>,
    pub online_notes: Vec<String>,
    pub violations: Vec<String>,
    /// Active security advisories matched against the locked version
    /// (only populated by `--online` runs; see [`apply_online_checks`]).
    pub advisories: Vec<DepAdvisory>,
}

/// Numeric severity rank for advisory filtering: higher means more severe.
///
/// Matches the ordering used by `maraca advisories --severity`. An unknown or
/// empty string is treated as `informational` (rank 0) so a malformed advisory
/// never ranks above a real finding.
///
/// `informational = 0, low = 1, medium = 2, high = 3, critical = 4`.
pub fn severity_rank(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0, // informational and anything unrecognized
    }
}

/// Full zero-trust audit report for a workspace.
#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub seed_name: String,
    pub policy_level: String,
    pub require_same_compiler: bool,
    pub active_compiler_sha256: Option<String>,
    pub passed: bool,
    pub dependencies: Vec<DepAuditFacts>,
    pub violations: Vec<String>,
}

/// Audit all resolved dependencies against the root project's `[policy]` (or an explicit override).
pub fn audit_workspace(
    project_root: &Path,
    manifest: &Manifest,
    resolved: &Resolution,
    override_level: Option<TrustLevel>,
    active_compiler_sha256: Option<String>,
) -> Result<AuditReport> {
    let mut policy = manifest.policy.clone();
    if let Some(lvl) = override_level {
        policy.level = lvl;
    }

    let dep_paths = resolved.dep_paths();
    let dep_names: BTreeSet<String> = dep_paths.iter().map(|(n, _)| n.clone()).collect();
    let call_sites = extract_called_dep_functions(project_root, &dep_names);

    let mut dep_reports = Vec::new();
    let mut all_violations = Vec::new();

    for (name, source_dir) in dep_paths {
        let entry = resolved.entries.get(&name);
        let version = entry
            .map(|e| e.version.clone())
            .unwrap_or_else(|| "0.0.0".to_string());
        let mut facts = inspect_dep_dir(&name, &version, &source_dir, None)?;
        if let Some(e) = entry {
            if !e.proved {
                facts.proved = false;
                facts.tier = "unproved".to_string();
            }
        }
        let contract_set: BTreeSet<&str> = facts.contract_fns.iter().map(|s| s.as_str()).collect();
        let pub_set: BTreeSet<&str> = facts.pub_fns.iter().map(|s| s.as_str()).collect();

        // Match call sites targeting this dependency.
        for cs in &call_sites {
            if cs.dep_name == name && pub_set.contains(cs.fn_name.as_str()) {
                let mut site = cs.clone();
                site.functionally_verified = contract_set.contains(cs.fn_name.as_str());
                facts.called_fns.push(site);
            }
        }

        evaluate_dep_policy(&policy, &mut facts, active_compiler_sha256.as_deref());
        for v in &facts.violations {
            all_violations.push(format!("{}: {}", facts.name, v));
        }
        dep_reports.push(facts);
    }

    Ok(AuditReport {
        seed_name: manifest.seed.name.clone(),
        policy_level: policy.level.as_str().to_string(),
        require_same_compiler: policy.require_same_compiler,
        active_compiler_sha256,
        passed: all_violations.is_empty(),
        dependencies: dep_reports,
        violations: all_violations,
    })
}

/// Evaluate a single dependency's facts against the root `[policy]` (ignoring any policy inside the dep).
pub fn evaluate_dep_policy(
    policy: &AuditPolicy,
    facts: &mut DepAuditFacts,
    active_compiler_sha256: Option<&str>,
) {
    facts.violations.clear();

    // 0. License policy (`[policy].allowed_licenses`). Enforced at every trust
    // level (including `permissive`): an allowlist of licenses is orthogonal to
    // proof tier, so it runs before the permissive short-circuit below.
    if !policy.allowed_licenses.is_empty() && facts.kind != "root" {
        if facts.license.trim().is_empty() {
            facts.violations.push(format!(
                "has no declared license (policy requires one of: {})",
                policy.allowed_licenses.join(", ")
            ));
        } else if !license_allowed(&facts.license, &policy.allowed_licenses) {
            facts.violations.push(format!(
                "declares license `{}` (not in [policy].allowed_licenses: {})",
                facts.license.trim(),
                policy.allowed_licenses.join(", ")
            ));
        }
    }

    if policy.level == TrustLevel::Permissive {
        return;
    }

    // 1. Unproved package / unproved modules / proof holes
    let allow_unproved = list_contains(&policy.allow_unproved, &facts.name);
    if !facts.proved && !allow_unproved {
        facts.violations.push(
            "package is unproved (`proved = false`); add to `[policy].allow_unproved` or switch to a verified package"
                .to_string(),
        );
    }
    if facts.unproved_modules > 0 && !allow_unproved {
        facts.violations.push(format!(
            "contains {} unproved module(s); add to `[policy].allow_unproved` to allow",
            facts.unproved_modules
        ));
    }
    if facts.proof_holes > 0 && !allow_unproved {
        facts.violations.push(format!(
            "contains {} proof hole(s) (`?`/`sorry`)",
            facts.proof_holes
        ));
    }

    // 2. Axioms (allowlisted by exact axiom name OR by package name)
    if !list_contains(&policy.allow_axioms, &facts.name) {
        let disallowed: Vec<&str> = facts
            .axioms
            .iter()
            .map(|s| s.as_str())
            .filter(|ax| !list_contains(&policy.allow_axioms, ax))
            .collect();
        if !disallowed.is_empty() {
            facts.violations.push(format!(
                "declares unapproved axiom(s): {} (allow via `[policy].allow_axioms`)",
                disallowed.join(", ")
            ));
        }
    }

    // 3. Foreign (extern FFI) code
    if facts.foreign_count > 0 && !list_contains(&policy.allow_foreign, &facts.name) {
        facts.violations.push(format!(
            "uses foreign (`extern`) FFI ({} occurrence(s)); allow via `[policy].allow_foreign`",
            facts.foreign_count
        ));
    }

    // 4. Unsafe blocks (enforced in `full_spec` / `strict` or when `deny_unsafe = true`)
    if (matches!(policy.level, TrustLevel::FullSpec | TrustLevel::Strict) || policy.deny_unsafe)
        && facts.unsafe_count > 0
        && !list_contains(&policy.allow_unsafe, &facts.name)
    {
        facts.violations.push(format!(
            "contains {} `unsafe` block(s) (disallowed by policy; allow via `[policy].allow_unsafe`)",
            facts.unsafe_count
        ));
    }

    // 5. Unconfined IO functions (enforced in `full_spec` / `strict` or when `deny_unconfined = true`)
    if (matches!(policy.level, TrustLevel::FullSpec | TrustLevel::Strict) || policy.deny_unconfined)
        && facts.unconfined_count > 0
        && !list_contains(&policy.allow_unconfined, &facts.name)
    {
        facts.violations.push(format!(
            "declares {} `#[unconfined]` IO function(s) (disallowed by policy; allow via `[policy].allow_unconfined`)",
            facts.unconfined_count
        ));
    }

    // 6. Compiler SHA-256 ("Verified Together")
    if policy.require_same_compiler {
        if let (Some(active), Some(dep_sha)) = (active_compiler_sha256, facts.compiler_sha256.as_deref()) {
            if !active.is_empty() && !dep_sha.is_empty() && active != dep_sha {
                facts.violations.push(format!(
                    "compiler SHA-256 mismatch (dep={}, active={})",
                    &dep_sha[..dep_sha.len().min(12)],
                    &active[..active.len().min(12)]
                ));
            }
        }
    }

    // 6b. Vacuous / trivial contracts (`ensures { true }`, `ensures { ⊤ }`, `requires { false }`)
    if (matches!(policy.level, TrustLevel::FullSpec | TrustLevel::Strict) || policy.deny_vacuous)
        && !facts.vacuous_contracts.is_empty()
    {
        for vf in &facts.vacuous_contracts {
            facts.violations.push(format!(
                "vacuous contract on `{}::{}` ({}:{}): `{} {{ {} }}`",
                facts.name, vf.fn_name, vf.file, vf.line, vf.clause_kind, vf.body
            ));
        }
    }

    // 7. Functional verification tiers (skip pure AnTT roots — roots are already 100% theorem libraries)
    if facts.kind != "root" && !list_contains(&policy.allow_partial_deps, &facts.name) {
        match policy.level {
            TrustLevel::FullSpec => {
                let spec_rep = crate::spec_strength::analyze_crate_spec_strength(Path::new(&facts.source_dir));
                if !spec_rep.is_fully_spec_verified() {
                    let weak: Vec<String> = spec_rep
                        .functions
                        .iter()
                        .filter(|f| f.strength != crate::spec_strength::ContractStrength::FullSpec)
                        .take(5)
                        .map(|f| format!("{} [{}]", f.name, f.strength.as_str()))
                        .collect();
                    let total_weak = spec_rep.pub_fn_count.saturating_sub(spec_rep.full_spec_count);
                    let more = if total_weak > 5 {
                        format!(" (+{} more)", total_weak - 5)
                    } else {
                        String::new()
                    };
                    facts.violations.push(format!(
                        "policy `full_spec` requires true value-level mathematical contracts on 100% of public functions; {}/{} full_spec, weak/missing on: {}{}",
                        spec_rep.full_spec_count,
                        spec_rep.pub_fn_count,
                        weak.join(", "),
                        more
                    ));
                }
            }
            TrustLevel::Strict | TrustLevel::FullFunctional => {
                let missing: Vec<&str> = facts
                    .pub_fns
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|f| !facts.contract_fns.iter().any(|c| c == f))
                    .collect();
                if facts.pub_fns.is_empty() {
                    // Library with no pub fns (e.g. types-only): ok
                } else if !missing.is_empty() {
                    let preview = missing.iter().take(5).copied().collect::<Vec<_>>().join(", ");
                    let more = if missing.len() > 5 {
                        format!(" (+{} more)", missing.len() - 5)
                    } else {
                        String::new()
                    };
                    facts.violations.push(format!(
                        "policy `{}` requires 100% functional contracts on public functions; {}/{} verified, missing on: {}{}",
                        policy.level.as_str(),
                        facts.contract_fns.len(),
                        facts.pub_fns.len(),
                        preview,
                        more
                    ));
                }
            }
            TrustLevel::UsedFunctional => {
                // Partially verified crates ARE allowed as long as every function ACTUALLY CALLED
                // by the root crate has machine-checked functional contracts!
                let mut seen_missing = BTreeSet::new();
                for cs in &facts.called_fns {
                    if !cs.functionally_verified && seen_missing.insert(cs.fn_name.clone()) {
                        facts.violations.push(format!(
                            "called function `{}::{}` ({}:{}) lacks a functional `ensures` contract (required by `used_functional`)",
                            facts.name, cs.fn_name, cs.file, cs.line
                        ));
                    }
                }
            }
            TrustLevel::Proved | TrustLevel::Permissive => {}
        }
    }

    // Formally verified cross-check via `maraca_planner` ELF when no per-crate allowlist override applies.
    let has_override = allow_unproved
        || list_contains(&policy.allow_axioms, &facts.name)
        || list_contains(&policy.allow_foreign, &facts.name)
        || list_contains(&policy.allow_unsafe, &facts.name)
        || list_contains(&policy.allow_unconfined, &facts.name)
        || list_contains(&policy.allow_partial_deps, &facts.name);
    if !has_override && facts.kind != "root" {
        let unverified_called = facts
            .called_fns
            .iter()
            .filter(|c| !c.functionally_verified)
            .count();
        let planner_level = match policy.level {
            TrustLevel::FullSpec => "strict",
            other => other.as_str(),
        };
        if let Some(false) = crate::planner::verified_audit_dep(
            planner_level,
            facts.proved,
            facts.axioms.len(),
            facts.proof_holes as usize,
            facts.unproved_modules as usize,
            facts.foreign_count,
            facts.unsafe_count,
            facts.unconfined_count,
            facts.vacuous_contracts.len(),
            facts.pub_fns.len(),
            facts.contract_fns.len(),
            unverified_called,
        ) {
            if facts.violations.is_empty() {
                facts.violations.push(format!(
                    "rejected by formally verified `maraca_planner` policy evaluator for level `{}`",
                    policy.level.as_str()
                ));
            }
        }
    }
}

/// Inspect an unpacked dependency directory on disk to extract static proof & trust facts.
pub fn inspect_dep_dir(
    name: &str,
    version: &str,
    dir: &Path,
    compiler_sha256: Option<String>,
) -> Result<DepAuditFacts> {
    let dep_manifest = Manifest::load(dir).ok();
    let kind = dep_manifest
        .as_ref()
        .map(|m| m.seed.kind.as_str().to_string())
        .unwrap_or_else(|| "lib".to_string());
    let proved = dep_manifest
        .as_ref()
        .map(|m| m.seed.proved.unwrap_or(true) && (m.seed.kind != SeedKind::Bin || m.seed.proved != Some(false)))
        .unwrap_or(true);

    let audit = verify::audit_project(dir).unwrap_or_default();
    let axioms = extract_axiom_names(dir);

    let mut pub_fns = Vec::new();
    let mut contract_fns = Vec::new();
    let mut foreign_count = 0usize;
    let mut unsafe_count = 0usize;
    let mut unconfined_count = 0usize;

    let mut dep_files = Vec::new();
    collect_files_with_ext(&dir.join("src"), "rt", &mut dep_files);
    collect_files_with_ext(&dir.join("src"), "rs", &mut dep_files);
    dep_files.sort();

    for path in dep_files {
        if let Ok(text) = fs::read_to_string(&path) {
            let file_info = analyze_rt_source(&text);
            foreign_count += file_info.foreign_count;
            unsafe_count += file_info.unsafe_count;
            unconfined_count += file_info.unconfined_count;
            for f in file_info.pub_fns {
                if !pub_fns.contains(&f) {
                    pub_fns.push(f);
                }
            }
            for f in file_info.contract_fns {
                if !contract_fns.contains(&f) {
                    contract_fns.push(f);
                }
            }
        }
    }

    let tier = if !proved {
        "unproved".to_string()
    } else if kind == "root" {
        "root_verified".to_string()
    } else if !pub_fns.is_empty() && contract_fns.len() >= pub_fns.len() {
        "full_functional".to_string()
    } else if !contract_fns.is_empty() {
        "partial_functional".to_string()
    } else {
        "proved_safe".to_string()
    };

    let snap = diff::snapshot_package_dir(dir).ok();
    let vacuous_contracts = snap.map(|s| s.vacuous).unwrap_or_default();

    Ok(DepAuditFacts {
        name: name.to_string(),
        version: version.to_string(),
        kind,
        source_dir: dir.display().to_string(),
        license: dep_manifest
            .as_ref()
            .map(|m| m.seed.license.trim().to_string())
            .unwrap_or_default(),
        proved,
        axioms,
        proof_holes: audit.proof_holes as usize,
        unproved_modules: audit.unproved_modules as usize,
        foreign_count,
        unsafe_count,
        unconfined_count,
        pub_fns,
        contract_fns,
        tier,
        compiler_sha256,
        called_fns: Vec::new(),
        vacuous_contracts,
        online_notes: Vec::new(),
        violations: Vec::new(),
        advisories: Vec::new(),
    })
}

/// Enrich an audit report with online registry provenance checks (`maraca audit --online`):
/// verifies locked versions are not yanked, tarball checksums match, compiler SHA-256
/// matches ("Verified Together"), and notes newer verified releases.
pub fn apply_online_checks(
    report: &mut AuditReport,
    resolved: &Resolution,
    default_registry: &str,
    token: Option<&str>,
    min_rank: Option<u8>,
) {
    let strict = report.policy_level == "strict";
    for dep_idx in 0..report.dependencies.len() {
        let dep = &mut report.dependencies[dep_idx];
        let dep_name = dep.name.clone();
        let Some(entry) = resolved.entries.get(&dep.name) else {
            continue;
        };
        let Some(reg_url) = entry.source.registry_url() else {
            continue;
        };
        let url = if reg_url.is_empty() { default_registry } else { reg_url };
        let reg = Registry::new(url, token.map(|s| s.to_string()));
        check_advisories(&reg, dep, strict, min_rank);
        match reg.seed_detail(&dep.name) {
            Err(e) => {
                let msg = format!("online lookup failed ({}): {}", url, e);
                dep.online_notes.push(msg);
            }
            Ok(detail) => {
                match detail.versions.iter().find(|v| v.version == dep.version) {
                    None => {
                        let msg = format!(
                            "locked version v{} was YANKED or removed from {}",
                            dep.version, url
                        );
                        dep.violations.push(msg.clone());
                        report.violations.push(format!("{}: {}", dep.name, msg));
                        report.passed = false;
                    }
                    Some(vinfo) => {
                        if !entry.checksum.is_empty()
                            && !vinfo.sha256.is_empty()
                            && entry.checksum != vinfo.sha256
                        {
                            let msg = format!(
                                "tarball SHA-256 mismatch vs registry (lock={}, registry={})",
                                &entry.checksum[..entry.checksum.len().min(12)],
                                &vinfo.sha256[..vinfo.sha256.len().min(12)]
                            );
                            dep.violations.push(msg.clone());
                            report.violations.push(format!("{}: {}", dep.name, msg));
                            report.passed = false;
                        }
                        if let Some(ver) = &vinfo.verification {
                            dep.compiler_sha256 = Some(ver.compiler_sha256.clone());
                            if report.require_same_compiler {
                                if let Some(active) = &report.active_compiler_sha256 {
                                    if !active.is_empty()
                                        && !ver.compiler_sha256.is_empty()
                                        && active != &ver.compiler_sha256
                                    {
                                        let msg = format!(
                                            "Verified Together drift: registry compiler {} != local {}",
                                            &ver.compiler_sha256[..ver.compiler_sha256.len().min(12)],
                                            &active[..active.len().min(12)]
                                        );
                                        dep.violations.push(msg.clone());
                                        report.violations.push(format!("{}: {}", dep.name, msg));
                                        report.passed = false;
                                    }
                                }
                            }
                        }
                        if let Some(latest) = detail.versions.first() {
                            if latest.version != dep.version {
                                dep.online_notes.push(format!(
                                    "newer version v{} available (run `maraca diff {} {} {}`)",
                                    latest.version, dep.name, dep.version, latest.version
                                ));
                            } else {
                                dep.online_notes.push("online provenance ok (latest, not yanked, sha256 matched)".to_string());
                            }
                        }
                    }
                }
            }
        }
        // Fold this dependency's violations into the top-level report.
        for v in &report.dependencies[dep_idx].violations {
            let full = format!("{}: {}", dep_name, v);
            if !report.violations.contains(&full) {
                report.violations.push(full);
            }
        }
        if !report.dependencies[dep_idx].violations.is_empty() {
            report.passed = false;
        }
    }
}

/// Query the registry's OSV-style advisory endpoint for one dependency and
/// record every active advisory whose `affected_versions` clauses match the
/// locked version.
///
/// Failure modes degrade gracefully so older registries (and flaky networks)
/// never crash the audit:
/// - HTTP 404 (endpoint not implemented) -> no note, no advisories.
/// - Network error -> a single `online_notes` warning, no advisories.
fn check_advisories(reg: &Registry, dep: &mut DepAuditFacts, strict: bool, min_rank: Option<u8>) {
    match reg.seed_advisories(&dep.name) {
        Err(e) if Registry::is_not_found(&e) => {
            // Registry predates the advisories API: silently skip.
        }
        Err(e) => {
            dep.online_notes.push(format!("advisory lookup skipped (network/registry error): {:#}", e));
        }
        Ok(resp) => {
            let matching: Vec<SeedAdvisory> = resp
                .advisories
                .into_iter()
                .filter(|a| advisory_affects_version(a, &dep.version))
                .collect();
            for a in matching {
                let sev = a.severity.trim().to_ascii_lowercase();
                // Explicit `--severity` sets the blocking threshold (all matching
                // advisories are still displayed); without `--severity`, `strict`
                // blocks on all severities and other policies block on high/critical.
                let blocking = match min_rank {
                    Some(threshold) => severity_rank(&sev) >= threshold,
                    None => strict || matches!(sev.as_str(), "high" | "critical"),
                };
                let cve = a.cve_id.clone().filter(|s| !s.is_empty());
                let msg = format!(
                    "security advisory {} [{}]{}: {} (affected: {}, patched: {}){}",
                    a.id,
                    sev,
                    cve.as_ref().map(|c| format!(", {}", c)).unwrap_or_default(),
                    if a.summary.is_empty() { "no summary".to_string() } else { a.summary.clone() },
                    if a.affected_versions.is_empty() { "*".to_string() } else { a.affected_versions.clone() },
                    a.patched_versions.as_deref().filter(|s| !s.is_empty()).unwrap_or("?"),
                    if blocking { String::new() } else { " (non-blocking)".to_string() },
                );
                dep.online_notes.push(format!("advisory {}: {}", a.id, msg));
                if blocking {
                    dep.violations.push(msg);
                }
                dep.advisories.push(DepAdvisory {
                    id: a.id,
                    severity: sev,
                    status: a.status,
                    cve_id: cve,
                    affected_versions: a.affected_versions,
                    patched_versions: a.patched_versions.unwrap_or_default(),
                    summary: a.summary,
                    blocking,
                });
            }
        }
    }
}

/// True when `advisory` is an *active* advisory whose `affected_versions`
/// clauses match `version`.
///
/// Withdrawn advisories never affect a version. This is the shared predicate
/// used both by the audit report and by the post-`add`/`update` stderr warning,
/// so both agree on what "affected" means.
pub fn advisory_affects_version(advisory: &SeedAdvisory, version: &str) -> bool {
    advisory.status.trim().to_ascii_lowercase() == "active"
        && version_matches_clauses(version, &advisory.affected_versions)
}

/// One entry in the `maraca audit --online --fix` plan: either an executable
/// upgrade, or a hold explaining why a dependency could not be auto-fixed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AdvisoryFixAction {
    /// Upgrade `seed` from `from` to the lowest valid semver `> from` that still
    /// matches the manifest requirement (when present) and is free of every
    /// active advisory in the plan input.
    Upgrade {
        seed: String,
        from: String,
        to: String,
        resolved_advisories: Vec<String>,
    },
    /// No safe upgrade exists: either a fixed version sits outside the manifest
    /// requirement, or nothing published fixes the active advisories yet.
    Held {
        seed: String,
        current: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        blocking_constraint: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        candidate_outside_range: Option<String>,
    },
}

/// Plan the fix for one advisory-affected dependency.
///
/// Picks the LOWEST valid semver version `> current_version` that (a) matches
/// `req_str` when present and (b) is not affected by any active advisory in
/// `advisories`. Falls back to a [`AdvisoryFixAction::Held`] when either a fixed
/// version exists only outside the manifest range, or nothing published fixes
/// the active advisories.
pub fn plan_advisory_fix(
    dep_name: &str,
    current_version: &str,
    req_str: Option<&str>,
    available_versions: &[String],
    advisories: &[SeedAdvisory],
) -> AdvisoryFixAction {
    let active: Vec<&SeedAdvisory> = advisories
        .iter()
        .filter(|a| a.status.trim().to_ascii_lowercase() == "active")
        .collect();

    // Parse the current version once; anything unparseable sorts last.
    let cur = semver::Version::parse(current_version.trim()).ok();

    // Candidate versions that are strictly newer than `current_version`, sorted
    // ascending (lowest first) so we pick the minimal safe upgrade.
    let mut newer: Vec<semver::Version> = available_versions
        .iter()
        .filter_map(|s| semver::Version::parse(s.trim()).ok())
        .filter(|v| cur.as_ref().map_or(true, |c| v > c))
        .collect();
    newer.sort();

    // A candidate is "safe" when it is not affected by any active advisory AND
    // (when a requirement is present) it matches that requirement.
    let is_safe = |v: &semver::Version| {
        let affected = active
            .iter()
            .any(|a| version_matches_clauses(&v.to_string(), &a.affected_versions));
        if affected {
            return false;
        }
        match req_str.map(str::trim).filter(|s| !s.is_empty() && *s != "*") {
            Some(req) => match semver::VersionReq::parse(req) {
                Ok(vr) => vr.matches(v),
                Err(_) => version_matches_clauses(&v.to_string(), req),
            },
            None => true,
        }
    };

    if let Some(target) = newer.iter().find(|v| is_safe(v)) {
        let resolved = active
            .iter()
            .filter(|a| !version_matches_clauses(&target.to_string(), &a.affected_versions))
            .map(|a| a.id.clone())
            .collect();
        return AdvisoryFixAction::Upgrade {
            seed: dep_name.to_string(),
            from: current_version.to_string(),
            to: target.to_string(),
            resolved_advisories: resolved,
        };
    }

    // No safe in-range upgrade. Was there a fixed (unaffected) newer version
    // that only fell outside the manifest requirement?
    let candidate_outside_range = newer
        .iter()
        .find(|v| {
            let affected = active
                .iter()
                .any(|a| version_matches_clauses(&v.to_string(), &a.affected_versions));
            !affected
        })
        .map(|v| v.to_string());

    let (reason, blocking_constraint, candidate) = match (
        req_str.map(str::trim).filter(|s| !s.is_empty() && *s != "*"),
        candidate_outside_range,
    ) {
        (Some(req), Some(cand)) => (
            format!("fixed in {cand}, held back by manifest requirement {req}"),
            Some(req.to_string()),
            Some(cand),
        ),
        (_, Some(cand)) => (
            format!("fixed in {cand}, held back by manifest requirement"),
            None,
            Some(cand),
        ),
        (Some(req), None) => (
            format!("no fixed version published yet"),
            Some(req.to_string()),
            None,
        ),
        (None, None) => (
            format!("no fixed version published yet"),
            None,
            None,
        ),
    };

    AdvisoryFixAction::Held {
        seed: dep_name.to_string(),
        current: current_version.to_string(),
        reason,
        blocking_constraint,
        candidate_outside_range: candidate,
    }
}

/// Match `version` against a comma-separated list of semver comparator clauses
/// (`<`, `<=`, `>`, `>=`, `=`, bare exact, or `*`). Every clause must match.
/// `*`, empty, or whitespace-only clause lists mean "all versions".
///
/// Unparseable versions/clauses fall back to exact string comparison so a
/// malformed advisory never crashes the audit.
pub fn version_matches_clauses(version: &str, clauses: &str) -> bool {
    let trimmed = clauses.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return true;
    }
    let v = match semver::Version::parse(version.trim()) {
        Ok(v) => v,
        Err(_) => return trimmed.split(',').all(|c| c.trim() == version.trim()),
    };
    trimmed
        .split(',')
        .map(|c| c.trim())
        .filter(|c| !c.is_empty() && *c != "*")
        .all(|clause| clause_matches(&v, clause))
}

fn clause_matches(v: &semver::Version, clause: &str) -> bool {
    if clause == "*" {
        return true;
    }
    // Split the leading comparator operator from the version.
    let (op, rest) = if let Some(rest) = clause.strip_prefix(">=") {
        (">=", rest)
    } else if let Some(rest) = clause.strip_prefix("<=") {
        ("<=", rest)
    } else if let Some(rest) = clause.strip_prefix('>') {
        (">", rest)
    } else if let Some(rest) = clause.strip_prefix('<') {
        ("<", rest)
    } else if let Some(rest) = clause.strip_prefix('=') {
        ("=", rest)
    } else {
        ("=", clause)
    };
    let target = match semver::Version::parse(rest.trim()) {
        Ok(t) => t,
        Err(_) => return rest.trim() == v.to_string(),
    };
    match op {
        ">=" => v >= &target,
        "<=" => v <= &target,
        ">" => v > &target,
        "<" => v < &target,
        _ => v == &target,
    }
}

/// Print a human-readable Zero-Trust Audit Report.
pub fn print_report(report: &AuditReport) {
    println!("==================================================================");
    println!("  MARACA ZERO-TRUST AUDIT  (policy: {})", report.policy_level);
    println!("==================================================================");
    if report.dependencies.is_empty() {
        println!("  (no dependencies)");
    } else {
        for dep in &report.dependencies {
            let status = if dep.violations.is_empty() { "PASS ✓" } else { "FAIL ✘" };
            let cov = if dep.kind == "root" {
                "AnTT root".to_string()
            } else {
                format!("{}/{} pub fns proved", dep.contract_fns.len(), dep.pub_fns.len())
            };
            println!(
                "  [{}] {} v{}  ({}, {})",
                status, dep.name, dep.version, dep.tier, cov
            );
            let mut flags = Vec::new();
            if !dep.axioms.is_empty() {
                flags.push(format!("axioms={}", dep.axioms.len()));
            }
            if dep.proof_holes > 0 {
                flags.push(format!("holes={}", dep.proof_holes));
            }
            if dep.unproved_modules > 0 {
                flags.push(format!("unproved_mods={}", dep.unproved_modules));
            }
            if dep.foreign_count > 0 {
                flags.push(format!("foreign={}", dep.foreign_count));
            }
            if dep.unsafe_count > 0 {
                flags.push(format!("unsafe={}", dep.unsafe_count));
            }
            if dep.unconfined_count > 0 {
                flags.push(format!("unconfined={}", dep.unconfined_count));
            }
            if !flags.is_empty() {
                println!("           trust surface: {}", flags.join(", "));
            }
            if !dep.called_fns.is_empty() {
                let mut shown = BTreeSet::new();
                for cs in &dep.called_fns {
                    if shown.insert(cs.fn_name.clone()) {
                        let mark = if cs.functionally_verified { "✓" } else { "✘" };
                        let note = if cs.functionally_verified {
                            "functionally verified"
                        } else {
                            "no ensures contract"
                        };
                        println!(
                            "           call {} {}::{}  ({}:{} — {})",
                            mark, dep.name, cs.fn_name, cs.file, cs.line, note
                        );
                    }
                }
            }
            for vf in &dep.vacuous_contracts {
                println!(
                    "           ! warning: vacuous contract on {}::{} ({}:{}): `{} {{ {} }}`",
                    dep.name, vf.fn_name, vf.file, vf.line, vf.clause_kind, vf.body
                );
            }
            for note in &dep.online_notes {
                println!("           @ online: {}", note);
            }
            for adv in &dep.advisories {
                let mark = if adv.blocking { "\u{2718}" } else { "!" };
                println!(
                    "           {} advisory {} [{}]: {} (affected: {}, patched: {})",
                    mark,
                    adv.id,
                    adv.severity,
                    if adv.summary.is_empty() { "(no summary)" } else { adv.summary.as_str() },
                    if adv.affected_versions.is_empty() { "*" } else { adv.affected_versions.as_str() },
                    if adv.patched_versions.is_empty() { "?" } else { adv.patched_versions.as_str() },
                );
            }
            for v in &dep.violations {
                println!("           ✘ {}", v);
            }
        }
    }
    println!("==================================================================");
    if report.passed {
        println!("  Result: PASSED ✓");
    } else {
        println!("  Result: FAILED ✘  ({} violation(s))", report.violations.len());
    }
    println!("==================================================================");
}

// ---------------------------------------------------------------------------
// Static source analysis helpers
// ---------------------------------------------------------------------------

struct RtSourceInfo {
    pub_fns: Vec<String>,
    contract_fns: Vec<String>,
    foreign_count: usize,
    unsafe_count: usize,
    unconfined_count: usize,
}

fn analyze_rt_source(src: &str) -> RtSourceInfo {
    let mut info = RtSourceInfo {
        pub_fns: Vec::new(),
        contract_fns: Vec::new(),
        foreign_count: 0,
        unsafe_count: 0,
        unconfined_count: 0,
    };

    let cleaned = strip_comments_and_strings(src);
    let lines: Vec<&str> = cleaned.lines().collect();

    for (i, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
                                                        //prevents incorrect flagging of rust files
        if contains_word(line, "extern") && !line.contains("extern crate") {
            info.foreign_count += 1;
        }
        if contains_word(line, "unsafe") {
            info.unsafe_count += 1;
        }
        if line.contains("#[unconfined]") {
            info.unconfined_count += 1;
        }

        // Detect `pub [async|unsafe|const] fn <name>(`
        if let Some(fn_name) = parse_pub_fn_name(line) {
            // Skip unit-test functions (`#[test] pub fn ...`) from public API exports & proof counts,
            // matching `spec_strength.rs` and the registry verifier.
            let mut is_test_fn = false;
            let mut back = i;
            let mut steps = 0usize;
            while back > 0 && steps < 8 {
                let prev = lines[back - 1].trim();
                if prev.starts_with("#[") {
                    if prev == "#[test]" || prev.contains("#[test]") {
                        is_test_fn = true;
                        break;
                    }
                    back -= 1;
                    steps += 1;
                } else if prev.is_empty() {
                    back -= 1;
                    steps += 1;
                } else {
                    break;
                }
            }
            if is_test_fn {
                continue;
            }
            if !info.pub_fns.contains(&fn_name) {
                info.pub_fns.push(fn_name.clone());
            }
            // Scan forward from this line until the opening `{` of the function body
            // (skipping `{ ... }` blocks belonging to `requires { ... }` / `ensures { ... }`).
            if header_has_functional_contract(&lines, i) && !info.contract_fns.contains(&fn_name) {
                info.contract_fns.push(fn_name);
            }
        }
    }

    info
}

fn parse_pub_fn_name(line: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.first().copied() != Some("pub") {
        return None;
    }
    let fn_pos = tokens.iter().position(|t| *t == "fn")?;
    // Ensure only valid qualifiers appear between `pub` and `fn`.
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

fn header_has_functional_contract(lines: &[&str], start_idx: usize) -> bool {
    let mut paren_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut seen_lparen = false;
    let mut has_contract = false;
    let mut in_contract_braces = 0i32;

    for raw in lines.iter().skip(start_idx).take(40) {
        let s = raw.trim();
        let bytes = s.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            let b = bytes[idx];
            if in_contract_braces > 0 {
                if b == b'{' {
                    in_contract_braces += 1;
                } else if b == b'}' {
                    in_contract_braces -= 1;
                }
                idx += 1;
                continue;
            }
            if b == b'(' {
                seen_lparen = true;
                paren_depth += 1;
                idx += 1;
                continue;
            }
            if b == b')' {
                paren_depth -= 1;
                idx += 1;
                continue;
            }
            if b == b'[' {
                bracket_depth += 1;
                idx += 1;
                continue;
            }
            if b == b']' {
                bracket_depth -= 1;
                idx += 1;
                continue;
            }
            if seen_lparen && paren_depth == 0 && bracket_depth == 0 {
                // Check for `ensures` or `requires` keyword before the body `{`
                // (allowing an optional clause label, e.g. `ensures value { ... }`).
                if starts_with_word(&s[idx..], "ensures") || starts_with_word(&s[idx..], "requires") {
                    has_contract = true;
                    let kw_len = if starts_with_word(&s[idx..], "ensures") { 7 } else { 8 };
                    idx += kw_len;
                    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                        idx += 1;
                    }
                    if idx < bytes.len() && (bytes[idx].is_ascii_alphabetic() || bytes[idx] == b'_') {
                        let mut label_end = idx + 1;
                        while label_end < bytes.len()
                            && (bytes[label_end].is_ascii_alphanumeric()
                                || bytes[label_end] == b'_'
                                || bytes[label_end] == b'-')
                        {
                            label_end += 1;
                        }
                        let mut after_label = label_end;
                        while after_label < bytes.len() && bytes[after_label].is_ascii_whitespace() {
                            after_label += 1;
                        }
                        if after_label < bytes.len() && bytes[after_label] == b'{' {
                            idx = after_label;
                        }
                    }
                    if idx < bytes.len() && bytes[idx] == b'{' {
                        in_contract_braces = 1;
                        idx += 1;
                    }
                    continue;
                }
                if b == b'{' || b == b';' {
                    return has_contract;
                }
            }
            idx += 1;
        }
    }
    has_contract
}

/// Extract every call from `project_root/src/**/*.rt` and `.rs` into any dependency in `dep_names`.
pub fn extract_called_dep_functions(
    project_root: &Path,
    dep_names: &BTreeSet<String>,
) -> Vec<CallSite> {
    if dep_names.is_empty() {
        return Vec::new();
    }
    let mut app_files = Vec::new();
    collect_files_with_ext(&project_root.join("src"), "rt", &mut app_files);
    collect_files_with_ext(&project_root.join("src"), "rs", &mut app_files);
    app_files.sort();

    let mut sites = Vec::new();
    for path in app_files {
        let rel = path
            .strip_prefix(project_root)
            .unwrap_or(&path)
            .display()
            .to_string();
        if let Ok(text) = fs::read_to_string(&path) {
            extract_calls_from_source(&rel, &text, dep_names, &mut sites);
        }
    }
    sites
}

fn extract_calls_from_source(
    rel_file: &str,
    src: &str,
    dep_names: &BTreeSet<String>,
    out: &mut Vec<CallSite>,
) {
    let cleaned = strip_comments_and_strings(src);

    // 1. Collect `use <dep>::...;` aliases -> (local_name -> (dep_name, target_fn_name))
    let mut imported: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in cleaned.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("use ") else {
            continue;
        };
        let rest = rest.trim_end_matches(';').trim();
        parse_use_tree(rest, dep_names, &mut imported);
    }

    // 2. Scan each line for qualified calls `<dep>::[mod::]*<ident>(` and imported calls `<alias>(`.
    for (line_idx, line) in cleaned.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("use ") || trimmed.starts_with("pub use ") {
            continue;
        }
        // Scan path calls: ident(::ident)* followed by optional `::<...>` and `(`
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if is_ident_start(chars[i]) {
                let start = i;
                let mut segments = Vec::new();
                loop {
                    let seg_start = i;
                    while i < chars.len() && is_ident_continue(chars[i]) {
                        i += 1;
                    }
                    segments.push(chars[seg_start..i].iter().collect::<String>());
                    if i + 1 < chars.len() && chars[i] == ':' && chars[i + 1] == ':' {
                        // Could be turbofish `::<T>` or another path segment
                        if i + 2 < chars.len() && chars[i + 2] == '<' {
                            break;
                        }
                        if i + 2 < chars.len() && is_ident_start(chars[i + 2]) {
                            i += 2;
                            continue;
                        }
                    }
                    break;
                }
                // Check if preceded by `.` (method call, not free function)
                let preceded_by_dot = start > 0 && chars[start - 1] == '.';
                // Skip optional turbofish `::<...>` and whitespace before `(`
                let mut j = i;
                if j + 2 < chars.len() && chars[j] == ':' && chars[j + 1] == ':' && chars[j + 2] == '<' {
                    j += 3;
                    let mut depth = 1i32;
                    while j < chars.len() && depth > 0 {
                        if chars[j] == '<' {
                            depth += 1;
                        } else if chars[j] == '>' {
                            depth -= 1;
                        }
                        j += 1;
                    }
                }
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                let is_call = j < chars.len() && chars[j] == '(';

                if is_call && !preceded_by_dot {
                    if segments.len() >= 2 && dep_names.contains(&segments[0]) {
                        let dep_name = segments[0].clone();
                        let fn_name = segments.last().unwrap().clone();
                        out.push(CallSite {
                            dep_name,
                            fn_name,
                            file: rel_file.to_string(),
                            line: line_no,
                            functionally_verified: false,
                        });
                    } else if segments.len() == 1 {
                        if let Some((dep_name, fn_name)) = imported.get(&segments[0]) {
                            out.push(CallSite {
                                dep_name: dep_name.clone(),
                                fn_name: fn_name.clone(),
                                file: rel_file.to_string(),
                                line: line_no,
                                functionally_verified: false,
                            });
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
    }
}

fn parse_use_tree(
    spec: &str,
    dep_names: &BTreeSet<String>,
    imported: &mut BTreeMap<String, (String, String)>,
) {
    let Some((first, rest)) = spec.split_once("::") else {
        return;
    };
    let dep = first.trim();
    if !dep_names.contains(dep) {
        return;
    }
    // Handle `use dep::mod::{a, b as c}`
    if let Some(open) = rest.find('{') {
        if let Some(close) = rest.rfind('}') {
            let inner = &rest[open + 1..close];
            for item in inner.split(',') {
                let item = item.trim();
                if item.is_empty() || item == "self" || item == "*" {
                    continue;
                }
                if let Some((orig, alias)) = item.split_once(" as ") {
                    let orig_fn = orig.trim().rsplit("::").next().unwrap_or("").trim();
                    let local = alias.trim();
                    if !orig_fn.is_empty() && !local.is_empty() {
                        imported.insert(local.to_string(), (dep.to_string(), orig_fn.to_string()));
                    }
                } else {
                    let orig_fn = item.rsplit("::").next().unwrap_or("").trim();
                    if !orig_fn.is_empty() {
                        imported.insert(orig_fn.to_string(), (dep.to_string(), orig_fn.to_string()));
                    }
                }
            }
            return;
        }
    }
    // Handle `use dep::a::b as c` or `use dep::a::b`
    if let Some((orig, alias)) = rest.split_once(" as ") {
        let orig_fn = orig.trim().rsplit("::").next().unwrap_or("").trim();
        let local = alias.trim();
        if !orig_fn.is_empty() && !local.is_empty() && orig_fn != "*" {
            imported.insert(local.to_string(), (dep.to_string(), orig_fn.to_string()));
        }
    } else {
        let orig_fn = rest.rsplit("::").next().unwrap_or("").trim();
        if !orig_fn.is_empty() && orig_fn != "*" {
            imported.insert(orig_fn.to_string(), (dep.to_string(), orig_fn.to_string()));
        }
    }
}

fn extract_axiom_names(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    for sub in ["src", "specs", "proofs"] {
        collect_files_with_ext(&dir.join(sub), "antt", &mut files);
        collect_files_with_ext(&dir.join(sub), "rt", &mut files);
    }
    files.sort();

    let mut axioms = Vec::new();
    for path in files {
        if let Ok(text) = fs::read_to_string(&path) {
            for raw in text.lines() {
                let line = raw.trim();
                if line.starts_with("--") || line.starts_with("//") {
                    continue;
                }
                if let Some(rest) = line.strip_prefix("axiom ") {
                    let name: String = rest
                        .trim()
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-')
                        .collect();
                    if !name.is_empty() && !axioms.contains(&name) {
                        axioms.push(name);
                    }
                }
            }
        }
    }
    axioms
}

fn strip_comments_and_strings(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    out.push('"');
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn collect_files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_files_with_ext(&p, ext, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(p);
        }
    }
}

fn list_contains(list: &[String], needle: &str) -> bool {
    list.iter().any(|s| s == needle)
}

/// True when `lic` satisfies `[policy].allowed_licenses`.
///
/// Matching is case-insensitive: an entry matches if it equals the whole
/// declared license, OR — for `" OR "` expressions (e.g. `"MIT OR Apache-2.0"`)
/// — if at least one branch equals an entry.
fn license_allowed(lic: &str, allowed: &[String]) -> bool {
    fn strip_parens(s: &str) -> &str {
        s.trim().trim_matches(|c| c == '(' || c == ')').trim()
    }
    let lic_lc = strip_parens(lic).to_ascii_lowercase();
    for entry in allowed {
        let entry = strip_parens(entry);
        if entry.is_empty() {
            continue;
        }
        let entry_lc = entry.to_ascii_lowercase();
        if entry_lc == lic_lc {
            return true;
        }
        // Split the declared license into `" OR "` branches and allow if any
        // branch matches an entry exactly (case-insensitive).
        if lic_lc.contains(" or ") {
            for branch in lic_lc.split(" or ") {
                if strip_parens(branch) == entry_lc {
                    return true;
                }
            }
        }
    }
    false
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let w = word.as_bytes();
    if w.len() > bytes.len() {
        return false;
    }
    for i in 0..=bytes.len() - w.len() {
        if &bytes[i..i + w.len()] == w {
            let before_ok = i == 0 || !is_ident_continue(bytes[i - 1] as char);
            let after_ok = i + w.len() == bytes.len() || !is_ident_continue(bytes[i + w.len()] as char);
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

fn starts_with_word(s: &str, word: &str) -> bool {
    if !s.starts_with(word) {
        return false;
    }
    match s.as_bytes().get(word.len()) {
        None => true,
        Some(&b) => !is_ident_continue(b as char),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maraca-test-audit-{}", tag));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("src")).unwrap();
        d
    }

    fn write_dep(dir: &Path, name: &str, lib: &str, extra_antt: Option<&str>, ext: &str) {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Seed.toml"),
            format!(
                "[seed]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2026\"\nkind = \"lib\"\ndescription = \"Test dependency crate for audit policy\"\nlicense = \"Apache-2.0\"\n\n[policy]\nlevel = \"permissive\"\n",
                name
            ),
        )
        .unwrap();
        fs::write(dir.join(format!("src/lib.{ext}")), lib).unwrap();
        if let Some(antt) = extra_antt {
            fs::create_dir_all(dir.join("proofs")).unwrap();
            fs::write(dir.join("proofs/Lib.antt"), antt).unwrap();
        }
    }

    #[test]
    fn used_functional_allows_partial_crate_when_called_fns_are_verified() {
        for app_ext in ["rt", "rs"] {
            let dep_ext: &str = "rt";
            println!("testing main.{app_ext} + lib.{dep_ext}");
            let root = mk_tmp("used-ok");
            let dep = mk_tmp("used-ok-dep");
            write_dep(
                &dep,
                "partial_lib",
                r#"
#[total]
pub fn verified_add(a: u64, b: u64) -> u64
    requires { a + b < 1000 }
    ensures { result == a + b }
{
    a + b
}

pub fn unverified_helper(x: u64) -> u64 {
    x + 1
}
"#,
                None,
                dep_ext,
            );
            fs::write(
                root.join(format!("src/main.{app_ext}")),
                "use partial_lib::verified_add;\npub fn main() { let _ = verified_add(1, 2); }\n",
            )
            .unwrap();

            let manifest = Manifest::from_str(
                r#"
[seed]
name = "app"
version = "0.1.0"
edition = "2026"
kind = "bin"
description = "Test app with used_functional policy"
license = "Apache-2.0"

[policy]
level = "used_functional"
"#,
            )
            .unwrap();

            let mut res = Resolution::default();
            res.insert_for_test("partial_lib", "0.1.0", dep.clone(), true);

            // Calling only `verified_add` PASSES `used_functional`!
            let report = audit_workspace(&root, &manifest, &res, None, None).unwrap();
            assert!(report.passed, "expected pass, got: {:?}", report.violations);
            assert_eq!(report.dependencies[0].called_fns.len(), 1);
            assert!(report.dependencies[0].called_fns[0].functionally_verified);

            // Under `full_functional`, the SAME dep MUST FAIL because `unverified_helper` lacks ensures!
            let strict_report =
                audit_workspace(&root, &manifest, &res, Some(TrustLevel::FullFunctional), None).unwrap();
            assert!(!strict_report.passed);
            assert!(strict_report.violations[0].contains("unverified_helper"));

            // Now call `unverified_helper` -> `used_functional` MUST FAIL!
            fs::write(
                root.join(format!("src/main.{app_ext}")),
                "pub fn main() { let _ = partial_lib::unverified_helper(5); }\n",
            )
            .unwrap();
            let bad_report = audit_workspace(&root, &manifest, &res, None, None).unwrap();
            assert!(!bad_report.passed);
            assert!(bad_report.violations[0].contains("partial_lib::unverified_helper"));

            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&dep);
        }
    }

    #[test]
    fn used_functional_rejects_calls_into_rust_deps() {
        for app_ext in ["rt", "rs"] {
            let dep_ext: &str = "rs";
            println!("testing main.{app_ext} + lib.{dep_ext}");
            let root = mk_tmp("used-ok-rust");
            let dep = mk_tmp("used-ok-dep-rust");
            write_dep(
                &dep,
                "rust_lib",
                r#"
pub fn rust_add(a: u64, b: u64) -> u64 {
    a + b
}
"#,
                None,
                dep_ext,
            );
            fs::write(
                root.join(format!("src/main.{app_ext}")),
                "use rust_lib::rust_add;\npub fn main() { let _ = rust_add(1, 2); }\n",
            )
            .unwrap();

            let manifest = Manifest::from_str(
                r#"
[seed]
name = "app"
version = "0.1.0"
edition = "2026"
kind = "bin"
description = "Test app with used_functional policy"
license = "Apache-2.0"

[policy]
level = "used_functional"
"#,
            )
            .unwrap();

            let mut res = Resolution::default();
            res.insert_for_test("rust_lib", "0.1.0", dep.clone(), true);

            // Should fail under `used_functional` as rust files cannot have contracts!
            let report = audit_workspace(&root, &manifest, &res, None, None).unwrap();
            assert!(!report.passed);
            assert!(report.violations[0].contains("rust_lib::rust_add"));

            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&dep);
        }
    }
    
    #[test]
    fn zero_trust_blocks_axioms_foreign_and_unsafe_unless_allowlisted() {
        for dep_ext in ["rt", "rs"] {
            println!("testing lib.{dep_ext}");
            let root = mk_tmp("zt-block");
            let dep = mk_tmp("zt-dep");
            match dep_ext {
                "rt" => write_dep(
                    &dep,
                    "risky_lib",
                    r#"
unsafe extern "C" { fn foo(); }
#[unconfined]
pub fn run_it() -> u64
    ensures { result == 0 }
{
    unsafe { 0 }
}
"#,
                    Some("axiom Custom.Trust.lem : 0 == 0\n"),
                    dep_ext,
                ),
                "rs" => write_dep(
                    &dep,
                    "risky_lib",
                    r#"
unsafe extern "C" { fn foo(); }
pub fn run_it() -> u64 {
    unsafe { 0 }
}
"#,
                    None,
                    dep_ext,
                ),
                other => panic!("Invalid file extension: {other}")
            }

            let manifest = Manifest::from_str(
                r#"
[seed]
name = "app"
version = "0.1.0"
edition = "2026"
kind = "bin"
description = "Strict zero-trust test app"
license = "Apache-2.0"

[audit]
level = "strict"
"#,
            )
            .unwrap();

            let mut res = Resolution::default();
            res.insert_for_test("risky_lib", "0.1.0", dep.clone(), true);

            let report = audit_workspace(&root, &manifest, &res, None, None).unwrap();
            assert!(!report.passed);
            if dep_ext == "rt" {
                assert!(report.violations.iter().any(|v| v.contains("Custom.Trust.lem")));
                assert!(report.violations.iter().any(|v| v.contains("unconfined")));
            } else {
                //should catch missing contract in rust dependencies
                assert!(report.violations.iter().any(|v| v.contains("missing on: run_it")));
            }
            assert!(report.violations.iter().any(|v| v.contains("foreign")));
            assert!(report.violations.iter().any(|v| v.contains("unsafe")));
            
            //`.rs` dependencies get allow_partial as they cannot have contracts
            let allow_partial = if dep_ext == "rs" {
                "allow-partial-deps = [\"risky_lib\"]"
            } else {
                ""
            };

            // Allowlisting every specific risk makes it pass!
            let allowed_manifest = Manifest::from_str(&format!(
                r#"
[seed]
name = "app"
version = "0.1.0"
edition = "2026"
kind = "bin"
description = "Allowlisted strict test app"
license = "Apache-2.0"

[audit]
level = "strict"
allow-axioms = ["Custom.Trust.lem"]
allow-foreign = ["risky_lib"]
allow-unsafe = ["risky_lib"]
allow-unconfined = ["risky_lib"]
{allow_partial}
"#,
            ))
            .unwrap();
            let ok_report = audit_workspace(&root, &allowed_manifest, &res, None, None).unwrap();
            assert!(ok_report.passed, "expected pass, got: {:?}", ok_report.violations);

            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&dep);
        }
    }

    // ---------------------------------------------------------------
    // Advisory version-clause matching tests (maraca audit --online)
    // ---------------------------------------------------------------

    #[test]
    fn advisory_clause_upper_bound_lt() {
        assert!(version_matches_clauses("0.1.9", "<0.2.0"));
        assert!(!version_matches_clauses("0.2.0", "<0.2.0"));
        assert!(!version_matches_clauses("0.2.1", "<0.2.0"));
    }

    #[test]
    fn advisory_clause_range_comma_separated() {
        assert!(version_matches_clauses("0.1.2", ">=0.1.0, <0.1.5"));
        assert!(!version_matches_clauses("0.1.5", ">=0.1.0, <0.1.5"));
        assert!(!version_matches_clauses("0.0.9", ">=0.1.0, <0.1.5"));
        // Whitespace tolerance around commas.
        assert!(version_matches_clauses("0.1.4", ">=0.1.0,<0.1.5"));
    }

    #[test]
    fn advisory_clause_star_and_empty_match_all() {
        assert!(version_matches_clauses("9.9.9", "*"));
        assert!(version_matches_clauses("0.0.1", ""));
        assert!(version_matches_clauses("0.0.1", "   "));
    }

    #[test]
    fn advisory_clause_exact_and_operators() {
        assert!(version_matches_clauses("0.1.2", "=0.1.2"));
        assert!(!version_matches_clauses("0.1.3", "=0.1.2"));
        // Bare version is an exact match.
        assert!(version_matches_clauses("0.1.2", "0.1.2"));
        assert!(version_matches_clauses("0.1.2", "<=0.1.2"));
        assert!(version_matches_clauses("0.1.3", ">0.1.2"));
        assert!(!version_matches_clauses("0.1.2", ">0.1.2"));
        assert!(version_matches_clauses("2.0.0", ">=1.0.0, <3.0.0"));
    }

    #[test]
    fn advisory_clause_withdrawn_and_malformed_safety() {
        // Withdrawn advisories are filtered out by status before matching;
        // the matcher itself must never panic on junk input.
        assert!(!version_matches_clauses("0.1.0", "garbage<>"));
        assert!(version_matches_clauses("garbage", "garbage"));
        assert!(version_matches_clauses("0.1.0", "*, <9.0.0"));
        assert!(!version_matches_clauses("0.1.0", "<9.0.0, junk"));
    }

    #[test]
    fn advisory_json_shape_matches_registry_response() {
        // Mirrors maraca-registry's OSV-compatible GET /api/v1/seeds/{name}/advisories body.
        let body = r#"{
  "advisories": [{
    "id": "MARACA-2026-0001",
    "seed_name": "fin_money",
    "affected_versions": "<0.2.0",
    "patched_versions": ">=0.2.0",
    "severity": "high",
    "summary": "Unchecked overflow in interest calc",
    "status": "active",
    "cve_id": null
  }]
}"#;
        let resp: crate::registry::SeedAdvisoryResponse = serde_json::from_str(body).unwrap();
        assert_eq!(resp.advisories.len(), 1);
        let a = &resp.advisories[0];
        assert_eq!(a.id, "MARACA-2026-0001");
        assert_eq!(a.status, "active");
        assert!(a.cve_id.is_none());
        assert!(version_matches_clauses("0.1.9", &a.affected_versions));
        assert!(!version_matches_clauses("0.2.0", &a.affected_versions));
    }
}

// ---------------------------------------------------------------------------
// Capabilities scan (`maraca capabilities`)
// ---------------------------------------------------------------------------

/// One located capability site: a relative `file` path plus a `symbol`
/// describing what was found (e.g. `fn main`, `unsafe { <line>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityHit {
    pub file: String,
    pub symbol: String,
}

/// Capability profile of one package (root crate or dependency).
///
/// `inspected = false` means the package's source directory was never found
/// on disk (e.g. a registry dependency that hasn't been fetched yet): every
/// capability list stays empty and the report must render `"unknown"`,
/// never `"none"`.
#[derive(Debug, Clone, Serialize)]
pub struct PackageCapabilities {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub is_root: bool,
    pub inspected: bool,
    pub unconfined_fns: Vec<CapabilityHit>,
    pub unsafe_hits: Vec<CapabilityHit>,
    pub extern_hits: Vec<CapabilityHit>,
    pub foreign_files: Vec<String>,
    pub inherited_from_deps: Vec<String>,
}

impl PackageCapabilities {
    fn empty(name: &str, version: Option<String>, is_root: bool) -> Self {
        PackageCapabilities {
            name: name.to_string(),
            version,
            is_root,
            inspected: false,
            unconfined_fns: Vec::new(),
            unsafe_hits: Vec::new(),
            extern_hits: Vec::new(),
            foreign_files: Vec::new(),
            inherited_from_deps: Vec::new(),
        }
    }

    /// Public API surface (used by tooling outside this crate).
    #[allow(dead_code)]
    pub fn total_hits(&self) -> usize {
        self.unconfined_fns.len() + self.unsafe_hits.len() + self.extern_hits.len()
    }

    pub fn has_capabilities(&self) -> bool {
        !self.unconfined_fns.is_empty()
            || !self.unsafe_hits.is_empty()
            || !self.extern_hits.is_empty()
            || !self.foreign_files.is_empty()
    }
}

/// Short machine-readable summary of the capabilities a package declares
/// (e.g. `#[unconfined]=2, unsafe=1`). Empty when the package is pure Rattle.
pub fn capability_summary_short(caps: &PackageCapabilities) -> String {
    let mut parts = Vec::new();
    if !caps.unconfined_fns.is_empty() {
        parts.push(format!("#[unconfined]={}", caps.unconfined_fns.len()));
    }
    if !caps.unsafe_hits.is_empty() {
        parts.push(format!("unsafe={}", caps.unsafe_hits.len()));
    }
    if !caps.extern_hits.is_empty() {
        parts.push(format!("extern={}", caps.extern_hits.len()));
    }
    if !caps.foreign_files.is_empty() {
        parts.push(format!("foreign_files={}", caps.foreign_files.len()));
    }
    parts.join(", ")
}

/// Aggregate counts across a set of packages (used by `--json` totals and the
/// `update` capability-gain warnings).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CapabilityTotals {
    pub unconfined: usize,
    pub unsafe_hits: usize,
    pub extern_hits: usize,
    pub foreign_files: usize,
    pub uninspected_deps: usize,
}

impl CapabilityTotals {
    /// Counts for `new` minus counts for `old`; any positive component means
    /// the upgrade *gained* that capability.
    pub fn gains(old: &CapabilityTotals, new: &CapabilityTotals) -> Self {
        CapabilityTotals {
            unconfined: new.unconfined.saturating_sub(old.unconfined),
            unsafe_hits: new.unsafe_hits.saturating_sub(old.unsafe_hits),
            extern_hits: new.extern_hits.saturating_sub(old.extern_hits),
            foreign_files: new.foreign_files.saturating_sub(old.foreign_files),
            uninspected_deps: new
                .uninspected_deps
                .saturating_sub(old.uninspected_deps),
        }
    }

    pub fn is_zero(&self) -> bool {
        self.unconfined == 0
            && self.unsafe_hits == 0
            && self.extern_hits == 0
            && self.foreign_files == 0
            && self.uninspected_deps == 0
    }

    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.unconfined > 0 {
            parts.push(format!("#[unconfined] +{}", self.unconfined));
        }
        if self.unsafe_hits > 0 {
            parts.push(format!("unsafe +{}", self.unsafe_hits));
        }
        if self.extern_hits > 0 {
            parts.push(format!("extern +{}", self.extern_hits));
        }
        if self.foreign_files > 0 {
            parts.push(format!("foreign files +{}", self.foreign_files));
        }
        parts.join(", ")
    }
}

/// Totals over `packages`, counting `uninspected_deps` as the number of
/// non-root packages whose sources were never found on disk.
pub fn compute_capability_totals(packages: &[PackageCapabilities]) -> CapabilityTotals {
    CapabilityTotals {
        unconfined: packages.iter().map(|p| p.unconfined_fns.len()).sum(),
        unsafe_hits: packages.iter().map(|p| p.unsafe_hits.len()).sum(),
        extern_hits: packages.iter().map(|p| p.extern_hits.len()).sum(),
        foreign_files: packages.iter().map(|p| p.foreign_files.len()).sum(),
        uninspected_deps: packages.iter().filter(|p| !p.is_root && !p.inspected).count(),
    }
}

/// Totals describing one package's capability counts (for update diffing).
pub fn capability_totals_for(caps: &PackageCapabilities) -> CapabilityTotals {
    CapabilityTotals {
        unconfined: caps.unconfined_fns.len(),
        unsafe_hits: caps.unsafe_hits.len(),
        extern_hits: caps.extern_hits.len(),
        foreign_files: caps.foreign_files.len(),
        uninspected_deps: usize::from(!caps.inspected),
    }
}

/// Foreign (non-Rattle) source-file extensions tracked as capabilities.
const FOREIGN_EXTS: &[&str] = &["c", "h", "cc", "cpp", "cxx", "s", "S", "rs"];

fn rel_path_str(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Scan one package directory (root crate or unpacked dependency) for
/// capability sites: `#[unconfined]` attributes, `unsafe` blocks/functions,
/// `extern` declarations, and foreign (non-Rattle) source files such as
/// `.c`/`.h`/`.rs`.
///
/// Sets `inspected = true` when the package's source directory was found on
/// disk; otherwise every capability list stays empty and the report renders
/// `"unknown"`.
pub fn scan_package_capabilities(
    name: &str,
    version: Option<String>,
    dir: &Path,
    is_root: bool,
) -> PackageCapabilities {
    let mut caps = PackageCapabilities::empty(name, version, is_root);
    if !dir.is_dir() {
        return caps;
    }
    // A package counts as inspected when its `src/` tree is on disk (or it
    // carries no manifest at all and simply holds sources, e.g. a fixture).
    caps.inspected = dir.join("src").is_dir() || crate::manifest::manifest_path(dir).is_none();
    if !caps.inspected {
        return caps;
    }

    let mut foreign = BTreeSet::new();
    for entry in walkdir::WalkDir::new(dir)
        .sort_by_file_name()
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        if path
            .components()
            .any(|c| c.as_os_str() == std::ffi::OsStr::new("target"))
        {
            continue;
        }
        let rel = rel_path_str(dir, path);
        if path
            .components()
            .any(|c| c.as_os_str() == std::ffi::OsStr::new(".maraca"))
        {
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if FOREIGN_EXTS.contains(&ext) {
            foreign.insert(rel);
            continue;
        }
        if ext != "rt" && ext != "antt" {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let mut last_fn = String::new();
        for (line_offset, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with("//") || line.starts_with("--") {
                continue;
            }
            if line.contains("#[unconfined") {
                // The attribute annotates the NEXT declaration: attribute it
                // to the function declared immediately after, if any, by
                // scanning forward for the next `fn` keyword line.
                let mut symbol = String::new();
                for future in text.lines().skip(line_offset + 1).take(8) {
                    let fline = future.trim();
                    if fline.is_empty() {
                        continue;
                    }
                    if let Some(fn_name) = parse_fn_name(fline) {
                        symbol = format!("fn {fn_name}");
                        break;
                    }
                    if fline.contains('#') || fline.starts_with("pub ") && !fline.contains(" fn ") {
                        continue;
                    }
                    break;
                }
                if symbol.is_empty() && !last_fn.is_empty() {
                    symbol = format!("fn {last_fn}");
                }
                if symbol.is_empty() {
                    symbol = "#[unconfined]".to_string();
                }
                caps.unconfined_fns.push(CapabilityHit {
                    file: rel.clone(),
                    symbol,
                });
                continue;
            }
            // Track the enclosing function: any line declaring a fn resets
            // `last_fn`; any other structural line (block/decl terminator)
            // clears it, so hits inside the next fn body attribute correctly.
            if let Some(fn_name) = parse_fn_name(line) {
                last_fn = fn_name;
            } else if line.ends_with('{') || line.ends_with(';') || line.ends_with('}') {
                last_fn.clear();
            }
            if contains_word(line, "unsafe") {
                caps.unsafe_hits.push(CapabilityHit {
                    file: rel.clone(),
                    symbol: if line.contains("unsafe fn") {
                        format!(
                            "unsafe fn {}",
                            parse_fn_name(line).unwrap_or_else(|| "<anonymous>".to_string())
                        )
                    } else {
                        format!("unsafe {{ <{}> }}", truncate_line(line, 60))
                    },
                });
            }
            if contains_word(line, "extern") && !contains_word(line, "extern crate") {
                caps.extern_hits.push(CapabilityHit {
                    file: rel.clone(),
                    symbol: match line.split_once("extern ") {
                        Some((_, rest)) => format!("extern {}", rest.trim()),
                        None => format!("extern <{}>", truncate_line(line, 60)),
                    },
                });
            }
        }
    }
    caps.foreign_files = foreign.into_iter().collect();
    caps
}

fn truncate_line(line: &str, max: usize) -> String {
    if line.chars().count() <= max {
        line.to_string()
    } else {
        let prefix: String = line.chars().take(max).collect();
        format!("{prefix}…")
    }
}

/// Extract the function name from a `pub fn name` / `fn name` /
/// `pub unsafe fn name` style declaration line.
fn parse_fn_name(line: &str) -> Option<String> {
    let idx = line.find(" fn ")?;
    let rest = &line[idx + 4..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '!')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Build the `maraca-capabilities-v1` report for the project rooted at
/// `project_root`: every package's capability profile plus aggregate totals.
///
/// Shared by `maraca capabilities --json` (CLI) and the `maraca_capabilities`
/// MCP tool so both emit byte-identical structures. Fully offline: only the
/// on-disk root crate and already-fetched dependencies are inspected.
pub fn capabilities_report(
    project_root: &Path,
    manifest: &Manifest,
) -> serde_json::Value {
    let (root_caps, dep_caps) = scan_capabilities_for_project(project_root, manifest);

    // Root summary: which dependencies introduce any capability.
    let mut inherited: Vec<String> = dep_caps
        .iter()
        .filter(|d| d.inspected && d.has_capabilities())
        .map(|d| d.name.clone())
        .collect();
    inherited.sort();
    let mut root_caps_full = root_caps;
    root_caps_full.inherited_from_deps = inherited;

    let all: Vec<PackageCapabilities> =
        std::iter::once(root_caps_full.clone()).chain(dep_caps.iter().cloned()).collect();
    let totals = compute_capability_totals(&all);

    serde_json::json!({
        "schema": "maraca-capabilities-v1",
        "root": root_caps_full,
        "dependencies": dep_caps,
        "totals": {
            "unconfined": totals.unconfined,
            "unsafe_hits": totals.unsafe_hits,
            "extern_hits": totals.extern_hits,
            "foreign_files": totals.foreign_files,
            "uninspected_deps": totals.uninspected_deps,
        },
    })
}

/// Scan the root crate at `project_root` plus every locally available
/// dependency, in manifest declaration order.
///
/// Dependency locations, best effort:
/// 1. `path` declarations in `maraca.toml` / `Seed.toml`, resolved relative
///    to the root;
/// 2. `maraca.lock` / `Seed.lock` entries still unpacked in the global seeds
///    cache (registry deps) or in place (path/git deps);
/// 3. `<root>/.maraca/deps/<name>/` vendored directories.
///
/// Anything not found on disk is reported with `inspected = false`.
pub fn scan_capabilities_for_project(
    project_root: &Path,
    manifest: &Manifest,
) -> (PackageCapabilities, Vec<PackageCapabilities>) {
    let root_caps = scan_package_capabilities(
        &manifest.seed.name,
        Some(manifest.seed.version.clone()),
        project_root,
        true,
    );

    // Lock entries give us on-disk paths for registry/git deps that were
    // fetched during a previous `maraca add`/`maraca lock`.
    let mut locked_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    if let Ok(lock) = crate::manifest::Lockfile::load(project_root) {
        for entry in &lock.seed {
            if let Some(dir) = entry.source.path_dir() {
                let p = if Path::new(dir).is_absolute() {
                    PathBuf::from(dir)
                } else {
                    project_root.join(dir)
                };
                if p.is_dir() {
                    locked_paths.insert(entry.name.clone(), p);
                }
            }
            let cache_dir = crate::registry::seeds_cache_dir()
                .join(format!("{}-{}", entry.name, entry.version));
            if cache_dir.is_dir() {
                locked_paths.entry(entry.name.clone()).or_insert(cache_dir);
            }
        }
    }

    let mut deps = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (dep_name, dep) in &manifest.dependencies {
        if dep_name == &manifest.seed.name || !seen.insert(dep_name.clone()) {
            continue;
        }
        let mut dir: Option<PathBuf> = None;
        if let crate::manifest::Dependency::Table(t) = dep {
            if let Some(p) = t.path.as_deref() {
                let candidate = if Path::new(p).is_absolute() {
                    PathBuf::from(p)
                } else {
                    project_root.join(p)
                };
                if candidate.is_dir() {
                    dir = Some(candidate);
                }
            }
        }
        if dir.is_none() {
            if let Some(p) = locked_paths.get(dep_name) {
                dir = Some(p.clone());
            }
        }
        if dir.is_none() {
            let vendored = project_root.join(".maraca").join("deps").join(dep_name);
            if vendored.is_dir() {
                dir = Some(vendored);
            }
        }
        let version = crate::manifest::Dependency::version(dep).map(|s| s.to_string());
        match dir {
            Some(d) => deps.push(scan_package_capabilities(dep_name, version, &d, false)),
            None => {
                let mut caps = PackageCapabilities::empty(dep_name, version, false);
                caps.inspected = false;
                deps.push(caps);
            }
        }
    }

    (root_caps, deps)
}
#[cfg(test)]
mod capabilities_tests {
    use super::*;

    fn mk_pkg(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maraca-test-caps-{tag}"));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("src")).unwrap();
        d
    }

    #[test]
    fn pure_rattle_crate_has_zero_capabilities() {
        let dir = mk_pkg("pure");
        fs::write(
            dir.join("src/lib.rt"),
            "#[total]\npub fn add(a: i64, b: i64) -> i64\n    ensures { result == a + b }\n{\n    a + b\n}\n",
        )
        .unwrap();

        let caps = scan_package_capabilities("pure_crate", Some("0.1.0".into()), &dir, true);
        assert!(caps.inspected, "src/ exists so the crate must be inspected");
        assert_eq!(caps.unconfined_fns.len(), 0);
        assert_eq!(caps.unsafe_hits.len(), 0);
        assert_eq!(caps.extern_hits.len(), 0);
        assert!(caps.foreign_files.is_empty());
        assert!(!caps.has_capabilities());
        assert_eq!(capability_summary_short(&caps), "");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_unconfined_unsafe_extern_and_foreign_files_with_exact_paths() {
        let dir = mk_pkg("full");
        fs::write(
            dir.join("src/lib.rt"),
            "#[total]\npub fn pure(a: i64) -> i64 { a }\n\n#[unconfined]\npub fn main() {\n    unsafe {\n        println!(\"io\");\n    }\n}\n\nextern \"C\" {\n    fn native_thing();\n}\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("native")).unwrap();
        fs::write(dir.join("native/helper.c"), "int helper(void) { return 1; }\n").unwrap();
        fs::write(dir.join("native/helper.h"), "int helper(void);\n").unwrap();
        // Files under target/ and .maraca/ must be ignored.
        fs::create_dir_all(dir.join("target")).unwrap();
        fs::write(dir.join("target/generated.c"), "// generated\n").unwrap();
        fs::create_dir_all(dir.join(".maraca/deps/x")).unwrap();
        fs::write(dir.join(".maraca/deps/x/ignored.c"), "// vendored\n").unwrap();

        let caps = scan_package_capabilities("full_crate", Some("0.2.0".into()), &dir, true);
        assert!(caps.inspected);

        assert_eq!(caps.unconfined_fns.len(), 1);
        assert_eq!(caps.unconfined_fns[0].file, "src/lib.rt");
        assert_eq!(caps.unconfined_fns[0].symbol, "fn main");

        assert_eq!(caps.unsafe_hits.len(), 1);
        assert_eq!(caps.unsafe_hits[0].file, "src/lib.rt");
        assert!(caps.unsafe_hits[0].symbol.starts_with("unsafe {"), "got {:?}", caps.unsafe_hits[0]);

        assert_eq!(caps.extern_hits.len(), 1);
        assert_eq!(caps.extern_hits[0].file, "src/lib.rt");
        assert!(caps.extern_hits[0].symbol.contains("extern"), "got {:?}", caps.extern_hits[0]);

        assert_eq!(
            caps.foreign_files,
            vec!["native/helper.c".to_string(), "native/helper.h".to_string()]
        );
        assert!(caps.has_capabilities());
        let summary = capability_summary_short(&caps);
        assert!(summary.contains("unsafe=1"), "got: {summary}");
        assert!(summary.contains("extern=1"), "got: {summary}");
        assert!(summary.contains("foreign_files=2"), "got: {summary}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capability_gain_diff_reports_exact_gains() {
        // old: pure crate
        let old_dir = mk_pkg("gain-old");
        fs::write(old_dir.join("src/lib.rt"), "#[total]\npub fn add(a: i64, b: i64) -> i64 { a + b }\n").unwrap();
        let old_caps = scan_package_capabilities("gain", Some("0.1.0".into()), &old_dir, false);

        // new: gains #[unconfined] and a .c file
        let new_dir = mk_pkg("gain-new");
        fs::write(
            new_dir.join("src/lib.rt"),
            "#[total]\npub fn add(a: i64, b: i64) -> i64 { a + b }\n\n#[unconfined]\npub fn run() { println!(\"io\"); }\n",
        )
        .unwrap();
        // (mk_pkg only creates src/; create the native/ dir explicitly.)
        fs::create_dir_all(new_dir.join("native")).unwrap();
        fs::write(new_dir.join("native/helper.c"), "int helper(void) { return 1; }\n").unwrap();
        let new_caps = scan_package_capabilities("gain", Some("0.2.0".into()), &new_dir, false);

        let old_totals = capability_totals_for(&old_caps);
        let new_totals = capability_totals_for(&new_caps);
        let gained = CapabilityTotals::gains(&old_totals, &new_totals);
        assert!(!gained.is_zero());
        assert_eq!(gained.unconfined, 1);
        assert_eq!(gained.foreign_files, 1);
        assert_eq!(gained.unsafe_hits, 0);
        assert_eq!(gained.extern_hits, 0);
        let desc = gained.describe();
        assert!(desc.contains("#[unconfined] +1"), "got: {desc}");
        assert!(desc.contains("foreign files +1"), "got: {desc}");

        // same counts -> no gain
        let again = CapabilityTotals::gains(&old_totals, &capability_totals_for(&old_caps));
        assert!(again.is_zero());
        assert_eq!(again.describe(), "");

        let _ = fs::remove_dir_all(&old_dir);
        let _ = fs::remove_dir_all(&new_dir);
    }

    #[test]
    fn ensure_lf_gitattributes_creates_when_absent_and_never_clobbers() {
        let dir = mk_pkg("gitattr");
        // Absent: created with the exact LF template.
        crate::ensure_lf_gitattributes(&dir).unwrap();
        let path = dir.join(".gitattributes");
        assert!(path.is_file());
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            "*.rt text eol=lf\n*.antt text eol=lf\n*.toml text eol=lf\n*.sh text eol=lf\n"
        );
        assert!(!text.contains('\r'), "must use LF endings only");

        // Existing: untouched (never clobbered, never appended to).
        fs::write(&path, "# custom rules\n*.md text eol=crlf\n").unwrap();
        crate::ensure_lf_gitattributes(&dir).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# custom rules\n*.md text eol=crlf\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_project_marks_unfetched_deps_unknown_never_none() {
        let root = mk_pkg("proj-root");
        fs::write(
            root.join("maraca.toml"),
            "[seed]\nname = \"proj_root\"\nversion = \"0.1.0\"\n\n[dependencies]\nnot_fetched = \"1.0.0\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rt"), "#[total]\npub fn ok() -> bool { true }\n").unwrap();
        let m = Manifest::from_str(
            &fs::read_to_string(root.join("maraca.toml")).unwrap(),
        )
        .unwrap();

        let (root_caps, deps) = scan_capabilities_for_project(&root, &m);
        assert!(root_caps.inspected);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "not_fetched");
        assert!(
            !deps[0].inspected,
            "unfetched registry dep must be marked unknown, never none"
        );
        assert!(!deps[0].has_capabilities());

        let all: Vec<PackageCapabilities> =
            std::iter::once(root_caps).chain(deps.iter().cloned()).collect();
        let totals = compute_capability_totals(&all);
        assert_eq!(totals.uninspected_deps, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn severity_rank_orders_levels_and_defaults_unknown_to_zero() {
        assert_eq!(severity_rank("informational"), 0);
        assert_eq!(severity_rank("low"), 1);
        assert_eq!(severity_rank("medium"), 2);
        assert_eq!(severity_rank("HIGH"), 3);
        assert_eq!(severity_rank("Critical"), 4);
        assert_eq!(severity_rank("unknown"), 0);
        assert!(severity_rank("high") > severity_rank("medium"));
    }

    #[test]
    fn plan_advisory_fix_picks_lowest_patched_in_range() {
        let adv = crate::registry::SeedAdvisory {
            id: "MARACA-2026-0100".to_string(),
            seed_name: "demo_tls".to_string(),
            severity: "high".to_string(),
            status: "active".to_string(),
            cve_id: None,
            affected_versions: "<0.1.3".to_string(),
            patched_versions: Some(">=0.1.3".to_string()),
            summary: "nonce reuse".to_string(),
        };
        let available = vec![
            "0.1.0".to_string(),
            "0.1.2".to_string(),
            "0.1.3".to_string(),
            "0.1.4".to_string(),
            "0.2.0".to_string(),
        ];
        let action = plan_advisory_fix("demo_tls", "0.1.1", Some("^0.1.0"), &available, &[adv]);
        assert_eq!(
            action,
            AdvisoryFixAction::Upgrade {
                seed: "demo_tls".to_string(),
                from: "0.1.1".to_string(),
                to: "0.1.3".to_string(),
                resolved_advisories: vec!["MARACA-2026-0100".to_string()],
            }
        );
    }

    #[test]
    fn plan_advisory_fix_reports_held_when_blocked_by_range_or_unfixed() {
        let adv = crate::registry::SeedAdvisory {
            id: "MARACA-2026-0101".to_string(),
            seed_name: "demo_tls".to_string(),
            severity: "critical".to_string(),
            status: "active".to_string(),
            cve_id: None,
            affected_versions: "<0.2.0".to_string(),
            patched_versions: Some(">=0.2.0".to_string()),
            summary: "breaking fix".to_string(),
        };
        // Blocked by manifest range ^0.1.0
        let held = plan_advisory_fix(
            "demo_tls",
            "0.1.1",
            Some("^0.1.0"),
            &["0.1.1".into(), "0.1.5".into(), "0.2.0".into()],
            &[adv.clone()],
        );
        match held {
            AdvisoryFixAction::Held {
                seed,
                reason,
                blocking_constraint,
                candidate_outside_range,
                ..
            } => {
                assert_eq!(seed, "demo_tls");
                assert!(reason.contains("0.2.0"), "reason={reason}");
                assert_eq!(blocking_constraint.as_deref(), Some("^0.1.0"));
                assert_eq!(candidate_outside_range.as_deref(), Some("0.2.0"));
            }
            other => panic!("expected Held, got {other:?}"),
        }
        // Unfixed everywhere
        let unfixed = plan_advisory_fix(
            "demo_tls",
            "0.1.1",
            Some("^0.1.0"),
            &["0.1.1".into(), "0.1.2".into()],
            &[adv],
        );
        match unfixed {
            AdvisoryFixAction::Held {
                reason,
                candidate_outside_range,
                ..
            } => {
                assert!(reason.contains("no fixed version"), "reason={reason}");
                assert!(candidate_outside_range.is_none());
            }
            other => panic!("expected Held, got {other:?}"),
        }
    }

    #[test]
    fn allowed_licenses_policy_allows_matching_and_rejects_disallowed_or_missing() {
        let mut policy = crate::manifest::AuditPolicy::default();
        policy.level = crate::manifest::TrustLevel::Permissive;
        policy.allowed_licenses = vec!["MIT".to_string(), "Apache-2.0".to_string()];

        let mk_facts = |lic: &str| DepAuditFacts {
            name: "dep_x".to_string(),
            version: "0.1.0".to_string(),
            kind: "lib".to_string(),
            source_dir: ".".to_string(),
            license: lic.to_string(),
            proved: true,
            axioms: vec![],
            proof_holes: 0,
            unproved_modules: 0,
            foreign_count: 0,
            unsafe_count: 0,
            unconfined_count: 0,
            pub_fns: vec![],
            contract_fns: vec![],
            tier: "full_spec".to_string(),
            vacuous_contracts: vec![],
            called_fns: vec![],
            compiler_sha256: None,
            violations: vec![],
            online_notes: vec![],
            advisories: vec![],
        };

        // Dual OR expression matching Apache-2.0 -> allowed
        let mut ok_dual = mk_facts("BSD-3-Clause OR Apache-2.0");
        evaluate_dep_policy(&policy, &mut ok_dual, None);
        assert!(ok_dual.violations.is_empty(), "got {:?}", ok_dual.violations);

        // Disallowed license -> rejected even under Permissive trust level
        let mut bad_gpl = mk_facts("GPL-3.0");
        evaluate_dep_policy(&policy, &mut bad_gpl, None);
        assert!(
            bad_gpl.violations.iter().any(|v| v.contains("GPL-3.0")),
            "got {:?}",
            bad_gpl.violations
        );

        // Missing license -> rejected
        let mut missing = mk_facts("");
        evaluate_dep_policy(&policy, &mut missing, None);
        assert!(
            missing.violations.iter().any(|v| v.contains("no declared license")),
            "got {:?}",
            missing.violations
        );
    }
}
