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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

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
    println!("==================================================================");
    if report.has_weakening {
        println!("  Verdict: CONTRACT WEAKENING / BREAKING CHANGE DETECTED ✘");
    } else {
        println!("  Verdict: COMPATIBLE / NO CONTRACT WEAKENING ✓");
    }
    println!("==================================================================");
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
}
