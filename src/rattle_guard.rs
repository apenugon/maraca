//! Local static TCB & contract threat-model gate powered by `rattle-guard`
//! (`https://github.com/Krshs90/rattle-guard`, MIT, by `@Krshs90`).
//!
//! Auto-detected by `maraca shake` / `maraca verify` and `maraca audit` (~2 ms/crate).
//! Enforces:
//! - `RG024` (Trojan Source: Bidi overrides, zero-width chars, mixed-script homoglyphs):
//!   hard failure.
//! - `RG001`, `RG002`, non-test `RG013` (`panics_only_if { true }` / `{ ⊤ }`),
//!   `RG021` (misleading constructor patterns), `RG027` (opaque-type equality),
//!   `RG030` (`x.new` in `requires`), `RG032` (unconditional OOM bypass),
//!   `RG036` (underspecified `safe` foreign function / raw-pointer FFI),
//!   `RG037` (false `cfg` / external `#[path]`), `RG038` (`NOT_PARSED` fail-closed gate),
//!   `RG039` (`specs/Allows.antt` naming `main`),
//!   `RG040` (unsatisfiable postcondition — no return value satisfies contract):
//!   blocks `full_spec` tier (respecting `rattle-guard v0.9.0` severity downgrades).

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardFinding {
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: u64,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RattleGuardReport {
    pub version: String,
    pub total_findings: usize,
    pub trojan_findings: Vec<GuardFinding>,
    pub blocking_findings: Vec<GuardFinding>,
}

impl RattleGuardReport {
    pub fn has_trojan(&self) -> bool {
        !self.trojan_findings.is_empty()
    }

    pub fn has_blocking(&self) -> bool {
        !self.blocking_findings.is_empty()
    }

    pub fn is_clean(&self) -> bool {
        !self.has_trojan() && !self.has_blocking()
    }
}

#[derive(Debug, Deserialize)]
struct RawGuardOutput {
    #[serde(default)]
    version: String,
    #[serde(default)]
    tcb_status: String,
    #[serde(default)]
    not_parsed: Vec<String>,
    #[serde(default)]
    findings: Vec<GuardFinding>,
}

pub fn find_rattle_guard_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("RATTLE_GUARD_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = PathBuf::from(home).join(".local/bin/rattle-guard");
        if local.is_file() {
            return Some(local);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("rattle-guard");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for cand in ["/usr/local/bin/rattle-guard", "/usr/bin/rattle-guard"] {
        let pb = PathBuf::from(cand);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

fn is_test_source_path(rel_file: &str) -> bool {
    let lower = rel_file.to_ascii_lowercase();
    lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.ends_with("/tests.rt")
        || lower.ends_with("_test.rt")
        || lower.ends_with("_tests.rt")
        || lower.contains("/tests_")
}

pub fn parse_rattle_guard_json(json_str: &str) -> Option<RattleGuardReport> {
    let parsed: RawGuardOutput = serde_json::from_str(json_str).ok()?;
    let mut rep = RattleGuardReport {
        version: parsed.version,
        total_findings: parsed.findings.len(),
        trojan_findings: Vec::new(),
        blocking_findings: Vec::new(),
    };
    let mut has_rg038 = false;
    for f in parsed.findings {
        let is_low_or_info = matches!(
            f.severity.to_ascii_lowercase().as_str(),
            "info" | "low"
        );
        match f.rule_id.as_str() {
            "RG024" => rep.trojan_findings.push(f),
            "RG001" | "RG032" | "RG036" => {
                if !is_low_or_info {
                    rep.blocking_findings.push(f);
                }
            }
            "RG002" | "RG021" | "RG027" | "RG030" | "RG037" | "RG039" | "RG040" => {
                rep.blocking_findings.push(f);
            }
            "RG038" => {
                has_rg038 = true;
                rep.blocking_findings.push(f);
            }
            "RG013" => {
                if !is_test_source_path(&f.file) && !is_low_or_info {
                    rep.blocking_findings.push(f);
                }
            }
            _ => {}
        }
    }
    if !has_rg038 && (parsed.tcb_status == "NOT_PARSED" || !parsed.not_parsed.is_empty()) {
        let files = if parsed.not_parsed.is_empty() {
            "<unknown>".to_string()
        } else {
            parsed.not_parsed.join(", ")
        };
        rep.blocking_findings.push(GuardFinding {
            rule_id: "RG038".to_string(),
            severity: "high".to_string(),
            file: files,
            line: 0,
            message: "NOT_PARSED (file could not be read to its end)".to_string(),
        });
    }
    Some(rep)
}

/// Run `rattle-guard scan -f json --all <dir>` if installed locally.
pub fn run_rattle_guard(crate_dir: &Path) -> Option<RattleGuardReport> {
    let bin = find_rattle_guard_bin()?;
    let out = Command::new(&bin)
        .arg("scan")
        .arg("-f")
        .arg("json")
        .arg("--all")
        .arg(crate_dir)
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_rattle_guard_json(&stdout)
}

pub fn print_rattle_guard_summary(rep: &RattleGuardReport) {
    let ver = if rep.version.is_empty() {
        "installed".to_string()
    } else {
        format!("v{}", rep.version)
    };
    if rep.is_clean() {
        println!(
            "  rattle-guard     : {} — clean (0 Trojan, 0 blocking) ✔",
            ver
        );
    } else {
        println!(
            "  rattle-guard     : {} — {} Trojan (RG024), {} blocking finding(s) ✘",
            ver,
            rep.trojan_findings.len(),
            rep.blocking_findings.len()
        );
        for f in &rep.trojan_findings {
            println!("    ✘ TROJAN {}:{} [{}] {}", f.file, f.line, f.rule_id, f.message);
        }
        for f in &rep.blocking_findings {
            println!("    ⚠ BLOCK  {}:{} [{}] {}", f.file, f.line, f.rule_id, f.message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_trojan_and_blocking_rules() {
        let sample = r#"{
            "tool": "rattle-guard",
            "version": "0.8.3",
            "tcb_status": "NOT_PARSED",
            "not_parsed": ["src/broken.rt"],
            "findings": [
                {"rule_id": "RG024", "file": "src/lib.rt", "line": 4, "message": "bidi override"},
                {"rule_id": "RG021", "file": "src/lib.rt", "line": 12, "message": "misleading constructor pattern"},
                {"rule_id": "RG013", "file": "src/tests.rt", "line": 30, "message": "panics_only_if true in test"},
                {"rule_id": "RG032", "severity": "low", "file": "src/lib.rt", "line": 35, "message": "checked counter OOM"},
                {"rule_id": "RG039", "file": "specs/Allows.antt", "line": 2, "message": "Allows.antt names main"},
                {"rule_id": "RG027", "file": "src/lib.rt", "line": 42, "message": "opaque type equality"}
            ]
        }"#;
        let rep = parse_rattle_guard_json(sample).expect("valid json");
        assert_eq!(rep.version, "0.8.3");
        assert_eq!(rep.trojan_findings.len(), 1);
        // RG021 + RG039 + RG027 + synthesized RG038 (NOT_PARSED) = 4 blocking; test RG013 & low RG032 ignored.
        assert_eq!(rep.blocking_findings.len(), 4);
        assert!(rep.blocking_findings.iter().any(|f| f.rule_id == "RG038"));
        assert!(rep.blocking_findings.iter().any(|f| f.rule_id == "RG039"));
        assert!(!rep.is_clean());
    }
}
