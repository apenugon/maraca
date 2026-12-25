//! Direct local integration of Couplet (`https://github.com/notrabbits/rattle-couplet`,
//! Apache-2.0, by Angel Linares / `@notrabbits`) for `maraca shake --couplet` and
//! `maraca audit --couplet`.
//!
//! Runs Couplet's AnTT uniqueness & vacuous-requires prover directly against the
//! current crate and enforces the highest-tier gate:
//!   0 `COUPLET` (loose), 0 `WRITER'S BLOCK` (impossible), 0 `REVISED`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::lockfile::Resolution;
use crate::manifest::{Manifest, SeedKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoupletFinding {
    pub function: String,
    pub verdict: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub strategy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub counterexample: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoupletReport {
    pub version: String,
    pub checked_fns: usize,
    pub one_liners: usize,
    pub couplets: usize,
    pub impossible: usize,
    pub revised: usize,
    pub accepted: usize,
    pub draft_undecided: usize,
    pub draft_unsupported: usize,
    #[serde(default)]
    pub draft_no_input: usize,
    #[serde(default)]
    pub draft_no_answer: usize,
    #[serde(default)]
    pub unread_public: usize,
    #[serde(default)]
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    pub findings: Vec<CoupletFinding>,
}

impl CoupletReport {
    /// Zero refuted/impossible/vacuous contracts and no crate-level skip/error.
    pub fn passes_highest_tier(&self) -> bool {
        !self.skipped
            && self.note.is_empty()
            && self.couplets == 0
            && self.impossible == 0
            && self.revised == 0
            && self.draft_no_input == 0
            && self.draft_no_answer == 0
    }

    /// Strict Couplet pass per `docs/json.md#as-a-gate-for-other-peoples-crates`:
    /// every public function read (`unread_public == 0`), at least one function checked,
    /// and 100% proved `ONE-LINER` (or `FREE VERSE` from the local ledger), with zero `DRAFT`.
    pub fn is_strict_pass(&self) -> bool {
        self.passes_highest_tier()
            && self.unread_public == 0
            && self.checked_fns > 0
            && (self.one_liners + self.accepted) == self.checked_fns
            && self.draft_undecided == 0
            && self.draft_unsupported == 0
    }
}

/// Locate `notrabbits/rattle-couplet` (`COUPLET_DIR`, `<rattle_dir>/playground/couplet`,
/// or `~/.maraca/couplet`).
pub fn find_couplet_dir(rattle_dir: &Path) -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("COUPLET_DIR") {
        let p = PathBuf::from(env_dir);
        if p.join("couplet.py").is_file() {
            return Some(p);
        }
    }
    let tc_cand = rattle_dir.join("playground/couplet");
    if tc_cand.join("couplet.py").is_file() {
        return Some(tc_cand);
    }
    let home_cand = crate::registry::maraca_home().join("couplet");
    if home_cand.join("couplet.py").is_file() {
        return Some(home_cand);
    }
    None
}

/// Parse Couplet Schema 1 JSON output.
pub fn parse_couplet_json(raw: &str) -> Result<CoupletReport> {
    let v: serde_json::Value =
        serde_json::from_str(raw.trim()).context("parsing Couplet Schema 1 JSON output")?;
    let mut rep = CoupletReport {
        version: v
            .get("version")
            .and_then(|x| x.as_str())
            .unwrap_or("0.7.0")
            .to_string(),
        ..Default::default()
    };
    if let Some(err) = v.get("error").and_then(|x| x.as_str()) {
        if !err.is_empty() {
            bail!("Couplet error: {err}");
        }
    }
    let Some(crates) = v.get("crates").and_then(|x| x.as_array()) else {
        return Ok(rep);
    };
    for cr in crates {
        if let Some(skip) = cr.get("skipped").and_then(|x| x.as_str()) {
            if !skip.is_empty() {
                rep.skipped = true;
                rep.note = format!("skipped: {skip}");
            }
        }
        if let Some(err) = cr.get("error").and_then(|x| x.as_str()) {
            if !err.is_empty() {
                bail!("Couplet error on crate: {err}");
            }
        }
        if let Some(unread) = cr.get("unread_public").and_then(|x| x.as_u64()) {
            rep.unread_public += unread as usize;
        }
        let Some(fns) = cr.get("functions").and_then(|x| x.as_array()) else {
            continue;
        };
        for f in fns {
            let function = f
                .get("function")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let verdict = f
                .get("verdict")
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
                .to_string();
            let name = f
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let strategy = f
                .get("strategy")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let reason = f
                .get("reason")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let why = f
                .get("why")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let counterexample = f
                .get("counterexample")
                .map(format_counterexample)
                .unwrap_or_default();

            match verdict.as_str() {
                "tight" => {
                    rep.checked_fns += 1;
                    rep.one_liners += 1;
                }
                "loose" => {
                    rep.checked_fns += 1;
                    rep.couplets += 1;
                }
                "impossible" => {
                    rep.checked_fns += 1;
                    rep.impossible += 1;
                }
                "changed" => {
                    rep.checked_fns += 1;
                    rep.revised += 1;
                }
                "accepted" => {
                    rep.checked_fns += 1;
                    rep.accepted += 1;
                }
                _ => {
                    if reason == "unsupported" {
                        rep.draft_unsupported += 1;
                    } else if reason == "no_input" {
                        rep.checked_fns += 1;
                        rep.draft_no_input += 1;
                        rep.draft_undecided += 1;
                    } else if reason == "no_answer" {
                        rep.checked_fns += 1;
                        rep.draft_no_answer += 1;
                        rep.draft_undecided += 1;
                    } else {
                        rep.checked_fns += 1;
                        rep.draft_undecided += 1;
                    }
                }
            }
            if verdict != "unknown" || reason != "unsupported" {
                rep.findings.push(CoupletFinding {
                    function,
                    verdict,
                    name,
                    strategy,
                    reason,
                    why,
                    counterexample,
                });
            }
        }
    }
    Ok(rep)
}

fn format_counterexample(cx: &serde_json::Value) -> String {
    let mut parts = Vec::new();
    if let Some(inputs) = cx.get("inputs").and_then(|x| x.as_object()) {
        let mut keys: Vec<&String> = inputs.keys().collect();
        keys.sort();
        for k in keys {
            parts.push(format!("{k}={}", inputs[k]));
        }
    }
    let r = cx.get("r").map(|x| x.to_string()).unwrap_or_default();
    let s = cx.get("s").map(|x| x.to_string()).unwrap_or_default();
    if parts.is_empty() {
        format!("both {r} and {s} satisfy ensures")
    } else {
        format!("{} → both {r} and {s} satisfy ensures", parts.join(" "))
    }
}

/// Run `notrabbits/rattle-couplet` directly on `project_root` by staging a clean copy
/// under `<rattle_dir>/playground/couplet/work/maraca_cli_<name>`.
pub fn run_couplet(
    project_root: &Path,
    manifest: &Manifest,
    resolution: &Resolution,
    rattle_dir: &Path,
) -> Result<CoupletReport> {
    if manifest.seed.kind == SeedKind::Root {
        return Ok(CoupletReport::default());
    }
    let Some(couplet_dir) = find_couplet_dir(rattle_dir) else {
        bail!(
            "Couplet (`notrabbits/rattle-couplet`) not found under {}/playground/couplet.\n  \
             Install it once with:\n    \
             git clone https://github.com/notrabbits/rattle-couplet {}/playground/couplet",
            rattle_dir.display(),
            rattle_dir.display()
        );
    };

    let stage_name = format!(
        "maraca_cli_{}_{}",
        manifest
            .seed
            .name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
            .collect::<String>(),
        std::process::id()
    );
    let stage_root = couplet_dir.join("work").join(&stage_name);
    let _ = fs::remove_dir_all(&stage_root);
    fs::create_dir_all(&stage_root)?;

    for sub in ["src", "specs", "proofs", "lemmas"] {
        let s = project_root.join(sub);
        if s.is_dir() {
            copy_dir_recursive(&s, &stage_root.join(sub))?;
        }
    }
    if let Ok(entries) = fs::read_dir(project_root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && matches!(p.extension().and_then(|e| e.to_str()), Some("rt" | "rs")) {
                let _ = fs::copy(&p, stage_root.join(entry.file_name()));
            }
        }
    }
    let effective_root = manifest.seed.effective_root_file(project_root);
    if let Some(ref rf) = effective_root {
        let src_rf = project_root.join(rf);
        let dst_rf = stage_root.join(rf);
        if src_rf.is_file() && !dst_rf.is_file() {
            if let Some(parent) = dst_rf.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::copy(&src_rf, &dst_rf);
        }
    }
    let ledger_src = project_root.join("couplet.ledger.json");
    let has_ledger = ledger_src.is_file()
        && fs::copy(&ledger_src, stage_root.join("couplet.ledger.json")).is_ok();

    let stage_prefix = format!("//playground/couplet/work/{stage_name}");
    let dep_paths = resolution.dep_paths();
    let mut dep_crate_map: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for (dep_name, dep_dir) in &dep_paths {
        let dest = stage_root.join("deps").join(dep_name);
        fs::create_dir_all(&dest)?;
        for sub in ["src", "specs", "proofs", "lemmas"] {
            let s = dep_dir.join(sub);
            if s.is_dir() {
                copy_dir_recursive(&s, &dest.join(sub))?;
            }
        }
        if let Ok(entries) = fs::read_dir(dep_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() && matches!(p.extension().and_then(|e| e.to_str()), Some("rt" | "rs")) {
                    let _ = fs::copy(&p, dest.join(entry.file_name()));
                }
            }
        }
        let dep_manifest = crate::manifest::Manifest::load(dep_dir).ok();
        let dep_crate = dep_manifest
            .as_ref()
            .map(|dm| dm.seed.effective_crate_name().to_string())
            .unwrap_or_else(|| dep_name.clone());
        let dep_root = dep_manifest
            .as_ref()
            .and_then(|dm| dm.seed.effective_root_file(dep_dir));
        dep_crate_map.insert(dep_name.clone(), dep_crate.clone());
        let mut dep_build = format!(
            "load(\"//bazel:rules.bzl\", \"rattle_library\")\n\
             package(default_visibility = [\"//visibility:public\"])\n\
             rattle_library(\n    name = \"{dep_crate}\",\n"
        );
        if let Some(ref rf) = dep_root {
            dep_build.push_str(&format!("    root = \"{rf}\",\n"));
            if !rf.starts_with("src/") {
                dep_build.push_str("    srcs = glob([\"**/*.rt\", \"**/*.rs\"], exclude = [\"benches/**\", \"target/**\"], allow_empty = True),\n");
            }
        }
        if let Some(ref dm) = dep_manifest {
            if !dm.seed.crate_features.is_empty() {
                let quoted: Vec<String> = dm.seed.crate_features.iter().map(|f| format!("\"{f}\"")).collect();
                dep_build.push_str(&format!("    crate_features = [{}],\n", quoted.join(", ")));
            }
            if !dm.seed.crate_edition.is_empty() {
                dep_build.push_str(&format!("    crate_edition = \"{}\",\n", dm.seed.crate_edition));
            }
            if !dm.seed.unproved_tests.is_empty() {
                let quoted: Vec<String> = dm.seed.unproved_tests.iter().map(|u| format!("\"{u}\"")).collect();
                dep_build.push_str(&format!("    unproved_tests = [{}],\n", quoted.join(", ")));
            }
        }
        dep_build.push_str("    deps = [\"//library/std\"],\n)\n");
        fs::write(dest.join("BUILD.bazel"), dep_build)?;
    }

    let rule = if manifest.seed.kind == SeedKind::Bin {
        "rattle_binary"
    } else {
        "rattle_library"
    };
    let mut build = format!(
        "load(\"//bazel:rules.bzl\", \"{rule}\")\n\
         package(default_visibility = [\"//visibility:public\"])\n\
         {rule}(\n    name = \"{}\",\n",
        manifest.seed.effective_crate_name()
    );
    if let Some(ref rf) = effective_root {
        build.push_str(&format!("    root = \"{rf}\",\n"));
        if !rf.starts_with("src/") {
            build.push_str("    srcs = glob([\"**/*.rt\", \"**/*.rs\"], exclude = [\"benches/**\", \"target/**\", \"deps/**\"], allow_empty = True),\n");
        }
    }
    if !manifest.seed.crate_features.is_empty() {
        let quoted: Vec<String> = manifest.seed.crate_features.iter().map(|f| format!("\"{f}\"")).collect();
        build.push_str(&format!("    crate_features = [{}],\n", quoted.join(", ")));
    }
    if !manifest.seed.crate_edition.is_empty() {
        build.push_str(&format!("    crate_edition = \"{}\",\n", manifest.seed.crate_edition));
    }
    if !manifest.seed.unproved_tests.is_empty() {
        let quoted: Vec<String> = manifest.seed.unproved_tests.iter().map(|u| format!("\"{u}\"")).collect();
        build.push_str(&format!("    unproved_tests = [{}],\n", quoted.join(", ")));
    }
    if manifest.seed.const_eval {
        build.push_str("    const_eval = True,\n");
    }
    build.push_str("    deps = [\n");
    if !manifest.seed.no_std {
        build.push_str("        \"//library/std\",\n");
    }
    for (dep_name, _) in &dep_paths {
        let dep_crate = dep_crate_map
            .get(dep_name)
            .map(|s| s.as_str())
            .unwrap_or(dep_name.as_str());
        build.push_str(&format!("        \"{stage_prefix}/deps/{dep_name}:{dep_crate}\",\n"));
    }
    build.push_str("    ],\n)\n");
    fs::write(stage_root.join("BUILD.bazel"), build)?;

    let mut cmd = Command::new("python3");
    cmd.arg(couplet_dir.join("couplet.py"))
        .arg("check")
        .arg("--json")
        .arg("--no-fail")
        .arg(&stage_root)
        .current_dir(&couplet_dir);
    if has_ledger {
        cmd.env("COUPLET_LEDGER", stage_root.join("couplet.ledger.json"));
    } else {
        cmd.env("COUPLET_LEDGER", stage_root.join(".no-ledger.json"));
    }

    let out = cmd.output().context("running python3 couplet.py")?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();

    let _ = fs::remove_dir_all(&stage_root);
    let couplet_copy = couplet_dir
        .join("work")
        .join(format!("playground_couplet_work_{stage_name}"));
    let _ = fs::remove_dir_all(&couplet_copy);

    if stdout.trim().is_empty() {
        bail!("Couplet produced no JSON output:\n{stderr}");
    }
    parse_couplet_json(&stdout)
}

pub fn print_couplet_summary(rep: &CoupletReport) {
    let total_draft = rep.draft_undecided + rep.draft_unsupported;
    let (icon, status_note) = if rep.is_strict_pass() {
        ("✔", "all public fns tight")
    } else if !rep.passes_highest_tier() {
        ("✘", "failed gate")
    } else {
        ("◐", "partial — DRAFT/unread_public is NOT a Couplet pass")
    };
    println!(
        "  couplet v{}   : {}/{} ONE-LINER · {} COUPLET (loose) · {} WRITER'S BLOCK · {} DRAFT · {} unread_public {} ({})  [github.com/notrabbits/rattle-couplet]",
        rep.version,
        rep.one_liners,
        rep.checked_fns,
        rep.couplets + rep.revised,
        rep.impossible,
        total_draft,
        rep.unread_public,
        icon,
        status_note,
    );
    if !rep.note.is_empty() {
        println!("    ⚠ {}", rep.note);
    }
    for f in &rep.findings {
        match f.verdict.as_str() {
            "tight" => println!("    ✓ {} — ONE-LINER ({})", f.function, f.strategy),
            "loose" | "changed" => println!(
                "    ✘ {} — {} ({})",
                f.function,
                f.name,
                if f.counterexample.is_empty() { &f.why } else { &f.counterexample }
            ),
            "impossible" => println!("    ✘ {} — WRITER'S BLOCK ({})", f.function, f.why),
            "accepted" => println!("    ○ {} — FREE VERSE ({})", f.function, f.why),
            _ => println!("    ? {} — DRAFT ({}: {})", f.function, f.reason, f.why),
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_couplet_json_and_gates_loose_and_impossible() {
        let raw = r#"{
          "schema_version": 1,
          "version": "0.6.0",
          "exit_code": 0,
          "crates": [{
            "crate": "demo",
            "functions": [
              {"function": "bigger", "verdict": "tight", "name": "ONE-LINER", "strategy": "omega"},
              {"function": "weak", "verdict": "loose", "name": "COUPLET", "counterexample": {"inputs": {"x": 0}, "r": 1, "s": 0}}
            ]
          }]
        }"#;
        let rep = parse_couplet_json(raw).unwrap();
        assert_eq!(rep.one_liners, 1);
        assert_eq!(rep.couplets, 1);
        assert!(!rep.passes_highest_tier());
    }
}
