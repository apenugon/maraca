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
    pub findings: Vec<CoupletFinding>,
}

impl CoupletReport {
    pub fn passes_highest_tier(&self) -> bool {
        self.couplets == 0 && self.impossible == 0 && self.revised == 0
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
            .unwrap_or("0.6.0")
            .to_string(),
        ..Default::default()
    };
    let Some(crates) = v.get("crates").and_then(|x| x.as_array()) else {
        return Ok(rep);
    };
    for cr in crates {
        if let Some(err) = cr.get("error").and_then(|x| x.as_str()) {
            if !err.is_empty() {
                bail!("Couplet error on crate: {err}");
            }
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
    let ledger_src = project_root.join("couplet.ledger.json");
    let has_ledger = ledger_src.is_file()
        && fs::copy(&ledger_src, stage_root.join("couplet.ledger.json")).is_ok();

    let stage_prefix = format!("//playground/couplet/work/{stage_name}");
    let dep_paths = resolution.dep_paths();
    for (dep_name, dep_dir) in &dep_paths {
        let dest = stage_root.join("deps").join(dep_name);
        fs::create_dir_all(&dest)?;
        for sub in ["src", "specs", "proofs", "lemmas"] {
            let s = dep_dir.join(sub);
            if s.is_dir() {
                copy_dir_recursive(&s, &dest.join(sub))?;
            }
        }
        let dep_build = format!(
            "load(\"//bazel:rules.bzl\", \"rattle_library\")\n\
             package(default_visibility = [\"//visibility:public\"])\n\
             rattle_library(\n    name = \"{dep_name}\",\n    deps = [\"//library/std\"],\n)\n"
        );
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
        manifest.seed.name
    );
    if manifest.seed.const_eval {
        build.push_str("    const_eval = True,\n");
    }
    build.push_str("    deps = [\n");
    if !manifest.seed.no_std {
        build.push_str("        \"//library/std\",\n");
    }
    for (dep_name, _) in &dep_paths {
        build.push_str(&format!("        \"{stage_prefix}/deps/{dep_name}:{dep_name}\",\n"));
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
    let icon = if rep.passes_highest_tier() { "✔" } else { "✘" };
    println!(
        "  couplet v{}   : {}/{} ONE-LINER · {} COUPLET (loose) · {} WRITER'S BLOCK (impossible) {}  [github.com/notrabbits/rattle-couplet]",
        rep.version,
        rep.one_liners,
        rep.checked_fns,
        rep.couplets + rep.revised,
        rep.impossible,
        icon
    );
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
            _ => println!("    ? {} — DRAFT ({})", f.function, f.why),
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
