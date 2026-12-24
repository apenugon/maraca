//! Parser and runner for Rattle Preview 3+'s `rattle contract-list` JSON Lines
//! format (`rattle/docs/CONTRACTS-JSON.md`, schema version 1).
//!
//! When the active Rattle toolchain supports `rattle contract-list` (Preview 3+,
//! `rattle-foundation/rattle#198` / `#417`), `maraca` uses the compiler's
//! macro-expanded, name-resolved, exact-byte-offset contract data instead of
//! source heuristics. On older toolchains (e.g. Rattle `0.1.0`), `try_run`
//! returns `None` cleanly and callers fall back to source parsing.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::lockfile::Resolution;
use crate::manifest::Manifest;
use crate::mutate::PubFnSpan;
use crate::native;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Place {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TypeRef {
    pub written: Option<String>,
    pub resolved: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Param {
    pub name: Option<String>,
    pub pattern: String,
    pub mode: String,
    #[serde(rename = "type")]
    pub ty: TypeRef,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Clause {
    pub kind: String,
    pub name: Option<String>,
    #[serde(default)]
    pub starred: bool,
    pub text: String,
    #[serde(default)]
    pub values: BTreeMap<String, String>,
    #[serde(default)]
    pub inherited: bool,
    pub at: Option<Place>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnttRef {
    pub module: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerRef {
    pub kind: String,
    #[serde(rename = "type")]
    pub ty: Option<String>,
    #[serde(rename = "trait")]
    pub trait_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrateRecord {
    #[serde(rename = "crate")]
    pub crate_name: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub tests: bool,
    #[serde(default)]
    pub marks: Vec<String>,
    #[serde(default)]
    pub unconfined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionRecord {
    pub name: String,
    pub path: String,
    pub at: Option<Place>,
    pub body: Option<Place>,
    #[serde(default)]
    pub header: String,
    #[serde(default)]
    pub from_macro: bool,
    #[serde(default)]
    pub owner: Option<OwnerRef>,
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub exported: bool,
    #[serde(default)]
    pub test_only: bool,
    #[serde(default, rename = "async")]
    pub is_async: bool,
    #[serde(default, rename = "unsafe")]
    pub is_unsafe: bool,
    #[serde(default, rename = "const")]
    pub is_const: bool,
    #[serde(default)]
    pub implementation: String,
    #[serde(default, rename = "extern")]
    pub extern_abi: Option<String>,
    #[serde(default)]
    pub marks: Vec<String>,
    #[serde(default)]
    pub parameters: Vec<Param>,
    pub result: TypeRef,
    #[serde(default)]
    pub clauses: Vec<Clause>,
    #[serde(default)]
    pub contract_from: Option<String>,
    #[serde(default = "default_true")]
    pub clauses_complete: bool,
    #[serde(default)]
    pub antt: Option<AnttRef>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinishedRecord {
    #[serde(default)]
    pub types: usize,
    #[serde(default)]
    pub functions: usize,
    #[serde(default)]
    pub clauses: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ContractList {
    pub crates: Vec<CrateRecord>,
    pub functions: Vec<FunctionRecord>,
    pub finished: Option<FinishedRecord>,
}

/// Parse JSON Lines emitted by `rattle contract-list` / `cargo rattle contracts --message-format json`.
///
/// Follows `CONTRACTS-JSON.md` compatibility rules:
/// - Skips unknown `reason` values and unknown keys.
/// - Refuses any line whose `version != 1`.
/// - Requires a trailing `contracts-finished` record so truncated output is never trusted.
pub fn parse_jsonl(input: &str) -> Result<ContractList> {
    let mut out = ContractList::default();
    for (idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(line)
            .with_context(|| format!("invalid JSON on contract-list line {}", idx + 1))?;
        let version = val
            .get("version")
            .and_then(|v| v.as_u64())
            .with_context(|| format!("missing integer `version` on line {}", idx + 1))?;
        if version != 1 {
            bail!(
                "unsupported rattle contract-list schema version {} on line {} (expected 1)",
                version,
                idx + 1
            );
        }
        let reason = val
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match reason {
            "crate" => {
                let rec: CrateRecord = serde_json::from_value(val)
                    .with_context(|| format!("parsing `crate` record on line {}", idx + 1))?;
                out.crates.push(rec);
            }
            "function" => {
                let rec: FunctionRecord = serde_json::from_value(val)
                    .with_context(|| format!("parsing `function` record on line {}", idx + 1))?;
                out.functions.push(rec);
            }
            "contracts-finished" => {
                let rec: FinishedRecord = serde_json::from_value(val).with_context(|| {
                    format!("parsing `contracts-finished` record on line {}", idx + 1)
                })?;
                out.finished = Some(rec);
            }
            // Per CONTRACTS-JSON.md: skip unknown reasons (and `type`/`error` when not needed).
            _ => {}
        }
    }
    if out.finished.is_none() {
        bail!("rattle contract-list stream truncated (missing `contracts-finished` record)");
    }
    Ok(out)
}

impl ContractList {
    /// Convert exported, non-test, source-backed functions in `self` into exact
    /// byte-offset `PubFnSpan`s grouped by relative file path for `maraca audit --mutate`.
    ///
    /// Uses `result.resolved` (following type aliases!), skips macro-generated bodies
    /// (`body: null`), skips non-exported `pub` functions in private modules, and
    /// excludes `requires*` / `inherited` clauses from local `requires` ablation.
    pub fn to_mutation_spans(&self) -> BTreeMap<String, Vec<PubFnSpan>> {
        let mut by_file: BTreeMap<String, Vec<PubFnSpan>> = BTreeMap::new();
        for f in &self.functions {
            if !f.exported || f.test_only || f.from_macro {
                continue;
            }
            if !f.implementation.is_empty() && f.implementation != "written" {
                continue;
            }
            let Some(body) = &f.body else {
                continue;
            };
            if body.byte_end <= body.byte_start {
                continue;
            }
            let has_ensures = f
                .clauses
                .iter()
                .any(|c| c.kind == "ensures" && !c.starred);

            let mut requires_spans = Vec::new();
            for c in &f.clauses {
                if c.kind == "requires" && !c.starred && !c.inherited && c.name.as_deref() != Some("io") {
                    if let Some(at) = &c.at {
                        if at.file == body.file && at.byte_end > at.byte_start {
                            let label = match &c.name {
                                Some(n) => format!("requires {} {{ {} }}", n, c.text),
                                None => format!("requires {{ {} }}", c.text),
                            };
                            requires_spans.push((at.byte_start, at.byte_end - 1, label));
                        }
                    }
                }
            }

            let ret_type = if f.result.resolved.is_empty() {
                "()".to_string()
            } else {
                f.result.resolved.clone()
            };

            by_file
                .entry(body.file.clone())
                .or_default()
                .push(PubFnSpan {
                    name: f.name.clone(),
                    return_type: ret_type,
                    has_ensures,
                    body_open: body.byte_start,
                    body_close: body.byte_end - 1,
                    requires_spans,
                });
        }
        by_file
    }
}

/// Probe whether the active `rattle` binary supports `contract-list` (Preview 3+)
/// and, if so, run it on `root` and return the parsed `ContractList`.
///
/// Returns `None` when the toolchain is Rattle 0.1.0 (no `contract-list`
/// subcommand) or has unresolved external interfaces, allowing callers to fall
/// back cleanly to source scanning.
pub fn try_run_contract_list(
    root: &Path,
    manifest: &Manifest,
    resolution: &Resolution,
    rattle_dir: &Path,
) -> Option<ContractList> {
    let layout = native::detect_layout(rattle_dir)?;
    let entry = if manifest.seed.kind.as_str() == "bin" && root.join("src/main.rt").is_file() {
        root.join("src/main.rt")
    } else if root.join("src/lib.rt").is_file() {
        root.join("src/lib.rt")
    } else {
        return None;
    };

    // Quick capability probe: Rattle 0.1.0 exits non-zero with unknown subcommand.
    let help = Command::new(&layout.rattle_bin)
        .args(["contract-list", "--help"])
        .output()
        .ok()?;
    if !help.status.success() {
        return None;
    }

    let tmp_out = std::env::temp_dir().join(format!(
        "maraca-contract-list-{}-{}.jsonl",
        manifest.seed.name,
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_out);

    let mut cmd = Command::new(&layout.rattle_bin);
    cmd.current_dir(root)
        .arg("contract-list")
        .arg(&entry)
        .arg("--crate-name")
        .arg(&manifest.seed.name)
        .arg("--output")
        .arg(&tmp_out);

    // Supply core/alloc/std prebuilt interfaces from the toolchain layout.
    let std_ifaces = [
        layout.rattle_root.join("library/core/core.rti"),
        layout.rattle_root.join("library/alloc/alloc.rti"),
        layout.rattle_root.join("library/std/std.rti"),
    ];
    for rti in std_ifaces {
        if rti.is_file() {
            cmd.arg("--interface").arg(rti);
        }
    }
    // If the crate has external deps, only use contract-list when their `.rti`
    // interfaces are already built in `target/maraca/deps`.
    for (dep_name, _) in resolution.dep_paths() {
        let rti = root
            .join("target/maraca/deps")
            .join(&dep_name)
            .join(format!("{}.rti", dep_name));
        if rti.is_file() {
            cmd.arg("--interface").arg(rti);
        } else {
            let _ = fs::remove_file(&tmp_out);
            return None;
        }
    }

    let out = cmd.output().ok()?;
    if !out.status.success() || !tmp_out.is_file() {
        let _ = fs::remove_file(&tmp_out);
        return None;
    }
    let content = fs::read_to_string(&tmp_out).ok()?;
    let _ = fs::remove_file(&tmp_out);
    parse_jsonl(&content).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTRACTS_JSON_EXAMPLE: &str = r#"{"reason":"crate","version":1,"crate":"mid","target":"x86_64-linux","tests":false,"marks":["never_panics"],"unconfined":false,"files":[{"path":"src/lib.rt","module":"mid"}]}
{"reason":"type","version":1,"name":"IgnoredType"}
{"reason":"function","version":1,"name":"midpoint","path":"mid::midpoint","at":{"file":"src/lib.rt","line":4,"column":1,"end_line":10,"end_column":2,"byte_start":88,"byte_end":239},"body":{"file":"src/lib.rt","line":8,"column":1,"end_line":10,"end_column":2,"byte_start":201,"byte_end":239},"header":"pub fn midpoint(a: u8, b: u8) -> (u8, u8)","from_macro":false,"owner":null,"visibility":"pub","exported":true,"test_only":false,"async":false,"unsafe":false,"const":false,"implementation":"written","extern":null,"marks":["total"],"generics":[],"bounds":[],"parameters":[{"name":"a","pattern":"a","mode":"value","type":{"written":"u8","resolved":"u64"}},{"name":"b","pattern":"b","mode":"value","type":{"written":"u8","resolved":"u64"}}],"result":{"written":"(u8, u8)","resolved":"(u64, u64)"},"clauses":[{"kind":"requires","name":null,"starred":false,"text":"a ≤ b","values":{},"inherited":false,"at":{"file":"src/lib.rt","line":6,"column":5,"end_line":6,"end_column":23,"byte_start":143,"byte_end":163}},{"kind":"requires","name":null,"starred":true,"text":"raw_ptr","values":{},"inherited":false,"at":{"file":"src/lib.rt","line":6,"column":5,"end_line":6,"end_column":23,"byte_start":164,"byte_end":167}},{"kind":"ensures","name":"lower","starred":false,"text":"a ≤ result.0","values":{},"inherited":false,"at":{"file":"src/lib.rt","line":7,"column":5,"end_line":7,"end_column":35,"byte_start":168,"byte_end":200}}],"contract_from":null,"clauses_complete":true,"antt":{"module":"Rattle.mid.contracts","name":"midpoint"}}
{"reason":"function","version":1,"name":"hidden_pub","path":"mid::priv_mod::hidden_pub","at":null,"body":{"file":"src/lib.rt","line":12,"column":1,"end_line":12,"end_column":10,"byte_start":240,"byte_end":250},"visibility":"pub","exported":false,"test_only":false,"implementation":"written","result":{"written":"u32","resolved":"u32"},"clauses":[{"kind":"ensures","name":null,"starred":false,"text":"result ≡ 0","values":{},"inherited":false,"at":null}]}
{"reason":"future_record","version":1,"extra":42}
{"reason":"contracts-finished","version":1,"types":1,"functions":2,"clauses":4}
"#;

    #[test]
    fn parses_official_contracts_json_v1_and_converts_to_mutation_spans() {
        let parsed = parse_jsonl(CONTRACTS_JSON_EXAMPLE).expect("valid v1 jsonl");
        assert_eq!(parsed.crates.len(), 1);
        assert_eq!(parsed.crates[0].crate_name, "mid");
        assert_eq!(parsed.crates[0].marks, vec!["never_panics"]);
        assert_eq!(parsed.functions.len(), 2);
        assert_eq!(parsed.finished.as_ref().unwrap().functions, 2);

        let spans_by_file = parsed.to_mutation_spans();
        let spans = spans_by_file.get("src/lib.rt").expect("src/lib.rt spans");
        // `hidden_pub` is `exported: false`, so only `midpoint` is included!
        assert_eq!(spans.len(), 1);
        let m = &spans[0];
        assert_eq!(m.name, "midpoint");
        // Uses compiler-resolved type (alias `u8 = u64` expanded)!
        assert_eq!(m.return_type, "(u64, u64)");
        assert!(m.has_ensures);
        // `byte_end` in CONTRACTS-JSON.md is exclusive; `body_close` is inclusive.
        assert_eq!(m.body_open, 201);
        assert_eq!(m.body_close, 238);
        // Starred `requires*` clause filtered out; plain `requires` preserved with exact byte offsets!
        assert_eq!(m.requires_spans.len(), 1);
        assert_eq!(m.requires_spans[0], (143, 162, "requires { a ≤ b }".to_string()));
    }

    #[test]
    fn rejects_unknown_schema_version_and_truncated_streams() {
        let bad_ver = r#"{"reason":"contracts-finished","version":2,"types":0,"functions":0,"clauses":0}"#;
        assert!(parse_jsonl(bad_ver).is_err());

        let truncated = r#"{"reason":"crate","version":1,"crate":"mid"}"#;
        assert!(parse_jsonl(truncated).is_err());
    }
}
