//! Proof-level specification mutation testing (`--mutate`).
//!
//! For each contract-carrying `pub fn` in a crate, generates targeted semantic
//! sabotage mutants (constant/default returns, no-op `&mut self` bodies, or
//! flipped comparison/arithmetic operators) inside an isolated temporary copy
//! of the crate and re-runs AnTT proof checking (`run_proofs = true`,
//! `run_tests = false`).
//!
//! If a sabotaged mutant STILL passes AnTT proof verification, the function's
//! `ensures` contract is **provably too weak** to specify its behavior.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::lockfile::Resolution;
use crate::manifest::Manifest;
use crate::native;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutantResult {
    pub file: String,
    pub fn_name: String,
    pub mutation: String,
    /// `true` means AnTT rejected the sabotaged body (contract caught it!).
    /// `false` means the sabotaged body STILL passed AnTT (weak contract!).
    pub killed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequiresAblationResult {
    pub file: String,
    pub fn_name: String,
    pub clause: String,
    /// `true` means AnTT rejected the proof when this `requires` clause was dropped (needed!).
    /// `false` means the proof still passed without it (redundant precondition!).
    pub needed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MutationReport {
    pub baseline_verified: bool,
    pub total_mutants: usize,
    pub killed: usize,
    pub survived: usize,
    /// Percentage of mutants killed, or `None` (`null` / `N/A`) when `total_mutants == 0`.
    pub kill_rate_pct: Option<f64>,
    pub results: Vec<MutantResult>,
    /// Number of `requires` clauses tested by ablation ("Is it needed?").
    #[serde(default)]
    pub requires_checked: usize,
    /// Number of `requires` clauses whose removal still allowed the proof to pass.
    #[serde(default)]
    pub redundant_requires: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires_results: Vec<RequiresAblationResult>,
}

#[derive(Debug, Clone)]
pub struct PubFnSpan {
    pub name: String,
    pub return_type: String,
    pub has_ensures: bool,
    pub body_open: usize,
    pub body_close: usize,
    /// Byte spans `(start, end_inclusive, clause_text)` of each `requires { ... }` clause.
    pub requires_spans: Vec<(usize, usize, String)>,
}

/// Extract all `pub fn` byte spans (with return type and body `{ ... }` offsets).
pub fn find_pub_fn_spans(src: &str) -> Vec<PubFnSpan> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < bytes.len() {
        // Scan line-by-line for `pub fn ` / `pub async fn ` / `pub const fn `.
        let line_end = src[pos..]
            .find('\n')
            .map(|o| pos + o)
            .unwrap_or(bytes.len());
        let line = &src[pos..line_end];
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            pos = (line_end + 1).min(bytes.len());
            continue;
        }
        let fn_kw_offset = trimmed
            .strip_prefix("pub fn ")
            .or_else(|| trimmed.strip_prefix("pub async fn "))
            .or_else(|| trimmed.strip_prefix("pub const fn "));
        if let Some(after) = fn_kw_offset {
            let name = after
                .split(|c: char| c == '(' || c == '<' || c.is_whitespace())
                .next()
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                pos = (line_end + 1).min(bytes.len());
                continue;
            }
            // Walk forward from `pos` skipping balanced `requires { ... }` / `ensures { ... }`
            // until we reach the function body's opening `{`.
            let mut k = pos;
            let mut in_contract = 0usize;
            let mut expect_contract = false;
            let mut has_ensures = false;
            let mut sig_end = None;
            let mut paren_depth = 0usize;
            let mut arrow_start = None;
            let mut ret_end = None;
            let mut requires_spans: Vec<(usize, usize, String)> = Vec::new();
            let mut active_req_start: Option<usize> = None;

            while k < bytes.len() {
                // Skip line comments
                if k + 1 < bytes.len() && bytes[k] == b'/' && bytes[k + 1] == b'/' {
                    while k < bytes.len() && bytes[k] != b'\n' {
                        k += 1;
                    }
                    continue;
                }
                if in_contract == 0 {
                    if bytes[k] == b'(' {
                        paren_depth += 1;
                    } else if bytes[k] == b')' {
                        paren_depth = paren_depth.saturating_sub(1);
                    }
                    if paren_depth == 0
                        && k + 1 < bytes.len()
                        && bytes[k] == b'-'
                        && bytes[k + 1] == b'>'
                        && arrow_start.is_none()
                    {
                        arrow_start = Some(k + 2);
                    }
                    let rem = &src[k..];
                    if paren_depth == 0
                        && rem.starts_with("requires")
                        && rem
                            .as_bytes()
                            .get(8)
                            .map(|b| b.is_ascii_whitespace() || *b == b'{')
                            .unwrap_or(true)
                    {
                        if ret_end.is_none() && arrow_start.is_some() {
                            ret_end = Some(k);
                        }
                        expect_contract = true;
                        active_req_start = Some(k);
                    } else if paren_depth == 0
                        && rem.starts_with("ensures")
                        && rem
                            .as_bytes()
                            .get(7)
                            .map(|b| b.is_ascii_whitespace() || *b == b'{')
                            .unwrap_or(true)
                    {
                        if ret_end.is_none() && arrow_start.is_some() {
                            ret_end = Some(k);
                        }
                        expect_contract = true;
                        active_req_start = None;
                        has_ensures = true;
                    }
                }
                if bytes[k] == b'{' {
                    if expect_contract || in_contract > 0 {
                        in_contract += 1;
                        expect_contract = false;
                    } else {
                        if ret_end.is_none() && arrow_start.is_some() {
                            ret_end = Some(k);
                        }
                        sig_end = Some(k);
                        break;
                    }
                } else if bytes[k] == b'}' && in_contract > 0 {
                    in_contract -= 1;
                    if in_contract == 0 {
                        if let Some(rs) = active_req_start.take() {
                            let text = src[rs..=k]
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ");
                            requires_spans.push((rs, k, text));
                        }
                    }
                }
                k += 1;
            }

            if let Some(body_open) = sig_end {
                // Find matching closing `}` of function body (ignoring line comments & string literals).
                let mut depth = 1usize;
                let mut c = body_open + 1;
                let mut in_str = false;
                while c < bytes.len() && depth > 0 {
                    if !in_str && c + 1 < bytes.len() && bytes[c] == b'/' && bytes[c + 1] == b'/' {
                        while c < bytes.len() && bytes[c] != b'\n' {
                            c += 1;
                        }
                        continue;
                    }
                    if bytes[c] == b'"' && (c == 0 || bytes[c - 1] != b'\\') {
                        in_str = !in_str;
                    } else if !in_str {
                        if bytes[c] == b'{' {
                            depth += 1;
                        } else if bytes[c] == b'}' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                    }
                    c += 1;
                }
                if depth == 0 {
                    let return_type = match (arrow_start, ret_end) {
                        (Some(s), Some(e)) if s <= e => {
                            src[s..e].split("where").next().unwrap_or("").trim().to_string()
                        }
                        _ => "()".to_string(),
                    };
                    out.push(PubFnSpan {
                        name,
                        return_type,
                        has_ensures,
                        body_open,
                        body_close: c,
                        requires_spans,
                    });
                    pos = (c + 1).min(bytes.len());
                    continue;
                }
            }
        }
        pos = (line_end + 1).min(bytes.len());
    }
    out
}

/// Generate a list of `(description, mutated_body_with_braces)` candidates for a `pub fn`.
pub fn generate_mutants_for_fn(src: &str, span: &PubFnSpan) -> Vec<(String, String)> {
    let body = &src[span.body_open..=span.body_close];
    let body_trimmed = body.trim();
    let rt = span.return_type.trim();
    let mut mutants = Vec::new();

    if rt.is_empty() || rt == "()" {
        if body_trimmed != "{}" && body_trimmed != "{ }" {
            mutants.push(("replace body with no-op `{}`".to_string(), "{ }".to_string()));
        }
    } else if rt == "bool" {
        if body_trimmed != "{ false }" {
            mutants.push(("replace body with `{ false }`".to_string(), "{ false }".to_string()));
        }
        if body_trimmed != "{ true }" {
            mutants.push(("replace body with `{ true }`".to_string(), "{ true }".to_string()));
        }
    } else if let Some(inner) = rt.strip_prefix("Option<").and_then(|s| s.strip_suffix('>')) {
        let inner = inner.trim();
        mutants.push(("replace body with `{ None }`".to_string(), "{ None }".to_string()));
        // Also perturb `Some(...)` payload for scalar/bool/String Option returns so
        // contracts that only check `is_some()` or bind a shadowed pattern (`Some N ↦ ⊤`)
        // are caught (rattle-foundation/rattle#408 W7 finding).
        if matches!(
            inner,
            "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64" | "isize"
        ) {
            mutants.push(("replace body with `{ Some(0) }`".to_string(), "{ Some(0) }".to_string()));
        } else if inner == "bool" {
            mutants.push(("replace body with `{ Some(false) }`".to_string(), "{ Some(false) }".to_string()));
        }
    } else if matches!(
        rt,
        "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64" | "isize"
    ) {
        mutants.push(("replace body with `{ 0 }`".to_string(), "{ 0 }".to_string()));
    } else if rt.starts_with("Vec<") {
        mutants.push((
            "replace body with `{ Vec::new() }`".to_string(),
            "{ Vec::new() }".to_string(),
        ));
    } else if rt == "String" {
        if body_trimmed != "{ String::new() }" {
            mutants.push((
                "replace body with `{ String::new() }`".to_string(),
                "{ String::new() }".to_string(),
            ));
        }
    } else if rt.starts_with('[') && rt.ends_with(']') {
        if let Some((elem, len)) = rt[1..rt.len() - 1].split_once(';') {
            let elem = elem.trim();
            let len = len.trim();
            if matches!(elem, "u8" | "u16" | "u32" | "u64" | "usize") {
                mutants.push((
                    format!("replace body with `{{ [0{}; {}] }}`", elem, len),
                    format!("{{ [0{}; {}] }}", elem, len),
                ));
            }
        }
    }

    // Also try an operator flip for functions without a simple constant-body mutant
    // (such as `Result<T, E>` or custom structs) so every function gets tested!
    // Skip comment lines and allocation capacity hints (`with_capacity`/`reserve`)
    // where changing `+ 1` to `+ 2` produces an equivalent mutant with identical semantics.
    if mutants.is_empty() {
        for (from, to, label) in [
            (" <= ", " < ", "flip `<=` to `<`"),
            (" >= ", " > ", "flip `>=` to `>`"),
            (" == ", " != ", "flip `==` to `!=`"),
            (" != ", " == ", "flip `!=` to `==`"),
            (" < ", " <= ", "flip `<` to `<=`"),
            (" > ", " >= ", "flip `>` to `>=`"),
            (" + 1", " + 2", "mutate `+ 1` to `+ 2`"),
        ] {
            if let Some(idx) = find_non_equivalent_op(body, from) {
                let mut mutated = body.to_string();
                mutated.replace_range(idx..idx + from.len(), to);
                mutants.push((label.to_string(), mutated));
                break;
            }
        }
    }

    // Always include a `{ panic!() }` mutant (rattle-foundation/rattle#408 / #130):
    // In Rattle, `ensures` alone only constrains return values (partial correctness),
    // so a function missing `#[never_panics]` / `#![never_panics]` / `#![total]`
    // can satisfy any postcondition vacuously by panicking.
    if body_trimmed != "{ panic!() }" && body_trimmed != "{ panic!(); }" {
        mutants.push((
            "replace body with `{ panic!() }`".to_string(),
            "{ panic!() }".to_string(),
        ));
    }

    mutants
}

/// Scrub stale `<fn_name>-*` goal imports and proof bindings from a `proofs/*.antt`
/// file so body-replacement mutants (such as `{ panic!() }` or `{ 0 }`) are never
/// falsely counted as "killed" merely because an old internal goal name (e.g.
/// `<fn>-loop-i-preserved-goal` or `<fn>-returns-goal`) vanished from `crate.needs`.
pub fn scrub_fn_proofs_in_antt(antt_src: &str, fn_name: &str) -> String {
    let prefix = format!("{}-", fn_name);
    let lines: Vec<&str> = antt_src.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        // 1. Handle `from Rattle.<crate>.crate.needs use ...` (single-line or multi-line).
        if trimmed.starts_with("from ") && trimmed.contains(".crate.needs use") {
            let mut block_end = i;
            let mut header_end_col = line.find(" use").map(|p| p + 4).unwrap_or(line.len());
            let mut raw_items = line[header_end_col..].to_string();
            // Continuation lines are indented or follow a trailing comma.
            while block_end + 1 < lines.len() {
                let next = lines[block_end + 1];
                let next_trimmed = next.trim();
                let prev_ends_comma = raw_items.trim_end().ends_with(',');
                let empty_after_use = raw_items.trim().is_empty();
                let next_indented = next.starts_with(' ') || next.starts_with('\t');
                if !next_trimmed.is_empty()
                    && !next_trimmed.starts_with("--")
                    && (prev_ends_comma || (empty_after_use && next_indented))
                {
                    block_end += 1;
                    raw_items.push('\n');
                    raw_items.push_str(next);
                } else {
                    break;
                }
            }
            let _ = &mut header_end_col;
            let items: Vec<String> = raw_items
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .filter(|s| !s.starts_with(&prefix))
                .collect();
            if !items.is_empty() {
                let header = line[..line.find(" use").map(|p| p + 4).unwrap_or(line.len())].trim_end();
                if items.len() == 1 {
                    out.push(format!("{} {}", header, items[0]));
                } else {
                    out.push(header.to_string());
                    for (idx, item) in items.iter().enumerate() {
                        let comma = if idx + 1 < items.len() { "," } else { "" };
                        out.push(format!("    {}{}", item, comma));
                    }
                }
            }
            i = block_end + 1;
            continue;
        }

        // 2. Skip proof signature/definition blocks starting with `<fn_name>-...`
        //    (plus any more-indented continuation lines).
        let indent = line.len() - line.trim_start().len();
        if trimmed.starts_with(&prefix) {
            let after_ident = trimmed
                .split_whitespace()
                .next()
                .unwrap_or("");
            let rest = trimmed[after_ident.len()..].trim_start();
            if rest.starts_with(':') || rest.starts_with('=') || rest.is_empty() {
                i += 1;
                while i < lines.len() {
                    let nl = lines[i];
                    let nt = nl.trim();
                    if nt.is_empty() {
                        break;
                    }
                    let nindent = nl.len() - nl.trim_start().len();
                    if nindent > indent {
                        i += 1;
                    } else {
                        break;
                    }
                }
                continue;
            }
        }

        out.push(line.to_string());
        i += 1;
    }

    let mut res = out.join("\n");
    if antt_src.ends_with('\n') {
        res.push('\n');
    }
    res
}

fn has_stale_goal_import_error(output: &str, fn_name: &str) -> bool {
    let needle = format!("has no `{}-", fn_name);
    output.contains(".crate.needs") && output.contains(&needle)
}

/// Find the byte offset of `needle` inside `body`, skipping comments and
/// pure capacity-hint expressions (`with_capacity`, `reserve`, `reserve_exact`)
/// where arithmetic tweaks are semantically equivalent.
fn find_non_equivalent_op(body: &str, needle: &str) -> Option<usize> {
    let mut offset = 0usize;
    for line in body.split_inclusive('\n') {
        let code = line.split("//").next().unwrap_or("");
        let is_capacity_hint = code.contains("with_capacity(")
            || code.contains(".reserve(")
            || code.contains(".reserve_exact(");
        if !is_capacity_hint {
            if let Some(rel) = code.find(needle) {
                return Some(offset + rel);
            }
        }
        offset += line.len();
    }
    None
}

fn copy_project_for_mutation(src: &Path, dst: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(src).into_iter().flatten() {
        let p = entry.path();
        let rel = p.strip_prefix(src).unwrap_or(p);
        if rel.as_os_str().is_empty() {
            continue;
        }
        let first = rel
            .components()
            .next()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .unwrap_or_default();
        if matches!(first.as_str(), "target" | ".git" | "bazel-bin" | "bazel-out") {
            continue;
        }
        let target = dst.join(rel);
        if p.is_dir() {
            fs::create_dir_all(&target)?;
        } else if p.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(p, &target)?;
        }
    }
    Ok(())
}

/// Run proof-level mutation testing over all contract-carrying `pub fn`s in `root`.
/// Never modifies files in `root`; runs all mutations inside a temporary directory.
pub fn run_proof_mutation(
    root: &Path,
    manifest: &Manifest,
    resolution: &Resolution,
    rattle_dir: &Path,
    max_mutants: usize,
    quiet: bool,
) -> Result<MutationReport> {
    let mut src_files: Vec<PathBuf> = Vec::new();
    if root.join("src").is_dir() {
        for entry in walkdir::WalkDir::new(root.join("src")).into_iter().flatten() {
            let p = entry.path();
            if p.is_file()
                && matches!(p.extension().and_then(|e| e.to_str()), Some("rt" | "rs"))
            {
                src_files.push(p.to_path_buf());
            }
        }
        src_files.sort();
    }

    // Prefer compiler-authoritative `rattle contract-list` JSON (Preview 3+, #198/#417)
    // when the active toolchain supports it; fall back seamlessly to source scanning on 0.1.0.
    let compiler_spans =
        crate::contract_list::try_run_contract_list(root, manifest, resolution, rattle_dir)
            .map(|cl| cl.to_mutation_spans());

    // Collect candidate body mutants across all `pub fn`s that carry `ensures`,
    // plus `requires`-ablation probes ("Is it needed?", rattle-foundation/rattle#408).
    let mut plan: Vec<(PathBuf, String, String, String, String)> = Vec::new();
    let mut req_plan: Vec<(PathBuf, String, String, String, String)> = Vec::new();
    for path in &src_files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        let orig = fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let spans = match &compiler_spans {
            Some(map) => map.get(&rel).cloned().unwrap_or_default(),
            None => find_pub_fn_spans(&orig),
        };
        for span in spans {
            if span.has_ensures && plan.len() < max_mutants {
                for (desc, mutated_body) in generate_mutants_for_fn(&orig, &span) {
                    let mut mutated_src = String::with_capacity(orig.len());
                    mutated_src.push_str(&orig[..span.body_open]);
                    mutated_src.push_str(&mutated_body);
                    mutated_src.push_str(&orig[span.body_close + 1..]);
                    plan.push((PathBuf::from(&rel), rel.clone(), span.name.clone(), desc, mutated_src));
                    if plan.len() >= max_mutants {
                        break;
                    }
                }
            }
            for (rs, re, clause) in &span.requires_spans {
                if req_plan.len() >= max_mutants {
                    break;
                }
                // Blank out the single `requires { ... }` clause while preserving newlines.
                let mut ablated = String::with_capacity(orig.len());
                ablated.push_str(&orig[..*rs]);
                for ch in orig[*rs..=*re].chars() {
                    if ch == '\n' {
                        ablated.push('\n');
                    } else {
                        ablated.push(' ');
                    }
                }
                ablated.push_str(&orig[*re + 1..]);
                req_plan.push((
                    PathBuf::from(&rel),
                    rel.clone(),
                    span.name.clone(),
                    clause.clone(),
                    ablated,
                ));
            }
        }
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let tmp_path = std::env::temp_dir().join(format!(
        "maraca-mutate-{}-{}",
        manifest.seed.name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_path);
    fs::create_dir_all(&tmp_path).context("creating temporary mutation sandbox")?;
    let _guard = TempDirGuard(tmp_path.clone());
    copy_project_for_mutation(root, &tmp_path)?;

    // Always verify the unmutated baseline inside the mutation sandbox first so
    // broken toolchains or sandbox setup errors can never produce false "kills".
    let _ = fs::remove_dir_all(tmp_path.join("target/maraca/crate"));
    let baseline = native::run_native(
        &tmp_path,
        manifest,
        resolution,
        rattle_dir,
        true,
        false,
        false,
    )
    .context("mutation sandbox unmutated baseline failed to run")?;
    if !baseline.ok {
        let detail = baseline
            .output
            .lines()
            .rev()
            .take(12)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        anyhow::bail!(
            "mutation sandbox unmutated baseline failed proof verification (refusing to score mutants):\n{}",
            detail
        );
    }

    let mut report = MutationReport {
        baseline_verified: true,
        ..MutationReport::default()
    };
    for (rel_path, rel_str, fn_name, desc, mutated_src) in plan {
        let dst_file = tmp_path.join(&rel_path);
        let orig_backup = fs::read_to_string(&dst_file)?;
        fs::write(&dst_file, &mutated_src)?;

        // Clean only the root crate's own proof outputs between mutants (deps stay cached!).
        let _ = fs::remove_dir_all(tmp_path.join("target/maraca/crate"));

        let res = native::run_native(
            &tmp_path,
            manifest,
            resolution,
            rattle_dir,
            true,
            false,
            false,
        );
        // Restore original file before next mutant.
        fs::write(&dst_file, &orig_backup)?;

        // Distinguish runner/toolchain errors from genuine AnTT proof rejections:
        // infrastructure errors must surface loudly, never count as killed mutants.
        let run = res.with_context(|| {
            format!(
                "mutation runner infrastructure error on {}::{} ({})",
                rel_str, fn_name, desc
            )
        })?;

        // If the mutant failed ONLY because `proofs/*.antt` imported an old goal name
        // (e.g. `<fn>-returns-goal` or `<fn>-loop-*-goal`) that vanished when the body
        // was replaced (especially `{ panic!() }` on a partial function), scrub `<fn>-*`
        // proof entries in the temp sandbox and re-run once so we never report a false kill!
        let run = if !run.ok && has_stale_goal_import_error(&run.output, &fn_name) {
            let mut proof_backups: Vec<(PathBuf, String)> = Vec::new();
            let proofs_dir = tmp_path.join("proofs");
            if proofs_dir.is_dir() {
                for entry in walkdir::WalkDir::new(&proofs_dir).into_iter().flatten() {
                    let p = entry.path();
                    if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("antt") {
                        if let Ok(orig_p) = fs::read_to_string(p) {
                            let scrubbed = scrub_fn_proofs_in_antt(&orig_p, &fn_name);
                            if scrubbed != orig_p {
                                proof_backups.push((p.to_path_buf(), orig_p));
                                let _ = fs::write(p, scrubbed);
                            }
                        }
                    }
                }
            }
            let retry_res = if !proof_backups.is_empty() {
                fs::write(&dst_file, &mutated_src)?;
                let _ = fs::remove_dir_all(tmp_path.join("target/maraca/crate"));
                let r = native::run_native(
                    &tmp_path,
                    manifest,
                    resolution,
                    rattle_dir,
                    true,
                    false,
                    false,
                );
                fs::write(&dst_file, &orig_backup)?;
                for (p, orig_p) in proof_backups {
                    let _ = fs::write(p, orig_p);
                }
                r.with_context(|| {
                    format!(
                        "mutation runner retry infrastructure error on {}::{} ({})",
                        rel_str, fn_name, desc
                    )
                })?
            } else {
                run
            };
            retry_res
        } else {
            run
        };

        let killed = !run.ok;
        report.total_mutants += 1;
        if killed {
            report.killed += 1;
        } else {
            report.survived += 1;
        }
        if !quiet {
            let tag = if killed { "✓ KILLED  " } else { "✘ SURVIVED" };
            eprintln!("  [mutate] {} {}::{} — {}", tag, rel_str, fn_name, desc);
        }
        report.results.push(MutantResult {
            file: rel_str,
            fn_name,
            mutation: desc,
            killed,
        });
    }

    report.kill_rate_pct = if report.total_mutants == 0 {
        None
    } else {
        Some((report.killed as f64) * 100.0 / (report.total_mutants as f64))
    };

    // Run `requires`-clause ablation ("Is it needed?" check): drop one `requires` clause
    // at a time inside the same warm sandbox; if the proof still passes, the precondition
    // is redundant (either unused by the body/proof or implied by other clauses/types).
    for (rel_path, rel_str, fn_name, clause, ablated_src) in req_plan {
        let dst_file = tmp_path.join(&rel_path);
        let orig_backup = fs::read_to_string(&dst_file)?;
        fs::write(&dst_file, &ablated_src)?;
        let _ = fs::remove_dir_all(tmp_path.join("target/maraca/crate"));

        let res = native::run_native(
            &tmp_path,
            manifest,
            resolution,
            rattle_dir,
            true,
            false,
            false,
        );
        fs::write(&dst_file, &orig_backup)?;

        let run = res.with_context(|| {
            format!(
                "requires ablation runner error on {}::{} ({})",
                rel_str, fn_name, clause
            )
        })?;
        let needed = !run.ok;
        report.requires_checked += 1;
        if !needed {
            report.redundant_requires += 1;
        }
        if !quiet {
            let tag = if needed { "✓ NEEDED   " } else { "⚠ REDUNDANT" };
            eprintln!("  [requires] {} {}::{} — {}", tag, rel_str, fn_name, clause);
        }
        report.requires_results.push(RequiresAblationResult {
            file: rel_str,
            fn_name,
            clause,
            needed,
        });
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_pub_fn_spans_and_generates_mutants() {
        let src = r#"
#[total]
pub fn is_match(re: &Regex, text: &[u8]) -> bool
    ensures { length re.now.prog ≡ 0 → result ≡ false }
{
    if re.prog.is_empty() {
        return false;
    }
    true
}

#[total]
pub fn compress(cv: &[u32; 8]) -> [u32; 16]
    ensures { length result ≡ 16 }
{
    [1u32; 16]
}
"#;
        let spans = find_pub_fn_spans(src);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].name, "is_match");
        assert_eq!(spans[0].return_type, "bool");
        assert!(spans[0].has_ensures);
        let m0 = generate_mutants_for_fn(src, &spans[0]);
        assert_eq!(m0.len(), 3);
        assert_eq!(m0[0].1, "{ false }");
        assert_eq!(m0[1].1, "{ true }");
        assert_eq!(m0[2].1, "{ panic!() }");

        assert_eq!(spans[1].name, "compress");
        assert_eq!(spans[1].return_type, "[u32; 16]");
        let m1 = generate_mutants_for_fn(src, &spans[1]);
        assert_eq!(m1.len(), 2);
        assert_eq!(m1[0].1, "{ [0u32; 16] }");
        assert_eq!(m1[1].1, "{ panic!() }");
    }

    #[test]
    fn skips_capacity_hint_equivalent_mutants_and_mutates_string() {
        let src = r#"
#[total]
pub fn encode_line(payload: &[u8]) -> Result<Vec<u8>, Error>
    ensures { length payload.now ≥ 0 }
{
    // comment: x == y
    let mut out = Vec::with_capacity(payload.len() + 1);
    out.extend_from_slice(payload);
    out.push(b'\n');
    Ok(out)
}

#[total]
pub fn format_val(x: u64) -> String
    ensures { length result ≥ 1 }
{
    let mut s = String::new();
    s.push('0');
    s
}
"#;
        let spans = find_pub_fn_spans(src);
        assert_eq!(spans.len(), 2);
        // Should NOT mutate comment `==` or `with_capacity(payload.len() + 1)` — only `{ panic!() }`!
        let m0 = generate_mutants_for_fn(src, &spans[0]);
        assert_eq!(m0.len(), 1, "expected only panic!() mutant (no equivalent op mutants), got {:?}", m0);
        assert_eq!(m0[0].1, "{ panic!() }");
        // String return type gets `{ String::new() }` and `{ panic!() }`
        let m1 = generate_mutants_for_fn(src, &spans[1]);
        assert_eq!(m1.len(), 2);
        assert_eq!(m1[0].1, "{ String::new() }");
        assert_eq!(m1[1].1, "{ panic!() }");
    }

    #[test]
    fn named_ensures_clause_is_detected_and_zero_mutants_has_none_rate() {
        let src = r#"
#[total]
pub fn eval_policy(x: u64) -> bool
    ensures value { result ≡ specs.eval x }
{
    x > 0
}
"#;
        let spans = find_pub_fn_spans(src);
        assert_eq!(spans.len(), 1);
        assert!(spans[0].has_ensures);
        let mutants = generate_mutants_for_fn(src, &spans[0]);
        assert!(!mutants.is_empty());

        let empty = MutationReport::default();
        assert_eq!(empty.total_mutants, 0);
        assert_eq!(empty.kill_rate_pct, None);
    }

    #[test]
    fn broken_rattle_dir_errors_instead_of_counting_fake_kills() {
        let tmp = std::env::temp_dir().join(format!("maraca-mutate-err-test-{}", std::process::id()));
        let empty_tc = tmp.join("empty_tc");
        let proj = tmp.join("proj");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::create_dir_all(&empty_tc).unwrap();
        fs::write(
            proj.join("maraca.toml"),
            "[seed]\nname = \"neg_ctrl\"\nversion = \"0.1.0\"\nedition = \"2026\"\n",
        )
        .unwrap();
        fs::write(
            proj.join("src/lib.rt"),
            "#[total]\npub fn ok(x: u64) -> bool\n    ensures { result ≡ true }\n{\n    true\n}\n",
        )
        .unwrap();
        let manifest = Manifest::load(&proj).unwrap();
        let res = run_proof_mutation(
            &proj,
            &manifest,
            &Resolution::default(),
            &empty_tc,
            8,
            true,
        );
        let _ = fs::remove_dir_all(&tmp);
        assert!(
            res.is_err(),
            "empty rattle_dir must fail loudly, not score fake mutant kills"
        );
    }

    #[test]
    fn extracts_multiple_requires_spans_for_ablation() {
        let src = r#"
#[total]
pub fn bounded_sub(x: u32, y: u32) -> u32
    requires { y ≤ x }
    requires { x ≤ 1000 }
    ensures { result ≡ x - y }
{
    x - y
}
"#;
        let spans = find_pub_fn_spans(src);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].requires_spans.len(), 2);
        assert_eq!(spans[0].requires_spans[0].2, "requires { y ≤ x }");
        assert_eq!(spans[0].requires_spans[1].2, "requires { x ≤ 1000 }");
    }

    #[test]
    fn option_scalar_generates_both_none_and_some_zero_mutants() {
        let src = r#"
#[total]
pub fn decode_byte(x: u8) -> Option<u32>
    ensures { elim result [ | Some N ↦ ⊤ | None ↦ ⊥ ] }
{
    Some(x as u32)
}
"#;
        let spans = find_pub_fn_spans(src);
        assert_eq!(spans.len(), 1);
        let m = generate_mutants_for_fn(src, &spans[0]);
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].1, "{ None }");
        assert_eq!(m[1].1, "{ Some(0) }");
        assert_eq!(m[2].1, "{ panic!() }");
    }

    #[test]
    fn scrubs_stale_goal_imports_and_proof_blocks_for_mutated_fn() {
        let antt = r#"from RattleGenerated.Prelude use ThisTarget
mod proofs {𝓁} ⦃this_target : ThisTarget⦄ where

pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
from Rattle.demo.crate.needs use
    safe_inc-returns-goal,
    partial_inc-returns-goal,
    partial_inc-overflow_add-result-goal

safe_inc-returns : safe_inc-returns-goal
safe_inc-returns = grind

partial_inc-returns : partial_inc-returns-goal
partial_inc-returns =
    unfolding helper
    grind
"#;
        let scrubbed = scrub_fn_proofs_in_antt(antt, "partial_inc");
        assert!(scrubbed.contains("safe_inc-returns-goal"));
        assert!(scrubbed.contains("safe_inc-returns = grind"));
        assert!(!scrubbed.contains("partial_inc-returns-goal"));
        assert!(!scrubbed.contains("partial_inc-overflow_add-result-goal"));
        assert!(!scrubbed.contains("unfolding helper"));
    }
}
