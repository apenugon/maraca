//! Deterministic AnTT lemma, spec, and theorem search (`maraca lemmas`).
//!
//! Indexes exported (`pub`, `abbrev pub`, `unfoldable pub`, `pub data`, `pub record`)
//! declarations across:
//! - Local crate (`specs/` and `proofs/`)
//! - Locked/resolved dependencies (`specs/`)
//! - Active Rattle toolchain (`antt/lib/src` → `std.*`, `antt/lib/native/src` → `native.*`,
//!   `library/<crate>/specs` → `Rattle.<crate>.specs.*`, `library/<crate>/proofs` → `Rattle.<crate>.proofs.*`)
//!
//! Returns exact copy-pasteable `from <Module> use <Name>` import lines and type
//! signatures so humans and AI agents never waste cycles guessing stdlib lemma names.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use walkdir::WalkDir;

use crate::{manifest, registry, toolchain};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LemmaScope {
    All,
    Toolchain,
    Local,
    Deps,
}

impl LemmaScope {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" | "" => Some(Self::All),
            "toolchain" | "std" | "stdlib" => Some(Self::Toolchain),
            "local" | "crate" => Some(Self::Local),
            "deps" | "dependencies" => Some(Self::Deps),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Toolchain => "toolchain",
            Self::Local => "local",
            Self::Deps => "deps",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LemmaEntry {
    pub name: String,
    pub module: String,
    pub import_stmt: String,
    pub kind: String,
    pub scope: String,
    pub signature: String,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LemmaSearchReport {
    pub schema_version: u32,
    pub query: String,
    pub scope: String,
    pub total_indexed: usize,
    pub total_matched: usize,
    pub results: Vec<LemmaEntry>,
}

/// Search exported AnTT lemmas/specs across the requested scopes.
pub fn search_lemmas(
    cwd: &Path,
    query: &str,
    scope: LemmaScope,
    limit: usize,
) -> LemmaSearchReport {
    let mut entries = Vec::new();
    let mut seen_files: BTreeSet<PathBuf> = BTreeSet::new();

    let manifest_dir = manifest::find_manifest_dir(cwd);

    // 1. Local crate specs & proofs
    if matches!(scope, LemmaScope::All | LemmaScope::Local) {
        if let Some(root) = &manifest_dir {
            if let Ok(m) = manifest::Manifest::load(root) {
                if !m.seed.name.is_empty() {
                    index_antt_tree(
                        &root.join("specs"),
                        &format!("Rattle.{}.specs", m.seed.name),
                        "local",
                        &mut seen_files,
                        &mut entries,
                    );
                    index_antt_tree(
                        &root.join("proofs"),
                        &format!("Rattle.{}.proofs", m.seed.name),
                        "local",
                        &mut seen_files,
                        &mut entries,
                    );
                }
            }
        }
    }

    // 2. Dependencies (from lockfile / manifest cache without mutating lockfile)
    if matches!(scope, LemmaScope::All | LemmaScope::Deps) {
        if let Some(root) = &manifest_dir {
            if let Ok(m) = manifest::Manifest::load(root) {
                let mut dep_dirs: Vec<(String, PathBuf)> = Vec::new();
                if let Ok(lock) = manifest::Lockfile::load(root) {
                    let cache_root = registry::seeds_cache_dir();
                    for s in &lock.seed {
                        let cached = cache_root.join(format!("{}-{}", s.name, s.version));
                        if cached.is_dir() {
                            dep_dirs.push((s.name.clone(), cached));
                        }
                    }
                }
                for (dep_name, spec) in &m.dependencies {
                    if let Some(rel_path) = spec.path() {
                        let p = root.join(rel_path);
                        if p.is_dir() {
                            dep_dirs.push((dep_name.clone(), p));
                        }
                    }
                }
                dep_dirs.sort_by(|a, b| a.0.cmp(&b.0));
                dep_dirs.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
                for (dep_name, dep_dir) in dep_dirs {
                    let scope_label = format!("dep:{}", dep_name);
                    index_antt_tree(
                        &dep_dir.join("specs"),
                        &format!("Rattle.{}.specs", dep_name),
                        &scope_label,
                        &mut seen_files,
                        &mut entries,
                    );
                }
            }
        }
    }

    // 3. Active Rattle toolchain stdlib & native AnTT libraries
    if matches!(scope, LemmaScope::All | LemmaScope::Toolchain) {
        if let Some(tc_dir) = toolchain::active_toolchain_dir() {
            index_toolchain_antt(&tc_dir, &mut seen_files, &mut entries);
        }
    }

    let total_indexed = entries.len();
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    let mut scored: Vec<(i32, LemmaEntry)> = entries
        .into_iter()
        .filter_map(|e| {
            let s = score_entry(&e, &tokens)?;
            Some((s, e))
        })
        .collect();

    scored.sort_by(|(sa, ea), (sb, eb)| {
        sb.cmp(sa)
            .then_with(|| scope_priority(&eb.scope, &eb.module).cmp(&scope_priority(&ea.scope, &ea.module)))
            .then_with(|| ea.module.cmp(&eb.module))
            .then_with(|| ea.name.cmp(&eb.name))
    });

    let total_matched = scored.len();
    let results: Vec<LemmaEntry> = scored
        .into_iter()
        .take(limit)
        .map(|(_, e)| e)
        .collect();

    LemmaSearchReport {
        schema_version: 1,
        query: query.to_string(),
        scope: scope.as_str().to_string(),
        total_indexed,
        total_matched,
        results,
    }
}

fn index_toolchain_antt(
    tc_dir: &Path,
    seen_files: &mut BTreeSet<PathBuf>,
    out: &mut Vec<LemmaEntry>,
) {
    // 1. antt/lib/native/src -> native.*
    index_antt_tree(
        &tc_dir.join("antt/lib/native/src"),
        "native",
        "toolchain",
        seen_files,
        out,
    );
    // 2. antt/lib/src -> std.*
    index_antt_tree(
        &tc_dir.join("antt/lib/src"),
        "std",
        "toolchain",
        seen_files,
        out,
    );
    // 3. library/<crate>/specs and library/<crate>/proofs
    let lib_dir = tc_dir.join("library");
    if let Ok(rd) = fs::read_dir(&lib_dir) {
        let mut crate_dirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        crate_dirs.sort();
        for cdir in crate_dirs {
            let cname = match cdir.file_name().and_then(|s| s.to_str()) {
                Some(n) if n != "third_party" => n,
                _ => continue,
            };
            index_antt_tree(
                &cdir.join("specs"),
                &format!("Rattle.{}.specs", cname),
                "toolchain",
                seen_files,
                out,
            );
            index_antt_tree(
                &cdir.join("proofs"),
                &format!("Rattle.{}.proofs", cname),
                "toolchain",
                seen_files,
                out,
            );
        }
    }
}

fn index_antt_tree(
    base_dir: &Path,
    module_prefix: &str,
    scope: &str,
    seen_files: &mut BTreeSet<PathBuf>,
    out: &mut Vec<LemmaEntry>,
) {
    if !base_dir.is_dir() {
        return;
    }
    let mut files: Vec<PathBuf> = WalkDir::new(base_dir)
        .sort_by_file_name()
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("antt"))
        .collect();
    files.sort();

    for file in files {
        let canon = fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
        if !seen_files.insert(canon) {
            continue;
        }
        let rel = match file.strip_prefix(base_dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let module = antt_module_path(module_prefix, rel);
        if let Ok(text) = fs::read_to_string(&file) {
            let file_str = file.display().to_string();
            for mut item in parse_antt_exports(&text, &module, scope, &file_str) {
                item.import_stmt = format!("from {} use {}", item.module, item.name);
                out.push(item);
            }
        }
    }
}

/// Convert a relative `.antt` path (e.g. `Traits/Clone.antt` or `Lib.antt`) and
/// a prefix (e.g. `Rattle.core.specs` or `native`) into an AnTT module name.
pub fn antt_module_path(prefix: &str, rel: &Path) -> String {
    let mut parts: Vec<String> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .map(|s| s.to_string())
        .collect();
    if let Some(last) = parts.last_mut() {
        if let Some(stem) = last.strip_suffix(".antt") {
            *last = stem.to_string();
        }
    }
    // `Lib.antt` at the root of `specs/` or `proofs/` or `native/src/` exposes
    // directly under `prefix` (e.g. `Rattle.tar.specs`).
    if parts.len() == 1 && parts[0] == "Lib" {
        return prefix.to_string();
    }
    if parts.is_empty() {
        prefix.to_string()
    } else {
        format!("{}.{}", prefix, parts.join("."))
    }
}

/// Parse exported top-level declarations from an `.antt` file.
pub fn parse_antt_exports(
    content: &str,
    module: &str,
    scope: &str,
    file: &str,
) -> Vec<LemmaEntry> {
    let lines: Vec<&str> = content.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let raw = lines[i];
        let trimmed_start = raw.trim_start();
        if trimmed_start.is_empty() || trimmed_start.starts_with("--") {
            i += 1;
            continue;
        }
        // In AnTT, `pub` declarations appear either at column 0 or indented inside
        // `mod ... where` blocks. Match declarations at any indent level and collect
        // continuation lines that are indented strictly deeper than the header.
        let indent = raw.len() - trimmed_start.len();
        let line = trimmed_start.trim_end();

        let parsed = parse_decl_header(line);
        if let Some((kind, name, sig_first)) = parsed {
            // Skip `pub from ... use ...` re-export lines or `pub mod ...`
            if name == "from" || name == "mod" || name.is_empty() {
                i += 1;
                continue;
            }
            // Collect strictly-more-indented continuation lines of the type signature.
            let mut sig = sig_first.trim().to_string();
            let mut j = i + 1;
            while j < lines.len() {
                let next = lines[j];
                let next_trim = next.trim_start();
                let next_indent = next.len() - next_trim.len();
                if next_indent > indent && !next_trim.is_empty() {
                    let t = next_trim.trim_end();
                    if t.starts_with("--") || t.starts_with('|') {
                        break;
                    }
                    if kind == "data" || kind == "record" {
                        break;
                    }
                    if !sig.is_empty() {
                        sig.push(' ');
                    }
                    sig.push_str(t);
                    if sig.len() >= 220 {
                        break;
                    }
                    j += 1;
                } else {
                    break;
                }
            }

            // Skip compiler-generated proof-goal discharges (`pub foo-returns : foo-returns-goal`)
            // and Invariants bindings (`...-given`), since those are internal obligations, not reusable lemmas.
            let sig_trimmed = sig.trim();
            let is_generated_obligation = sig_trimmed.ends_with("-goal")
                || sig_trimmed.contains("-goal ")
                || sig_trimmed.ends_with("-given")
                || sig_trimmed.contains("-given ");

            if !is_generated_obligation {
                let sig_clean = truncate_chars(sig_trimmed, 220);
                out.push(LemmaEntry {
                    name: name.to_string(),
                    module: module.to_string(),
                    import_stmt: format!("from {} use {}", module, name),
                    kind: kind.to_string(),
                    scope: scope.to_string(),
                    signature: sig_clean,
                    file: file.to_string(),
                    line: i + 1,
                });
            }
            i = j;
        } else {
            i += 1;
        }
    }

    out
}

/// Extract `(kind, name, sig_rest)` from an exported AnTT declaration line.
fn parse_decl_header(line: &str) -> Option<(&'static str, &str, &str)> {
    // Strip trailing inline `-- comment`
    let code = match line.find(" --") {
        Some(idx) => &line[..idx],
        None => line,
    }
    .trim_end();

    let (kind, rest) = if let Some(r) = code.strip_prefix("abbrev pub ") {
        ("abbrev", r)
    } else if let Some(r) = code.strip_prefix("pub abbrev ") {
        ("abbrev", r)
    } else if let Some(r) = code.strip_prefix("unfoldable pub ") {
        ("unfoldable", r)
    } else if let Some(r) = code.strip_prefix("pub unfoldable ") {
        ("unfoldable", r)
    } else if let Some(r) = code.strip_prefix("pub data ") {
        ("data", r)
    } else if let Some(r) = code.strip_prefix("pub record ") {
        ("record", r)
    } else if let Some(r) = code.strip_prefix("pub ") {
        if r.starts_with("from ") || r.starts_with("mod ") || r.starts_with("use ") {
            return None;
        }
        ("lemma", r)
    } else {
        return None;
    };

    // Declaration must have a `:` separating identifier(+optional universe params) from its type.
    let colon_idx = rest.find(':')?;
    let lhs = rest[..colon_idx].trim();
    let rhs = rest[colon_idx + 1..].trim();
    // Remove ` where` suffix for data/record headers
    let rhs = rhs.strip_suffix(" where").unwrap_or(rhs).trim();

    // First whitespace-separated token on LHS is the declaration name (skipping `{𝓁}` etc.)
    let name = lhs.split_whitespace().next()?;
    if name.starts_with('{') || name.starts_with('(') || name.starts_with('⦃') {
        return None;
    }
    Some((kind, name, rhs))
}

fn score_entry(entry: &LemmaEntry, tokens: &[String]) -> Option<i32> {
    if tokens.is_empty() {
        return Some(10);
    }
    let name_l = entry.name.to_ascii_lowercase();
    let mod_l = entry.module.to_ascii_lowercase();
    let sig_l = entry.signature.to_ascii_lowercase();

    let mut total = 0i32;
    for tok in tokens {
        let mut best = 0i32;
        if name_l == *tok {
            best = best.max(1000);
        } else if name_l.starts_with(tok.as_str()) {
            best = best.max(500);
        } else if name_l.contains(tok.as_str()) {
            best = best.max(250);
        }
        if mod_l.contains(tok.as_str()) {
            best = best.max(120);
        }
        if sig_l.contains(tok.as_str()) {
            best = best.max(60);
        }
        if best == 0 {
            return None;
        }
        total += best;
    }
    Some(total)
}

fn scope_priority(scope: &str, module: &str) -> i32 {
    if scope == "local" {
        return 50;
    }
    if scope.starts_with("dep:") {
        return 40;
    }
    if module.starts_with("native.") || module.starts_with("std.") {
        return 30;
    }
    if module.contains(".specs") {
        return 20;
    }
    10
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_antt_module_paths_accurately() {
        assert_eq!(
            antt_module_path("Rattle.core.specs", Path::new("Traits/Clone.antt")),
            "Rattle.core.specs.Traits.Clone"
        );
        assert_eq!(
            antt_module_path("Rattle.tar.specs", Path::new("Lib.antt")),
            "Rattle.tar.specs"
        );
        assert_eq!(
            antt_module_path("native", Path::new("Bits.antt")),
            "native.Bits"
        );
        assert_eq!(
            antt_module_path("std", Path::new("List/Permutation.antt")),
            "std.List.Permutation"
        );
    }

    #[test]
    fn parses_exported_lemmas_and_skips_generated_goals() {
        let src = r#"
-- header comment
from std.List use List
pub from Rattle.core.specs.Lemmas.Auto use auto

abbrev pub Equal : {A : Type 0} → Relation A
Equal x y = y ≡ x

unfoldable pub DecodeSpec :
  List ℕ → TarDecodeOutcome → Type 0
DecodeSpec xs out = Unit

pub all_equal {𝓁} : {A : Type 0} →
  (xs ys : List A) → AreClones Equal xs ys → ys ≡ xs
all_equal _ _ _ = refl

pub data Outcome : Type 0 where
  Ok : Outcome

pub decode-returns : decode-returns-goal
decode-returns known = grind_qf
"#;
        let items = parse_antt_exports(src, "Rattle.demo.specs", "local", "specs/Lib.antt");
        let names: Vec<&str> = items.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Equal", "DecodeSpec", "all_equal", "Outcome"]);
        assert_eq!(items[0].kind, "abbrev");
        assert_eq!(items[1].kind, "unfoldable");
        assert!(items[1].signature.contains("TarDecodeOutcome"));
        assert_eq!(items[2].kind, "lemma");
        assert!(items[2].signature.contains("AreClones Equal xs ys"));
        assert_eq!(items[2].import_stmt, "from Rattle.demo.specs use all_equal");
        assert_eq!(items[3].kind, "data");
    }

    #[test]
    fn ranks_exact_name_matches_above_signature_matches() {
        let e1 = LemmaEntry {
            name: "bit_and-two-pow-sub-one".into(),
            module: "native.Bits".into(),
            import_stmt: "from native.Bits use bit_and-two-pow-sub-one".into(),
            kind: "lemma".into(),
            scope: "toolchain".into(),
            signature: "(k n : ℕ) → bit_and n (2 ^ k - 1) ≡ n % (2 ^ k)".into(),
            file: "Bits.antt".into(),
            line: 42,
        };
        let e2 = LemmaEntry {
            name: "other_lemma".into(),
            module: "native.Bits".into(),
            import_stmt: "from native.Bits use other_lemma".into(),
            kind: "lemma".into(),
            scope: "toolchain".into(),
            signature: "uses bit_and".into(),
            file: "Bits.antt".into(),
            line: 99,
        };
        let q = vec!["bit_and".to_string()];
        assert!(score_entry(&e1, &q).unwrap() > score_entry(&e2, &q).unwrap());
    }
}
