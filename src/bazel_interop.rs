//! Zero-friction Bazel interoperability:
//! - `maraca import-bazel`: detect `rattle_library` / `rattle_binary` / `antt_library`
//!   in an existing `BUILD.bazel` + `MODULE.bazel` workspace and emit a `maraca.toml`
//!   without disturbing the Bazel files.
//! - `maraca export-bazel`: emit pinned `MODULE.bazel` + `BUILD.bazel` consumer
//!   snippets with SHA-256 digests from `maraca.toml` + `maraca.lock` so Bazel
//!   monorepos can consume maraca.dev packages reproducibly.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::manifest::{DepTable, Dependency, Lockfile, Manifest, SeedKind};

/// Bazel workspace file names read by the importer.
pub const BUILD_BAZEL_FILE: &str = "BUILD.bazel";
pub const MODULE_BAZEL_FILE: &str = "MODULE.bazel";

#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub deps: Vec<String>,
    pub const_eval: bool,
    pub o3: bool,
    pub no_std: bool,
    pub proved: Option<bool>,
    pub wrote_manifest: bool,
    pub manifest_path: String,
    pub toml_preview: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportReport {
    pub seed_name: String,
    pub version: String,
    pub pinned_deps: usize,
    pub module_bazel: String,
    pub build_bazel: String,
    pub written_files: Vec<String>,
}

/// Extract the value of a Bazel string attribute like `name = "foo"` across
/// both multi-line and single-line calls (e.g. `bazel_dep(name = "a", version = "0.1.0")`).
fn extract_str_attr(block: &str, key: &str) -> Option<String> {
    let bytes = block.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel_idx) = block[search_from..].find(key) {
        let idx = search_from + rel_idx;
        search_from = idx + key.len();
        // Require identifier boundary before `key` so `crate_name` never matches `name`.
        if idx > 0 {
            let prev = bytes[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }
        let rest = block[idx + key.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        if let Some(after_q) = rest.strip_prefix('"') {
            if let Some(end) = after_q.find('"') {
                return Some(after_q[..end].to_string());
            }
        } else if let Some(after_q) = rest.strip_prefix('\'') {
            if let Some(end) = after_q.find('\'') {
                return Some(after_q[..end].to_string());
            }
        }
    }
    None
}

/// Extract the first string literal from a Bazel list attribute like
/// `srcs = ["src/lib.rt"]` (accepts both `"` and `'` quoting, and stops at the
/// first element — which is the crate entry point for `srcs`).
fn extract_first_list_attr(block: &str, key: &str) -> Option<String> {
    for line in block.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix(key) else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(inner) = rest.strip_prefix('[') else {
            continue;
        };
        let inner = inner.split(']').next().unwrap_or("");
        for quote in ['"', '\''] {
            if let Some(after_q) = inner.split(quote).nth(1) {
                if let Some(end) = after_q.find(quote) {
                    let val = &after_q[..end];
                    if !val.trim().is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Extract a Bazel boolean attribute like `const_eval = True`.
fn extract_bool_attr(block: &str, key: &str) -> Option<bool> {
    for line in block.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix(key) else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let val = rest.trim().trim_end_matches(',');
        if val == "True" {
            return Some(true);
        } else if val == "False" {
            return Some(false);
        }
    }
    None
}

/// Extract all balanced call blocks `<func_name>(...)` from a Starlark file.
fn extract_call_blocks(text: &str, func_name: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let needle = format!("{}(", func_name);
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while let Some(idx) = text[pos..].find(&needle) {
        let start = pos + idx;
        // Make sure it's not a suffix of another identifier.
        if start > 0 {
            let prev = bytes[start - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                pos = start + needle.len();
                continue;
            }
        }
        let open_paren = start + func_name.len();
        let mut depth = 0usize;
        let mut in_str: Option<u8> = None;
        let mut end = bytes.len();
        let mut i = open_paren;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_str {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_str = None;
                }
            } else {
                match b {
                    b'"' | b'\'' => in_str = Some(b),
                    b'(' => depth += 1,
                    b')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = i + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        blocks.push(text[open_paren + 1..end.saturating_sub(1)].to_string());
        pos = end;
    }
    blocks
}

/// Extract string literals from a `deps = [ ... ]` section of a Bazel rule block.
fn extract_deps_list(block: &str) -> Vec<String> {
    let Some(idx) = block.find("deps") else {
        return Vec::new();
    };
    let rest = &block[idx + 4..];
    let Some(eq_idx) = rest.find('=') else {
        return Vec::new();
    };
    let rest = &rest[eq_idx + 1..];
    let Some(open_br) = rest.find('[') else {
        return Vec::new();
    };
    let rest = &rest[open_br + 1..];
    let Some(close_br) = rest.find(']') else {
        return Vec::new();
    };
    let inner = &rest[..close_br];
    let mut out = Vec::new();
    let mut cur = inner;
    while let Some(q1) = cur.find('"') {
        let after = &cur[q1 + 1..];
        let Some(q2) = after.find('"') else {
            break;
        };
        out.push(after[..q2].to_string());
        cur = &after[q2 + 1..];
    }
    out
}

fn sanitize_seed_name(raw: &str) -> String {
    let mut s = String::new();
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            s.push(c.to_ascii_lowercase());
        } else if c == '-' {
            s.push('_');
        }
    }
    if s.is_empty() {
        "rattle_seed".to_string()
    } else {
        s
    }
}

/// Parse `dir/BUILD.bazel` (plus the optional `dir/MODULE.bazel` module metadata)
/// into a maraca [`Manifest`] without executing Bazel, without writing anything,
/// and without ever failing because `BUILD.bazel` is missing.
///
/// Reuses the exact same Starlark attribute parsing as [`import_bazel`], so
/// `rattle_library` / `rattle_binary` / `antt_library` names, `root`/`srcs`
/// sources, `crate_name`, `crate_edition`, flags, and `deps` labels map to the
/// same `maraca.toml` fields. Returns `(manifest, rule_name, module_bazel_found)`
/// where `rule_name` is `Some(name)` only when a Rattle rule block was found.
pub fn manifest_from_build_bazel(dir: &Path) -> Result<(Manifest, Option<String>, bool)> {
    let build_text = fs::read_to_string(dir.join(BUILD_BAZEL_FILE)).unwrap_or_default();
    let module_text = fs::read_to_string(dir.join(MODULE_BAZEL_FILE)).unwrap_or_default();
    let (manifest, rule_block) = build_bazel_manifest(&build_text, &module_text, dir)?;
    let rule_name = rule_block
        .as_deref()
        .and_then(|b| extract_str_attr(b, "name"));
    let module_bazel = dir.join(MODULE_BAZEL_FILE).is_file();
    Ok((manifest, rule_name, module_bazel))
}

/// Parse a `BUILD.bazel` (+ optional `MODULE.bazel`) pair into a manifest and the
/// primary Rattle rule block that produced it (`None` when the rule was inferred
/// from the on-disk `src/` layout instead).
fn build_bazel_manifest(
    build_text: &str,
    module_text: &str,
    dir: &Path,
) -> Result<(Manifest, Option<String>)> {
    // Parse MODULE.bazel metadata & local_path_override paths.
    let mut mod_name: Option<String> = None;
    let mut mod_version: Option<String> = None;
    if let Some(mblk) = extract_call_blocks(&module_text, "module").into_iter().next() {
        mod_name = extract_str_attr(&mblk, "name");
        mod_version = extract_str_attr(&mblk, "version");
    }

    let mut path_overrides: BTreeMap<String, String> = BTreeMap::new();
    for ov in extract_call_blocks(&module_text, "local_path_override") {
        if let (Some(mn), Some(p)) = (
            extract_str_attr(&ov, "module_name"),
            extract_str_attr(&ov, "path"),
        ) {
            if mn != "rattle" {
                path_overrides.insert(mn, p);
            }
        }
    }

    let mut bazel_dep_versions: BTreeMap<String, String> = BTreeMap::new();
    for bd in extract_call_blocks(&module_text, "bazel_dep") {
        if let Some(dn) = extract_str_attr(&bd, "name") {
            if dn != "rattle" && dn != "rules_cc" && dn != "platforms" {
                let ver = extract_str_attr(&bd, "version").unwrap_or_else(|| "*".to_string());
                bazel_dep_versions.insert(dn, ver);
            }
        }
    }

    // Detect primary rule in BUILD.bazel.
    let (kind, rule_block) = if let Some(b) = extract_call_blocks(&build_text, "rattle_library")
        .into_iter()
        .next()
    {
        (SeedKind::Lib, Some(b))
    } else if let Some(b) = extract_call_blocks(&build_text, "rattle_binary")
        .into_iter()
        .next()
    {
        (SeedKind::Bin, Some(b))
    } else if let Some(b) = extract_call_blocks(&build_text, "antt_library")
        .into_iter()
        .next()
    {
        (SeedKind::Root, Some(b))
    } else if dir.join("antt-project.json").is_file() && !dir.join("src/lib.rt").is_file() {
        (SeedKind::Root, None)
    } else if dir.join("src/main.rt").is_file() && !dir.join("src/lib.rt").is_file() {
        (SeedKind::Bin, None)
    } else if dir.join("src/lib.rt").is_file() {
        (SeedKind::Lib, None)
    } else {
        bail!(
            "no BUILD.bazel (with rattle_library/rattle_binary/antt_library) or src/{{lib,main}}.rt found in {}",
            dir.display()
        );
    };

    let dir_name = dir
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .or_else(|| dir.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_else(|| "rattle_seed".to_string());

    let raw_name = rule_block
        .as_deref()
        .and_then(|b| extract_str_attr(b, "name"))
        .or(mod_name)
        .unwrap_or(dir_name);
    let name = sanitize_seed_name(&raw_name);
    let version = mod_version.unwrap_or_else(|| "0.1.0".to_string());

    let mut manifest = Manifest::new(&name, kind);
    manifest.seed.version = version.clone();

    let mut const_eval = false;
    let mut o3 = false;
    let mut no_std = false;
    let mut proved: Option<bool> = None;
    let mut discovered_deps: BTreeMap<String, Dependency> = BTreeMap::new();

    if let Some(ref blk) = rule_block {
        const_eval = extract_bool_attr(blk, "const_eval").unwrap_or(false);
        o3 = extract_bool_attr(blk, "o3").unwrap_or(false);
        proved = extract_bool_attr(blk, "proved");
        // `root` / `srcs` pick the crate entry point, and `crate_name` /
        // `crate_edition` override the generated Rattle crate identity. Only a
        // non-default entry point is recorded so `effective_root_file` keeps
        // its automatic `src/{lib,main}.rt` detection for ordinary layouts.
        let src_attr = extract_str_attr(blk, "root")
            .or_else(|| extract_first_list_attr(blk, "srcs"))
            .or_else(|| extract_str_attr(blk, "entry"));
        let default_root = match kind {
            SeedKind::Lib => "src/lib.rt",
            SeedKind::Bin => "src/main.rt",
            SeedKind::Root => "",
        };
        if let Some(src) = src_attr.filter(|s| s != default_root) {
            manifest.seed.root = src;
        }
        if let Some(cn) = extract_str_attr(blk, "crate_name") {
            manifest.seed.crate_name = cn;
        }
        if let Some(ce) = extract_str_attr(blk, "crate_edition") {
            manifest.seed.crate_edition = ce;
        }
        let raw_deps = extract_deps_list(blk);
        if kind != SeedKind::Root && !raw_deps.is_empty() {
            let uses_std = raw_deps
                .iter()
                .any(|d| d.contains("@rattle//library/std") || d.contains("//library/std"));
            if !uses_std {
                no_std = true;
            }
        }
        for dep_label in raw_deps {
            if dep_label.starts_with("@rattle") || dep_label.starts_with("//library/") {
                continue;
            }
            if let Some(after_at) = dep_label.strip_prefix('@') {
                let dep_mod = after_at.split("//").next().unwrap_or("").trim();
                if dep_mod.is_empty() || dep_mod == "rattle" {
                    continue;
                }
                let dep_entry = if let Some(local_p) = path_overrides.get(dep_mod) {
                    Dependency::Table(DepTable {
                        path: Some(local_p.clone()),
                        ..Default::default()
                    })
                } else {
                    let v = bazel_dep_versions
                        .get(dep_mod)
                        .cloned()
                        .unwrap_or_else(|| "*".to_string());
                    Dependency::Simple(v)
                };
                discovered_deps.insert(dep_mod.to_string(), dep_entry);
            }
        }
    }

    // Also include any module-level path overrides not listed in deps.
    for (dn, p) in &path_overrides {
        discovered_deps.entry(dn.clone()).or_insert_with(|| {
            Dependency::Table(DepTable {
                path: Some(p.clone()),
                ..Default::default()
            })
        });
    }

    manifest.seed.const_eval = const_eval;
    manifest.seed.o3 = o3;
    manifest.seed.no_std = no_std;
    manifest.seed.proved = proved;
    manifest.dependencies = discovered_deps;
    crate::manifest::validate(&manifest)
        .context("BUILD.bazel rules did not produce a valid maraca.toml")?;
    Ok((manifest, rule_block))
}

/// Inspect `BUILD.bazel` / `MODULE.bazel` / `src/` in `dir` and generate `maraca.toml`.
pub fn import_bazel(dir: &Path, dry_run: bool, force: bool) -> Result<ImportReport> {
    let existing_manifest = crate::manifest::manifest_path(dir);
    if existing_manifest.is_some() && !dry_run && !force {
        bail!(
            "maraca.toml (or Seed.toml) already exists in {} (pass --force to overwrite or --dry-run to preview)",
            dir.display()
        );
    }

    let build_text = fs::read_to_string(dir.join(BUILD_BAZEL_FILE)).unwrap_or_default();
    let module_text = fs::read_to_string(dir.join(MODULE_BAZEL_FILE)).unwrap_or_default();
    let (manifest, _rule_block) = build_bazel_manifest(&build_text, &module_text, dir)?;

    let toml_preview = toml::to_string_pretty(&manifest).context("serializing maraca.toml")?;
    let manifest_path = dir.join("maraca.toml");
    let wrote_manifest = if !dry_run {
        fs::write(&manifest_path, &toml_preview)
            .with_context(|| format!("writing {}", manifest_path.display()))?;
        true
    } else {
        false
    };

    Ok(ImportReport {
        name: manifest.seed.name.clone(),
        version: manifest.seed.version.clone(),
        kind: manifest.seed.kind.as_str().to_string(),
        deps: manifest.dependencies.keys().cloned().collect(),
        const_eval: manifest.seed.const_eval,
        o3: manifest.seed.o3,
        no_std: manifest.seed.no_std,
        proved: manifest.seed.proved,
        wrote_manifest,
        manifest_path: manifest_path.display().to_string(),
        toml_preview,
    })
}

/// Emit pinned Bazel consumer files (`MODULE.bazel` + `BUILD.bazel`) from
/// `maraca.toml` + `maraca.lock` (using `http_archive` with exact SHA-256 digests
/// from `maraca.lock` for registry packages and `local_path_override` for path deps).
pub fn export_bazel(
    dir: &Path,
    out_dir: Option<&Path>,
    registry_url: &str,
) -> Result<ExportReport> {
    let manifest = Manifest::load(dir)?;
    let lock = Lockfile::load(dir).unwrap_or_default();
    let reg = registry_url.trim_end_matches('/');

    let mut module_out = String::new();
    module_out.push_str("# Exported by `maraca export-bazel` — pinned to maraca.lock SHA-256 digests\n");
    module_out.push_str(&format!(
        "module(\n    name = \"{}\",\n    version = \"{}\",\n)\n\n",
        manifest.seed.name, manifest.seed.version
    ));
    module_out.push_str("bazel_dep(name = \"rattle\")\n");

    let mut has_http_archive = false;
    let mut http_blocks = String::new();
    let mut local_blocks = String::new();
    let mut dep_names: Vec<String> = Vec::new();
    let mut pinned_deps = 0usize;

    if !lock.seed.is_empty() {
        for entry in &lock.seed {
            dep_names.push(entry.name.clone());
            if let Some(path_str) = entry.source.path_dir() {
                local_blocks.push_str(&format!(
                    "\nbazel_dep(name = \"{}\", version = \"{}\")\nlocal_path_override(\n    module_name = \"{}\",\n    path = \"{}\",\n)\n",
                    entry.name, entry.version, entry.name, path_str
                ));
                pinned_deps += 1;
            } else if entry.source.as_str().starts_with("registry+") {
                has_http_archive = true;
                let entry_reg = entry
                    .source
                    .registry_url()
                    .map(|u| u.trim_end_matches('/'))
                    .unwrap_or(reg);
                let url = format!(
                    "{}/api/v1/seeds/{}/{}/download",
                    entry_reg, entry.name, entry.version
                );
                http_blocks.push_str(&format!(
                    "\nhttp_archive(\n    name = \"{}\",\n    urls = [\"{}\"],\n    sha256 = \"{}\",\n    type = \"tar.gz\",\n)\n",
                    entry.name, url, entry.checksum
                ));
                pinned_deps += 1;
            }
        }
    } else {
        for (dep_name, dep_spec) in &manifest.dependencies {
            dep_names.push(dep_name.clone());
            if let Some(p) = dep_spec.path() {
                local_blocks.push_str(&format!(
                    "\nbazel_dep(name = \"{}\")\nlocal_path_override(\n    module_name = \"{}\",\n    path = \"{}\",\n)\n",
                    dep_name, dep_name, p
                ));
            } else {
                let ver = dep_spec.version().unwrap_or("0.1.0");
                has_http_archive = true;
                let url = format!("{}/api/v1/seeds/{}/{}/download", reg, dep_name, ver);
                http_blocks.push_str(&format!(
                    "\n# Run `maraca lock` to populate an exact SHA-256 digest for `{}`\nhttp_archive(\n    name = \"{}\",\n    urls = [\"{}\"],\n    type = \"tar.gz\",\n)\n",
                    dep_name, dep_name, url
                ));
            }
        }
    }

    if has_http_archive {
        module_out.push_str(
            "\nhttp_archive = use_repo_rule(\"@bazel_tools//tools/build_defs/repo:http.bzl\", \"http_archive\")\n",
        );
    }
    module_out.push_str(&local_blocks);
    module_out.push_str(&http_blocks);

    // Emit BUILD.bazel
    let mut build_out = String::new();
    build_out.push_str("# Exported by `maraca export-bazel`\n");
    if manifest.seed.kind == SeedKind::Root {
        build_out.push_str("load(\"@rattle//bazel:antt.bzl\", \"antt_library\")\n\n");
        build_out.push_str("package(default_visibility = [\"//visibility:public\"])\n\n");
        build_out.push_str(&format!(
            "antt_library(\n    name = \"{}\",\n    folder = \"{}\",\n    deps = [\n",
            manifest.seed.name, manifest.seed.name
        ));
        for d in &dep_names {
            build_out.push_str(&format!("        \"@{}//:{}\",\n", d, d));
        }
        build_out.push_str("    ],\n)\n");
    } else {
        let rule = if manifest.seed.kind == SeedKind::Bin {
            "rattle_binary"
        } else {
            "rattle_library"
        };
        build_out.push_str(&format!(
            "load(\"@rattle//bazel:rules.bzl\", \"{}\", \"rattle_test\")\n\n",
            rule
        ));
        build_out.push_str("package(default_visibility = [\"//visibility:public\"])\n\n");
        build_out.push_str(&format!("{}(\n    name = \"{}\",\n", rule, manifest.seed.name));
        if manifest.seed.const_eval {
            build_out.push_str("    const_eval = True,\n");
        }
        if manifest.seed.kind == SeedKind::Bin && manifest.seed.o3 {
            build_out.push_str("    o3 = True,\n");
        }
        if manifest.seed.kind == SeedKind::Bin && manifest.seed.proved == Some(false) {
            build_out.push_str("    proved = False,\n");
        }
        build_out.push_str("    deps = [\n");
        if !manifest.seed.no_std {
            build_out.push_str("        \"@rattle//library/std\",\n");
        }
        for d in &dep_names {
            build_out.push_str(&format!("        \"@{}//:{}\",\n", d, d));
        }
        build_out.push_str("    ],\n)\n\n");
        build_out.push_str(&format!(
            "rattle_test(\n    name = \"{}_test\",\n    size = \"small\",\n    crate = \":{}\",\n)\n",
            manifest.seed.name, manifest.seed.name
        ));
    }

    let mut written_files = Vec::new();
    if let Some(out) = out_dir {
        fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
        let mod_path: PathBuf = out.join("MODULE.bazel");
        let build_path: PathBuf = out.join("BUILD.bazel");
        fs::write(&mod_path, &module_out)
            .with_context(|| format!("writing {}", mod_path.display()))?;
        fs::write(&build_path, &build_out)
            .with_context(|| format!("writing {}", build_path.display()))?;
        written_files.push(mod_path.display().to_string());
        written_files.push(build_path.display().to_string());
    }

    Ok(ExportReport {
        seed_name: manifest.seed.name,
        version: manifest.seed.version,
        pinned_deps,
        module_bazel: module_out,
        build_bazel: build_out,
        written_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{DepSource, LockEntry};

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maraca-test-bazel-interop-{}", name));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn import_bazel_parses_rattle_library_and_deps() {
        let d = tmpdir("import");
        fs::write(
            d.join("MODULE.bazel"),
            r#"module(
    name = "my_parser",
    version = "0.2.3",
)
bazel_dep(name = "rattle")
bazel_dep(name = "crc32", version = "0.1.0")
bazel_dep(name = "local_helper")
local_path_override(
    module_name = "local_helper",
    path = "../local_helper",
)
"#,
        )
        .unwrap();
        fs::write(
            d.join("BUILD.bazel"),
            r#"load("@rattle//bazel:rules.bzl", "rattle_library")

rattle_library(
    name = "my_parser",
    const_eval = True,
    deps = [
        "@rattle//library/std",
        "@crc32//:crc32",
        "@local_helper//:local_helper",
    ],
)
"#,
        )
        .unwrap();

        let rep = import_bazel(&d, false, false).unwrap();
        assert_eq!(rep.name, "my_parser");
        assert_eq!(rep.version, "0.2.3");
        assert_eq!(rep.kind, "lib");
        assert!(rep.const_eval);
        assert!(!rep.no_std);
        assert!(rep.wrote_manifest);
        assert_eq!(rep.deps, vec!["crc32".to_string(), "local_helper".to_string()]);

        let loaded = Manifest::load(&d).unwrap();
        assert_eq!(loaded.seed.name, "my_parser");
        assert_eq!(loaded.seed.version, "0.2.3");
        assert!(loaded.dependencies.contains_key("crc32"));
        assert_eq!(
            loaded.dependencies["local_helper"].path(),
            Some("../local_helper")
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn export_bazel_emits_pinned_http_archive_and_build() {
        let d = tmpdir("export");
        let mut m = Manifest::new("app_demo", SeedKind::Bin);
        m.seed.version = "0.4.0".into();
        m.seed.o3 = true;
        m.dependencies
            .insert("msgpack".into(), Dependency::Simple("0.1.1".into()));
        m.save(&d).unwrap();

        let mut lock = Lockfile::default();
        lock.seed.push(LockEntry {
            name: "msgpack".into(),
            version: "0.1.1".into(),
            source: DepSource::registry("https://maraca.dev"),
            checksum: "deadbeef0123456789".into(),
            proved: true,
            axioms: 0,
            proof_holes: 0,
            compiler_sha256: None,
            dependencies: vec![],
        });
        lock.save(&d).unwrap();

        let out = d.join("bazel-export");
        let rep = export_bazel(&d, Some(&out), "https://maraca.dev").unwrap();
        assert_eq!(rep.pinned_deps, 1);
        assert!(rep.module_bazel.contains("http_archive("));
        assert!(rep.module_bazel.contains("sha256 = \"deadbeef0123456789\""));
        assert!(rep
            .module_bazel
            .contains("https://maraca.dev/api/v1/seeds/msgpack/0.1.1/download"));
        assert!(rep.build_bazel.contains("rattle_binary("));
        assert!(rep.build_bazel.contains("o3 = True"));
        assert!(out.join("MODULE.bazel").is_file());
        assert!(out.join("BUILD.bazel").is_file());
        let _ = fs::remove_dir_all(&d);
    }
}
