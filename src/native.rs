//! Native direct Rattle driver for x86-64 Linux — ZERO Bazel, ZERO gcc, ZERO zstd, ZERO bash.
//!
//! Invokes the static Stage-5 `build/rattle` binary directly using the pre-checked
//! stdlib and logic proof bundles in `<rattle_dir>/build/checked/*.tar`, writing
//! proved static x86-64 Linux ELF executables directly to `<project>/target/maraca/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::lockfile::Resolution;
use crate::manifest::{Manifest, SeedKind};

const STDLIB_ORDER: &[(&str, &[&str])] = &[
    ("core", &[]),
    ("os", &["core"]),
    ("access", &["core", "os"]),
    ("global", &["core"]),
    ("alloc", &["core", "global"]),
    ("heap", &["core", "os"]),
    ("std", &["core", "os", "access", "global", "alloc", "heap"]),
];

const STDLIB_NAMES: &[&str] = &["core", "os", "access", "global", "alloc", "heap", "std"];

/// Exact library list matching `@rattle//bazel:BUILD.bazel` (`logic` + `linux_logic`).
/// Each entry is `(logic_name, relative_src_dir_from_rattle_dir)`.
/// The special path `"@call_table"` maps to `<native_cache>/call_table/src`.
const LOGIC_LIBRARIES: &[(&str, &str)] = &[
    // compiler_logic
    ("std", "antt/lib/src"),
    ("native", "antt/lib/native/src"),
    ("collections", "antt/port/collections/src"),
    ("seplogic", "antt/port/seplogic/src"),
    ("RattleIntegers", "logic/semantics/integers/src"),
    ("RattleTrees", "logic/semantics/trees/src"),
    ("RattleIeee", "logic/semantics/ieee/src"),
    ("RattleLanguage", "logic/semantics/language/src"),
    ("RattleTypeCheck", "logic/guarantees/typecheck/src"),
    ("RattleMemory", "logic/semantics/memory/src"),
    ("RattleDenotation", "logic/semantics/denotation/src"),
    ("RattleMachine", "logic/semantics/machine/src"),
    ("RattleGuarantees", "logic/guarantees/src"),
    ("RattleLinuxInputs", "logic/linux/inputs/src"),
    ("RattleAssembly", "logic/assembly/src"),
    ("RattleRoutines", "logic/routines/src"),
    // stated_logic
    ("RattleCallTable", "@call_table"),
    ("RattleLinux", "logic/linux/calls/src"),
    ("RattleAssertions", "logic/assertions/src"),
    ("RattleTriples", "logic/triples/src"),
    ("RattleOwnership", "logic/ownership/src"),
    ("RattleSpecs", "logic/specs/src"),
    ("RattleLinuxSignatures", "logic/linux/signatures/src"),
    ("RattleDescriptions", "logic/descriptions/src"),
    ("RattleGenerated", "logic/generated/src"),
    ("RattleSep", "logic/sep/src"),
    ("RattleTypes", "logic/types/src"),
    ("RattleContracts", "logic/contracts/src"),
    ("RattleStatements", "logic/statements/src"),
    ("RattleCoroutines", "logic/coroutines/src"),
    ("RattleTyping", "logic/typing/src"),
    ("RattleFutures", "logic/futures/src"),
    ("RattleGlue", "logic/glue/src"),
    ("reals", "antt/lib/reals/src"),
    ("RattleFloats", "logic/floats/src"),
    ("RattleForeign", "logic/foreign/src"),
    ("RattleSwapping", "logic/swapping/src"),
    // logic
    ("text", "antt/lib/native-text/src"),
    ("RattleChecker", "logic/checker/src"),
    ("RattleLinuxDescriptors", "logic/linux/descriptors/src"),
    ("RattleReordering", "logic/reordering/src"),
];

const LINUX_HOST_LIB: (&str, &str) = ("RattleLinuxHost", "logic/linux/host/src");

/// Whether we can build/verify/run this project directly with the static `build/rattle`
/// binary (zero Bazel, zero gcc, zero bash).
pub fn can_use_native(rattle_dir: &Path, root: &Path, m: &Manifest) -> bool {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return false;
    }
    if std::env::var("MARACA_USE_BAZEL").ok().as_deref() == Some("1") {
        return false;
    }
    if m.seed.kind == SeedKind::Root {
        return false;
    }
    if !rattle_dir.join("build/rattle").is_file() || !rattle_dir.join("build/checked").is_dir() {
        return false;
    }
    // Respect custom hand-written MODULE.bazel workspaces (e.g. C FFI or multi-crate Bazel repos).
    crate::bazel::may_generate(root, false)
}

#[derive(Debug, Clone)]
pub struct CrateOutputs {
    pub name: String,
    pub rti: PathBuf,
    pub rtc: PathBuf,
    pub rtb: PathBuf,
    pub rtg: PathBuf,
    pub rts: PathBuf,
    pub contracts: Option<PathBuf>,
    pub theorem: Option<PathBuf>,
    pub is_stdlib: bool,
}

#[derive(Debug)]
pub struct NativeRunResult {
    pub ok: bool,
    pub binary_path: Option<PathBuf>,
    pub tests_passed: u32,
    pub tests_failed: u32,
    pub output: String,
}

struct NativeCache {
    rattle_bin: PathBuf,
    rattle_dir: PathBuf,
    cache_dir: PathBuf,
    checked_logic: PathBuf,
    checked_linux_logic: PathBuf,
    logic_hashes: PathBuf,
    linux_logic_hashes: PathBuf,
    call_table_src: PathBuf,
    stdlib: BTreeMap<String, CrateOutputs>,
}

impl NativeCache {
    fn logic_args(&self, linux: bool) -> Vec<String> {
        let mut args = Vec::new();
        args.push("--checked-logic".into());
        args.push(
            if linux {
                &self.checked_linux_logic
            } else {
                &self.checked_logic
            }
            .to_string_lossy()
            .into_owned(),
        );
        args.push("--logic-hashes".into());
        args.push(
            if linux {
                &self.linux_logic_hashes
            } else {
                &self.logic_hashes
            }
            .to_string_lossy()
            .into_owned(),
        );
        for &(name, rel) in LOGIC_LIBRARIES {
            let dir = if rel == "@call_table" {
                self.call_table_src.clone()
            } else {
                self.rattle_dir.join(rel)
            };
            args.push("--logic".into());
            args.push(format!("{}={}", name, dir.display()));
        }
        if linux {
            let (name, rel) = LINUX_HOST_LIB;
            args.push("--logic".into());
            args.push(format!("{}={}", name, self.rattle_dir.join(rel).display()));
        }
        args
    }
}

/// Prepare (or reuse) `<rattle_dir>/native-cache/` containing unpacked pre-checked
/// stdlib proofs, logic caches, logic hash manifests, and stdlib `.rti`/`.rtc`/`.rtb`/`.rtg`.
fn ensure_native_cache(rattle_dir: &Path, verbose: bool) -> Result<NativeCache> {
    let rattle_bin = rattle_dir.join("build/rattle");
    let compiler_sha = crate::archive::hash_file(&rattle_bin)?;
    let cache_dir = rattle_dir.join("native-cache");
    let ready_file = cache_dir.join(".ready");
    let checked_logic = cache_dir.join("bazel/checked_logic");
    let checked_linux_logic = cache_dir.join("bazel/checked_linux_logic");
    let logic_hashes = cache_dir.join("logic.hashes");
    let linux_logic_hashes = cache_dir.join("linux_logic.hashes");
    let call_table_src = cache_dir.join("call_table/src");

    let already_ready = fs::read_to_string(&ready_file)
        .ok()
        .map(|s| s.trim() == compiler_sha)
        .unwrap_or(false)
        && checked_logic.is_dir()
        && checked_linux_logic.is_dir()
        && logic_hashes.is_file()
        && linux_logic_hashes.is_file()
        && cache_dir.join("library/std/std.rti").is_file()
        && cache_dir.join("library/std/std.rts").is_file();

    if !already_ready {
        if verbose {
            eprintln!("Initializing zero-Bazel native Rattle cache (one-time setup)...");
        }
        fs::create_dir_all(&cache_dir)?;

        // 1. Unpack all pre-checked proof bundles from build/checked/*.tar into native-cache/
        let checked_dir = rattle_dir.join("build/checked");
        let mut tars: Vec<PathBuf> = fs::read_dir(&checked_dir)
            .with_context(|| format!("reading {}", checked_dir.display()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tar"))
            .collect();
        tars.sort();
        for tar_path in tars {
            let f = fs::File::open(&tar_path)
                .with_context(|| format!("opening {}", tar_path.display()))?;
            let mut archive = tar::Archive::new(f);
            for entry_res in archive.entries()? {
                let mut entry = entry_res?;
                let rel = entry.path()?.into_owned();
                if rel == Path::new("key") {
                    continue;
                }
                let dest = cache_dir.join(&rel);
                if entry.header().entry_type().is_dir() {
                    fs::create_dir_all(&dest)?;
                } else {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    entry.unpack(&dest)?;
                }
            }
        }

        // 2. Materialize RattleCallTable from x86-model + logic/linux/table/model.lock
        build_call_table(rattle_dir, &call_table_src)?;

        // 3. Compute exact logic.hashes and linux_logic.hashes (matching bazel/hash_library.sh)
        let mut logic_lines = String::new();
        for &(name, rel) in LOGIC_LIBRARIES {
            let dir = if rel == "@call_table" {
                call_table_src.clone()
            } else {
                rattle_dir.join(rel)
            };
            logic_lines.push_str(&hash_antt_library(name, &dir)?);
            logic_lines.push('\n');
        }
        fs::write(&logic_hashes, &logic_lines)?;

        let mut linux_lines = logic_lines;
        let (hname, hrel) = LINUX_HOST_LIB;
        linux_lines.push_str(&hash_antt_library(hname, &rattle_dir.join(hrel))?);
        linux_lines.push('\n');
        fs::write(&linux_logic_hashes, &linux_lines)?;

        // 4. Build .rti / .rtc / .rtb / .rtg / .rts for the 7 stdlib crates once.
        let mut built_lib: BTreeMap<String, (PathBuf, PathBuf, PathBuf)> = BTreeMap::new();
        for &(name, deps) in STDLIB_ORDER {
            let out_dir = cache_dir.join("library").join(name);
            fs::create_dir_all(&out_dir)?;
            let root_rt = rattle_dir.join("library").join(name).join("src/lib.rt");
            let rti = out_dir.join(format!("{}.rti", name));
            let rtc = out_dir.join(format!("{}.rtc", name));
            let rtb = out_dir.join(format!("{}.rtb", name));
            let rtg = out_dir.join(format!("{}.rtg", name));
            let rts = out_dir.join(format!("{}.rts", name));

            let mut lib_crates: Vec<&str> = deps.to_vec();
            lib_crates.push(name);
            let lib_csv = lib_crates.join(",");

            let mut iface_args = vec![
                "interface".to_string(),
                "--crate-name".into(),
                name.into(),
                "--library-crates".into(),
                lib_csv.clone(),
                "--output".into(),
                rti.to_string_lossy().into_owned(),
                "--codegen-output".into(),
                rtc.to_string_lossy().into_owned(),
            ];
            for &d in deps {
                let (d_rti, d_rtc, _) = &built_lib[d];
                iface_args.push("--interface".into());
                iface_args.push(d_rti.to_string_lossy().into_owned());
                iface_args.push("--codegen-interface".into());
                iface_args.push(d_rtc.to_string_lossy().into_owned());
            }
            iface_args.push(root_rt.to_string_lossy().into_owned());
            let (ok, out) = run_rattle(&rattle_bin, &iface_args)?;
            if !ok {
                bail!("native stdlib interface ({}) failed:\n{}", name, out);
            }

            let mut body_args = vec![
                "bodies".to_string(),
                "--crate-name".into(),
                name.into(),
                "--library-crates".into(),
                lib_csv.clone(),
                "--output".into(),
                rtb.to_string_lossy().into_owned(),
                "--export-output".into(),
                rtg.to_string_lossy().into_owned(),
            ];
            for &d in deps {
                let (d_rti, d_rtc, _) = &built_lib[d];
                body_args.push("--interface".into());
                body_args.push(d_rti.to_string_lossy().into_owned());
                body_args.push("--codegen-interface".into());
                body_args.push(d_rtc.to_string_lossy().into_owned());
            }
            body_args.push(root_rt.to_string_lossy().into_owned());
            let (ok, out) = run_rattle(&rattle_bin, &body_args)?;
            if !ok {
                bail!("native stdlib bodies ({}) failed:\n{}", name, out);
            }

            // Also build .rts object beside .rti so `rattle build --unproved` (test harnesses
            // and unproved binaries) links against prebuilt stdlib objects in < 0.5s!
            let mut obj_args = vec![
                "object".to_string(),
                "--crate-name".into(),
                name.into(),
                "--library-crates".into(),
                lib_csv,
                "--output".into(),
                rts.to_string_lossy().into_owned(),
                rtb.to_string_lossy().into_owned(),
            ];
            for &d in deps {
                let (_, _, d_rtg) = &built_lib[d];
                obj_args.push(d_rtg.to_string_lossy().into_owned());
            }
            let (ok, out) = run_rattle(&rattle_bin, &obj_args)?;
            if !ok {
                bail!("native stdlib object ({}) failed:\n{}", name, out);
            }

            built_lib.insert(name.to_string(), (rti, rtc, rtg));
        }

        fs::write(&ready_file, format!("{}\n", compiler_sha))?;
    }

    let mut stdlib = BTreeMap::new();
    for &(name, _) in STDLIB_ORDER {
        let out_dir = cache_dir.join("library").join(name);
        // Stdlib crates are proved with `--sliced`, so `<name>.theorem` is passed to `verdict`
        // (while `<name>.typing` is only a small sliced typecheck marker).
        let thm = out_dir.join(format!("{}.theorem", name));
        stdlib.insert(
            name.to_string(),
            CrateOutputs {
                name: name.to_string(),
                rti: out_dir.join(format!("{}.rti", name)),
                rtc: out_dir.join(format!("{}.rtc", name)),
                rtb: out_dir.join(format!("{}.rtb", name)),
                rtg: out_dir.join(format!("{}.rtg", name)),
                rts: out_dir.join(format!("{}.rts", name)),
                contracts: Some(out_dir.join(format!("{}.contracts", name))),
                theorem: Some(thm),
                is_stdlib: true,
            },
        );
    }

    Ok(NativeCache {
        rattle_bin,
        rattle_dir: rattle_dir.to_path_buf(),
        cache_dir,
        checked_logic,
        checked_linux_logic,
        logic_hashes,
        linux_logic_hashes,
        call_table_src,
        stdlib,
    })
}

/// Exact port of `logic/linux/table/call_table.bzl::_call_table_impl`.
fn build_call_table(rattle_dir: &Path, dst_src: &Path) -> Result<()> {
    let lock_path = rattle_dir.join("logic/linux/table/model.lock");
    let x86_model = rattle_dir.join("x86-model");
    if !lock_path.is_file() || !x86_model.is_dir() {
        bail!(
            "missing {} or {}",
            lock_path.display(),
            x86_model.display()
        );
    }
    let _ = fs::remove_dir_all(dst_src);
    fs::create_dir_all(dst_src)?;

    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let lock_text = fs::read_to_string(&lock_path)?;
    for line in lock_text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let _sha = parts.next();
        let Some(rel_path) = parts.next() else {
            continue;
        };
        let src_file = x86_model.join(rel_path);
        let raw = fs::read_to_string(&src_file)
            .with_context(|| format!("reading {}", src_file.display()))?;
        let renamed = rename_call_table(&without_license(&raw));

        // path.split("/", 3)[3]
        let segments: Vec<&str> = rel_path.splitn(4, '/').collect();
        if segments.len() < 4 {
            continue;
        }
        let module = segments[3];
        let out_file = dst_src.join(module);
        if let Some(p) = out_file.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&out_file, renamed)?;

        let mut parent = String::from("src");
        for part in module.trim_end_matches(".antt").split('/') {
            let mod_line = format!("pub mod {}\n", part);
            let vec = children.entry(parent.clone()).or_default();
            if !vec.contains(&mod_line) {
                vec.push(mod_line);
            }
            parent.push('/');
            parent.push_str(part);
        }
    }

    let base_parent = dst_src.parent().unwrap_or(dst_src);
    for (parent, lines) in children {
        let parent_file = base_parent.join(format!("{}.antt", parent));
        if !parent_file.exists() {
            let lib_file = base_parent.join(&parent).join("Lib.antt");
            if let Some(p) = lib_file.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(lib_file, lines.concat())?;
        }
    }
    Ok(())
}

fn without_license(text: &str) -> String {
    if text.starts_with("-- Copyright ") {
        let lines: Vec<&str> = text.split('\n').collect();
        for (at, line) in lines.iter().enumerate() {
            if line.starts_with("-- SPDX-License-Identifier: ")
                || line.starts_with("-- Modified by ")
            {
                return lines[at + 1..].join("\n");
            }
            if !line.starts_with("--") {
                break;
            }
        }
    }
    text.to_string()
}

fn rename_call_table(input: &str) -> String {
    let mut text = input.to_string();
    for theirs in ["X86", "X86User"] {
        let needle = format!("{}.", theirs);
        let parts: Vec<&str> = text.split(&needle).collect();
        if parts.len() <= 1 {
            continue;
        }
        let mut out = String::with_capacity(text.len() + 64);
        out.push_str(parts[0]);
        for i in 0..parts.len() - 1 {
            let before = parts[i];
            let after = parts[i + 1];
            let next_upper = after
                .chars()
                .next()
                .map(|c| c.is_ascii_uppercase())
                .unwrap_or(false);
            let prev_ident = before
                .chars()
                .last()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false);
            if next_upper && !prev_ident {
                out.push_str("RattleCallTable.");
            } else {
                out.push_str(&needle);
            }
            out.push_str(after);
        }
        text = out;
    }
    text
}

/// Exact pure-Rust implementation of `bazel/hash_library.sh`.
fn hash_antt_library(name: &str, src_dir: &Path) -> Result<String> {
    let mut rels: Vec<String> = Vec::new();
    for entry in walkdir::WalkDir::new(src_dir).into_iter().flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("antt") {
            let rel = p
                .strip_prefix(src_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            rels.push(rel);
        }
    }
    rels.sort();
    let mut contents: Vec<Vec<u8>> = Vec::with_capacity(rels.len());
    let mut total_len: u64 = 0;
    for rel in &rels {
        let data = fs::read(src_dir.join(rel))
            .with_context(|| format!("reading {}/{}", src_dir.display(), rel))?;
        total_len += data.len() as u64 + 1;
        contents.push(data);
    }
    let mut hasher = Sha256::new();
    hasher.update(total_len.to_le_bytes());
    for data in &contents {
        hasher.update(data);
        hasher.update([0u8]);
    }
    let hash_hex = hex::encode(hasher.finalize());
    let mut line = format!("{} {}", name, hash_hex);
    for rel in &rels {
        line.push(' ');
        line.push_str(rel);
    }
    Ok(line)
}

fn collect_antt_files(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return out;
    }
    for entry in walkdir::WalkDir::new(dir).into_iter().flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("antt") {
            let rel = p
                .strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p.to_path_buf()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn collect_spec_and_impl_files(root: &Path) -> Vec<(String, PathBuf)> {
    let mut files = collect_antt_files(&root.join("specs"));
    for (rel, p) in collect_antt_files(&root.join("lemmas")) {
        files.push((format!("Lemmas/{}", rel), p));
    }
    for (rel, p) in collect_antt_files(&root.join("proofs")) {
        if rel == "Impls.antt" || rel.starts_with("Impls/") {
            files.push((format!("../proofs/{}", rel), p));
        }
    }
    files
}

fn has_rattle_tests(src_dir: &Path) -> bool {
    for entry in walkdir::WalkDir::new(src_dir).into_iter().flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("rt") {
            if let Ok(text) = fs::read_to_string(p) {
                for line in text.lines() {
                    let t = line.trim_start();
                    if !t.starts_with("//") && t.contains("#[test]") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn run_rattle(rattle_bin: &Path, args: &[String]) -> Result<(bool, String)> {
    let out = Command::new(rattle_bin)
        .args(args)
        .output()
        .with_context(|| format!("spawning {}", rattle_bin.display()))?;
    let mut merged = String::from_utf8_lossy(&out.stdout).into_owned();
    merged.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((out.status.success(), merged))
}

fn dep_crate_order(
    root: &Path,
    m: &Manifest,
    resolution: &Resolution,
) -> Result<Vec<(String, PathBuf, Manifest)>> {
    let mut dep_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (n, p) in resolution.dep_paths() {
        dep_map.insert(n, p);
    }
    let mut manifests: BTreeMap<String, Manifest> = BTreeMap::new();
    for (n, p) in &dep_map {
        if let Ok(dm) = Manifest::load(p) {
            manifests.insert(n.clone(), dm);
        }
    }

    let mut visited = BTreeSet::new();
    let mut order: Vec<(String, PathBuf, Manifest)> = Vec::new();
    fn visit(
        name: &str,
        dep_map: &BTreeMap<String, PathBuf>,
        manifests: &BTreeMap<String, Manifest>,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<(String, PathBuf, Manifest)>,
    ) {
        if visited.contains(name) {
            return;
        }
        visited.insert(name.to_string());
        if let Some(dm) = manifests.get(name) {
            for sub in dm.dependencies.keys() {
                if dep_map.contains_key(sub) {
                    visit(sub, dep_map, manifests, visited, order);
                }
            }
            if let Some(path) = dep_map.get(name) {
                order.push((name.to_string(), path.clone(), dm.clone()));
            }
        }
    }

    for dep in m.dependencies.keys() {
        if dep_map.contains_key(dep) {
            visit(dep, &dep_map, &manifests, &mut visited, &mut order);
        }
    }
    let _ = root;
    Ok(order)
}

fn direct_dep_names(m: &Manifest) -> Vec<String> {
    let mut names = Vec::new();
    if !m.seed.no_std {
        names.push("std".to_string());
    }
    for d in m.dependencies.keys() {
        if !names.contains(d) {
            names.push(d.clone());
        }
    }
    names
}

fn compile_and_prove_crate(
    cache: &NativeCache,
    name: &str,
    crate_dir: &Path,
    m: &Manifest,
    out_dir: &Path,
    built: &BTreeMap<String, CrateOutputs>,
    is_shared: bool,
    proved: bool,
    with_tests: bool,
) -> Result<(CrateOutputs, String)> {
    fs::create_dir_all(out_dir)?;
    let root_rt = if m.seed.kind == SeedKind::Bin {
        crate_dir.join("src/main.rt")
    } else {
        crate_dir.join("src/lib.rt")
    };
    if !root_rt.is_file() {
        bail!("missing {}", root_rt.display());
    }

    let suffix = if with_tests { ".tests" } else { "" };
    let rti = out_dir.join(format!("{}{}.rti", name, suffix));
    let rtc = out_dir.join(format!("{}{}.rtc", name, suffix));
    let rtb = out_dir.join(format!("{}{}.rtb", name, suffix));
    let rtg = out_dir.join(format!("{}{}.rtg", name, suffix));

    let direct_names = direct_dep_names(m);
    let mut iface_deps: Vec<&CrateOutputs> = Vec::new();
    // core is always implicitly available to every Rattle crate
    iface_deps.push(&built["core"]);
    for dn in &direct_names {
        if dn != "core" {
            if let Some(c) = built.get(dn) {
                iface_deps.push(c);
            }
        }
    }

    // Stdlib crates at or below this crate
    let stdlib_csv = if m.seed.no_std {
        "core".to_string()
    } else {
        STDLIB_NAMES.join(",")
    };

    let mut logs = String::new();

    // 1. interface + codegen-interface
    let mut args = vec![
        "interface".to_string(),
        "--crate-name".into(),
        name.into(),
        "--library-crates".into(),
        stdlib_csv.clone(),
        "--output".into(),
        rti.to_string_lossy().into_owned(),
        "--codegen-output".into(),
        rtc.to_string_lossy().into_owned(),
    ];
    if with_tests {
        args.push("--tests".into());
    }
    for d in &iface_deps {
        args.push("--interface".into());
        args.push(d.rti.to_string_lossy().into_owned());
        args.push("--codegen-interface".into());
        args.push(d.rtc.to_string_lossy().into_owned());
    }
    args.push(root_rt.to_string_lossy().into_owned());
    let (ok, out) = run_rattle(&cache.rattle_bin, &args)?;
    logs.push_str(&out);
    if !ok {
        bail!("{}", logs);
    }

    // 2. bodies + export
    let mut b_args = vec![
        "bodies".to_string(),
        "--crate-name".into(),
        name.into(),
        "--library-crates".into(),
        stdlib_csv.clone(),
        "--output".into(),
        rtb.to_string_lossy().into_owned(),
        "--export-output".into(),
        rtg.to_string_lossy().into_owned(),
    ];
    if with_tests {
        b_args.push("--tests".into());
    }
    for d in &iface_deps {
        b_args.push("--interface".into());
        b_args.push(d.rti.to_string_lossy().into_owned());
        b_args.push("--codegen-interface".into());
        b_args.push(d.rtc.to_string_lossy().into_owned());
    }
    b_args.push(root_rt.to_string_lossy().into_owned());
    let (ok, out) = run_rattle(&cache.rattle_bin, &b_args)?;
    logs.push_str(&out);
    if !ok {
        bail!("{}", logs);
    }

    // 2b. Build .rts object beside .rti so `rattle build --unproved` (test harnesses and
    // unproved binaries) can link directly against this crate.
    let rts = out_dir.join(format!("{}{}.rts", name, suffix));
    let mut obj_args = vec![
        "object".to_string(),
        "--crate-name".into(),
        name.into(),
        "--library-crates".into(),
        stdlib_csv.clone(),
        "--output".into(),
        rts.to_string_lossy().into_owned(),
        rtb.to_string_lossy().into_owned(),
    ];
    if with_tests {
        obj_args.push("--tests".into());
    }
    for o in built.values() {
        if !m.seed.no_std || !o.is_stdlib || o.name == "core" {
            obj_args.push(o.rtg.to_string_lossy().into_owned());
        }
    }
    let (ok, out) = run_rattle(&cache.rattle_bin, &obj_args)?;
    logs.push_str(&out);
    if !ok {
        bail!("{}", logs);
    }

    if !proved {
        return Ok((
            CrateOutputs {
                name: name.to_string(),
                rti,
                rtc,
                rtb,
                rtg,
                rts,
                contracts: None,
                theorem: None,
                is_stdlib: false,
            },
            logs,
        ));
    }

    // Collect contracts of stdlib crates below + direct user deps
    let mut direct_contracts: Vec<PathBuf> = Vec::new();
    let stdlib_list: &[&str] = if m.seed.no_std { &["core"] } else { STDLIB_NAMES };
    for &sn in stdlib_list {
        if let Some(c) = built.get(sn).and_then(|o| o.contracts.clone()) {
            direct_contracts.push(c);
        }
    }
    for dn in &direct_names {
        if !STDLIB_NAMES.contains(&dn.as_str()) {
            if let Some(c) = built.get(dn).and_then(|o| o.contracts.clone()) {
                if !direct_contracts.contains(&c) {
                    direct_contracts.push(c);
                }
            }
        }
    }

    let specs = collect_spec_and_impl_files(crate_dir);
    let proofs = collect_antt_files(&crate_dir.join("proofs"));
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(12))
        .unwrap_or(4);

    let contracts_out = out_dir.join(format!("{}{}.contracts", name, suffix));
    let mut final_contracts = None;

    if is_shared {
        let mut c_args = vec![
            "contracts".to_string(),
            "--crate-name".into(),
            name.into(),
            "--library-crates".into(),
            stdlib_csv.clone(),
            "--output".into(),
            contracts_out.to_string_lossy().into_owned(),
            "--threads".into(),
            threads.to_string(),
        ];
        if with_tests {
            c_args.push("--tests".into());
        }
        c_args.extend(cache.logic_args(false));
        for d in &iface_deps {
            c_args.push("--interface".into());
            c_args.push(d.rti.to_string_lossy().into_owned());
            c_args.push("--codegen-interface".into());
            c_args.push(d.rtc.to_string_lossy().into_owned());
        }
        for c in &direct_contracts {
            c_args.push("--contracts".into());
            c_args.push(c.to_string_lossy().into_owned());
        }
        for (rel, p) in &specs {
            c_args.push("--antt".into());
            c_args.push(format!("{}={}", rel, p.display()));
        }
        c_args.push("--untracked".into());
        c_args.push(root_rt.to_string_lossy().into_owned());
        let _ = fs::remove_dir_all(format!("{}.cache", contracts_out.display()));
        let (ok, out) = run_rattle(&cache.rattle_bin, &c_args)?;
        logs.push_str(&out);
        if !ok {
            bail!("{}", logs);
        }
        final_contracts = Some(contracts_out.clone());
    }

    // 4. theorem
    let theorem_out = out_dir.join(format!(
        "{}{}.{}",
        name,
        suffix,
        if is_shared { "untyped-theorem" } else { "theorem" }
    ));
    let mut t_args = vec![
        "theorem".to_string(),
        "--crate-name".into(),
        name.into(),
        "--output".into(),
        theorem_out.to_string_lossy().into_owned(),
        "--threads".into(),
        threads.to_string(),
    ];
    if with_tests {
        t_args.push("--tests".into());
    }
    t_args.extend(cache.logic_args(false));
    for d in &iface_deps {
        t_args.push("--interface".into());
        t_args.push(d.rti.to_string_lossy().into_owned());
        t_args.push("--codegen-interface".into());
        t_args.push(d.rtc.to_string_lossy().into_owned());
    }
    for c in &direct_contracts {
        t_args.push("--contracts".into());
        t_args.push(c.to_string_lossy().into_owned());
    }
    if let Some(ref own_c) = final_contracts {
        t_args.push("--contracts".into());
        t_args.push(own_c.to_string_lossy().into_owned());
    } else {
        for (rel, p) in &specs {
            t_args.push("--spec".into());
            t_args.push(format!("{}={}", rel, p.display()));
        }
    }
    for (rel, p) in &proofs {
        t_args.push("--antt".into());
        t_args.push(format!("{}={}", rel, p.display()));
    }
    t_args.push("--untracked".into());
    t_args.push(root_rt.to_string_lossy().into_owned());
    let _ = fs::remove_dir_all(format!("{}.cache", theorem_out.display()));
    let (ok, out) = run_rattle(&cache.rattle_bin, &t_args)?;
    logs.push_str(&out);
    if !ok {
        bail!("{}", logs);
    }

    let final_theorem = if is_shared {
        // 5. typing (for shared library crates)
        let typing_out = out_dir.join(format!("{}{}.typing", name, suffix));
        let mut ty_args = vec![
            "typing".to_string(),
            "--crate-name".into(),
            name.into(),
            "--output".into(),
            typing_out.to_string_lossy().into_owned(),
            "--threads".into(),
            threads.to_string(),
        ];
        if with_tests {
            ty_args.push("--tests".into());
        }
        ty_args.extend(cache.logic_args(false));
        for o in built.values() {
            if let Some(ref c) = o.contracts {
                if !m.seed.no_std || !o.is_stdlib || o.name == "core" {
                    ty_args.push("--contracts".into());
                    ty_args.push(c.to_string_lossy().into_owned());
                }
            }
        }
        ty_args.push(theorem_out.to_string_lossy().into_owned());
        let _ = fs::remove_dir_all(format!("{}.cache", typing_out.display()));
        let (ok, out) = run_rattle(&cache.rattle_bin, &ty_args)?;
        logs.push_str(&out);
        if !ok {
            bail!("{}", logs);
        }
        typing_out
    } else {
        theorem_out
    };

    Ok((
        CrateOutputs {
            name: name.to_string(),
            rti,
            rtc,
            rtb,
            rtg,
            rts,
            contracts: final_contracts,
            theorem: Some(final_theorem),
            is_stdlib: false,
        },
        logs,
    ))
}

/// Build, verify (when proved), and optionally run tests directly via `build/rattle`
/// with ZERO Bazel, ZERO gcc, and ZERO shell scripts.
pub fn run_native(
    root: &Path,
    m: &Manifest,
    resolution: &Resolution,
    rattle_dir: &Path,
    run_tests: bool,
    verbose: bool,
) -> Result<NativeRunResult> {
    let cache = ensure_native_cache(rattle_dir, verbose)?;
    let out_root = root.join("target/maraca");
    fs::create_dir_all(&out_root)?;

    let mut built = cache.stdlib.clone();
    let mut logs = String::new();
    let deps_order = dep_crate_order(root, m, resolution)?;

    // 1. Compile & prove transitive user dependencies
    for (dep_name, dep_dir, dep_m) in &deps_order {
        let dep_out = out_root.join("deps").join(dep_name);
        if verbose {
            eprintln!("  [native] compiling & proving dep `{}`...", dep_name);
        }
        let (co, out) = compile_and_prove_crate(
            &cache,
            dep_name,
            dep_dir,
            dep_m,
            &dep_out,
            &built,
            true,
            true,
            false,
        )?;
        logs.push_str(&out);
        built.insert(dep_name.clone(), co);
    }

    // 2. Compile & prove root crate
    let is_bin = m.seed.kind == SeedKind::Bin;
    let proved = !is_bin || m.seed.proved != Some(false);
    if verbose {
        eprintln!(
            "  [native] {} `{}`...",
            if proved { "compiling & proving" } else { "compiling (unproved)" },
            m.seed.name
        );
    }
    let root_out_dir = out_root.join("crate");
    let (root_co, out) = compile_and_prove_crate(
        &cache,
        &m.seed.name,
        root,
        m,
        &root_out_dir,
        &built,
        !is_bin,
        proved,
        false,
    )?;
    logs.push_str(&out);

    // 3. Link binary executable if kind == bin
    let mut binary_path = None;
    if is_bin {
        let exe_path = out_root.join(&m.seed.name);
        if proved {
            let mut v_args = vec![
                "verdict".to_string(),
                "--crate-name".into(),
                m.seed.name.clone(),
                "--output".into(),
                exe_path.to_string_lossy().into_owned(),
                "--threads".into(),
                std::thread::available_parallelism()
                    .map(|n| n.get().min(12))
                    .unwrap_or(4)
                    .to_string(),
            ];
            v_args.extend(cache.logic_args(true));
            if m.seed.o3 {
                v_args.push("-O3".into());
            }
            // Optimization body hints
            for &sn in STDLIB_NAMES {
                if !m.seed.no_std || sn == "core" {
                    v_args.push("--bodies".into());
                    v_args.push(built[sn].rtb.to_string_lossy().into_owned());
                }
            }
            for (dn, _, _) in &deps_order {
                v_args.push("--bodies".into());
                v_args.push(built[dn].rtb.to_string_lossy().into_owned());
            }
            v_args.push("--bodies".into());
            v_args.push(root_co.rtb.to_string_lossy().into_owned());

            // Theorems in topological link order: stdlib -> user deps -> root
            for &sn in STDLIB_NAMES {
                if !m.seed.no_std || sn == "core" {
                    if let Some(ref th) = built[sn].theorem {
                        v_args.push(th.to_string_lossy().into_owned());
                    }
                }
            }
            for (dn, _, _) in &deps_order {
                if let Some(ref th) = built[dn].theorem {
                    v_args.push(th.to_string_lossy().into_owned());
                }
            }
            if let Some(ref th) = root_co.theorem {
                v_args.push(th.to_string_lossy().into_owned());
            }

            let _ = fs::remove_dir_all(format!("{}.cache", exe_path.display()));
            let (ok, out) = run_rattle(&cache.rattle_bin, &v_args)?;
            logs.push_str(&out);
            if !ok {
                return Ok(NativeRunResult {
                    ok: false,
                    binary_path: None,
                    tests_passed: 0,
                    tests_failed: 0,
                    output: logs,
                });
            }
        } else {
            // Fast unproved native static ELF link via `rattle link --unproved`
            let mut l_args = vec![
                "link".to_string(),
                "--unproved".into(),
                "--crate-name".into(),
                m.seed.name.clone(),
                "--library-crates".into(),
                STDLIB_NAMES.join(","),
                "--output".into(),
                exe_path.to_string_lossy().into_owned(),
            ];
            for &sn in STDLIB_NAMES {
                if !m.seed.no_std || sn == "core" {
                    l_args.push(built[sn].rts.to_string_lossy().into_owned());
                }
            }
            for (dn, _, _) in &deps_order {
                l_args.push(built[dn].rts.to_string_lossy().into_owned());
            }
            if m.seed.o3 {
                // Re-optimize root at -O3 with all bodies
                let o3_obj = root_out_dir.join(format!("{}.o3.rts", m.seed.name));
                let mut o_args = vec![
                    "object".to_string(),
                    "--crate-name".into(),
                    m.seed.name.clone(),
                    "--library-crates".into(),
                    STDLIB_NAMES.join(","),
                    "--output".into(),
                    o3_obj.to_string_lossy().into_owned(),
                    "-O3".into(),
                    root_co.rtb.to_string_lossy().into_owned(),
                ];
                for &sn in STDLIB_NAMES {
                    if !m.seed.no_std || sn == "core" {
                        o_args.push(built[sn].rtb.to_string_lossy().into_owned());
                    }
                }
                for (dn, _, _) in &deps_order {
                    o_args.push(built[dn].rtb.to_string_lossy().into_owned());
                }
                let (ok, o_out) = run_rattle(&cache.rattle_bin, &o_args)?;
                logs.push_str(&o_out);
                if !ok {
                    return Ok(NativeRunResult {
                        ok: false,
                        binary_path: None,
                        tests_passed: 0,
                        tests_failed: 0,
                        output: logs,
                    });
                }
                l_args.push(o3_obj.to_string_lossy().into_owned());
            } else {
                l_args.push(root_co.rts.to_string_lossy().into_owned());
            }
            let (ok, out) = run_rattle(&cache.rattle_bin, &l_args)?;
            logs.push_str(&out);
            if !ok {
                return Ok(NativeRunResult {
                    ok: false,
                    binary_path: None,
                    tests_passed: 0,
                    tests_failed: 0,
                    output: logs,
                });
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755));
        }
        binary_path = Some(exe_path);
    }

    // 4. Execute #[test] functions directly via static harness (zero Bazel / zero bash)
    let mut tests_passed = 0u32;
    let mut tests_failed = 0u32;
    if run_tests && has_rattle_tests(&root.join("src")) {
        let (tp, tf, test_log) =
            run_native_tests(&cache, root, m, &deps_order, &built, &out_root)?;
        tests_passed = tp;
        tests_failed = tf;
        logs.push_str(&test_log);
        if tf > 0 {
            return Ok(NativeRunResult {
                ok: false,
                binary_path,
                tests_passed,
                tests_failed,
                output: logs,
            });
        }
    }

    Ok(NativeRunResult {
        ok: true,
        binary_path,
        tests_passed,
        tests_failed,
        output: logs,
    })
}

fn run_native_tests(
    cache: &NativeCache,
    root: &Path,
    m: &Manifest,
    deps_order: &[(String, PathBuf, Manifest)],
    built: &BTreeMap<String, CrateOutputs>,
    out_root: &Path,
) -> Result<(u32, u32, String)> {
    let test_dir = out_root.join("tests");
    fs::create_dir_all(&test_dir)?;
    let root_rt = if m.seed.kind == SeedKind::Bin {
        root.join("src/main.rt")
    } else {
        root.join("src/lib.rt")
    };

    // 1. Extract test list
    let list_file = test_dir.join("tests.list");
    let mut tl_args = vec![
        "test-list".to_string(),
        "--crate-name".into(),
        m.seed.name.clone(),
        "--library-crates".into(),
        if m.seed.no_std { "core".into() } else { STDLIB_NAMES.join(",") },
        "--tests".into(),
        "--output".into(),
        list_file.to_string_lossy().into_owned(),
    ];
    tl_args.push("--interface".into());
    tl_args.push(built["core"].rti.to_string_lossy().into_owned());
    for dn in direct_dep_names(m) {
        if dn != "core" {
            if let Some(o) = built.get(&dn) {
                tl_args.push("--interface".into());
                tl_args.push(o.rti.to_string_lossy().into_owned());
            }
        }
    }
    tl_args.push(root_rt.to_string_lossy().into_owned());
    let (ok, out) = run_rattle(&cache.rattle_bin, &tl_args)?;
    if !ok {
        return Ok((0, 1, format!("test-list failed:\n{}", out)));
    }
    let list_text = fs::read_to_string(&list_file).unwrap_or_default();
    if list_text.trim().is_empty() {
        return Ok((0, 0, String::new()));
    }

    // 2. Compile root crate with --tests (so harness can call test fns)
    let (test_co, compile_log) = compile_and_prove_crate(
        cache,
        &m.seed.name,
        root,
        m,
        &test_dir,
        built,
        false,
        false,
        true,
    )?;

    // 3. Build plain test harness executable via `bodies` + `object` + `link --unproved`
    let harness_rt = cache.rattle_dir.join("bazel/harness/plain.rt");
    let harness_rtb = test_dir.join("test_harness.rtb");
    let harness_rtg = test_dir.join("test_harness.rtg");
    let harness_rts = test_dir.join("test_harness.rts");
    let harness_bin = test_dir.join("harness");

    let mut hb_args = vec![
        "bodies".to_string(),
        "--crate-name".into(),
        "test_harness".into(),
        "--library-crates".into(),
        STDLIB_NAMES.join(","),
        "--interface".into(),
        built["core"].rti.to_string_lossy().into_owned(),
        "--codegen-interface".into(),
        built["core"].rtc.to_string_lossy().into_owned(),
        "--interface".into(),
        built["std"].rti.to_string_lossy().into_owned(),
        "--codegen-interface".into(),
        built["std"].rtc.to_string_lossy().into_owned(),
        "--interface".into(),
        test_co.rti.to_string_lossy().into_owned(),
        "--codegen-interface".into(),
        test_co.rtc.to_string_lossy().into_owned(),
        "--output".into(),
        harness_rtb.to_string_lossy().into_owned(),
        "--export-output".into(),
        harness_rtg.to_string_lossy().into_owned(),
        harness_rt.to_string_lossy().into_owned(),
    ];
    let (ok, hb_out) = run_rattle(&cache.rattle_bin, &hb_args)?;
    if !ok {
        return Ok((0, 1, format!("{}\ntest harness bodies failed:\n{}", compile_log, hb_out)));
    }
    let _ = &mut hb_args;

    let mut ho_args = vec![
        "object".to_string(),
        "--crate-name".into(),
        "test_harness".into(),
        "--library-crates".into(),
        STDLIB_NAMES.join(","),
        "--output".into(),
        harness_rts.to_string_lossy().into_owned(),
        harness_rtb.to_string_lossy().into_owned(),
    ];
    for &sn in STDLIB_NAMES {
        ho_args.push(built[sn].rtg.to_string_lossy().into_owned());
    }
    for (dn, _, _) in deps_order {
        ho_args.push(built[dn].rtg.to_string_lossy().into_owned());
    }
    ho_args.push(test_co.rtg.to_string_lossy().into_owned());
    let (ok, ho_out) = run_rattle(&cache.rattle_bin, &ho_args)?;
    if !ok {
        return Ok((0, 1, format!("{}\ntest harness object failed:\n{}", compile_log, ho_out)));
    }

    let mut hl_args = vec![
        "link".to_string(),
        "--unproved".into(),
        "--crate-name".into(),
        "test_harness".into(),
        "--library-crates".into(),
        STDLIB_NAMES.join(","),
        "--output".into(),
        harness_bin.to_string_lossy().into_owned(),
    ];
    for &sn in STDLIB_NAMES {
        hl_args.push(built[sn].rts.to_string_lossy().into_owned());
    }
    for (dn, _, _) in deps_order {
        hl_args.push(built[dn].rts.to_string_lossy().into_owned());
    }
    hl_args.push(test_co.rts.to_string_lossy().into_owned());
    hl_args.push(harness_rts.to_string_lossy().into_owned());
    let (ok, h_out) = run_rattle(&cache.rattle_bin, &hl_args)?;
    if !ok {
        return Ok((0, 1, format!("{}\ntest harness link failed:\n{}", compile_log, h_out)));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&harness_bin, fs::Permissions::from_mode(0o755));
    }

    // 4. Execute each test ID directly in Rust (exact bazel/run_tests.sh protocol)
    let mut passed = 0u32;
    let mut failed = 0u32;
    let mut report = String::new();
    for line in list_text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let id = parts[0];
        let tname = parts[1];
        let expected = parts.get(2).copied().unwrap_or("");
        if expected == "ignored" {
            let line = format!("ignored {}\n", tname);
            report.push_str(&line);
            continue;
        }
        let out = Command::new(&harness_bin).arg(id).output()?;
        #[cfg(unix)]
        let status_code = {
            use std::os::unix::process::ExitStatusExt;
            out.status
                .code()
                .unwrap_or_else(|| 128 + out.status.signal().unwrap_or(0))
        };
        #[cfg(not(unix))]
        let status_code = out.status.code().unwrap_or(1);

        let stderr_txt = String::from_utf8_lossy(&out.stderr);
        let ok_test = match (expected, status_code) {
            ("", 50) => true,
            ("panics", 132) => true,
            _ => false,
        };
        if ok_test {
            passed += 1;
            let _ = writeln!(std::io::stdout(), "ok      {}", tname);
            report.push_str(&format!("ok      {}\n", tname));
        } else {
            failed += 1;
            let _ = writeln!(
                std::io::stderr(),
                "FAILED  {} (status {}): {}",
                tname,
                status_code,
                stderr_txt.trim()
            );
            report.push_str(&format!(
                "FAILED  {} (status {})\n{}\n",
                tname, status_code, stderr_txt
            ));
        }
    }
    let summary = format!("{} passed, {} failed\n", passed, failed);
    let _ = write!(std::io::stdout(), "{}", summary);
    report.push_str(&summary);
    Ok((passed, failed, report))
}
