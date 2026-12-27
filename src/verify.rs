//! Static proof audit and the Verification Certificate.
//!
//! `maraca verify` / `maraca shake` counts proof holes, admitted axioms and
//! unproved modules across the project's `.antt` spec and proof files, builds
//! and tests via Bazel, and prints a formatted certificate (or JSON).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::Serialize;

/// Result of the static Antt audit.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Audit {
    /// `.antt` files under `specs/`.
    pub spec_files: u32,
    /// `.antt` files under `proofs/`.
    pub proof_files: u32,
    /// Files with at least one unproved module (`proved = False` /
    /// `unproved` marker).
    pub unproved_modules: u32,
    /// Standalone `?` proof holes.
    pub proof_holes: u32,
    /// Explicitly admitted axioms.
    pub axioms: u32,
}

impl Audit {
    pub fn proved(&self) -> bool {
        self.unproved_modules == 0 && self.proof_holes == 0 && self.axioms == 0
    }
}

/// Strip `--` line comments (respecting nothing fancy — Antt uses `--`).
fn strip_comments(line: &str) -> &str {
    match line.find("--") {
        Some(i) => &line[..i],
        None => line,
    }
}

/// A `?` counts as a proof hole when it stands alone as a proof term:
/// the line contains `?` with no identifier immediately before or after it.
fn is_hole_line(stripped: &str) -> bool {
    for (i, c) in stripped.char_indices() {
        if c != '?' {
            continue;
        }
        let before_ok = stripped[..i]
            .chars()
            .next_back()
            .map(|c| c.is_whitespace() || matches!(c, '(' | '[' | '{' | ',' | ';'))
            .unwrap_or(true);
        let after_ok = stripped[i + c.len_utf8()..]
            .chars()
            .next()
            .map(|c| c.is_whitespace() || matches!(c, ')' | ']' | '}' | ',' | ';'))
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

/// Count standalone `axiom` keywords (not substrings inside identifiers like `axioms`).
fn count_word(text: &str, word: &str) -> u32 {
    let mut count = 0u32;
    let bytes = text.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(pos) = text[start..].find(word) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let after = abs + wlen;
        let after_ok = after >= bytes.len()
            || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if before_ok && after_ok {
            count += 1;
        }
        start = abs + wlen;
    }
    count
}

/// Audit a single `.antt` file's contents.
pub fn audit_contents(text: &str) -> Audit {
    let mut a = Audit::default();
    let mut unproved = false;
    for line in text.lines() {
        let s = strip_comments(line);
        let lower = s.to_lowercase();
        if count_word(&lower, "proved") > 0
            && (count_word(&lower, "false") > 0 || count_word(&lower, "unproved") > 0)
        {
            unproved = true;
        }
        a.axioms += count_word(&lower, "axiom");
        if is_hole_line(s) {
            a.proof_holes += 1;
        }
    }
    if unproved {
        a.unproved_modules = 1;
    }
    a
}

/// Collect every `.antt` file under `dir` (skipping `bazel-*`, `.git`,
/// `target`).
pub fn collect_antt_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let walker = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(name.starts_with("bazel-") || name == ".git" || name == "target")
        });
    for entry in walker.flatten() {
        if entry.file_type().is_file() && entry.path().extension().map(|x| x == "antt").unwrap_or(false)
        {
            out.push(entry.path().to_path_buf());
        }
    }
    out.sort();
    out
}

/// Audit the whole project directory.
pub fn audit_project(root: &Path) -> Result<Audit> {
    let mut total = Audit::default();
    for f in collect_antt_files(root) {
        let text = fs::read_to_string(&f)
            .with_context(|| format!("reading {}", f.display()))?;
        let rel = f.strip_prefix(root).unwrap_or(&f);
        let is_spec = rel.components().next().map(|c| c.as_os_str() == "specs").unwrap_or(false);
        let is_proof = rel
            .components()
            .next()
            .map(|c| c.as_os_str() == "proofs" || c.as_os_str() == "lemmas")
            .unwrap_or(false);
        if is_spec {
            total.spec_files += 1;
        } else if is_proof {
            total.proof_files += 1;
        }
        let a = audit_contents(&text);
        total.unproved_modules += a.unproved_modules;
        total.proof_holes += a.proof_holes;
        total.axioms += a.axioms;
    }
    Ok(total)
}

/// SHA-256 of the Rattle compiler binary inside the active toolchain
/// (`<toolchain>/build/rattle` on Linux x86-64, `<toolchain>/rattle/build/native/rattle`
/// on macOS Apple Silicon, or `rattle-foundation/rattle` package layouts).
pub fn compiler_sha256(rattle_dir: &Path) -> Result<String> {
    if let Some(bin) = crate::toolchain::find_rattle_binary(rattle_dir) {
        return crate::archive::hash_file(&bin);
    }
    // Fall back to an empty digest so certificates remain computable for
    // projects that have not installed a toolchain yet.
    Ok(crate::archive::hash_bytes(b""))
}

/// The machine-readable Verification Certificate.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Certificate {
    pub seed: String,
    pub version: String,
    pub proved: bool,
    pub axioms: u32,
    pub unproved_modules: u32,
    pub proof_holes: u32,
    pub spec_files: u32,
    pub proof_files: u32,
    pub tests_passed: u32,
    pub rattle_version: String,
    pub compiler_sha256: String,
    pub verified_at: String,
    pub build_ok: bool,
    pub test_ok: bool,
    #[serde(default)]
    pub proof_tier: String,
    #[serde(default)]
    pub proof_tier_label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

impl Certificate {
    /// Does this certificate certify a fully-verified seed?
    pub fn is_valid(&self) -> bool {
        self.proved && self.build_ok && self.test_ok && self.failures.is_empty()
    }
}

/// Count passing tests from `bazel test //... --test_output=all` output.
/// Prefers individual Rattle unit-test summary lines (`19 passed, 0 failed`);
/// falls back to counting Bazel `PASSED` test targets (e.g. for AnTT roots).
pub fn count_passed_tests(output: &str) -> u32 {
    let mut unit_passed: u32 = 0;
    let mut targets = BTreeSet::new();
    for line in output.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_suffix(" failed") {
            if let Some((left, _)) = rest.split_once(" passed, ") {
                if let Ok(n) = left.trim().parse::<u32>() {
                    unit_passed += n;
                }
            }
        }
        if l.contains("PASSED") && l.contains("_test") {
            if let Some(target) = l.split_whitespace().next() {
                targets.insert(target.to_string());
            }
        }
    }
    if unit_passed > 0 {
        unit_passed
    } else {
        targets.len() as u32
    }
}

/// Run a command in `dir`, capturing stdout+stderr merged.
#[allow(dead_code)]
pub fn run_capture(dir: &Path, program: &str, args: &[&str]) -> Result<(bool, String)> {
    run_capture_env(dir, program, args, &[])
}

/// Discover `antt-core` (independent elaborator-free second kernel) in the active toolchain or PATH.
pub fn find_antt_core(rattle_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = rattle_dir {
        for cand in [
            d.join("build/cargo/release/antt-core"),
            d.join("rattle/build/cargo/release/antt-core"),
            d.join("antt/target/release/antt-core"),
            d.join("antt-core"),
            d.join("rattle-x86_64-linux/antt-core"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        if let Some(parent) = d.parent() {
            let sibling = parent.join("antt/target/release/antt-core");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            let cand = p.join("antt-core");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Recheck generated `.oantt` cache directories using the independent `antt-core` second kernel.
///
/// Upstream `antt-core` (Rattle `3237c1496bb7`) accepts folders of `.oantt` files, `.core.antt`
/// files, or GNU `.a` archives — NOT individual `.oantt` files — and requires inputs in
/// dependency order (`checked_logic` first, then dependency caches, then crate caches).
pub fn recheck_with_antt_core(
    project_root: &Path,
    rattle_dir: Option<&Path>,
) -> Result<(usize, String)> {
    let Some(core_bin) = find_antt_core(rattle_dir) else {
        anyhow::bail!(
            "`antt-core` binary not found in active toolchain or PATH. \
             Build it from upstream `anthropics/rattle` (`cd antt && cargo build --release -p antt-core`) \
             and place it on PATH or in `<rattle_dir>/build/cargo/release/antt-core`."
        );
    };

    let (inputs, skipped_theorem_dirs) = collect_antt_core_inputs(project_root, rattle_dir);
    if inputs.is_empty() {
        anyhow::bail!(
            "no compiled .oantt cache directories found under target/maraca/ or bazel-bin/ to recheck"
        );
    }

    // `Prim.Axiom.lem` and `Prim.Axiom.ac` are declared in AnTT's built-in stdlib logic
    // (matching upstream `rattle/bootstrap/recheck/recheck.sh`); any other axiom is rejected.
    // Default `--step-limit` matches upstream `recheck.sh` (`400000000000`) because the
    // built-in 50M default trips on `Rattle-heap` stdlib proofs; override via
    // `MARACA_ANTT_STEP_LIMIT` (and optionally `MARACA_ANTT_MEMORY_LIMIT`).
    let step_limit = std::env::var("MARACA_ANTT_STEP_LIMIT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "400000000000".to_string());
    let mut cmd = Command::new(&core_bin);
    cmd.args([
        "--kernel",
        "proved",
        "--allow-native-ext",
        "nat,char,string",
        "--allow-axioms",
        "Prim.Axiom.lem,Prim.Axiom.ac",
        "--step-limit",
        &step_limit,
    ]);
    if let Ok(mem_limit) = std::env::var("MARACA_ANTT_MEMORY_LIMIT") {
        let trimmed = mem_limit.trim();
        if !trimmed.is_empty() {
            cmd.args(["--memory-limit", trimmed]);
        }
    }
    for dir in &inputs {
        cmd.arg(dir);
    }
    let out = cmd
        .output()
        .with_context(|| format!("running {}", core_bin.display()))?;
    let mut text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        anyhow::bail!(
            "antt-core second-kernel recheck FAILED (exit {:?}):\n{}",
            out.status.code(),
            text
        );
    }
    if !skipped_theorem_dirs.is_empty() {
        text.push_str(&format!(
            "\nnote: rechecked {} cache dir(s); skipped {} cache dir(s) that depend on unpacked stdlib .cache directories (e.g. core.contracts.cache / std.theorem.cache from a full Rattle Bazel build) not found under project or toolchain paths.\n",
            inputs.len(),
            skipped_theorem_dirs.len()
        ));
    }
    Ok((inputs.len(), text))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheKind {
    Logic,
    StdlibContracts,
    StdlibTheorem,
    StdlibTyping,
    CrateContracts,
    CrateTheorem,
    CrateTyping,
    Verdict,
}

impl CacheKind {
    fn phase_rank(self) -> u8 {
        match self {
            CacheKind::Logic => 0,
            CacheKind::StdlibContracts => 1,
            CacheKind::StdlibTheorem => 2,
            CacheKind::StdlibTyping => 3,
            CacheKind::CrateContracts => 4,
            CacheKind::CrateTheorem => 5,
            CacheKind::CrateTyping => 6,
            CacheKind::Verdict => 7,
        }
    }

    fn is_stdlib(self) -> bool {
        matches!(
            self,
            CacheKind::StdlibContracts | CacheKind::StdlibTheorem | CacheKind::StdlibTyping
        )
    }
}

#[derive(Debug, Default)]
struct CacheMeta {
    whole_modules: std::collections::BTreeSet<String>,
    all_modules: std::collections::BTreeSet<String>,
    deps: std::collections::BTreeSet<String>,
    has_verdict_modules: bool,
}

const STDLIB_CRATES: &[&str] = &[
    "core",
    "global",
    "access",
    "alloc",
    "arena",
    "bump",
    "heap",
    "os",
    "rattle_io",
    "linux_syscall",
    "collections",
    "std_io",
    "std",
];

fn stdlib_crate_rank(path: &Path, meta: &CacheMeta) -> usize {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    for (idx, &crate_name) in STDLIB_CRATES.iter().enumerate() {
        if fname.starts_with(&format!("{crate_name}.")) {
            return idx;
        }
    }
    for m in &meta.whole_modules {
        if m.ends_with("-'-'") {
            continue;
        }
        for (idx, &crate_name) in STDLIB_CRATES.iter().enumerate() {
            if m.starts_with(&format!("Rattle-{crate_name}-")) {
                return idx;
            }
        }
    }
    STDLIB_CRATES.len()
}

fn is_stdlib_module(m: &str) -> bool {
    if m.ends_with("-'-'") {
        return false;
    }
    STDLIB_CRATES
        .iter()
        .any(|c| m.starts_with(&format!("Rattle-{c}-")))
}

fn inspect_oantt_header(path: &Path, meta: &mut CacheMeta) {
    use std::io::{BufRead, BufReader};
    let Ok(file) = fs::File::open(path) else {
        return;
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut module_name: Option<String> = None;
    let mut is_part = false;
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        let Some(rest) = trimmed.strip_prefix("--@ ") else {
            break;
        };
        let (key, value) = rest.split_once(' ').unwrap_or((rest, ""));
        match key {
            "body" => break,
            "module" => {
                let m = value.trim().to_string();
                if m.starts_with("Program") || m.starts_with("Quoted") {
                    meta.has_verdict_modules = true;
                }
                module_name = Some(m);
            }
            "part" => {
                is_part = true;
            }
            "import" | "saw" => {
                if let Some(dep) = value.split_whitespace().next() {
                    if !dep.is_empty() {
                        meta.deps.insert(dep.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(m) = module_name {
        if !is_part {
            meta.whole_modules.insert(m.clone());
        }
        meta.all_modules.insert(m);
    }
}

fn inspect_cache_dir(dir: &Path) -> CacheMeta {
    let mut meta = CacheMeta::default();
    let mut folders = vec![dir.to_path_buf()];
    let long_dir = dir.join("long");
    if long_dir.is_dir() {
        folders.push(long_dir);
    }
    for folder in folders {
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("oantt") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    if stem.starts_with("Program") || stem.starts_with("Quoted") {
                        meta.has_verdict_modules = true;
                    }
                }
                inspect_oantt_header(&p, &mut meta);
            }
        }
    }
    meta
}

fn classify_cache_dir(dir: &Path, meta: &CacheMeta) -> CacheKind {
    let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let path_str = dir.to_string_lossy();
    if name == "checked_logic" || name == "checked_linux_logic" {
        return CacheKind::Logic;
    }
    let is_stdlib_path = path_str.contains("/library/")
        || (!meta.has_verdict_modules
            && meta.whole_modules.iter().any(|m| is_stdlib_module(m))
            && !meta
                .whole_modules
                .iter()
                .any(|m| m.starts_with("Rattle-") && !m.ends_with("-'-'") && !is_stdlib_module(m)));
    if is_stdlib_path {
        if name.ends_with(".contracts.cache") {
            return CacheKind::StdlibContracts;
        }
        if name.ends_with(".theorem.cache")
            || name.ends_with(".untyped-theorem.cache")
            || name.ends_with(".linked-theorem.cache")
        {
            return CacheKind::StdlibTheorem;
        }
        if name.ends_with(".typing.cache") {
            return CacheKind::StdlibTyping;
        }
        return CacheKind::StdlibContracts;
    }
    if name.ends_with(".verdict.cache") || meta.has_verdict_modules {
        return CacheKind::Verdict;
    }
    if name.ends_with(".contracts.cache") {
        return CacheKind::CrateContracts;
    }
    if name.ends_with(".theorem.cache")
        || name.ends_with(".untyped-theorem.cache")
        || name.ends_with(".linked-theorem.cache")
    {
        return CacheKind::CrateTheorem;
    }
    if name.ends_with(".typing.cache") {
        return CacheKind::CrateTyping;
    }
    // Native binary verdicts are written to `<exe>.cache` (no `.verdict` infix).
    if name.ends_with(".cache") {
        return CacheKind::Verdict;
    }
    CacheKind::CrateContracts
}

/// Collect `antt-core` input directories in topological dependency order:
/// 1. Base logic directory (`checked_linux_logic` preferred as a superset of `checked_logic`)
/// 2. Unpacked stdlib `.cache` directories (from project `bazel-bin/` OR toolchain `rattle_dir`)
/// 3. Multi-crate contracts, theorem, typing, and verdict caches sorted topologically by
///    their `.oantt` `--@ module` / `--@ import` / `--@ saw` dependency graph.
pub(crate) fn collect_antt_core_inputs(
    project_root: &Path,
    rattle_dir: Option<&Path>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    use std::collections::{BTreeMap, BTreeSet};

    // 1. Base checked logic folder (prefer checked_linux_logic, which is a strict superset
    //    of checked_logic and is required by program verdict caches).
    let mut logic_candidates = Vec::new();
    if let Some(d) = rattle_dir {
        logic_candidates.push(d.join("native-cache/bazel/checked_linux_logic"));
        logic_candidates.push(d.join("bazel-bin/bazel/checked_linux_logic"));
        logic_candidates.push(d.join("prove/prebuilt/checked_linux_logic"));
        logic_candidates.push(d.join("rattle-x86_64-linux/prove/prebuilt/checked_linux_logic"));
        logic_candidates.push(d.join("native-cache/bazel/checked_logic"));
        logic_candidates.push(d.join("bazel-bin/bazel/checked_logic"));
        logic_candidates.push(d.join("prove/prebuilt/checked_logic"));
        logic_candidates.push(d.join("rattle-x86_64-linux/prove/prebuilt/checked_logic"));
        if let Some(parent) = d.parent() {
            logic_candidates.push(parent.join("bazel-bin/bazel/checked_linux_logic"));
            logic_candidates.push(parent.join("bazel-bin/bazel/checked_logic"));
        }
    }
    logic_candidates.push(project_root.join("bazel-bin/bazel/checked_linux_logic"));
    logic_candidates.push(project_root.join("bazel-bin/bazel/checked_logic"));

    let mut chosen_logic: Option<PathBuf> = None;
    for cand in logic_candidates {
        if dir_has_oantt(&cand) {
            chosen_logic = Some(cand);
            break;
        }
    }

    // 2. Discover .cache directories containing .oantt files under project AND toolchain paths.
    let mut search_roots = vec![
        project_root.join("target/maraca"),
        project_root.join("bazel-bin"),
    ];
    if let Some(d) = rattle_dir {
        search_roots.push(d.join("native-cache/library"));
        search_roots.push(d.join("bazel-bin/library"));
        search_roots.push(d.join("prove/prebuilt/library"));
        search_roots.push(d.join("rattle-x86_64-linux/prove/prebuilt/library"));
        search_roots.push(d.join("library"));
        if let Some(parent) = d.parent() {
            search_roots.push(parent.join("bazel-bin/library"));
        }
    }
    if let Ok(extra) = std::env::var("MARACA_ANTT_STDLIB_CACHES") {
        for p in std::env::split_paths(&extra) {
            if !p.as_os_str().is_empty() {
                search_roots.push(p);
            }
        }
    }

    let mut raw_dirs = Vec::new();
    for root in search_roots {
        if root.is_dir() {
            collect_oantt_dirs(&root, &mut raw_dirs);
        }
    }

    // Deduplicate by canonical path while keeping stable display paths.
    let mut seen_canon: BTreeSet<PathBuf> = BTreeSet::new();
    let mut unique_dirs: Vec<PathBuf> = Vec::new();
    if let Some(ref logic) = chosen_logic {
        let canon = fs::canonicalize(logic).unwrap_or_else(|_| logic.clone());
        seen_canon.insert(canon);
        unique_dirs.push(logic.clone());
    }
    raw_dirs.sort();
    for dir in raw_dirs {
        let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "checked_logic" || name == "checked_linux_logic" {
            if chosen_logic.is_none() {
                let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
                if seen_canon.insert(canon) {
                    chosen_logic = Some(dir.clone());
                    unique_dirs.push(dir);
                }
            }
            continue;
        }
        let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if seen_canon.insert(canon) {
            unique_dirs.push(dir);
        }
    }

    if unique_dirs.is_empty() {
        return (Vec::new(), Vec::new());
    }

    // 3. Inspect .oantt headers and classify each cache directory.
    struct CacheNode {
        path: PathBuf,
        kind: CacheKind,
        stdlib_rank: usize,
        meta: CacheMeta,
    }

    let nodes: Vec<CacheNode> = unique_dirs
        .into_iter()
        .map(|path| {
            let meta = inspect_cache_dir(&path);
            let kind = classify_cache_dir(&path, &meta);
            let stdlib_rank = stdlib_crate_rank(&path, &meta);
            CacheNode {
                path,
                kind,
                stdlib_rank,
                meta,
            }
        })
        .collect();

    let has_stdlib_caches = nodes.iter().any(|n| n.kind.is_stdlib());

    // 4. Map each defined whole module (excluding `-'-'` piece-aggregator stubs duplicated
    //    across sibling caches) to its canonical provider node index.
    let mut mod_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for n in &nodes {
        for m in &n.meta.whole_modules {
            *mod_counts.entry(m.as_str()).or_insert(0) += 1;
        }
    }
    let mut provider: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        for m in &n.meta.whole_modules {
            if m.ends_with("-'-'") && mod_counts.get(m.as_str()).copied().unwrap_or(0) > 1 {
                continue;
            }
            provider
                .entry(m.as_str())
                .and_modify(|cur| {
                    let cur_key = (
                        nodes[*cur].kind.phase_rank(),
                        nodes[*cur].stdlib_rank,
                        &nodes[*cur].path,
                    );
                    let new_key = (n.kind.phase_rank(), n.stdlib_rank, &n.path);
                    if new_key < cur_key {
                        *cur = idx;
                    }
                })
                .or_insert(idx);
        }
    }

    // 5. Build directed dependency DAG u -> v whenever cache v imports/sees a module
    //    provided by cache u (including dotted submodules `Root.Sub`).
    let n_nodes = nodes.len();
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n_nodes];
    let mut indeg: Vec<usize> = vec![0; n_nodes];

    let logic_idx = nodes.iter().position(|n| n.kind == CacheKind::Logic);
    for (v, node) in nodes.iter().enumerate() {
        if let Some(l_idx) = logic_idx {
            if v != l_idx && adj[l_idx].insert(v) {
                indeg[v] += 1;
            }
        }
        for dep in &node.meta.deps {
            if dep.starts_with("Prim.") || node.meta.all_modules.contains(dep) {
                continue;
            }
            let u_opt = provider.get(dep.as_str()).copied().or_else(|| {
                dep.split('.')
                    .next()
                    .and_then(|root| provider.get(root).copied())
            });
            if let Some(u) = u_opt {
                if u != v && adj[u].insert(v) {
                    indeg[v] += 1;
                }
            }
        }
    }

    // 6. Kahn's topological sort with deterministic priority tie-breaking by
    //    (phase_rank, stdlib_rank, path).
    let mut ready: BTreeSet<(u8, usize, PathBuf, usize)> = BTreeSet::new();
    for (i, n) in nodes.iter().enumerate() {
        if indeg[i] == 0 {
            ready.insert((n.kind.phase_rank(), n.stdlib_rank, n.path.clone(), i));
        }
    }
    let mut topo_indices = Vec::with_capacity(n_nodes);
    while let Some((_, _, _, u)) = ready.pop_first() {
        topo_indices.push(u);
        for &v in &adj[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                let nv = &nodes[v];
                ready.insert((nv.kind.phase_rank(), nv.stdlib_rank, nv.path.clone(), v));
            }
        }
    }
    if topo_indices.len() < n_nodes {
        let mut remaining: Vec<usize> = (0..n_nodes)
            .filter(|i| !topo_indices.contains(i))
            .collect();
        remaining.sort_by_key(|&i| {
            (
                nodes[i].kind.phase_rank(),
                nodes[i].stdlib_rank,
                nodes[i].path.clone(),
            )
        });
        topo_indices.extend(remaining);
    }

    // 7. When unpacked stdlib caches are present, pass the entire topologically sorted chain
    //    (logic -> stdlib -> crate contracts/theorems/typing -> verdicts).
    //    When unpacked stdlib caches are absent (e.g. stripped prebuilt native-cache), keep
    //    logic + crate contracts whose stdlib dependencies are satisfied and report skipped dirs.
    let mut ordered = Vec::new();
    let mut skipped = Vec::new();
    let mut provided_so_far: BTreeSet<String> = BTreeSet::new();

    for idx in topo_indices {
        let node = &nodes[idx];
        if has_stdlib_caches || node.kind == CacheKind::Logic {
            provided_so_far.extend(node.meta.all_modules.iter().cloned());
            ordered.push(node.path.clone());
            continue;
        }
        let needs_missing_stdlib = node.kind != CacheKind::CrateContracts
            || node.meta.deps.iter().any(|dep| {
                let root = dep.split('.').next().unwrap_or(dep.as_str());
                is_stdlib_module(root)
                    && !node.meta.all_modules.contains(dep)
                    && !provided_so_far.contains(dep)
                    && !provided_so_far.contains(root)
            });
        if needs_missing_stdlib {
            skipped.push(node.path.clone());
        } else {
            provided_so_far.extend(node.meta.all_modules.iter().cloned());
            ordered.push(node.path.clone());
        }
    }

    (ordered, skipped)
}

fn dir_has_oantt(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("oantt") {
            return true;
        }
    }
    false
}

fn collect_oantt_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut has_oantt = false;
    let mut subdirs = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            // `antt-core` descends into `long/` automatically when given its parent folder.
            if p.file_name().and_then(|s| s.to_str()) != Some("long") {
                subdirs.push(p);
            }
        } else if p.extension().and_then(|s| s.to_str()) == Some("oantt") {
            has_oantt = true;
        }
    }
    if has_oantt {
        out.push(dir.to_path_buf());
    }
    for sub in subdirs {
        collect_oantt_dirs(&sub, out);
    }
}

/// Run a command in `dir` with extra environment overrides, capturing stdout+stderr merged.
#[allow(dead_code)]
pub fn run_capture_env(
    dir: &Path,
    program: &str,
    args: &[&str],
    extra_env: &[(String, String)],
) -> Result<(bool, String)> {
    run_stream_capture_env(dir, program, args, extra_env, false)
}

/// Run a command in `dir` with extra environment overrides, capturing merged
/// stdout+stderr and optionally streaming stderr live to the terminal so
/// long-running Bazel builds show real-time progress.
pub fn run_stream_capture_env(
    dir: &Path,
    program: &str,
    args: &[&str],
    extra_env: &[(String, String)],
    stream_stderr: bool,
) -> Result<(bool, String)> {
    use std::io::{Read, Write};
    use std::process::Stdio;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning {} {:?}", program, args))?;

    let mut out_pipe = child.stdout.take().expect("piped stdout");
    let mut err_pipe = child.stderr.take().expect("piped stderr");

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut collected = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut stderr = std::io::stderr();
        loop {
            match err_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    collected.extend_from_slice(&chunk[..n]);
                    if stream_stderr {
                        let _ = stderr.write_all(&chunk[..n]);
                        let _ = stderr.flush();
                    }
                }
                Err(_) => break,
            }
        }
        collected
    });

    let status = child
        .wait()
        .with_context(|| format!("waiting for {} {:?}", program, args))?;
    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();

    let mut text = String::from_utf8_lossy(&out_bytes).to_string();
    text.push_str(&String::from_utf8_lossy(&err_bytes));
    Ok((status.success(), text))
}

/// Extract concise, high-signal compiler/prover diagnostics from Bazel + Rattle
/// output, stripping verbose AnTT proof-state dumps (`given ...`, `ranges ...`,
/// `target-width ...`) so AI agents and humans see only `file:line`, `error:`,
/// failed `goal`s, and compiler hints.
pub fn extract_brief_diagnostics(output: &str) -> String {
    let lines: Vec<&str> = output.lines().collect();
    let mut kept: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let l = lines[i];
        let t = l.trim_start();
        if t.starts_with("error:") || t.starts_with("error[") {
            kept.push(l);
            let mut j = i + 1;
            while j < lines.len() && j <= i + 5 {
                let nt = lines[j].trim_start();
                if nt.starts_with("-->")
                    || nt.starts_with('|')
                    || (nt
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                        && nt.contains('|'))
                {
                    kept.push(lines[j]);
                    j += 1;
                } else {
                    break;
                }
            }
            i = j;
            continue;
        }
        if t.starts_with("goal ")
            || t.starts_with("the contract of ")
            || t.starts_with("to rule that out")
            || t.starts_with("to let ")
            || t.starts_with("mark the function")
            || (t.starts_with("found ") && t.contains("error"))
            || t.starts_with("note: the value is at")
            || (t.contains("FAILED") && !t.starts_with("INFO:"))
            || t.contains("panicked at")
            || t.contains("assertion failed")
            || t.contains("stub-ld")
        {
            kept.push(l);
        }
        i += 1;
    }
    let mut result = if kept.is_empty() {
        let tail: Vec<&str> = lines.into_iter().rev().take(20).collect();
        tail.into_iter().rev().collect::<Vec<_>>().join("\n")
    } else {
        kept.truncate(80);
        kept.join("\n")
    };
    let hints = diagnose_antt_output(output);
    if !hints.is_empty() {
        result.push_str("\n\nmaraca proof hints:");
        for h in hints {
            result.push_str("\n  • ");
            result.push_str(&h);
        }
    }
    result
}

/// Extract `(goal_name, goal_expr)` pairs from Rattle compiler output lines of the form
/// `goal <name>, line <N> : <expr>` or `goal <name> : <expr>`.
pub fn extract_failed_goals(output: &str, max_goals: usize) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in output.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("goal ") else {
            continue;
        };
        let Some((lhs, rhs)) = rest.split_once(" : ") else {
            continue;
        };
        let name = lhs.split(',').next().unwrap_or(lhs).trim().to_string();
        let expr = rhs.trim().to_string();
        if name.is_empty() || expr.is_empty() {
            continue;
        }
        if seen.insert((name.clone(), expr.clone())) {
            out.push((name, expr));
            if out.len() >= max_goals {
                break;
            }
        }
    }
    out
}

/// Format MePo top-k `from ... use ...` lemma suggestions for failed goals in compiler output.
pub fn format_mepo_goal_hints(cwd: &Path, output: &str, max_goals: usize, per_goal: usize) -> String {
    let goals = extract_failed_goals(output, max_goals);
    if goals.is_empty() {
        return String::new();
    }
    let ranked = crate::lemmas::suggest_lemmas_for_goals(
        cwd,
        &goals,
        crate::lemmas::LemmaScope::All,
        per_goal,
    );
    if ranked.is_empty() {
        return String::new();
    }
    let mut s = String::from("\nmaraca suggested lemma imports (MePo):");
    for (name, expr, hits) in ranked {
        s.push_str(&format!("\n  goal {} : {}", name, expr));
        for h in hits {
            s.push_str(&format!("\n    • {}  -- {}", h.import_stmt, h.signature));
        }
    }
    s
}

/// Pattern-match common AnTT / Rattle proof failure messages and emit concise,
/// concrete 1-line remediation tips (including `rattle_proof_kit` + `maraca lemmas`).
pub fn diagnose_antt_output(output: &str) -> Vec<String> {
    let lower = output.to_ascii_lowercase();
    let mut hints = Vec::new();
    let mut push = |s: &str| {
        if !hints.iter().any(|h: &String| h == s) {
            hints.push(s.to_string());
        }
    };

    if lower.contains("limit of case splits") || lower.contains("case split limit") {
        push("Case-split blowup: factor the multi-branch spec call into a helper lemma parameterized by its `Option`/result so `grind only (...)` never unfolds every branch inside a loop invariant.");
    }
    if lower.contains("did not look into") {
        push("Opaque spec in `grind`: list the mentioned spec/helper explicitly in `grind only (fn_a, fn_b)` or `unfold` it first.");
    }
    if lower.contains("not a constructor in scope") || lower.contains("not in scope") {
        push("Missing AnTT symbol: add `from native.List use ...` / `from Rattle.<dep>.specs.Lib use ...`, or search available lemmas with `maraca lemmas <query>`.");
    }
    if lower.contains("native-extensions") || lower.contains("prim.native") {
        push("Native Nat/List extension missing: in a proof root's `antt-project.json`, set `\"native-extensions\": [\"nat\"]` and `\"mounts\": {\"std\": \"../antt/lib\", \"native\": \"../antt/lib/native\"}`.");
    }
    if lower.contains("loop-") && lower.contains("preserved") {
        push("Loop invariant preservation failed: strengthen `invariant { ... }` with the exact index/slice relation needed by the next step. Reusable List/Nat/endianness lemmas are available via `maraca add --root rattle_proof_kit`.");
    }
    if lower.contains("overflow_") || lower.contains("in_bounds") || lower.contains("index out of bounds") {
        push("Arithmetic/bounds goal failed: add a `requires { ... }` precondition or loop invariant bounding the index/accumulator strictly below the integer/slice limit.");
    }
    if lower.contains("lets it panic") {
        push("Totality check: mark helper functions/types `#[total]` or add `#![total(derives)]` at the top of `src/lib.rt`.");
    }
    hints
}

/// Render the human-readable certificate.
pub fn render_certificate(cert: &Certificate) -> String {
    let bar = "=".repeat(62);
    let mut out = String::new();
    out.push_str(&format!("\n{}\n", bar));
    out.push_str("          MARACA VERIFICATION CERTIFICATE\n");
    out.push_str(&format!("{}\n", bar));
    out.push_str(&format!(
        "  Seed:            {} v{}\n",
        cert.seed, cert.version
    ));
    let status_line = if !cert.is_valid() {
        "NOT VERIFIED ✘".to_string()
    } else {
        match cert.proof_tier.as_str() {
            "full_spec" => "★ FULL SPEC (full_spec) ✔".to_string(),
            "proof_root" => "⊢ PROOF ROOT (proof_root) ✔".to_string(),
            "verified_bin" => "✓ VERIFIED BINARY (verified_bin) ✔".to_string(),
            "partial_spec" => format!(
                "◐ {} (partial_spec)",
                if cert.proof_tier_label.is_empty() {
                    "PARTIAL SPEC"
                } else {
                    &cert.proof_tier_label
                }
            ),
            "partial_functional" => "◐ PARTIAL FUNCTIONAL (partial_functional)".to_string(),
            "total_safe" => "✓ TOTAL & PANIC-FREE (total_safe)".to_string(),
            "memory_safe_io" => "◈ MEMORY SAFE (memory_safe_io)".to_string(),
            "unproved_bin" => "⚠ COMPILED · UNPROVED (unproved_bin)".to_string(),
            "" => "◈ MEMORY SAFE".to_string(),
            other => format!("{} ({})", cert.proof_tier_label, other),
        }
    };
    out.push_str(&format!("  Status:          {}\n", status_line));
    out.push_str(&format!("{}\n", bar));
    if !cert.proof_tier.is_empty() {
        out.push_str(&format!(
            "  proof tier       : {} ({})\n",
            cert.proof_tier_label, cert.proof_tier
        ));
    }
    out.push_str(&format!(
        "  proved           : {}\n",
        cert.proved
    ));
    out.push_str(&format!("  axioms           : {}\n", cert.axioms));
    out.push_str(&format!(
        "  unproved modules : {}\n",
        cert.unproved_modules
    ));
    out.push_str(&format!("  proof holes      : {}\n", cert.proof_holes));
    out.push_str(&format!("  spec files       : {}\n", cert.spec_files));
    out.push_str(&format!("  proof files      : {}\n", cert.proof_files));
    out.push_str(&format!(
        "  tests passed     : {}\n",
        cert.tests_passed
    ));
    out.push_str(&format!(
        "  bazel build      : {}\n",
        if cert.build_ok { "ok" } else { "FAILED" }
    ));
    out.push_str(&format!(
        "  bazel test       : {}\n",
        if cert.test_ok { "ok" } else { "FAILED" }
    ));
    out.push_str(&format!(
        "  rattle version   : {}\n",
        cert.rattle_version
    ));
    out.push_str(&format!(
        "  compiler sha256  : {}\n",
        cert.compiler_sha256
    ));
    out.push_str(&format!("  verified at      : {}\n", cert.verified_at));
    if !cert.failures.is_empty() {
        out.push_str(&format!("{}\n", bar));
        for f in &cert.failures {
            out.push_str(&format!("  ✘ {}\n", f));
        }
    }
    out.push_str(&format!("{}\n", bar));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;

    #[test]
    fn detects_proof_holes() {
        let clean = "theorem foo : True\nproof\n  intro x\n  trivial\n";
        assert_eq!(audit_contents(clean).proof_holes, 0);

        let holed = "theorem bar : True\nproof\n  ?\n";
        assert_eq!(audit_contents(holed).proof_holes, 1);

        // `?` glued to an identifier or operator (e.g. `a?b`, `◌<?◌`, `◌≤?◌`) is not a hole; `exact ?` is.
        assert_eq!(audit_contents("check a?b\n").proof_holes, 0);
        assert_eq!(audit_contents("infix 40 ◌<?◌\nabbrev pub ◌≤?◌ : ℕ → ℕ → Bool\n").proof_holes, 0);
        assert_eq!(audit_contents("exact ?\n").proof_holes, 1);
        assert_eq!(audit_contents("exact ? goal\n").proof_holes, 1);
    }

    #[test]
    fn comments_ignored() {
        let text = "-- axiom of choice, we promise\ntheorem t : True := ? -- hole\n";
        let a = audit_contents(text);
        // The `axiom` word is inside a comment -> not counted.
        assert_eq!(a.axioms, 0);
        assert_eq!(a.proof_holes, 1);
    }

    #[test]
    fn counts_axioms_and_unproved() {
        let a = audit_contents("admit axiom sorry_count\naxiom nat_zero : Nat\n");
        assert_eq!(a.axioms, 2);
        let u = audit_contents("module Foo\nproved = False\n");
        assert_eq!(u.unproved_modules, 1);
        assert!(u.proved() == false);
    }

    #[test]
    fn proved_flag() {
        let mut a = Audit::default();
        assert!(a.proved());
        a.axioms = 1;
        assert!(!a.proved());
    }

    #[test]
    fn audit_project_counts_spec_and_proof_files() {
        let d = std::env::temp_dir().join("maraca-test-audit");
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("specs")).unwrap();
        fs::create_dir_all(d.join("proofs")).unwrap();
        fs::create_dir_all(d.join("bazel-out/specs")).unwrap();
        fs::write(d.join("specs/Lib.antt"), "spec here\n").unwrap();
        fs::write(d.join("proofs/Lib.antt"), "proof here\n").unwrap();
        fs::write(d.join("bazel-out/specs/Junk.antt"), "junk ?\n").unwrap();
        let a = audit_project(&d).unwrap();
        assert_eq!(a.spec_files, 1);
        assert_eq!(a.proof_files, 1);
        assert_eq!(a.proof_holes, 0); // bazel-out excluded
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn counts_passed_tests() {
        let out = "//t:a_test PASSED in 0.1s\n//t:b_test PASSED in 0.2s\n//t:a_test PASSED in 0.1s\n//t:lib build clean\n";
        assert_eq!(count_passed_tests(out), 2);
        assert_eq!(count_passed_tests("nothing"), 0);
    }

    #[test]
    fn certificate_rendering_and_json() {
        let cert = Certificate {
            seed: "fin_money".into(),
            version: "0.1.0".into(),
            proved: true,
            axioms: 0,
            unproved_modules: 0,
            proof_holes: 0,
            spec_files: 1,
            proof_files: 1,
            tests_passed: 3,
            rattle_version: "0.1.0".into(),
            compiler_sha256: "ab".into(),
            verified_at: Timestamp::now().to_string(),
            build_ok: true,
            test_ok: true,
            proof_tier: "full_spec".into(),
            proof_tier_label: "Fully Spec-Verified".into(),
            failures: vec![],
        };
        assert!(cert.is_valid());
        let text = render_certificate(&cert);
        assert!(text.contains("FULL SPEC"));
        assert!(text.contains("fin_money"));
        let json = serde_json::to_string(&cert).unwrap();
        assert!(json.contains("\"proved\":true"));

        let mut bad = cert.clone();
        bad.axioms = 2;
        bad.failures.push("2 axioms admitted".into());
        assert!(!bad.is_valid());
        assert!(render_certificate(&bad).contains("NOT VERIFIED"));
    }

    #[test]
    fn brief_diagnostics_strips_antt_state_dumps() {
        let raw = "INFO: Analyzed 7 targets\n\
error: `foo` has goals that its tactic doesn't prove\n\
   --> src/lib.rt:42:1\n\
    |\n\
42  | fn foo() {\n\
    | ^\n\
    given loop-i : foo-loop-i -> Type\n\
      target-width : address_space target = 2 ^ 64\n\
      ranges : { huge_dump : ... }\n\
    goal overflow_add-x, line 45 : (x + 1) < (2 ^ 32)\n\
    the contract of the derived `A::eq` lets it panic\n\
    to rule that out, mark `A` `#[total]`, or start the crate with `#![total(derives)]`\n\
found 1 error\n";
        let brief = extract_brief_diagnostics(raw);
        assert!(brief.contains("error: `foo`"));
        assert!(brief.contains("src/lib.rt:42:1"));
        assert!(brief.contains("goal overflow_add-x"));
        assert!(brief.contains("#![total(derives)]"));
        assert!(!brief.contains("target-width"));
        assert!(!brief.contains("huge_dump"));
        assert!(brief.contains("maraca proof hints:"));
        assert!(brief.contains("Arithmetic/bounds goal failed"));
        assert!(brief.contains("Totality check:"));
    }

    #[test]
    fn smart_antt_diagnostics_match_common_failures() {
        let h = diagnose_antt_output(
            "error: reached the limit of case splits in validate-loop-rem-preserved; grind did not look into decode_head_spec",
        );
        assert!(h.iter().any(|s| s.contains("Case-split blowup")));
        assert!(h.iter().any(|s| s.contains("Opaque spec in `grind`")));
        assert!(h.iter().any(|s| s.contains("rattle_proof_kit")));
    }

    #[test]
    fn compiler_sha_missing_binary() {
        let d = std::env::temp_dir().join("maraca-test-compiler");
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        // No build/rattle -> empty digest.
        assert_eq!(
            compiler_sha256(&d).unwrap(),
            crate::archive::hash_bytes(b"")
        );
        fs::create_dir_all(d.join("build")).unwrap();
        fs::write(d.join("build/rattle"), b"bin").unwrap();
        assert_eq!(
            compiler_sha256(&d).unwrap(),
            crate::archive::hash_bytes(b"bin")
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn recheck_core_orders_multicrate_stdlib_and_native_verdict() {
        // Regression test for issue #2 follow-up:
        // 1. Multi-crate topological ordering (gate_text before gate_glob, unicode before aggregate)
        // 2. Unpacked stdlib .cache discovery under rattle_dir (core, std)
        // 3. Native <exe>.cache verdict directories placed last (not grouped with contracts)
        let root = std::env::temp_dir().join("maraca-test-recheck-order");
        let _ = fs::remove_dir_all(&root);
        let proj = root.join("proj");
        let rattle = root.join("rattle");

        let write_oantt = |dir: &Path, file: &str, module: &str, imports: &[&str]| {
            fs::create_dir_all(dir).unwrap();
            let mut body = format!("--@ antt-checked 98\n--@ module {module}\n");
            for imp in imports {
                body.push_str(&format!("--@ import {imp} - -\n"));
            }
            body.push_str("--@ body 0\n");
            fs::write(dir.join(file), body).unwrap();
        };

        // Toolchain: checked_linux_logic + unpacked stdlib caches under rattle_dir/bazel-bin/library
        let logic = rattle.join("bazel-bin/bazel/checked_linux_logic");
        write_oantt(&logic, "RattleGlue.Logic.oantt", "RattleGlue.Logic", &[]);

        let core_c = rattle.join("bazel-bin/library/core/core.contracts.cache");
        write_oantt(
            &core_c,
            "Rattle-core-crate-declarations.oantt",
            "Rattle-core-crate-declarations",
            &["RattleGlue.Logic"],
        );
        let std_t = rattle.join("bazel-bin/library/std/std.theorem.cache");
        write_oantt(
            &std_t,
            "Rattle-std-crate-gathered.oantt",
            "Rattle-std-crate-gathered",
            &["Rattle-core-crate-declarations"],
        );

        // Project: alphabetically inverted crate names (gate_glob < gate_text, aggregate < unicode)
        // plus a native verdict cache named `gate.cache` (NOT `.verdict.cache`).
        let gate_glob_c = proj.join("target/maraca/deps/gate_glob/gate_glob.contracts.cache");
        write_oantt(
            &gate_glob_c,
            "Rattle-gate_glob-contracts.oantt",
            "Rattle-gate_glob-contracts",
            &["Rattle-gate_text-contracts", "Rattle-core-crate-declarations"],
        );
        let gate_text_c = proj.join("target/maraca/deps/gate_text/gate_text.contracts.cache");
        write_oantt(
            &gate_text_c,
            "Rattle-gate_text-contracts.oantt",
            "Rattle-gate_text-contracts",
            &["Rattle-core-crate-declarations"],
        );
        let agg_c = proj.join("target/maraca/crate/aggregate.contracts.cache");
        write_oantt(
            &agg_c,
            "Rattle-aggregate-contracts.oantt",
            "Rattle-aggregate-contracts",
            &["Rattle-unicode-contracts", "Rattle-gate_glob-contracts"],
        );
        let uni_c = proj.join("target/maraca/deps/unicode/unicode.contracts.cache");
        write_oantt(
            &uni_c,
            "Rattle-unicode-contracts.oantt",
            "Rattle-unicode-contracts",
            &["Rattle-core-crate-declarations"],
        );
        let verdict = proj.join("target/maraca/crate/gate.cache");
        write_oantt(
            &verdict,
            "Program-gate.oantt",
            "Program-gate",
            &["Rattle-aggregate-contracts", "Rattle-std-crate-gathered"],
        );

        let (inputs, skipped) = collect_antt_core_inputs(&proj, Some(&rattle));
        assert!(skipped.is_empty(), "expected no skipped dirs when stdlib caches exist, got {skipped:?}");

        let pos = |p: &Path| {
            inputs
                .iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("missing {} in {inputs:?}", p.display()))
        };
        assert_eq!(pos(&logic), 0, "logic must be first");
        assert!(pos(&core_c) < pos(&std_t), "core must precede std");
        assert!(pos(&core_c) < pos(&gate_text_c), "stdlib must precede crates");
        assert!(pos(&gate_text_c) < pos(&gate_glob_c), "gate_text must precede gate_glob");
        assert!(pos(&uni_c) < pos(&agg_c), "unicode must precede aggregate");
        assert!(pos(&gate_glob_c) < pos(&agg_c), "gate_glob must precede aggregate");
        assert_eq!(pos(&verdict), inputs.len() - 1, "native <exe>.cache verdict must be last");

        let _ = fs::remove_dir_all(&root);
    }
}