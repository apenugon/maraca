//! Native direct Rattle driver for BOTH x86-64 Linux AND Apple Silicon macOS —
//! ZERO Bazel, ZERO Homebrew, ZERO Rust, ZERO Python, ZERO zstd, ZERO tar, ZERO bash.
//!
//! - On x86-64 Linux: invokes the static Stage-5 `build/rattle` (and `antt` for roots)
//!   directly, writing proved static x86-64 ELF executables to `<project>/target/maraca/`.
//! - On Apple Silicon macOS (`aarch64-darwin`): invokes native arm64 `rattle`, `mirc`,
//!   `antt`, and Apple Xcode CLT `clang` directly, writing native arm64 Mach-O
//!   executables to `<project>/target/maraca/`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::lockfile::Resolution;
use crate::manifest::{Manifest, SeedKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformKind {
    LinuxX86_64,
    MacosArm64,
}

#[derive(Debug, Clone)]
pub struct ToolchainLayout {
    pub platform: PlatformKind,
    pub tc_dir: PathBuf,
    pub rattle_root: PathBuf,
    pub antt_root: PathBuf,
    pub x86_model_dir: PathBuf,
    pub rattle_bin: PathBuf,
    pub antt_bin: PathBuf,
    pub mirc_bin: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
    /// Prebuilt `std/` directory in a `rattle-foundation/rattle` package layout (`docs/package-layout.md`).
    pub rf_std_dir: Option<PathBuf>,
    /// Prebuilt `prove/` kit directory in a `rattle-foundation/rattle` Linux package layout.
    pub rf_prove_dir: Option<PathBuf>,
}

struct StdlibSpec {
    name: &'static str,
    deps: &'static [&'static str],
    type_depth: Option<u32>,
}

const STDLIB_SPECS: &[StdlibSpec] = &[
    StdlibSpec {
        name: "core",
        deps: &[],
        type_depth: Some(2),
    },
    StdlibSpec {
        name: "os",
        deps: &["core"],
        type_depth: Some(1),
    },
    StdlibSpec {
        name: "access",
        deps: &["core", "os"],
        type_depth: Some(0),
    },
    StdlibSpec {
        name: "global",
        deps: &["core"],
        type_depth: None,
    },
    StdlibSpec {
        name: "alloc",
        deps: &["core", "global"],
        type_depth: Some(6),
    },
    StdlibSpec {
        name: "heap",
        deps: &["core", "os", "access"],
        type_depth: Some(4),
    },
    StdlibSpec {
        name: "std",
        deps: &["core", "os", "access", "global", "alloc", "heap"],
        type_depth: Some(9),
    },
];

const STDLIB_NAMES: &[&str] = &["core", "os", "access", "global", "alloc", "heap", "std"];

/// Exact library list matching `@rattle//bazel:BUILD.bazel` (`logic` + `linux_logic`).
/// Entries starting with `antt/` resolve under `layout.antt_root`; `"@call_table"`
/// resolves to `<native_cache>/call_table/src`; all others resolve under `layout.rattle_root`.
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

/// Detect the active toolchain's native layout for the current host platform.
pub fn detect_layout(tc_dir: &Path) -> Option<ToolchainLayout> {
    let tc_dir_owned = fs::canonicalize(tc_dir).unwrap_or_else(|_| tc_dir.to_path_buf());
    let tc_dir = tc_dir_owned.as_path();
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        let rattle_bin = tc_dir.join("build/rattle");
        if rattle_bin.is_file() && tc_dir.join("build/checked").is_dir() {
            let antt_bin = tc_dir.join("build/cargo/release/antt");
            let antt_root = if tc_dir.join("antt/lib").is_dir() {
                tc_dir.join("antt")
            } else {
                tc_dir
                    .parent()
                    .map(|p| p.join("antt"))
                    .filter(|p| p.join("lib").is_dir())
                    .unwrap_or_else(|| tc_dir.join("antt"))
            };
            let x86_model_dir = if tc_dir.join("x86-model").is_dir() {
                tc_dir.join("x86-model")
            } else {
                tc_dir
                    .parent()
                    .map(|p| p.join("x86-model"))
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| tc_dir.join("x86-model"))
            };
            return Some(ToolchainLayout {
                platform: PlatformKind::LinuxX86_64,
                tc_dir: tc_dir.to_path_buf(),
                rattle_root: tc_dir.to_path_buf(),
                antt_root,
                x86_model_dir,
                rattle_bin,
                antt_bin,
                mirc_bin: None,
                runtime_dir: None,
                rf_std_dir: None,
                rf_prove_dir: None,
            });
        }

        // `rattle-foundation/rattle` Linux package layout (`docs/package-layout.md`):
        // `<root>/rattle`, `<root>/std/`, optional `<root>/antt`, optional `<root>/prove/`.
        let rf_candidates: Vec<PathBuf> = vec![
            tc_dir.to_path_buf(),
            tc_dir.join("rattle-x86_64-linux"),
        ];
        for rf_root in rf_candidates {
            let rf_rattle = rf_root.join("rattle");
            let rf_std = rf_root.join("std");
            if rf_rattle.is_file() && rf_std.is_dir() {
                let rf_prove = rf_root.join("prove");
                let rf_prove_dir = if rf_prove.join("prebuilt/checked_logic").is_dir() {
                    Some(rf_prove)
                } else {
                    None
                };
                let antt_bin = rf_root.join("antt");
                let antt_root = if rf_root.join("lib").is_dir() {
                    rf_root.clone()
                } else {
                    rf_root.join("antt")
                };
                return Some(ToolchainLayout {
                    platform: PlatformKind::LinuxX86_64,
                    tc_dir: tc_dir.to_path_buf(),
                    rattle_root: rf_root.clone(),
                    antt_root,
                    x86_model_dir: rf_root.join("x86-model"),
                    rattle_bin: rf_rattle,
                    antt_bin,
                    mirc_bin: None,
                    runtime_dir: None,
                    rf_std_dir: Some(rf_std),
                    rf_prove_dir,
                });
            }
        }
    }

    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        let rattle_root = if tc_dir.join("rattle/build/native/rattle").is_file() {
            tc_dir.join("rattle")
        } else if tc_dir.join("build/native/rattle").is_file() {
            tc_dir.to_path_buf()
        } else {
            return None;
        };
        let rattle_bin = rattle_root.join("build/native/rattle");
        let mirc_bin = rattle_root.join("build/mirc/release/mirc");
        let runtime_dir = rattle_root.join("macos/runtime");
        if !rattle_bin.is_file() || !mirc_bin.is_file() || !runtime_dir.is_dir() {
            return None;
        }
        let antt_bin = rattle_root.join("build/cargo/release/antt");
        let antt_root = if tc_dir.join("antt/lib").is_dir() {
            tc_dir.join("antt")
        } else if rattle_root.join("antt/lib").is_dir() {
            rattle_root.join("antt")
        } else {
            rattle_root
                .parent()
                .map(|p| p.join("antt"))
                .filter(|p| p.join("lib").is_dir())
                .unwrap_or_else(|| tc_dir.join("antt"))
        };
        let x86_model_dir = if tc_dir.join("x86-model").is_dir() {
            tc_dir.join("x86-model")
        } else if rattle_root.join("build/x86-model").is_dir() {
            rattle_root.join("build/x86-model")
        } else if rattle_root.join("x86-model").is_dir() {
            rattle_root.join("x86-model")
        } else {
            rattle_root
                .parent()
                .map(|p| p.join("x86-model"))
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| tc_dir.join("x86-model"))
        };
        return Some(ToolchainLayout {
            platform: PlatformKind::MacosArm64,
            tc_dir: tc_dir.to_path_buf(),
            rattle_root,
            antt_root,
            x86_model_dir,
            rattle_bin,
            antt_bin,
            mirc_bin: Some(mirc_bin),
            runtime_dir: Some(runtime_dir),
            rf_std_dir: None,
            rf_prove_dir: None,
        });
    }

    None
}

/// Whether we can build/verify/run/test this project directly without Bazel.
pub fn can_use_native(rattle_dir: &Path, root: &Path, m: &Manifest) -> bool {
    if std::env::var("MARACA_USE_BAZEL").ok().as_deref() == Some("1") {
        return false;
    }
    let Some(layout) = detect_layout(rattle_dir) else {
        return false;
    };
    if m.seed.kind == SeedKind::Root {
        if !layout.antt_bin.is_file() || !layout.antt_root.join("lib").is_dir() {
            return false;
        }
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
    pub rts: Option<PathBuf>,
    pub mir: Option<PathBuf>,
    pub contracts: Option<PathBuf>,
    pub theorem: Option<PathBuf>,
    pub is_stdlib: bool,
}

/// Typed error distinguishing a genuine Rattle compiler / AnTT proof rejection
/// (non-zero exit from an executed `rattle` step) from infrastructure failures
/// (missing toolchain, failed spawn, I/O errors).
#[derive(Debug)]
struct RattleStepFailed(String);

impl std::fmt::Display for RattleStepFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RattleStepFailed {}

#[derive(Debug)]
pub struct NativeRunResult {
    pub ok: bool,
    pub binary_path: Option<PathBuf>,
    pub tests_passed: u32,
    pub tests_failed: u32,
    pub output: String,
}

struct NativeCache {
    layout: ToolchainLayout,
    #[allow(dead_code)]
    cache_dir: PathBuf,
    checked_logic: PathBuf,
    checked_linux_logic: PathBuf,
    logic_hashes: PathBuf,
    linux_logic_hashes: PathBuf,
    call_table_src: PathBuf,
    /// Optional explicit `--logic NAME=DIR` tables parsed from `prove/recipe.json`
    /// in a `rattle-foundation/rattle` package layout: `(logic_libs, linux_logic_libs)`.
    custom_logic: Option<(Vec<(String, PathBuf)>, Vec<(String, PathBuf)>)>,
    stdlib: BTreeMap<String, CrateOutputs>,
}

impl NativeCache {
    fn resolve_logic_dir(&self, rel: &str) -> PathBuf {
        if rel == "@call_table" {
            self.call_table_src.clone()
        } else if let Some(rest) = rel.strip_prefix("antt/") {
            self.layout.antt_root.join(rest)
        } else {
            self.layout.rattle_root.join(rel)
        }
    }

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
        if let Some((ref base_libs, ref linux_libs)) = self.custom_logic {
            let libs = if linux { linux_libs } else { base_libs };
            for (name, dir) in libs {
                args.push("--logic".into());
                args.push(format!("{}={}", name, dir.display()));
            }
            return args;
        }
        for &(name, rel) in LOGIC_LIBRARIES {
            let dir = self.resolve_logic_dir(rel);
            args.push("--logic".into());
            args.push(format!("{}={}", name, dir.display()));
        }
        if linux {
            let (name, rel) = LINUX_HOST_LIB;
            args.push("--logic".into());
            args.push(format!("{}={}", name, self.resolve_logic_dir(rel).display()));
        }
        args
    }
}

/// Extract `(logic_libs, linux_logic_libs)` `--logic NAME=<prove>/source/<rel>`
/// pairs directly from a `rattle-foundation/rattle` `prove/recipe.json`.
fn parse_rf_recipe_logic(
    prove_dir: &Path,
) -> Result<(Vec<(String, PathBuf)>, Vec<(String, PathBuf)>)> {
    let recipe_path = prove_dir.join("recipe.json");
    let text = fs::read_to_string(&recipe_path)
        .with_context(|| format!("reading {}", recipe_path.display()))?;
    let steps: Vec<serde_json::Value> = serde_json::from_str(&text)
        .with_context(|| format!("parsing {}", recipe_path.display()))?;
    let source_dir = prove_dir.join("source");

    let extract = |label: &str| -> Result<Vec<(String, PathBuf)>> {
        let step = steps
            .iter()
            .find(|s| {
                s.get("mnemonic").and_then(|v| v.as_str()) == Some("RattleLogic")
                    && s.get("label").and_then(|v| v.as_str()) == Some(label)
            })
            .with_context(|| format!("missing RattleLogic step `{}` in {}", label, recipe_path.display()))?;
        let args = step
            .get("args")
            .and_then(|v| v.as_array())
            .with_context(|| format!("missing args array for `{}` in {}", label, recipe_path.display()))?;
        let mut out = Vec::new();
        let mut i = 0;
        while i + 1 < args.len() {
            if args[i].as_str() == Some("--logic") {
                if let Some(kv) = args[i + 1].as_str() {
                    if let Some((name, rel)) = kv.split_once('=') {
                        out.push((name.to_string(), source_dir.join(rel)));
                    }
                }
                i += 2;
            } else {
                i += 1;
            }
        }
        Ok(out)
    };

    Ok((
        extract("//bazel:checked_logic")?,
        extract("//bazel:checked_linux_logic")?,
    ))
}

fn ensure_rf_linux_native_cache(layout: &ToolchainLayout) -> Result<NativeCache> {
    let std_dir = layout
        .rf_std_dir
        .as_ref()
        .context("missing std/ in rattle-foundation layout")?;
    let prove_dir = layout.rf_prove_dir.clone();

    let (checked_logic, checked_linux_logic, logic_hashes, linux_logic_hashes, custom_logic) =
        if let Some(ref pdir) = prove_dir {
            let parsed = parse_rf_recipe_logic(pdir)?;
            (
                pdir.join("prebuilt/checked_logic"),
                pdir.join("prebuilt/checked_linux_logic"),
                pdir.join("logic.hashes"),
                pdir.join("linux_logic.hashes"),
                Some(parsed),
            )
        } else {
            (
                layout.rattle_root.join("prove/prebuilt/checked_logic"),
                layout.rattle_root.join("prove/prebuilt/checked_linux_logic"),
                layout.rattle_root.join("prove/logic.hashes"),
                layout.rattle_root.join("prove/linux_logic.hashes"),
                None,
            )
        };

    let mut stdlib = BTreeMap::new();
    for spec in STDLIB_SPECS {
        let name = spec.name;
        let rts_path = {
            let s = std_dir.join(format!("{}.rts", name));
            if s.exists() {
                s
            } else {
                std_dir.join(format!("{}.rto", name))
            }
        };
        let (contracts, theorem) = if let Some(ref pdir) = prove_dir {
            let lib_dir = pdir.join("prebuilt/library").join(name);
            let c = lib_dir.join(format!("{}.contracts", name));
            let t = lib_dir.join(format!("{}.theorem", name));
            (c.is_file().then_some(c), t.is_file().then_some(t))
        } else {
            (None, None)
        };
        stdlib.insert(
            name.to_string(),
            CrateOutputs {
                name: name.to_string(),
                rti: std_dir.join(format!("{}.rti", name)),
                rtc: std_dir.join(format!("{}.rtc", name)),
                rtb: std_dir.join(format!("{}.rtb", name)),
                rtg: std_dir.join(format!("{}.rtg", name)),
                rts: Some(rts_path),
                mir: None,
                contracts,
                theorem,
                is_stdlib: true,
            },
        );
    }

    Ok(NativeCache {
        layout: layout.clone(),
        cache_dir: layout.rattle_root.clone(),
        checked_logic,
        checked_linux_logic,
        logic_hashes,
        linux_logic_hashes,
        call_table_src: layout.rattle_root.join("prove/source"),
        custom_logic,
        stdlib,
    })
}

/// Prepare (or reuse) `<tc_dir>/native-cache/` containing stdlib build artifacts
/// and (when `need_proofs` is true) checked logic + stdlib contracts/theorems.
fn ensure_native_cache(
    layout: &ToolchainLayout,
    need_proofs: bool,
    verbose: bool,
) -> Result<NativeCache> {
    match layout.platform {
        PlatformKind::LinuxX86_64 => {
            if layout.rf_std_dir.is_some() {
                ensure_rf_linux_native_cache(layout)
            } else {
                ensure_linux_native_cache(layout, verbose)
            }
        }
        PlatformKind::MacosArm64 => ensure_macos_native_cache(layout, need_proofs, verbose),
    }
}

/// Compute a composite integrity key for `native-cache` covering the compiler,
/// proof checker, model lock, pre-checked bundles, and stdlib sources so any
/// toolchain component change invalidates cached `.ready` artifacts.
fn compute_native_cache_key(layout: &ToolchainLayout) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"maraca-native-cache-v2\0");
    h.update(b"rattle:");
    h.update(crate::archive::hash_file(&layout.rattle_bin)?.as_bytes());
    h.update(b"\0");
    if layout.antt_bin.is_file() {
        h.update(b"antt:");
        h.update(crate::archive::hash_file(&layout.antt_bin)?.as_bytes());
        h.update(b"\0");
    }
    if let Some(ref mirc) = layout.mirc_bin {
        if mirc.is_file() {
            h.update(b"mirc:");
            h.update(crate::archive::hash_file(mirc)?.as_bytes());
            h.update(b"\0");
        }
    }
    let model_lock = layout.rattle_root.join("logic/linux/table/model.lock");
    if model_lock.is_file() {
        h.update(b"model.lock:");
        h.update(crate::archive::hash_file(&model_lock)?.as_bytes());
        h.update(b"\0");
    }
    let recipe = layout.rattle_root.join("prove/recipe.json");
    if recipe.is_file() {
        h.update(b"recipe.json:");
        h.update(crate::archive::hash_file(&recipe)?.as_bytes());
        h.update(b"\0");
    }
    let checked_dir = layout.rattle_root.join("build/checked");
    if checked_dir.is_dir() {
        let mut tars: Vec<PathBuf> = fs::read_dir(&checked_dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tar"))
            .collect();
        tars.sort();
        for tar in tars {
            if let Some(name) = tar.file_name().and_then(|n| n.to_str()) {
                h.update(b"tar:");
                h.update(name.as_bytes());
                h.update(b"=");
                h.update(crate::archive::hash_file(&tar)?.as_bytes());
                h.update(b"\0");
            }
        }
    }
    let lib_dir = layout.rattle_root.join("library");
    if lib_dir.is_dir() {
        let mut lib_files: Vec<PathBuf> = Vec::new();
        for entry in walkdir::WalkDir::new(&lib_dir)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            let p = entry.path();
            if entry.file_type().is_file()
                && matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("rt" | "rs" | "antt")
                )
            {
                lib_files.push(p.to_path_buf());
            }
        }
        lib_files.sort();
        for lf in lib_files {
            if let Ok(rel) = lf.strip_prefix(&lib_dir) {
                h.update(b"lib:");
                h.update(rel.to_string_lossy().replace('\\', "/").as_bytes());
                h.update(b"=");
                h.update(crate::archive::hash_file(&lf)?.as_bytes());
                h.update(b"\0");
            }
        }
    }
    Ok(hex::encode(h.finalize()))
}

fn ensure_linux_native_cache(layout: &ToolchainLayout, verbose: bool) -> Result<NativeCache> {
    let cache_key = compute_native_cache_key(layout)?;
    let cache_dir = layout.tc_dir.join("native-cache");
    let ready_file = cache_dir.join(".ready");
    let checked_logic = cache_dir.join("bazel/checked_logic");
    let checked_linux_logic = cache_dir.join("bazel/checked_linux_logic");
    let logic_hashes = cache_dir.join("logic.hashes");
    let linux_logic_hashes = cache_dir.join("linux_logic.hashes");
    let call_table_src = cache_dir.join("call_table/src");

    let already_ready = fs::read_to_string(&ready_file)
        .ok()
        .map(|s| s.trim() == cache_key)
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
        let checked_dir = layout.rattle_root.join("build/checked");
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
        build_call_table(&layout.rattle_root, &layout.x86_model_dir, &call_table_src)?;

        // 3. Compute exact logic.hashes and linux_logic.hashes (matching bazel/hash_library.sh)
        write_logic_hashes(layout, &call_table_src, &logic_hashes, &linux_logic_hashes)?;

        // 4. Build .rti / .rtc / .rtb / .rtg / .rts for the 7 stdlib crates once.
        let mut built_lib: BTreeMap<String, (PathBuf, PathBuf, PathBuf)> = BTreeMap::new();
        for spec in STDLIB_SPECS {
            let name = spec.name;
            let deps = spec.deps;
            let out_dir = cache_dir.join("library").join(name);
            fs::create_dir_all(&out_dir)?;
            let root_rt = layout.rattle_root.join("library").join(name).join("src/lib.rt");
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
            let (ok, out) = run_rattle(&layout.rattle_bin, &iface_args)?;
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
            let (ok, out) = run_rattle(&layout.rattle_bin, &body_args)?;
            if !ok {
                bail!("native stdlib bodies ({}) failed:\n{}", name, out);
            }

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
            let (ok, out) = run_rattle(&layout.rattle_bin, &obj_args)?;
            if !ok {
                bail!("native stdlib object ({}) failed:\n{}", name, out);
            }

            built_lib.insert(name.to_string(), (rti, rtc, rtg));
        }

        fs::write(&ready_file, format!("{}\n", cache_key))?;
    }

    let mut stdlib = BTreeMap::new();
    for spec in STDLIB_SPECS {
        let name = spec.name;
        let out_dir = cache_dir.join("library").join(name);
        let thm = out_dir.join(format!("{}.theorem", name));
        stdlib.insert(
            name.to_string(),
            CrateOutputs {
                name: name.to_string(),
                rti: out_dir.join(format!("{}.rti", name)),
                rtc: out_dir.join(format!("{}.rtc", name)),
                rtb: out_dir.join(format!("{}.rtb", name)),
                rtg: out_dir.join(format!("{}.rtg", name)),
                rts: Some(out_dir.join(format!("{}.rts", name))),
                mir: None,
                contracts: Some(out_dir.join(format!("{}.contracts", name))),
                theorem: Some(thm),
                is_stdlib: true,
            },
        );
    }

    Ok(NativeCache {
        layout: layout.clone(),
        cache_dir,
        checked_logic,
        checked_linux_logic,
        logic_hashes,
        linux_logic_hashes,
        call_table_src,
        custom_logic: None,
        stdlib,
    })
}

fn ensure_macos_native_cache(
    layout: &ToolchainLayout,
    need_proofs: bool,
    verbose: bool,
) -> Result<NativeCache> {
    let cache_key = compute_native_cache_key(layout)?;
    let cache_dir = layout.tc_dir.join("native-cache");
    let compile_ready_file = cache_dir.join(".compile_ready");
    let proofs_ready_file = cache_dir.join(".proofs_ready");
    let checked_logic = cache_dir.join("bazel/checked_logic");
    let checked_linux_logic = cache_dir.join("bazel/checked_linux_logic");
    let logic_hashes = cache_dir.join("logic.hashes");
    let linux_logic_hashes = cache_dir.join("linux_logic.hashes");
    let call_table_src = cache_dir.join("call_table/src");

    // Phase 1: fast stdlib compile cache (.rti, .rtc, .rtb, .rtg, .mir) — takes ~2s once.
    let compile_ready = fs::read_to_string(&compile_ready_file)
        .ok()
        .map(|s| s.trim() == cache_key)
        .unwrap_or(false)
        && cache_dir.join("library/std/std.rti").is_file()
        && cache_dir.join("library/std/std.mir").is_file();

    if !compile_ready {
        if verbose {
            eprintln!("Initializing native Apple Silicon Rattle stdlib cache (one-time setup)...");
        }
        fs::create_dir_all(&cache_dir)?;

        let mut built_lib: BTreeMap<String, (PathBuf, PathBuf)> = BTreeMap::new();
        for spec in STDLIB_SPECS {
            let name = spec.name;
            let deps = spec.deps;
            let out_dir = cache_dir.join("library").join(name);
            fs::create_dir_all(&out_dir)?;
            let root_rt = layout.rattle_root.join("library").join(name).join("src/lib.rt");
            let rti = out_dir.join(format!("{}.rti", name));
            let rtc = out_dir.join(format!("{}.rtc", name));
            let rtb = out_dir.join(format!("{}.rtb", name));
            let rtg = out_dir.join(format!("{}.rtg", name));
            let mir = out_dir.join(format!("{}.mir", name));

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
                let (d_rti, d_rtc) = &built_lib[d];
                iface_args.push("--interface".into());
                iface_args.push(d_rti.to_string_lossy().into_owned());
                iface_args.push("--codegen-interface".into());
                iface_args.push(d_rtc.to_string_lossy().into_owned());
            }
            iface_args.push(root_rt.to_string_lossy().into_owned());
            let (ok, out) = run_rattle(&layout.rattle_bin, &iface_args)?;
            if !ok {
                bail!("native macOS stdlib interface ({}) failed:\n{}", name, out);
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
                let (d_rti, d_rtc) = &built_lib[d];
                body_args.push("--interface".into());
                body_args.push(d_rti.to_string_lossy().into_owned());
                body_args.push("--codegen-interface".into());
                body_args.push(d_rtc.to_string_lossy().into_owned());
            }
            body_args.push(root_rt.to_string_lossy().into_owned());
            let (ok, out) = run_rattle(&layout.rattle_bin, &body_args)?;
            if !ok {
                bail!("native macOS stdlib bodies ({}) failed:\n{}", name, out);
            }

            let mut mir_args = vec![
                "mir".to_string(),
                "--crate-name".into(),
                name.into(),
                "--library-crates".into(),
                lib_csv,
                "--output".into(),
                mir.to_string_lossy().into_owned(),
            ];
            for &d in deps {
                let (d_rti, d_rtc) = &built_lib[d];
                mir_args.push("--interface".into());
                mir_args.push(d_rti.to_string_lossy().into_owned());
                mir_args.push("--codegen-interface".into());
                mir_args.push(d_rtc.to_string_lossy().into_owned());
            }
            mir_args.push(root_rt.to_string_lossy().into_owned());
            let (ok, out) = run_rattle(&layout.rattle_bin, &mir_args)?;
            if !ok {
                bail!("native macOS stdlib mir ({}) failed:\n{}", name, out);
            }

            built_lib.insert(name.to_string(), (rti, rtc));
        }

        fs::write(&compile_ready_file, format!("{}\n", cache_key))?;
    }

    // Phase 2 (only when proving): checked_logic + stdlib contracts.
    if need_proofs {
        let proofs_ready = fs::read_to_string(&proofs_ready_file)
            .ok()
            .map(|s| s.trim() == cache_key)
            .unwrap_or(false)
            && checked_logic.is_dir()
            && logic_hashes.is_file()
            && cache_dir.join("library/std/std.contracts").is_file();

        if !proofs_ready {
            // Materialize RattleCallTable
            let prebuilt_ct = layout.rattle_root.join("build/call-table/src");
            if prebuilt_ct.is_dir() && !call_table_src.is_dir() {
                copy_dir_recursive(&prebuilt_ct, &call_table_src)?;
            } else if !call_table_src.is_dir() {
                build_call_table(&layout.rattle_root, &layout.x86_model_dir, &call_table_src)?;
            }

            write_logic_hashes(layout, &call_table_src, &logic_hashes, &linux_logic_hashes)?;

            // Check if pre-checked Apple Silicon logic + stdlib contracts were bundled in the archive!
            let bundled_checked = layout.rattle_root.join("build/checked");
            let bundled_logic = bundled_checked.join("bazel/checked_logic");
            let bundled_std_contracts = bundled_checked.join("library/std/std.contracts");
            if bundled_logic.is_dir() && bundled_std_contracts.is_file() {
                if verbose {
                    eprintln!("Unpacking pre-checked Apple Silicon Rattle proofs (one-time setup)...");
                }
                copy_dir_recursive(&bundled_checked, &cache_dir)?;
            } else {
                // Compute logic + stdlib contracts locally once and cache permanently.
                if !layout.antt_root.join("lib/src").is_dir() {
                    bail!(
                        "missing AnTT logic library sources at {}; re-run `maraca toolchain install 0.1.0 --target aarch64-darwin` to update to the latest bundle",
                        layout.antt_root.display()
                    );
                }
                let threads = std::thread::available_parallelism()
                    .map(|n| n.get().min(12))
                    .unwrap_or(4);

                eprintln!(
                    "First proof check on Apple Silicon: checking Rattle logic & stdlib contracts (cached once in {})...",
                    cache_dir.display()
                );

                // 1. Check `logic`
                if !checked_logic.is_dir() {
                    eprintln!("  [1/8] checking Rattle logic (42 AnTT libraries)...");
                    if let Some(p) = checked_logic.parent() {
                        fs::create_dir_all(p)?;
                    }
                    let mut l_args = vec![
                        "logic".to_string(),
                        "--crate-name".into(),
                        "logic".into(),
                        "--output".into(),
                        checked_logic.to_string_lossy().into_owned(),
                        "--threads".into(),
                        threads.to_string(),
                        "--logic-hashes".into(),
                        logic_hashes.to_string_lossy().into_owned(),
                    ];
                    for &(name, rel) in LOGIC_LIBRARIES {
                        let dir = if rel == "@call_table" {
                            call_table_src.clone()
                        } else if let Some(rest) = rel.strip_prefix("antt/") {
                            layout.antt_root.join(rest)
                        } else {
                            layout.rattle_root.join(rel)
                        };
                        l_args.push("--logic".into());
                        l_args.push(format!("{}={}", name, dir.display()));
                    }
                    let _ = fs::remove_dir_all(format!("{}.cache", checked_logic.display()));
                    let (ok, out) = run_rattle(&layout.rattle_bin, &l_args)?;
                    if !ok {
                        let first_line = fs::read_to_string(&logic_hashes)
                            .ok()
                            .and_then(|s| s.lines().next().map(|l| l.to_string()))
                            .unwrap_or_default();
                        bail!(
                            "checking Rattle logic failed:\n{}\n(logic.hashes line 1: {})\n(first --logic args: {:?})",
                            out,
                            first_line,
                            l_args.iter().take(16).collect::<Vec<_>>()
                        );
                    }
                    let _ = fs::remove_dir_all(format!("{}.cache", checked_logic.display()));
                }

                // 2. Check stdlib `.contracts` in topological order
                let mut logic_flag_vec = vec![
                    "--checked-logic".to_string(),
                    checked_logic.to_string_lossy().into_owned(),
                    "--logic-hashes".to_string(),
                    logic_hashes.to_string_lossy().into_owned(),
                ];
                for &(name, rel) in LOGIC_LIBRARIES {
                    let dir = if rel == "@call_table" {
                        call_table_src.clone()
                    } else if let Some(rest) = rel.strip_prefix("antt/") {
                        layout.antt_root.join(rest)
                    } else {
                        layout.rattle_root.join(rel)
                    };
                    logic_flag_vec.push("--logic".into());
                    logic_flag_vec.push(format!("{}={}", name, dir.display()));
                }

                for (idx, spec) in STDLIB_SPECS.iter().enumerate() {
                    let name = spec.name;
                    let out_dir = cache_dir.join("library").join(name);
                    let contracts_out = out_dir.join(format!("{}.contracts", name));
                    if contracts_out.is_file() {
                        continue;
                    }
                    eprintln!("  [{}/8] checking stdlib `{}` contracts...", idx + 2, name);
                    let crate_dir = layout.rattle_root.join("library").join(name);
                    let root_rt = crate_dir.join("src/lib.rt");

                    let mut lib_crates: Vec<&str> = spec.deps.to_vec();
                    lib_crates.push(name);
                    let lib_csv = lib_crates.join(",");

                    let mut c_args = vec![
                        "contracts".to_string(),
                        "--crate-name".into(),
                        name.into(),
                        "--library-crates".into(),
                        lib_csv,
                        "--output".into(),
                        contracts_out.to_string_lossy().into_owned(),
                        "--threads".into(),
                        threads.to_string(),
                    ];
                    if let Some(depth) = spec.type_depth {
                        c_args.push("--max-type-depth".into());
                        c_args.push(depth.to_string());
                    }
                    c_args.extend(logic_flag_vec.iter().cloned());
                    for &d in spec.deps {
                        let d_dir = cache_dir.join("library").join(d);
                        c_args.push("--interface".into());
                        c_args.push(d_dir.join(format!("{}.rti", d)).to_string_lossy().into_owned());
                        c_args.push("--codegen-interface".into());
                        c_args.push(d_dir.join(format!("{}.rtc", d)).to_string_lossy().into_owned());
                        c_args.push("--contracts".into());
                        c_args.push(
                            d_dir
                                .join(format!("{}.contracts", d))
                                .to_string_lossy()
                                .into_owned(),
                        );
                    }
                    for (rel, p) in collect_spec_and_impl_files(&crate_dir) {
                        c_args.push("--antt".into());
                        c_args.push(format!("{}={}", rel, p.display()));
                    }
                    c_args.push("--untracked".into());
                    c_args.push(root_rt.to_string_lossy().into_owned());
                    let _ = fs::remove_dir_all(format!("{}.cache", contracts_out.display()));
                    let (ok, out) = run_rattle(&layout.rattle_bin, &c_args)?;
                    if !ok {
                        bail!("checking stdlib `{}` contracts failed:\n{}", name, out);
                    }
                    let _ = fs::remove_dir_all(format!("{}.cache", contracts_out.display()));
                }
            }

            fs::write(&proofs_ready_file, format!("{}\n", cache_key))?;
        }
    }

    let mut stdlib = BTreeMap::new();
    for spec in STDLIB_SPECS {
        let name = spec.name;
        let out_dir = cache_dir.join("library").join(name);
        let contracts_p = out_dir.join(format!("{}.contracts", name));
        let thm_p = out_dir.join(format!("{}.theorem", name));
        stdlib.insert(
            name.to_string(),
            CrateOutputs {
                name: name.to_string(),
                rti: out_dir.join(format!("{}.rti", name)),
                rtc: out_dir.join(format!("{}.rtc", name)),
                rtb: out_dir.join(format!("{}.rtb", name)),
                rtg: out_dir.join(format!("{}.rtg", name)),
                rts: None,
                mir: Some(out_dir.join(format!("{}.mir", name))),
                contracts: if contracts_p.is_file() {
                    Some(contracts_p)
                } else {
                    None
                },
                theorem: if thm_p.is_file() { Some(thm_p) } else { None },
                is_stdlib: true,
            },
        );
    }

    Ok(NativeCache {
        layout: layout.clone(),
        cache_dir,
        checked_logic,
        checked_linux_logic,
        logic_hashes,
        linux_logic_hashes,
        call_table_src,
        custom_logic: None,
        stdlib,
    })
}

fn write_logic_hashes(
    layout: &ToolchainLayout,
    call_table_src: &Path,
    logic_hashes: &Path,
    linux_logic_hashes: &Path,
) -> Result<()> {
    let mut logic_lines = String::new();
    for &(name, rel) in LOGIC_LIBRARIES {
        let dir = if rel == "@call_table" {
            call_table_src.to_path_buf()
        } else if let Some(rest) = rel.strip_prefix("antt/") {
            layout.antt_root.join(rest)
        } else {
            layout.rattle_root.join(rel)
        };
        logic_lines.push_str(&hash_antt_library(name, &dir)?);
        logic_lines.push('\n');
    }
    fs::write(logic_hashes, &logic_lines)?;

    let mut linux_lines = logic_lines;
    let (hname, hrel) = LINUX_HOST_LIB;
    linux_lines.push_str(&hash_antt_library(hname, &layout.rattle_root.join(hrel))?);
    linux_lines.push('\n');
    fs::write(linux_logic_hashes, &linux_lines)?;
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("creating {}", dst.display()))?;
    for entry in walkdir::WalkDir::new(src).follow_links(false) {
        let entry = entry?;
        let p = entry.path();
        let rel = p.strip_prefix(src).unwrap();
        if rel.as_os_str().is_empty() {
            continue;
        }
        if entry.file_type().is_symlink() {
            bail!("refusing symlink in build tree: {}", p.display());
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(p, &target)
                .with_context(|| format!("copying {} -> {}", p.display(), target.display()))?;
        }
    }
    Ok(())
}

/// Exact port of `logic/linux/table/call_table.bzl::_call_table_impl` + `model.bzl::copy_model`.
fn build_call_table(rattle_root: &Path, x86_model: &Path, dst_src: &Path) -> Result<()> {
    let lock_path = rattle_root.join("logic/linux/table/model.lock");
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
        let Some(expected_sha) = parts.next() else {
            continue;
        };
        let Some(rel_path) = parts.next() else {
            bail!("malformed model.lock line (missing path): {}", line);
        };
        if expected_sha.len() != 64
            || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit())
            || rel_path.starts_with('/')
            || rel_path.contains("..")
        {
            bail!("invalid model.lock entry: {}", line);
        }
        let src_file = x86_model.join(rel_path);
        let raw = fs::read_to_string(&src_file)
            .with_context(|| format!("reading {}", src_file.display()))?;
        let stripped = without_license(&raw);
        let actual_sha = hex::encode(Sha256::digest(stripped.as_bytes()));
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            bail!(
                "x86-model SHA-256 mismatch for {}: expected {} (model.lock), got {}",
                rel_path,
                expected_sha,
                actual_sha
            );
        }
        let renamed = rename_call_table(&stripped);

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
    // Per upstream `bazel/rules.bzl` (`_check_proofs_folder`), a single crate's
    // `lemmas/` folder holds only `.antt` files (mapped under `specs/Lemmas/`).
    // If `lemmas/` is itself a subcrate (has BUILD.bazel, maraca.toml, Seed.toml,
    // or a `src/` directory — e.g. `examples/zlib/lemmas/`), do NOT mount its
    // files into the parent crate's `specs/Lemmas/`.
    let lemmas_dir = root.join("lemmas");
    let lemmas_is_subcrate = lemmas_dir.join("BUILD.bazel").is_file()
        || lemmas_dir.join("maraca.toml").is_file()
        || lemmas_dir.join("Seed.toml").is_file()
        || lemmas_dir.join("src").is_dir();
    if lemmas_dir.is_dir() && !lemmas_is_subcrate {
        for (rel, p) in collect_antt_files(&lemmas_dir) {
            files.push((format!("Lemmas/{}", rel), p));
        }
    }
    for (rel, p) in collect_antt_files(&root.join("proofs")) {
        if rel == "Impls.antt" || rel.starts_with("Impls/") {
            files.push((format!("../proofs/{}", rel), p));
        }
    }
    files
}

fn find_crate_root(crate_dir: &Path, is_bin: bool) -> PathBuf {
    if is_bin {
        let rt = crate_dir.join("src/main.rt");
        if rt.is_file() {
            return rt;
        }
        let rs = crate_dir.join("src/main.rs");
        if rs.is_file() {
            return rs;
        }
        rt
    } else {
        let rt = crate_dir.join("src/lib.rt");
        if rt.is_file() {
            return rt;
        }
        let rs = crate_dir.join("src/lib.rs");
        if rs.is_file() {
            return rs;
        }
        rt
    }
}

fn has_rattle_tests(src_dir: &Path) -> bool {
    for entry in walkdir::WalkDir::new(src_dir).into_iter().flatten() {
        let p = entry.path();
        let ext = p.extension().and_then(|e| e.to_str());
        if p.is_file() && (ext == Some("rt") || ext == Some("rs")) {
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

fn find_clang() -> Result<PathBuf> {
    let apple_clang = PathBuf::from("/usr/bin/clang");
    if apple_clang.is_file() {
        return Ok(apple_clang);
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        let c = dir.join("clang");
        if c.is_file() {
            return Ok(c);
        }
    }
    bail!(
        "Apple Xcode Command Line Tools (`clang`) not found.\n\
         Install them with: xcode-select --install"
    )
}

/// Compile MIR files to a native Apple Silicon Mach-O executable via `mirc` + Apple `clang`
/// directly from Rust (ZERO Bazel, ZERO Homebrew, ZERO bash, ZERO Python, ZERO Rust).
fn compile_mir_to_macos_exe(
    layout: &ToolchainLayout,
    crate_name: &str,
    mirs: &[PathBuf],
    verified_mir: Option<&Path>,
    exe_path: &Path,
    o3: bool,
) -> Result<(bool, String)> {
    let mirc = layout
        .mirc_bin
        .as_ref()
        .context("missing mirc binary in macOS toolchain")?;
    let runtime_dir = layout
        .runtime_dir
        .as_ref()
        .context("missing macos/runtime in macOS toolchain")?;
    let clang = find_clang()?;

    let c_dir = exe_path.with_extension("mirc_c");
    let _ = fs::remove_dir_all(&c_dir);
    fs::create_dir_all(&c_dir)?;

    let mut logs = String::new();

    // 1. Lower MIR -> C using `mirc`
    let mut mirc_args: Vec<String> = Vec::new();
    if let Some(vmir) = verified_mir {
        mirc_args.push("program".into());
        mirc_args.push(c_dir.to_string_lossy().into_owned());
        mirc_args.push(vmir.to_string_lossy().into_owned());
    } else {
        mirc_args.push("crate".into());
        mirc_args.push(crate_name.into());
        mirc_args.push(c_dir.to_string_lossy().into_owned());
        for m in mirs {
            mirc_args.push(m.to_string_lossy().into_owned());
        }
    }
    let m_out = Command::new(mirc)
        .args(&mirc_args)
        .output()
        .with_context(|| format!("spawning {}", mirc.display()))?;
    logs.push_str(&String::from_utf8_lossy(&m_out.stdout));
    logs.push_str(&String::from_utf8_lossy(&m_out.stderr));
    if !m_out.status.success() {
        let _ = fs::remove_dir_all(&c_dir);
        return Ok((false, format!("mirc failed:\n{}", logs)));
    }

    // 2. Collect all generated *.c files plus runtime/rt.c and runtime/linux.c
    let mut c_files: Vec<PathBuf> = fs::read_dir(&c_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("c"))
        .collect();
    c_files.sort();
    c_files.push(runtime_dir.join("rt.c"));
    c_files.push(runtime_dir.join("linux.c"));

    // 3. Probe -fwrapv-pointer support (Clang 19+ / Xcode 17+; skipped cleanly on Xcode 16)
    let supports_wrapv_ptr = Command::new(&clang)
        .args(["-fwrapv-pointer", "-x", "c", "-c", "/dev/null", "-o", "/dev/null"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let mut base_flags: Vec<String> = vec![
        if o3 { "-O3" } else { "-O2" }.into(),
        "-std=gnu17".into(),
        "-w".into(),
        "-I".into(),
        runtime_dir.to_string_lossy().into_owned(),
        "-mmacosx-version-min=14.4".into(),
        "-fwrapv".into(),
        "-fno-strict-aliasing".into(),
        "-fno-delete-null-pointer-checks".into(),
        "-ffp-contract=off".into(),
        "-fno-math-errno".into(),
        "-fno-strict-overflow".into(),
        "-fvisibility=hidden".into(),
        "-fno-stack-protector".into(),
        "-fno-ident".into(),
        "-fno-optimize-sibling-calls".into(),
    ];
    if supports_wrapv_ptr {
        base_flags.push("-fwrapv-pointer".into());
    }

    // 4. Compile all C translation units in parallel with Apple clang
    let jobs: Vec<(PathBuf, PathBuf)> = c_files
        .iter()
        .enumerate()
        .map(|(i, src)| {
            let stem = src
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unit");
            let obj = c_dir.join(format!("{}_{}.o", i, stem));
            (src.clone(), obj)
        })
        .collect();

    let next_idx = AtomicUsize::new(0);
    let err_box: Mutex<Option<String>> = Mutex::new(None);
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().min(jobs.len().max(1)))
        .unwrap_or(4);

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if err_box.lock().unwrap().is_some() {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= jobs.len() {
                    break;
                }
                let (src, obj) = &jobs[idx];
                let out = Command::new(&clang)
                    .args(&base_flags)
                    .arg("-c")
                    .arg(src)
                    .arg("-o")
                    .arg(obj)
                    .output();
                match out {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => {
                        let msg = format!(
                            "clang failed compiling {}:\n{}{}",
                            src.display(),
                            String::from_utf8_lossy(&o.stdout),
                            String::from_utf8_lossy(&o.stderr)
                        );
                        let mut guard = err_box.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(msg);
                        }
                        break;
                    }
                    Err(e) => {
                        let mut guard = err_box.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(format!("spawning clang failed: {}", e));
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err_msg) = err_box.into_inner().unwrap() {
        let _ = fs::remove_dir_all(&c_dir);
        logs.push_str(&err_msg);
        return Ok((false, logs));
    }

    // 5. Link all .o files into native arm64 Mach-O executable
    let mut link_cmd = Command::new(&clang);
    link_cmd.arg("-mmacosx-version-min=14.4");
    for (_, obj) in &jobs {
        link_cmd.arg(obj);
    }
    link_cmd.arg("-Wl,-dead_strip").arg("-o").arg(exe_path);
    let l_out = link_cmd
        .output()
        .with_context(|| format!("linking {}", exe_path.display()))?;
    logs.push_str(&String::from_utf8_lossy(&l_out.stdout));
    logs.push_str(&String::from_utf8_lossy(&l_out.stderr));
    let _ = fs::remove_dir_all(&c_dir);
    if !l_out.status.success() {
        return Ok((false, format!("clang link failed:\n{}", logs)));
    }
    Ok((true, logs))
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
            if dm.seed.kind != SeedKind::Root {
                if let Some(path) = dep_map.get(name) {
                    order.push((name.to_string(), path.clone(), dm.clone()));
                }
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

#[allow(clippy::too_many_arguments)]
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
    let root_rt = find_crate_root(crate_dir, m.seed.kind == SeedKind::Bin);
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
    iface_deps.push(&built["core"]);
    for dn in &direct_names {
        if dn != "core" {
            if let Some(c) = built.get(dn) {
                iface_deps.push(c);
            }
        }
    }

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
    let (ok, out) = run_rattle(&cache.layout.rattle_bin, &args)?;
    logs.push_str(&out);
    if !ok {
        return Err(anyhow::Error::new(RattleStepFailed(logs)));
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
    let (ok, out) = run_rattle(&cache.layout.rattle_bin, &b_args)?;
    logs.push_str(&out);
    if !ok {
        return Err(anyhow::Error::new(RattleStepFailed(logs)));
    }

    // 2b. Platform codegen artifact: `.rts` object on Linux x86-64, `.mir` on macOS arm64.
    let (rts_opt, mir_opt) = match cache.layout.platform {
        PlatformKind::LinuxX86_64 => {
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
            let (ok, out) = run_rattle(&cache.layout.rattle_bin, &obj_args)?;
            logs.push_str(&out);
            if !ok {
                return Err(anyhow::Error::new(RattleStepFailed(logs)));
            }
            (Some(rts), None)
        }
        PlatformKind::MacosArm64 => {
            let mir = out_dir.join(format!("{}{}.mir", name, suffix));
            let mut mir_args = vec![
                "mir".to_string(),
                "--crate-name".into(),
                name.into(),
                "--library-crates".into(),
                stdlib_csv.clone(),
                "--output".into(),
                mir.to_string_lossy().into_owned(),
            ];
            if with_tests {
                mir_args.push("--tests".into());
            }
            for d in &iface_deps {
                mir_args.push("--interface".into());
                mir_args.push(d.rti.to_string_lossy().into_owned());
                mir_args.push("--codegen-interface".into());
                mir_args.push(d.rtc.to_string_lossy().into_owned());
            }
            mir_args.push(root_rt.to_string_lossy().into_owned());
            let (ok, out) = run_rattle(&cache.layout.rattle_bin, &mir_args)?;
            logs.push_str(&out);
            if !ok {
                return Err(anyhow::Error::new(RattleStepFailed(logs)));
            }
            (None, Some(mir))
        }
    };

    if !proved {
        return Ok((
            CrateOutputs {
                name: name.to_string(),
                rti,
                rtc,
                rtb,
                rtg,
                rts: rts_opt,
                mir: mir_opt,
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
        let (ok, out) = run_rattle(&cache.layout.rattle_bin, &c_args)?;
        logs.push_str(&out);
        if !ok {
            return Err(anyhow::Error::new(RattleStepFailed(logs)));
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
    if is_shared && cache.layout.rf_prove_dir.is_some() {
        t_args.push("--then-typing".into());
    }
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
    let (ok, out) = run_rattle(&cache.layout.rattle_bin, &t_args)?;
    logs.push_str(&out);
    if !ok {
        return Err(anyhow::Error::new(RattleStepFailed(logs)));
    }

    let final_theorem = if is_shared {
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
        let (ok, out) = run_rattle(&cache.layout.rattle_bin, &ty_args)?;
        logs.push_str(&out);
        if !ok {
            return Err(anyhow::Error::new(RattleStepFailed(logs)));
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
            rts: rts_opt,
            mir: mir_opt,
            contracts: final_contracts,
            theorem: Some(final_theorem),
            is_stdlib: false,
        },
        logs,
    ))
}

/// Check a pure AnTT proof library (`SeedKind::Root`) directly via the bundled `antt`
/// executable — ZERO Bazel, ZERO bash, works on BOTH Linux x86-64 and macOS arm64.
pub fn run_native_root(
    root: &Path,
    m: &Manifest,
    resolution: &Resolution,
    rattle_dir: &Path,
    verbose: bool,
) -> Result<NativeRunResult> {
    let layout = detect_layout(rattle_dir)
        .context("active toolchain does not support native zero-Bazel root checking")?;
    if !layout.antt_bin.is_file() {
        bail!("missing bundled antt binary at {}", layout.antt_bin.display());
    }

    let check_root = root.join("target/maraca/root-check");
    let tree = check_root.join("tree");
    let _ = fs::remove_dir_all(&tree);
    fs::create_dir_all(&tree)?;

    // Copy antt/lib (and antt/port if present) into tree/antt/ so `../antt/lib` mounts resolve.
    if layout.antt_root.join("lib").is_dir() {
        copy_dir_recursive(&layout.antt_root.join("lib"), &tree.join("antt/lib"))?;
    }
    if layout.antt_root.join("port").is_dir() {
        copy_dir_recursive(&layout.antt_root.join("port"), &tree.join("antt/port"))?;
    }

    // Stage transitive root dependencies + this root project.
    let mut staged_projects: Vec<PathBuf> = Vec::new();
    for (dep_name, dep_dir) in resolution.dep_paths() {
        let proj = dep_dir.join("antt-project.json");
        if proj.is_file() {
            let dst = tree.join(&dep_name);
            fs::create_dir_all(&dst)?;
            fs::copy(&proj, dst.join("antt-project.json"))?;
            if dep_dir.join("src").is_dir() {
                copy_dir_recursive(&dep_dir.join("src"), &dst.join("src"))?;
            }
            staged_projects.push(dst.join("antt-project.json"));
        }
    }

    let self_proj = root.join("antt-project.json");
    if !self_proj.is_file() {
        bail!("missing {} in root project", self_proj.display());
    }
    let self_dst = tree.join(&m.seed.name);
    fs::create_dir_all(&self_dst)?;
    fs::copy(&self_proj, self_dst.join("antt-project.json"))?;
    if root.join("src").is_dir() {
        copy_dir_recursive(&root.join("src"), &self_dst.join("src"))?;
    }
    staged_projects.push(self_dst.join("antt-project.json"));

    // Reject unauthorized `"axioms"` declarations in antt-project.json (matching bazel/check_antt.sh).
    for p in &staged_projects {
        let raw = fs::read_to_string(p)?;
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(arr) = val.get("axioms").and_then(|v| v.as_array()) {
                for item in arr {
                    let s = item.as_str().unwrap_or("");
                    if s != "Prim.Axiom.lem" && s != "Prim.Axiom.ac" {
                        bail!(
                            "{}: unauthorized axiom `{}` in antt-project.json",
                            p.display(),
                            s
                        );
                    }
                }
            }
        }
    }

    let antt_cache = layout.tc_dir.join("native-cache/antt-root-cache");
    fs::create_dir_all(&antt_cache)?;
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(12))
        .unwrap_or(4);

    if verbose {
        eprintln!("  [native] checking AnTT root `{}`...", m.seed.name);
    }
    let out = Command::new(&layout.antt_bin)
        .args([
            "check",
            "-j",
            &threads.to_string(),
            &format!("{}/src", m.seed.name),
        ])
        .current_dir(&tree)
        .env("ANTT_CACHE_DIR", &antt_cache)
        .output()
        .with_context(|| format!("spawning {}", layout.antt_bin.display()))?;

    let mut merged = String::from_utf8_lossy(&out.stdout).into_owned();
    merged.push_str(&String::from_utf8_lossy(&out.stderr));
    let ok = out.status.success();
    Ok(NativeRunResult {
        ok,
        binary_path: None,
        tests_passed: if ok { 1 } else { 0 },
        tests_failed: if ok { 0 } else { 1 },
        output: merged,
    })
}

/// Build, verify (when `run_proofs` is true), and optionally run unit tests directly
/// without Bazel on BOTH x86-64 Linux and Apple Silicon macOS.
pub fn run_native(
    root: &Path,
    m: &Manifest,
    resolution: &Resolution,
    rattle_dir: &Path,
    run_proofs: bool,
    run_tests: bool,
    verbose: bool,
) -> Result<NativeRunResult> {
    if m.seed.kind == SeedKind::Root {
        return run_native_root(root, m, resolution, rattle_dir, verbose);
    }

    let layout = detect_layout(rattle_dir)
        .context("active toolchain does not support native zero-Bazel builds")?;
    let is_bin = m.seed.kind == SeedKind::Bin;
    let proved = run_proofs && (!is_bin || m.seed.proved != Some(false));

    let cache = ensure_native_cache(&layout, proved, verbose)?;
    let out_root = root.join("target/maraca");
    fs::create_dir_all(&out_root)?;

    let mut built = cache.stdlib.clone();
    let mut logs = String::new();
    let deps_order = dep_crate_order(root, m, resolution)?;

    // 1. Compile (and prove when `proved`) transitive user dependencies
    for (dep_name, dep_dir, dep_m) in &deps_order {
        let dep_crate = dep_m.seed.effective_crate_name();
        let dep_out = out_root.join("deps").join(dep_name);
        if verbose {
            eprintln!(
                "  [native] {} dep `{}`...",
                if proved { "compiling & proving" } else { "compiling" },
                dep_name
            );
        }
        match compile_and_prove_crate(
            &cache,
            dep_crate,
            dep_dir,
            dep_m,
            &dep_out,
            &built,
            true,
            proved,
            false,
        ) {
            Ok((co, out)) => {
                logs.push_str(&out);
                built.insert(dep_name.clone(), co);
            }
            Err(e) => {
                if let Some(rf) = e.downcast_ref::<RattleStepFailed>() {
                    logs.push_str(&rf.0);
                    return Ok(NativeRunResult {
                        ok: false,
                        binary_path: None,
                        tests_passed: 0,
                        tests_failed: 0,
                        output: logs,
                    });
                }
                return Err(e);
            }
        }
    }

    // 2. Compile (and prove when `proved`) root crate
    if verbose {
        eprintln!(
            "  [native] {} `{}`...",
            if proved { "compiling & proving" } else { "compiling" },
            m.seed.name
        );
    }
    let root_crate = m.seed.effective_crate_name();
    let root_out_dir = out_root.join("crate");
    let root_co = match compile_and_prove_crate(
        &cache,
        root_crate,
        root,
        m,
        &root_out_dir,
        &built,
        !is_bin,
        proved,
        false,
    ) {
        Ok((co, out)) => {
            logs.push_str(&out);
            co
        }
        Err(e) => {
            if let Some(rf) = e.downcast_ref::<RattleStepFailed>() {
                logs.push_str(&rf.0);
                return Ok(NativeRunResult {
                    ok: false,
                    binary_path: None,
                    tests_passed: 0,
                    tests_failed: 0,
                    output: logs,
                });
            }
            return Err(e);
        }
    };

    // 3. Link binary executable if kind == bin
    let mut binary_path = None;
    if is_bin {
        let exe_path = out_root.join(&m.seed.name);
        match cache.layout.platform {
            PlatformKind::LinuxX86_64 => {
                if proved {
                    let mut v_args = vec![
                        "verdict".to_string(),
                        "--crate-name".into(),
                        root_crate.to_string(),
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
                    let (ok, out) = run_rattle(&cache.layout.rattle_bin, &v_args)?;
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
                    let mut l_args = vec![
                        "link".to_string(),
                        "--unproved".into(),
                        "--crate-name".into(),
                        root_crate.to_string(),
                        "--library-crates".into(),
                        STDLIB_NAMES.join(","),
                        "--output".into(),
                        exe_path.to_string_lossy().into_owned(),
                    ];
                    for &sn in STDLIB_NAMES {
                        if !m.seed.no_std || sn == "core" {
                            if let Some(ref rts) = built[sn].rts {
                                l_args.push(rts.to_string_lossy().into_owned());
                            }
                        }
                    }
                    for (dn, _, _) in &deps_order {
                        if let Some(ref rts) = built[dn].rts {
                            l_args.push(rts.to_string_lossy().into_owned());
                        }
                    }
                    if m.seed.o3 {
                        let o3_obj = root_out_dir.join(format!("{}.o3.rts", root_crate));
                        let mut o_args = vec![
                            "object".to_string(),
                            "--crate-name".into(),
                            root_crate.to_string(),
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
                        let (ok, o_out) = run_rattle(&cache.layout.rattle_bin, &o_args)?;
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
                    } else if let Some(ref rts) = root_co.rts {
                        l_args.push(rts.to_string_lossy().into_owned());
                    }
                    let (ok, out) = run_rattle(&cache.layout.rattle_bin, &l_args)?;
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
            }
            PlatformKind::MacosArm64 => {
                // Collect MIRs in topological order and compile via mirc + Apple clang.
                let mut mirs: Vec<PathBuf> = Vec::new();
                for &sn in STDLIB_NAMES {
                    if !m.seed.no_std || sn == "core" {
                        if let Some(ref mir) = built[sn].mir {
                            mirs.push(mir.clone());
                        }
                    }
                }
                for (dn, _, _) in &deps_order {
                    if let Some(ref mir) = built[dn].mir {
                        mirs.push(mir.clone());
                    }
                }
                if let Some(ref mir) = root_co.mir {
                    mirs.push(mir.clone());
                }
                let (ok, out) = compile_mir_to_macos_exe(
                    &cache.layout,
                    root_crate,
                    &mirs,
                    None,
                    &exe_path,
                    m.seed.o3,
                )?;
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
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755));
        }
        binary_path = Some(exe_path);
    }

    // 4. Execute #[test] functions directly via native harness (zero Bazel / zero bash)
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

/// Bazel-compatible `TEST_TMPDIR` resolution for the native test runner.
///
/// Bazel sets `TEST_TMPDIR` for every `bazel test` action and Rattle tests such as
/// `jtrefry/rattle-framework-api`'s `a_setting_comes_from_the_environment` read it, so
/// `maraca test` / `maraca publish` must provide it too. When the caller already exported
/// a non-empty `TEST_TMPDIR` we honour it verbatim (`should_cleanup == false`); when it is
/// absent or empty we hand back a fresh, uniquely named, writable directory under
/// `fallback_parent` (`should_cleanup == true`) so the runner owns its removal.
///
/// This is intentionally side-effect free apart from creating the directory it returns,
/// which makes it trivially unit-testable.
fn resolve_test_tmpdir(
    existing: Option<&OsStr>,
    fallback_parent: &Path,
) -> Result<(PathBuf, bool)> {
    use std::sync::atomic::AtomicU64;
    static SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(value) = existing {
        if !value.is_empty() {
            return Ok((PathBuf::from(value), false));
        }
    }
    fs::create_dir_all(fallback_parent)
        .with_context(|| format!("creating TEST_TMPDIR parent {}", fallback_parent.display()))?;
    // A unique per-run subdirectory so concurrent/parallel runs never share one dir.
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = fallback_parent.join(format!("test-tmpdir-{}-{}", std::process::id(), seq));
    fs::create_dir(&dir).with_context(|| format!("creating TEST_TMPDIR {}", dir.display()))?;
    if !dir.is_dir() {
        bail!("TEST_TMPDIR {} is not a directory", dir.display());
    }
    Ok((dir, true))
}

/// Render the IO test harness source (for tests with `io` clauses).
/// This mirrors the plain harness but uses `builtin # with_io_tests` and
/// `fn main() -> u8\n    always io { ⊤ }\n{ ... }`.
fn render_io_test_harness_source() -> String {
    String::from(r#"#![dialect(Rust)]

#[macro_use]
mod protocol;

macro_rules! with_io_tests {
    ($callback:ident) => { builtin # with_io_tests };
}

fn main() -> u8
    always io { ⊤ }
{
    with_io_tests!(run_requested)
}
"#)
}

/// Check whether a test harness status code indicates a retry in the IO harness is needed.
/// This is true when:
/// - status_code == 52 (NO_SUCH_TEST in plain harness)
/// - and the test did not time out
fn needs_io_harness_retry(status_code: u32, timed_out: bool) -> bool {
    status_code == 52 && !timed_out
}

/// Build a test harness binary (plain or IO) using platform-specific compile/link logic.
/// This extracts the common compilation logic for both test harnesses.
///
/// # Arguments
/// * `cache` - Native cache with layout info
/// * `test_dir` - Directory for intermediate artifacts
/// * `harness_name` - Crate name for the harness (e.g., "test_harness" or "test_io_harness")
/// * `harness_rt` - Path to the harness runtime source (plain.rt or io.rt)
/// * `test_co` - Compiled test crate outputs
/// * `built` - Built dependencies
/// * `deps_order` - Dependency ordering
/// * `compile_log` - Compilation log prefix for error messages
///
/// # Returns
/// `Result<PathBuf, String>` - Path to the built binary on success, error message on failure
fn build_test_harness_bin(
    cache: &NativeCache,
    test_dir: &Path,
    harness_name: &str,
    harness_rt: &Path,
    test_co: &CrateOutputs,
    built: &BTreeMap<String, CrateOutputs>,
    deps_order: &[(String, PathBuf, Manifest)],
    compile_log: &str,
) -> Result<PathBuf, String> {
    let harness_rtb = test_dir.join(format!("{}.rtb", harness_name));
    let harness_rtg = test_dir.join(format!("{}.rtg", harness_name));
    let harness_bin = test_dir.join(format!("harness_{}", harness_name));

    let hb_args = vec![
        "bodies".to_string(),
        "--crate-name".into(),
        harness_name.to_string(),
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
    let (ok, hb_out) = run_rattle(&cache.layout.rattle_bin, &hb_args)
        .map_err(|e| format!("{}: test harness bodies spawn failed: {}", compile_log, e))?;
    if !ok {
        return Err(format!(
            "{}\ntest harness bodies failed:\n{}",
            compile_log, hb_out
        ));
    }

    match cache.layout.platform {
        PlatformKind::LinuxX86_64 => {
            let harness_rts = test_dir.join(format!("{}.rts", harness_name));
            let mut ho_args = vec![
                "object".to_string(),
                "--crate-name".into(),
                harness_name.to_string(),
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
            let (ok, ho_out) = run_rattle(&cache.layout.rattle_bin, &ho_args)
                .map_err(|e| format!("{}: test harness object spawn failed: {}", compile_log, e))?;
            if !ok {
                return Err(format!(
                    "{}\ntest harness object failed:\n{}",
                    compile_log, ho_out
                ));
            }

            let mut hl_args = vec![
                "link".to_string(),
                "--unproved".into(),
                "--crate-name".into(),
                harness_name.to_string(),
                "--library-crates".into(),
                STDLIB_NAMES.join(","),
                "--output".into(),
                harness_bin.to_string_lossy().into_owned(),
            ];
            for &sn in STDLIB_NAMES {
                if let Some(ref rts) = built[sn].rts {
                    hl_args.push(rts.to_string_lossy().into_owned());
                }
            }
            for (dn, _, _) in deps_order {
                if let Some(ref rts) = built[dn].rts {
                    hl_args.push(rts.to_string_lossy().into_owned());
                }
            }
            if let Some(ref rts) = test_co.rts {
                hl_args.push(rts.to_string_lossy().into_owned());
            }
            hl_args.push(harness_rts.to_string_lossy().into_owned());
            let (ok, h_out) = run_rattle(&cache.layout.rattle_bin, &hl_args)
                .map_err(|e| format!("{}: test harness link spawn failed: {}", compile_log, e))?;
            if !ok {
                return Err(format!(
                    "{}\ntest harness link failed:\n{}",
                    compile_log, h_out
                ));
            }
        }
        PlatformKind::MacosArm64 => {
            let harness_mir = test_dir.join(format!("{}.mir", harness_name));
            let hm_args = vec![
                "mir".to_string(),
                "--crate-name".into(),
                harness_name.to_string(),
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
                harness_mir.to_string_lossy().into_owned(),
                harness_rt.to_string_lossy().into_owned(),
            ];
            let (ok, hm_out) = run_rattle(&cache.layout.rattle_bin, &hm_args)
                .map_err(|e| format!("{}: test harness mir spawn failed: {}", compile_log, e))?;
            if !ok {
                return Err(format!(
                    "{}\ntest harness mir failed:\n{}",
                    compile_log, hm_out
                ));
            }
            let mut mirs: Vec<PathBuf> = Vec::new();
            for &sn in STDLIB_NAMES {
                if let Some(ref mir) = built[sn].mir {
                    mirs.push(mir.clone());
                }
            }
            for (dn, _, _) in deps_order {
                if let Some(ref mir) = built[dn].mir {
                    mirs.push(mir.clone());
                }
            }
            if let Some(ref mir) = test_co.mir {
                mirs.push(mir.clone());
            }
            mirs.push(harness_mir);
            let (ok, h_out) = compile_mir_to_macos_exe(
                &cache.layout,
                harness_name,
                &mirs,
                None,
                &harness_bin,
                false,
            )
            .map_err(|e| format!("{}: test harness mirc/clang failed: {}", compile_log, e))?;
            if !ok {
                return Err(format!(
                    "{}\ntest harness mirc/clang failed:\n{}",
                    compile_log, h_out
                ));
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&harness_bin, fs::Permissions::from_mode(0o755));
    }

    Ok(harness_bin)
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
    let root_rt = find_crate_root(root, m.seed.kind == SeedKind::Bin);

    let root_crate = m.seed.effective_crate_name();
    // 1. Extract test list
    let list_file = test_dir.join("tests.list");
    let mut tl_args = vec![
        "test-list".to_string(),
        "--crate-name".into(),
        root_crate.to_string(),
        "--library-crates".into(),
        if m.seed.no_std {
            "core".into()
        } else {
            STDLIB_NAMES.join(",")
        },
        "--tests".into(),
        "--output".into(),
        list_file.to_string_lossy().into_owned(),
    ];
    tl_args.push("--interface".into());
    tl_args.push(built["core"].rti.to_string_lossy().into_owned());
    tl_args.push("--codegen-interface".into());
    tl_args.push(built["core"].rtc.to_string_lossy().into_owned());
    for dn in direct_dep_names(m) {
        if dn != "core" {
            if let Some(o) = built.get(&dn) {
                tl_args.push("--interface".into());
                tl_args.push(o.rti.to_string_lossy().into_owned());
                tl_args.push("--codegen-interface".into());
                tl_args.push(o.rtc.to_string_lossy().into_owned());
            }
        }
    }
    tl_args.push(root_rt.to_string_lossy().into_owned());
    let (ok, out) = run_rattle(&cache.layout.rattle_bin, &tl_args)?;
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
        root_crate,
        root,
        m,
        &test_dir,
        built,
        false,
        false,
        true,
    )?;

    // 3. Build plain test harness executable (fall back to embedded harness when using
    //    `rattle-foundation/rattle` packages that don't ship `bazel/harness/`).
    let bundled_harness = cache.layout.rattle_root.join("bazel/harness/plain.rt");
    let harness_rt = if bundled_harness.is_file() {
        bundled_harness
    } else {
        let hdir = test_dir.join("harness_src");
        fs::create_dir_all(&hdir)?;
        let plain = hdir.join("plain.rt");
        let proto = hdir.join("protocol.rt");
        fs::write(&plain, EMBEDDED_HARNESS_PLAIN_RT)?;
        fs::write(&proto, EMBEDDED_HARNESS_PROTOCOL_RT)?;
        plain
    };
    // Error from build_test_harness_bin is already a string, convert to anyhow error
    let harness_bin = build_test_harness_bin(
        cache,
        &test_dir,
        "test_harness",
        &harness_rt,
        &test_co,
        built,
        deps_order,
        &compile_log,
    ).map_err(anyhow::Error::msg)?;

    // 4. Execute each test ID directly in Rust (exact bazel/run_tests.sh protocol)
    //    with a hard per-test memory cap (default 4 GiB RLIMIT_AS on Linux) and
    //    timeout (default 30s) so an infinite allocation loop in a buggy test
    //    can never OOM-kill the host or parent shell/session.
    let mem_limit_mb: u64 = std::env::var("MARACA_TEST_MEM_MB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(4096);
    let timeout_secs: u64 = std::env::var("MARACA_TEST_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(30);

    // Bazel-compatible `TEST_TMPDIR`: every Rattle test binary runs with one exported in
    // its environment. A caller-provided value wins and is never touched; otherwise we
    // create a dedicated directory per `maraca test` / `maraca publish` run and remove it
    // (best effort) once the loop is done.
    let (test_tmpdir, test_tmpdir_owned) = resolve_test_tmpdir(
        std::env::var_os("TEST_TMPDIR").as_deref(),
        &out_root.join("tmp"),
    )?;

    // IO harness will be lazily built on first status 52 retry (zero overhead if no IO tests).
    let mut io_harness_bin: Option<Result<PathBuf, String>> = None;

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
        let mut cmd = Command::new(&harness_bin);
        cmd.arg(id)
            .env("TEST_TMPDIR", &test_tmpdir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        #[cfg(target_os = "linux")]
        if mem_limit_mb > 0 {
            use std::os::unix::process::CommandExt;
            let bytes = mem_limit_mb.saturating_mul(1024 * 1024);
            // SAFETY: setrlimit is async-signal-safe and only mutates the child's
            // address-space limit between fork and exec.
            unsafe {
                cmd.pre_exec(move || {
                    #[repr(C)]
                    struct RLimit {
                        rlim_cur: u64,
                        rlim_max: u64,
                    }
                    extern "C" {
                        fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
                    }
                    const RLIMIT_AS: i32 = 9;
                    let lim = RLimit {
                        rlim_cur: bytes,
                        rlim_max: bytes,
                    };
                    let _ = setrlimit(RLIMIT_AS, &lim);
                    Ok(())
                });
            }
        }
        let mut child = cmd.spawn()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
        let mut timed_out = false;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if timeout_secs > 0 && std::time::Instant::now() >= deadline {
                timed_out = true;
                let _ = child.kill();
                break child.wait()?;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        };
        let mut stderr_buf = Vec::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = std::io::Read::read_to_end(&mut se, &mut stderr_buf);
        }
        #[cfg(unix)]
        let status_code = {
            use std::os::unix::process::ExitStatusExt;
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
        };
        #[cfg(not(unix))]
        let status_code = status.code().unwrap_or(1);

        let mut stderr_txt = if timed_out {
            format!("timed out after {}s (killed)", timeout_secs)
        } else {
            String::from_utf8_lossy(&stderr_buf).into_owned()
        };

        // Lazy fallback: if plain harness returned 52 (NO_SUCH_TEST), retry in IO harness.
        let mut final_status_code = status_code;
        if needs_io_harness_retry(status_code as u32, timed_out) {
            // Lazily build IO harness on first status 52.
            if io_harness_bin.is_none() {
                let bundled_io_harness = cache.layout.rattle_root.join("bazel/harness/with_io.rt");
                let io_harness_rt = if bundled_io_harness.is_file() {
                    bundled_io_harness
                } else {
                    let hdir = test_dir.join("harness_src");
                    fs::create_dir_all(&hdir)?;
                    let io_rt = hdir.join("io.rt");
                    let proto = hdir.join("protocol.rt");
                    fs::write(&io_rt, render_io_test_harness_source())?;
                    // Protocol module is already on disk from plain harness build.
                    if !proto.is_file() {
                        fs::write(&proto, EMBEDDED_HARNESS_PROTOCOL_RT)?;
                    }
                    io_rt
                };
                io_harness_bin = Some(build_test_harness_bin(
                    cache,
                    &test_dir,
                    "test_io_harness",
                    &io_harness_rt,
                    &test_co,
                    built,
                    deps_order,
                    &compile_log,
                ));
            }

            // Retry with IO harness if we have one.
            if let Some(Ok(ref io_bin)) = io_harness_bin {
                let mut io_cmd = Command::new(io_bin);
                io_cmd.arg(id)
                    .env("TEST_TMPDIR", &test_tmpdir)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                #[cfg(target_os = "linux")]
                if mem_limit_mb > 0 {
                    use std::os::unix::process::CommandExt;
                    let bytes = mem_limit_mb.saturating_mul(1024 * 1024);
                    // SAFETY: setrlimit is async-signal-safe and only mutates the child's
                    // address-space limit between fork and exec.
                    unsafe {
                        io_cmd.pre_exec(move || {
                            #[repr(C)]
                            struct RLimit {
                                rlim_cur: u64,
                                rlim_max: u64,
                            }
                            extern "C" {
                                fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
                            }
                            const RLIMIT_AS: i32 = 9;
                            let lim = RLimit {
                                rlim_cur: bytes,
                                rlim_max: bytes,
                            };
                            let _ = setrlimit(RLIMIT_AS, &lim);
                            Ok(())
                        });
                    }
                }
                let mut io_child = io_cmd.spawn()?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
                let mut io_timed_out = false;
                let io_status = loop {
                    if let Some(st) = io_child.try_wait()? {
                        break st;
                    }
                    if timeout_secs > 0 && std::time::Instant::now() >= deadline {
                        io_timed_out = true;
                        let _ = io_child.kill();
                        break io_child.wait()?;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(15));
                };
                let mut io_stderr_buf = Vec::new();
                if let Some(mut se) = io_child.stderr.take() {
                    let _ = std::io::Read::read_to_end(&mut se, &mut io_stderr_buf);
                }
                #[cfg(unix)]
                let io_status_code = {
                    use std::os::unix::process::ExitStatusExt;
                    io_status
                        .code()
                        .unwrap_or_else(|| 128 + io_status.signal().unwrap_or(0))
                };
                #[cfg(not(unix))]
                let io_status_code = io_status.code().unwrap_or(1);

                if io_timed_out {
                    stderr_txt = format!("timed out after {}s (killed)", timeout_secs);
                } else {
                    let mut combined = stderr_txt;
                    let io_stderr = String::from_utf8_lossy(&io_stderr_buf).into_owned();
                    if !io_stderr.trim().is_empty() {
                        if !combined.trim().is_empty() {
                            combined.push_str("\n");
                        }
                        combined.push_str(&io_stderr);
                    }
                    stderr_txt = combined;
                }
                final_status_code = io_status_code;
                timed_out = io_timed_out;
            } else {
                // IO harness compilation failed; append diagnostic.
                if let Some(Err(ref err)) = io_harness_bin {
                    if !stderr_txt.trim().is_empty() {
                        stderr_txt.push_str("\n");
                    }
                    stderr_txt.push_str(&format!(
                        "IO harness build failed: {}\n(Try building IO harness manually: build_test_harness_bin with test_io_harness)",
                        err
                    ));
                }
            }
        }

        let ok_test = !timed_out
            && match (expected, final_status_code) {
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
                final_status_code,
                stderr_txt.trim()
            );
            report.push_str(&format!(
                "FAILED  {} (status {})\n{}\n",
                tname, final_status_code, stderr_txt
            ));
        }
    }
    if test_tmpdir_owned {
        let _ = fs::remove_dir_all(&test_tmpdir);
    }
    let summary = format!("{} passed, {} failed\n", passed, failed);
    let _ = write!(std::io::stdout(), "{}", summary);
    report.push_str(&summary);
    Ok((passed, failed, report))
}

const EMBEDDED_HARNESS_PLAIN_RT: &str = r#"#![dialect(Rust)]

#[macro_use]
mod protocol;

macro_rules! with_tests {
    ($callback:ident) => { builtin # with_tests };
}

fn main() -> u8 {
    with_tests!(run_requested)
}
"#;

const EMBEDDED_HARNESS_PROTOCOL_RT: &str = r#"const PASSED: u8 = 50;
const RETURNED_AN_ERROR: u8 = 51;
pub const NO_SUCH_TEST: u8 = 52;

macro_rules! run_requested {
    ($($id:literal => $test:path,)*) => {
        match protocol::requested() {
            $(Some($id) => protocol::Outcome::status($test()),)*
            _ => protocol::NO_SUCH_TEST,
        }
    };
}

pub fn requested() -> Option<u64> {
    let argument = std::env::args().nth(1)?;
    u64::from_str_radix(&argument, 16).ok()
}

pub trait Outcome {
    fn status(self) -> u8;
}

impl Outcome for () {
    fn status(self) -> u8 {
        PASSED
    }
}

impl Outcome for u8 {
    fn status(self) -> u8 {
        if self == 0 { PASSED } else { RETURNED_AN_ERROR }
    }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_rattle_foundation_linux_layout_and_recipe() {
        let dir = std::env::temp_dir().join("maraca-test-rf-layout");
        let _ = fs::remove_dir_all(&dir);
        let rf = dir.join("rattle-x86_64-linux");
        fs::create_dir_all(rf.join("std")).unwrap();
        fs::create_dir_all(rf.join("prove/prebuilt/checked_logic")).unwrap();
        fs::create_dir_all(rf.join("prove/prebuilt/checked_linux_logic")).unwrap();
        fs::create_dir_all(rf.join("prove/source/antt/lib/src")).unwrap();
        fs::create_dir_all(rf.join("prove/source/logic/linux/host/src")).unwrap();
        fs::write(rf.join("rattle"), b"ELF-rattle").unwrap();
        fs::write(rf.join("antt"), b"ELF-antt").unwrap();
        fs::write(rf.join("antt-core"), b"ELF-antt-core").unwrap();
        fs::write(rf.join("prove/logic.hashes"), b"std deadbeef Lib.antt\n").unwrap();
        fs::write(rf.join("prove/linux_logic.hashes"), b"std deadbeef Lib.antt\n").unwrap();

        for spec in STDLIB_SPECS {
            let n = spec.name;
            for ext in ["rti", "rtc", "rtb", "rtg", "rto"] {
                fs::write(rf.join("std").join(format!("{n}.{ext}")), b"ok").unwrap();
            }
            let lib_dir = rf.join("prove/prebuilt/library").join(n);
            fs::create_dir_all(&lib_dir).unwrap();
            fs::write(lib_dir.join(format!("{n}.contracts")), b"c").unwrap();
            fs::write(lib_dir.join(format!("{n}.theorem")), b"t").unwrap();
        }

        let recipe = serde_json::json!([
            {
                "label": "//bazel:checked_logic",
                "mnemonic": "RattleLogic",
                "args": ["logic", "--logic", "std=antt/lib/src"],
                "writes": []
            },
            {
                "label": "//bazel:checked_linux_logic",
                "mnemonic": "RattleLogic",
                "args": ["logic", "--logic", "std=antt/lib/src", "--logic", "RattleLinuxHost=logic/linux/host/src"],
                "writes": []
            }
        ]);
        fs::write(rf.join("prove/recipe.json"), recipe.to_string()).unwrap();

        // Cross-module checks: find_rattle_binary, compiler_sha256, find_antt_core
        assert_eq!(crate::toolchain::find_rattle_binary(&dir), Some(rf.join("rattle")));
        assert_eq!(crate::verify::find_antt_core(Some(&dir)), Some(rf.join("antt-core")));
        assert_eq!(
            crate::verify::compiler_sha256(&dir).unwrap(),
            crate::archive::hash_bytes(b"ELF-rattle")
        );

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let layout = detect_layout(&dir).expect("should detect rattle-foundation layout");
            assert_eq!(layout.rattle_bin, rf.join("rattle"));
            assert_eq!(layout.antt_bin, rf.join("antt"));
            assert_eq!(layout.rf_std_dir, Some(rf.join("std")));
            assert_eq!(layout.rf_prove_dir, Some(rf.join("prove")));

            let cache = ensure_rf_linux_native_cache(&layout).unwrap();
            assert_eq!(cache.stdlib.len(), STDLIB_SPECS.len());
            assert!(cache.stdlib["std"].contracts.is_some());
            assert!(cache.stdlib["std"].theorem.is_some());
            assert_eq!(cache.stdlib["std"].rts, Some(rf.join("std/std.rto")));

            let l_args = cache.logic_args(false);
            assert!(l_args.iter().any(|a| a.ends_with("prove/source/antt/lib/src")));
            assert!(!l_args.iter().any(|a| a.contains("RattleLinuxHost=")));

            let lx_args = cache.logic_args(true);
            assert!(lx_args.iter().any(|a| a.contains("RattleLinuxHost=")));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_test_tmpdir_respects_caller_provided_value() {
        let parent = std::env::temp_dir().join(format!("maraca-tmpdir-respect-{}", std::process::id()));
        let caller = parent.join("caller-provided");
        let (path, should_cleanup) =
            resolve_test_tmpdir(Some(OsStr::new(&caller)), &parent).unwrap();
        assert_eq!(path, caller);
        assert!(!should_cleanup, "caller-owned TEST_TMPDIR must never be removed");
        // Resolving must not create anything: the caller owns the directory.
        assert!(!parent.exists());
    }

    #[test]
    fn resolve_test_tmpdir_creates_writable_dir_when_omitted() {
        let parent = std::env::temp_dir().join(format!(
            "maraca-tmpdir-created-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&parent);
        let (path, should_cleanup) = resolve_test_tmpdir(None, &parent).unwrap();
        assert!(should_cleanup, "run-owned TEST_TMPDIR must be cleaned up");
        assert!(path.is_dir(), "{} should exist", path.display());
        assert!(
            path.starts_with(&parent),
            "{} should live under {:?}",
            path.display(),
            parent
        );
        assert_ne!(path, parent, "the fallback parent itself must not be the tmpdir");
        let probe = path.join("write-probe");
        fs::write(&probe, b"rattle").unwrap();
        assert!(probe.is_file());

        // A second run gets its own directory.
        let (second, second_cleanup) = resolve_test_tmpdir(None, &parent).unwrap();
        assert!(second_cleanup);
        assert_ne!(second, path);
        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn resolve_test_tmpdir_treats_empty_value_as_omitted() {
        let parent = std::env::temp_dir().join(format!(
            "maraca-tmpdir-empty-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&parent);
        let (path, should_cleanup) = resolve_test_tmpdir(Some(OsStr::new("")), &parent).unwrap();
        assert!(should_cleanup);
        assert!(path.is_dir());
        assert_ne!(path, PathBuf::from(""));
        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn render_io_test_harness_source_contains_required_patterns() {
        let src = render_io_test_harness_source();
        assert!(
            src.contains("builtin # with_io_tests"),
            "IO harness must use builtin # with_io_tests"
        );
        assert!(
            src.contains("always io"),
            "IO harness main must have `always io` annotation"
        );
        assert!(
            src.contains("⊤"),
            "IO harness main must use ⊤ (top effect)"
        );
        // Verify the protocol macro is imported.
        assert!(
            src.contains("mod protocol"),
            "IO harness must import protocol module"
        );
        // Verify exit code constants exist (via protocol import).
        assert!(
            src.contains("run_requested"),
            "IO harness must call run_requested"
        );
    }

    #[test]
    fn needs_io_harness_retry_condition_logic() {
        // Status 52 (NO_SUCH_TEST) without timeout should trigger retry.
        assert!(needs_io_harness_retry(52, false));
        
        // Status 50 (PASSED) should not trigger retry.
        assert!(!needs_io_harness_retry(50, false));
        
        // Status 51 (RETURNED_AN_ERROR) should not trigger retry.
        assert!(!needs_io_harness_retry(51, false));
        
        // Status 132 (SIGILL) should not trigger retry.
        assert!(!needs_io_harness_retry(132, false));
        
        // Status 52 WITH timeout should not trigger retry.
        assert!(!needs_io_harness_retry(52, true));
        
        // Other statuses should not trigger retry.
        assert!(!needs_io_harness_retry(0, false));
        assert!(!needs_io_harness_retry(1, false));
    }

    #[test]
    fn collect_spec_skips_lemmas_subcrate_but_keeps_single_crate_lemmas() {
        let base = std::env::temp_dir().join(format!(
            "maraca-native-lemmas-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);

        // Case 1: single crate with lemmas/Auto.antt -> mounted as Lemmas/Auto.antt
        let single = base.join("single");
        fs::create_dir_all(single.join("specs")).unwrap();
        fs::create_dir_all(single.join("lemmas")).unwrap();
        fs::write(single.join("specs/Lib.antt"), "-- spec\n").unwrap();
        fs::write(single.join("lemmas/Auto.antt"), "-- lemma\n").unwrap();
        let got_single: Vec<String> = collect_spec_and_impl_files(&single)
            .into_iter()
            .map(|(r, _)| r)
            .collect();
        assert!(got_single.contains(&"Lib.antt".to_string()));
        assert!(got_single.contains(&"Lemmas/Auto.antt".to_string()));

        // Case 2: multi-crate root where lemmas/ has BUILD.bazel + src/ -> NOT mounted
        let multi = base.join("multi");
        fs::create_dir_all(multi.join("specs")).unwrap();
        fs::create_dir_all(multi.join("lemmas/specs")).unwrap();
        fs::create_dir_all(multi.join("lemmas/src")).unwrap();
        fs::write(multi.join("specs/Lib.antt"), "-- spec\n").unwrap();
        fs::write(multi.join("lemmas/BUILD.bazel"), "# subcrate\n").unwrap();
        fs::write(multi.join("lemmas/specs/Extra.antt"), "-- subcrate spec\n").unwrap();
        let got_multi: Vec<String> = collect_spec_and_impl_files(&multi)
            .into_iter()
            .map(|(r, _)| r)
            .collect();
        assert_eq!(got_multi, vec!["Lib.antt".to_string()]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn build_call_table_verifies_model_lock_sha_and_rejects_tampering() {
        let base = std::env::temp_dir().join(format!(
            "maraca-native-model-lock-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let rattle_root = base.join("rattle");
        let x86_model = base.join("x86-model");
        let dst_src = base.join("out");

        let rel = "x86/antt/X86/Base/Bits.antt";
        let body = "def ok : Nat := 1\n";
        let raw_with_license = format!(
            "-- Copyright 2026 Test\n-- SPDX-License-Identifier: Apache-2.0\n{}",
            body
        );
        let expected_sha = hex::encode(Sha256::digest(body.as_bytes()));

        fs::create_dir_all(rattle_root.join("logic/linux/table")).unwrap();
        fs::create_dir_all(x86_model.join("x86/antt/X86/Base")).unwrap();
        fs::write(x86_model.join(rel), &raw_with_license).unwrap();
        fs::write(
            rattle_root.join("logic/linux/table/model.lock"),
            format!("{}  {}\n", expected_sha, rel),
        )
        .unwrap();

        // Valid SHA-256 passes.
        build_call_table(&rattle_root, &x86_model, &dst_src).unwrap();
        assert!(dst_src.join("Base/Bits.antt").is_file());

        // Tampering the model file must fail closed.
        fs::write(x86_model.join(rel), format!("{}\n-- tampered\n", raw_with_license)).unwrap();
        let err = build_call_table(&rattle_root, &x86_model, &dst_src).unwrap_err();
        assert!(format!("{err}").contains("SHA-256 mismatch"));

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_recursive_rejects_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "maraca-native-symlink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        let outside = base.join("secret.txt");
        fs::create_dir_all(&src).unwrap();
        fs::write(&outside, "secret").unwrap();
        std::os::unix::fs::symlink(&outside, src.join("escape.antt")).unwrap();

        let err = copy_dir_recursive(&src, &dst).unwrap_err();
        assert!(format!("{err}").contains("refusing symlink"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn native_cache_key_changes_when_antt_or_model_lock_changes() {
        let base = std::env::temp_dir().join(format!(
            "maraca-native-cache-key-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let rattle_root = base.join("rattle");
        fs::create_dir_all(rattle_root.join("logic/linux/table")).unwrap();
        fs::create_dir_all(rattle_root.join("library/core/src")).unwrap();
        let rattle_bin = base.join("rattle-bin");
        let antt_bin = base.join("antt-bin");
        fs::write(&rattle_bin, b"rattle-v1").unwrap();
        fs::write(&antt_bin, b"antt-v1").unwrap();
        fs::write(rattle_root.join("logic/linux/table/model.lock"), b"lock-v1").unwrap();
        fs::write(rattle_root.join("library/core/src/lib.rt"), b"pub fn a() {}\n").unwrap();

        let layout = ToolchainLayout {
            platform: PlatformKind::LinuxX86_64,
            tc_dir: base.clone(),
            rattle_root: rattle_root.clone(),
            antt_root: base.join("antt"),
            x86_model_dir: base.join("x86-model"),
            rattle_bin,
            antt_bin: antt_bin.clone(),
            mirc_bin: None,
            runtime_dir: None,
            rf_std_dir: None,
            rf_prove_dir: None,
        };

        let k1 = compute_native_cache_key(&layout).unwrap();
        // Changing antt_bin must invalidate cache key even if rattle_bin is identical.
        fs::write(&antt_bin, b"antt-v2").unwrap();
        let k2 = compute_native_cache_key(&layout).unwrap();
        assert_ne!(k1, k2);

        // Changing model.lock must also invalidate cache key.
        fs::write(rattle_root.join("logic/linux/table/model.lock"), b"lock-v2").unwrap();
        let k3 = compute_native_cache_key(&layout).unwrap();
        assert_ne!(k2, k3);

        let _ = fs::remove_dir_all(&base);
    }
}
