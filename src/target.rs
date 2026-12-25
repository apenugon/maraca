//! Multi-target build and run dispatch (`--target linux|mac|windows|wasm|wasm32-*`).
//!
//! Supports:
//! - Native host toolchains: `linux` (`x86_64-linux`), `mac`/`macos` (`aarch64-darwin`),
//!   `windows` (`x86_64-windows`).
//! - Community WebAssembly backends (installed via `maraca toolchain install`):
//!   - `wasm32-ygg` (`mozabes/ygg-rattle-wasm`, MIT — zero-dep Node 22.6+, default for `--target wasm`)
//!   - `wasm32-sdk` (`RattleNative/rattle-wasm`, Apache-2.0 — MIR→Wasm SDK + Cloudflare Workers)
//!   - `wasm32-llvm` (`midagedev/rattle-wasm-llvm`, Apache-2.0 — MIR→LLVM→32-bit Wasm)
//!   - `wasm32-proved` (`by77er/rattle-wasm`, Apache-2.0 — AnTT-proved Wasm backend)

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::lockfile::Resolution;
use crate::manifest::{Manifest, SeedKind};
use crate::toolchain;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildTarget {
    LinuxX86_64,
    MacosAarch64,
    WindowsX86_64,
    /// Optional explicit Wasm backend (`wasm32-ygg`, `wasm32-sdk`, `wasm32-llvm`, `wasm32-proved`).
    /// `None` auto-selects the best installed Wasm backend.
    Wasm(Option<String>),
}

/// Ordered preference when the user passes `--target wasm` or `--target wasm32`.
pub const WASM_BACKEND_PREFERENCE: &[(&str, &str)] = &[
    ("wasm32-ygg", "0.1.0-ygg-4e50ba7"),
    ("wasm32-sdk", "0.1.0-poc.1"),
    ("wasm32-llvm", "0.1.0-llvm-2e351b9"),
    ("wasm32-proved", "0.1.8"),
];

impl BuildTarget {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim().to_ascii_lowercase();
        match s.as_str() {
            "linux" | "x86_64-linux" | "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => {
                Ok(Self::LinuxX86_64)
            }
            "mac" | "macos" | "darwin" | "arm64-mac" | "aarch64-darwin"
            | "aarch64-apple-darwin" | "arm64-apple-darwin" => Ok(Self::MacosAarch64),
            "win" | "windows" | "x86_64-windows" | "x86_64-pc-windows-msvc" => {
                Ok(Self::WindowsX86_64)
            }
            "wasm" | "wasm32" | "wasm32-unknown-unknown" | "webassembly" => Ok(Self::Wasm(None)),
            "wasm32-ygg" | "ygg" | "ygg-rattle-wasm" => {
                Ok(Self::Wasm(Some("wasm32-ygg".to_string())))
            }
            "wasm32-sdk" | "rattlenative" => Ok(Self::Wasm(Some("wasm32-sdk".to_string()))),
            "wasm32-llvm" | "llvm-wasm" | "rattle-wasm-llvm" => {
                Ok(Self::Wasm(Some("wasm32-llvm".to_string())))
            }
            "wasm32-proved" | "by77er" => Ok(Self::Wasm(Some("wasm32-proved".to_string()))),
            _ => bail!(
                "unknown target `{raw}`.\n  Supported targets:\n    \
                 linux (x86_64-linux)\n    \
                 mac / macos (aarch64-darwin)\n    \
                 windows (x86_64-windows)\n    \
                 wasm / wasm32 (auto-selects installed Wasm backend)\n    \
                 wasm32-ygg | wasm32-sdk | wasm32-llvm | wasm32-proved"
            ),
        }
    }

    pub fn canonical_triple(&self) -> &str {
        match self {
            Self::LinuxX86_64 => "x86_64-linux",
            Self::MacosAarch64 => "aarch64-darwin",
            Self::WindowsX86_64 => "x86_64-windows",
            Self::Wasm(Some(b)) => b.as_str(),
            Self::Wasm(None) => "wasm32",
        }
    }

    /// Suggested `maraca toolchain install` command for this target.
    pub fn install_hint(&self) -> String {
        match self {
            Self::LinuxX86_64 => {
                "maraca toolchain install 0.1.0-preview.3 --target x86_64-linux".to_string()
            }
            Self::MacosAarch64 => {
                "maraca toolchain install 0.1.0 --target aarch64-darwin".to_string()
            }
            Self::WindowsX86_64 => {
                "maraca toolchain install 0.1.0-preview.3 --target x86_64-windows".to_string()
            }
            Self::Wasm(None) => {
                "maraca toolchain install 0.1.0-ygg-4e50ba7 --target wasm32-ygg".to_string()
            }
            Self::Wasm(Some(b)) => {
                let ver = WASM_BACKEND_PREFERENCE
                    .iter()
                    .find(|(t, _)| *t == b.as_str())
                    .map(|(_, v)| *v)
                    .unwrap_or("0.1.0");
                format!("maraca toolchain install {ver} --target {b}")
            }
        }
    }
}

/// Resolve the installed native toolchain directory for a native target (`linux`, `mac`, `windows`),
/// checking host OS compatibility and giving actionable install guidance if missing.
pub fn resolve_native_toolchain_for_target(target: &BuildTarget) -> Result<PathBuf> {
    let host_target = toolchain::default_target();
    let want = target.canonical_triple();

    // Check host OS compatibility for native compilation.
    let same_host = match target {
        BuildTarget::LinuxX86_64 => cfg!(all(target_os = "linux", target_arch = "x86_64")),
        BuildTarget::MacosAarch64 => cfg!(all(target_os = "macos", target_arch = "aarch64")),
        BuildTarget::WindowsX86_64 => cfg!(all(target_os = "windows", target_arch = "x86_64")),
        BuildTarget::Wasm(_) => unreachable!("use build_wasm for wasm targets"),
    };

    if !same_host {
        bail!(
            "cannot natively build target `{want}` on host `{host_target}`: Rattle's native backends currently compile on-host.\n  \
             - On a `{want}` machine, run: `{}`\n  \
             - Or build portable WebAssembly from Linux right now with: `maraca build --target wasm`",
            target.install_hint()
        );
    }

    if let Some(dir) = toolchain::find_toolchain_for_target(want) {
        return Ok(dir);
    }
    if let Some(dir) = toolchain::active_toolchain_dir() {
        return Ok(dir);
    }
    bail!(
        "no toolchain installed for target `{want}`.\n  Install it with:\n    {}",
        target.install_hint()
    )
}

/// Unwrap the single top-level directory inside an extracted GitHub archive, if present.
pub fn unwrap_archive_root(dir: &Path) -> PathBuf {
    if dir.join("package.json").is_file()
        || dir.join("README.md").is_file()
        || dir.join("src").is_dir()
    {
        return dir.to_path_buf();
    }
    if let Ok(entries) = fs::read_dir(dir) {
        let subdirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && !p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .starts_with('.')
            })
            .collect();
        if subdirs.len() == 1 {
            return subdirs[0].clone();
        }
    }
    dir.to_path_buf()
}

/// Locate the entry `.rt` / `.rs` file for a Rattle crate.
fn find_crate_entry(crate_dir: &Path, kind: SeedKind, explicit_root: Option<&str>) -> Result<PathBuf> {
    if let Some(r) = explicit_root {
        let p = crate_dir.join(r);
        if p.is_file() {
            return Ok(p);
        }
        bail!("declared root `{}` not found in {}", r, crate_dir.display());
    }
    let candidates: &[&str] = match kind {
        SeedKind::Bin => &["src/main.rt", "src/main.rs", "src/lib.rt", "src/lib.rs"],
        _ => &["src/lib.rt", "src/lib.rs", "src/main.rt", "src/main.rs"],
    };
    for rel in candidates {
        let p = crate_dir.join(rel);
        if p.is_file() {
            return Ok(p);
        }
    }
    bail!(
        "could not locate crate entry file (src/main.rt or src/lib.rt) in {}",
        crate_dir.display()
    )
}

/// Find the installed Wasm backend `(backend_target, unwrapped_root_dir)`.
fn resolve_wasm_backend(requested: Option<&str>) -> Result<(String, PathBuf)> {
    if let Some(req) = requested {
        if let Some(dir) = toolchain::find_toolchain_for_target(req) {
            return Ok((req.to_string(), unwrap_archive_root(&dir)));
        }
        let hint = BuildTarget::Wasm(Some(req.to_string())).install_hint();
        bail!(
            "WebAssembly backend `{req}` is not installed.\n  Install it with:\n    {hint}"
        );
    }

    for (target_name, _) in WASM_BACKEND_PREFERENCE {
        if let Some(dir) = toolchain::find_toolchain_for_target(target_name) {
            return Ok(((*target_name).to_string(), unwrap_archive_root(&dir)));
        }
    }
    bail!(
        "no WebAssembly backend toolchain is installed.\n  Install the zero-dependency Node Wasm compiler (`mozabes/ygg-rattle-wasm`) with:\n    \
         maraca toolchain install 0.1.0-ygg-4e50ba7 --target wasm32-ygg\n  \
         Or the formally proved Wasm backend (`by77er/rattle-wasm`) with:\n    \
         maraca toolchain install 0.1.8 --target wasm32-proved"
    )
}

/// Build the package at `root` to WebAssembly (`.wasm`), returning the output `.wasm` path.
pub fn build_wasm(
    root: &Path,
    manifest: &Manifest,
    resolution: &Resolution,
    requested_backend: Option<&str>,
) -> Result<PathBuf> {
    let (backend_name, backend_dir) = resolve_wasm_backend(requested_backend)?;
    let rattle_home = toolchain::find_native_rattle_home().with_context(|| {
        "WebAssembly backends invoke `rattle mir` from a Linux x86-64 Rattle 0.1.0 toolchain.\n  \
         Install it with:\n    maraca toolchain install 0.1.0 --target x86_64-linux"
    })?;

    let entry = find_crate_entry(root, manifest.seed.kind, None)?;
    let out_dir = root.join("target").join("wasm32");
    fs::create_dir_all(&out_dir)?;
    let out_wasm = out_dir.join(format!("{}.wasm", manifest.seed.name));

    let dep_entries = collect_dep_entries(resolution);

    match backend_name.as_str() {
        "wasm32-ygg" => {
            let cli_ts = backend_dir.join("src/cli.ts");
            if !cli_ts.is_file() {
                bail!("expected {} in wasm32-ygg toolchain", cli_ts.display());
            }
            let mut cmd = Command::new("node");
            cmd.args(["--experimental-strip-types", "--no-warnings"])
                .arg(&cli_ts)
                .arg("build");
            if manifest.seed.kind == SeedKind::Lib {
                cmd.arg("--export-all");
            }
            for (dep_name, dep_entry) in &dep_entries {
                cmd.arg("--with")
                    .arg(format!("{}={}", dep_name, dep_entry.display()));
            }
            cmd.arg(&entry)
                .arg(&out_wasm)
                .env("RATTLE_HOME", &rattle_home)
                .current_dir(root);

            eprintln!(
                "   Compiling {} ({}) -> {} via wasm32-ygg (mozabes/ygg-rattle-wasm)",
                manifest.seed.name,
                entry.display(),
                out_wasm.display()
            );
            let status = cmd
                .status()
                .context("spawning `node` for wasm32-ygg (requires Node 22.6+)")?;
            if !status.success() {
                bail!("wasm32-ygg build failed with exit status {:?}", status.code());
            }
            let size = fs::metadata(&out_wasm).map(|m| m.len()).unwrap_or(0);
            eprintln!(
                "    Finished wasm32-ygg: {} ({} bytes)\n  note: Rattle's x86-64 backend theorem does not cover WebAssembly lowering.",
                out_wasm.display(),
                size
            );
            Ok(out_wasm)
        }
        "wasm32-sdk" => {
            let sdk_bin = backend_dir.join("build/sdk/rattle-wasm");
            if !sdk_bin.is_file() {
                bail!(
                    "RattleNative/rattle-wasm SDK has not been built yet at {}.\n  \
                     Build it once with:\n    cd {} && RATTLE={} npm ci && RATTLE={} npm run sdk",
                    sdk_bin.display(),
                    backend_dir.display(),
                    rattle_home.display(),
                    rattle_home.display()
                );
            }
            let status = Command::new(&sdk_bin)
                .arg(&entry)
                .arg(&manifest.seed.name)
                .arg(&out_wasm)
                .env("RATTLE", &rattle_home)
                .current_dir(root)
                .status()
                .context("spawning RattleNative rattle-wasm SDK")?;
            if !status.success() {
                bail!("wasm32-sdk build failed with exit status {:?}", status.code());
            }
            let size = fs::metadata(&out_wasm).map(|m| m.len()).unwrap_or(0);
            eprintln!(
                "    Finished wasm32-sdk: {} ({} bytes)\n  note: Rattle's x86-64 backend theorem does not cover WebAssembly lowering.",
                out_wasm.display(),
                size
            );
            Ok(out_wasm)
        }
        "wasm32-llvm" => {
            let script = backend_dir.join("lower");
            let rattle_build = backend_dir.join("bin/rattle-build");
            if !script.is_dir() && !rattle_build.is_file() {
                bail!(
                    "unexpected layout in wasm32-llvm toolchain at {}",
                    backend_dir.display()
                );
            }
            // Check for a direct wasm compiler wrapper or invoke README pipeline guidance.
            let wasm_cli = backend_dir.join("bin/rattle-wasm");
            if wasm_cli.is_file() {
                let status = Command::new(&wasm_cli)
                    .arg(&entry)
                    .arg(&out_wasm)
                    .env("RATTLE_HOME", &rattle_home)
                    .current_dir(root)
                    .status()
                    .context("spawning midagedev/rattle-wasm-llvm")?;
                if !status.success() {
                    bail!("wasm32-llvm build failed with exit status {:?}", status.code());
                }
                return Ok(out_wasm);
            }
            bail!(
                "midagedev/rattle-wasm-llvm is installed at {} (requires LLVM 20+ with wasm64 compiler-rt and Binaryen 120+).\n  \
                 See {}/README.md for its LLVM lowering pipeline, or use the zero-dep Node backend right now:\n    \
                 maraca toolchain install 0.1.0-ygg-4e50ba7 --target wasm32-ygg && maraca build --target wasm",
                backend_dir.display(),
                backend_dir.display()
            )
        }
        "wasm32-proved" => {
            bail!(
                "by77er/rattle-wasm (v0.1.8, proved WebAssembly backend) is installed at {}.\n  \
                 It verifies and lowers whole programs via its AnTT proof environment (`{}/check.sh` & `{}/tools/` with RATTLE={} and WABT/Wasmtime).\n  \
                 For instant zero-dependency `.wasm` builds from `maraca build --target wasm`, install wasm32-ygg:\n    \
                 maraca toolchain install 0.1.0-ygg-4e50ba7 --target wasm32-ygg",
                backend_dir.display(),
                backend_dir.display(),
                backend_dir.display(),
                rattle_home.display()
            )
        }
        other => bail!("unsupported WebAssembly backend `{other}`"),
    }
}

/// Compile and execute a Rattle program as WebAssembly in Node.js (`maraca run --target wasm`).
pub fn run_wasm(
    root: &Path,
    manifest: &Manifest,
    resolution: &Resolution,
    requested_backend: Option<&str>,
    args: &[String],
) -> Result<()> {
    let (backend_name, backend_dir) = resolve_wasm_backend(requested_backend)?;
    if backend_name != "wasm32-ygg" {
        bail!(
            "`maraca run --target {backend_name}` requires `wasm32-ygg` (Node Wasm host).\n  \
             Install it with:\n    maraca toolchain install 0.1.0-ygg-4e50ba7 --target wasm32-ygg"
        );
    }
    let rattle_home = toolchain::find_native_rattle_home().with_context(|| {
        "WebAssembly backends invoke `rattle mir` from a Linux x86-64 Rattle 0.1.0 toolchain.\n  \
         Install it with:\n    maraca toolchain install 0.1.0 --target x86_64-linux"
    })?;
    let entry = find_crate_entry(root, manifest.seed.kind, None)?;
    let dep_entries = collect_dep_entries(resolution);
    let cli_ts = backend_dir.join("src/cli.ts");

    let mut cmd = Command::new("node");
    cmd.args(["--experimental-strip-types", "--no-warnings"])
        .arg(&cli_ts)
        .arg("run");
    for (dep_name, dep_entry) in &dep_entries {
        cmd.arg("--with")
            .arg(format!("{}={}", dep_name, dep_entry.display()));
    }
    cmd.arg(&entry)
        .args(args)
        .env("RATTLE_HOME", &rattle_home)
        .current_dir(root);

    let status = cmd
        .status()
        .context("spawning `node` for wasm32-ygg run (requires Node 22.6+)")?;
    if !status.success() {
        if let Some(code) = status.code() {
            std::process::exit(code);
        }
        bail!("wasm32-ygg run exited abnormally");
    }
    Ok(())
}

fn collect_dep_entries(resolution: &Resolution) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for (dep_name, dep_dir) in resolution.dep_paths() {
        for rel in ["src/lib.rt", "src/lib.rs"] {
            let p = dep_dir.join(rel);
            if p.is_file() {
                out.push((dep_name.clone(), p));
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_friendly_and_canonical_targets() {
        assert_eq!(BuildTarget::parse("linux").unwrap(), BuildTarget::LinuxX86_64);
        assert_eq!(BuildTarget::parse("x86_64-linux").unwrap(), BuildTarget::LinuxX86_64);
        assert_eq!(BuildTarget::parse("mac").unwrap(), BuildTarget::MacosAarch64);
        assert_eq!(BuildTarget::parse("macos").unwrap(), BuildTarget::MacosAarch64);
        assert_eq!(BuildTarget::parse("aarch64-darwin").unwrap(), BuildTarget::MacosAarch64);
        assert_eq!(BuildTarget::parse("windows").unwrap(), BuildTarget::WindowsX86_64);
        assert_eq!(BuildTarget::parse("x86_64-windows").unwrap(), BuildTarget::WindowsX86_64);
        assert_eq!(BuildTarget::parse("wasm").unwrap(), BuildTarget::Wasm(None));
        assert_eq!(BuildTarget::parse("wasm32").unwrap(), BuildTarget::Wasm(None));
        assert_eq!(
            BuildTarget::parse("wasm32-ygg").unwrap(),
            BuildTarget::Wasm(Some("wasm32-ygg".to_string()))
        );
        assert_eq!(
            BuildTarget::parse("wasm32-proved").unwrap(),
            BuildTarget::Wasm(Some("wasm32-proved".to_string()))
        );
        assert_eq!(
            BuildTarget::parse("wasm32-sdk").unwrap(),
            BuildTarget::Wasm(Some("wasm32-sdk".to_string()))
        );
        assert_eq!(
            BuildTarget::parse("wasm32-llvm").unwrap(),
            BuildTarget::Wasm(Some("wasm32-llvm".to_string()))
        );
        assert!(BuildTarget::parse("sparc64-solaris").is_err());
    }

    #[test]
    fn unwrap_archive_root_descends_into_single_subdir() {
        let tmp = std::env::temp_dir().join(format!("maraca-target-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let inner = tmp.join("ygg-rattle-wasm-abc");
        fs::create_dir_all(inner.join("src")).unwrap();
        fs::write(inner.join("package.json"), "{}").unwrap();
        assert_eq!(unwrap_archive_root(&tmp), inner);
        let _ = fs::remove_dir_all(&tmp);
    }
}
