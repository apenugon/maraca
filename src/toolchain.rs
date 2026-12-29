//! Toolchain packaging, publishing, installation and resolution.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::registry::{Registry, ToolchainRelease};

/// Files and directories bundled into a toolchain archive: exactly what a
/// downstream seed needs to build & verify with Rattle + Antt.
pub const TOOLCHAIN_FILES: &[&str] = &[
    "build/rattle",
    "build/cargo/release/antt",
    "build/checked",
    "bazel",
    "library",
    "logic",
    "antt",
    "third_party",
    "MODULE.bazel",
    "MODULE.bazel.lock",
    "BUILD.bazel",
    "REPO.bazel",
    ".bazelrc",
    ".bazelversion",
    "LICENSE",
    "NOTICE",
    "user.bazelrc",
];

/// Default build target triple.
pub fn default_target() -> String {
    if cfg!(target_os = "linux") && cfg!(target_arch = "x86_64") {
        "x86_64-linux".to_string()
    } else if cfg!(target_os = "macos") && cfg!(target_arch = "aarch64") {
        "aarch64-darwin".to_string()
    } else if cfg!(target_os = "windows") && cfg!(target_arch = "x86_64") {
        "x86_64-windows".to_string()
    } else {
        // Best effort via rustc's host triple.
        match std::process::Command::new("rustc")
            .args(["-vV"])
            .output()
        {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout).to_string();
                text.lines()
                    .find(|l| l.starts_with("host: "))
                    .and_then(|l| l.strip_prefix("host: "))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|| "x86_64-unknown-linux-gnu".to_string())
            }
            Err(_) => "x86_64-unknown-linux-gnu".to_string(),
        }
    }
}

/// Info printed after `maraca toolchain package`.
#[derive(Debug, Serialize)]
pub struct PackageInfo {
    pub version: String,
    pub target: String,
    pub archive: String,
    pub rattle_sha256: String,
    pub antt_sha256: String,
    pub archive_sha256: String,
    pub size_bytes: u64,
}

/// Bundle the files listed in [`TOOLCHAIN_FILES`] that exist in `rattle_dir`
/// into a `.tar.zst` and write it to `out`.
pub fn package(
    rattle_dir: &Path,
    version: &str,
    target: &str,
    out: &Path,
) -> Result<PackageInfo> {
    if !rattle_dir.join("build/rattle").is_file() {
        bail!(
            "{} does not look like a Rattle checkout (missing build/rattle); \
             run `bazel build //build:rattle` inside it first",
            rattle_dir.display()
        );
    }
    let mut present: Vec<&Path> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    for f in TOOLCHAIN_FILES {
        let p = Path::new(f);
        if rattle_dir.join(p).exists() {
            present.push(p);
        } else {
            missing.push(f.to_string());
        }
    }
    if !missing.is_empty() {
        eprintln!(
            "note: {} optional toolchain file(s) not present: {}",
            missing.len(),
            missing.join(", ")
        );
    }

    let rattle_sha256 = crate::archive::hash_file(&rattle_dir.join("build/rattle"))?;
    let antt_sha256 = if rattle_dir.join("build/cargo/release/antt").is_file() {
        crate::archive::hash_file(&rattle_dir.join("build/cargo/release/antt"))?
    } else {
        crate::archive::hash_bytes(b"")
    };

    let mut extras: Vec<(PathBuf, String)> = Vec::new();
    if let Some(parent) = rattle_dir.canonicalize().ok().and_then(|p| p.parent().map(|q| q.to_path_buf())) {
        if parent.join("x86-model").is_dir() {
            extras.push((parent.clone(), "x86-model".to_string()));
        }
        let sibling_antt = parent.join("antt");
        if sibling_antt.join("Cargo.toml").is_file() {
            for rel in ["antt/Cargo.toml", "antt/Cargo.lock", "antt/crates", "antt/kernels"] {
                if parent.join(rel).exists() {
                    extras.push((parent.clone(), rel.to_string()));
                }
            }
        }
    }

    let archive = crate::archive::create_tar_zst_with_extras(rattle_dir, &present, &extras)?;
    let archive_sha256 = crate::archive::hash_bytes(&archive);
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).context("creating output dir")?;
    }
    fs::write(out, &archive)
        .with_context(|| format!("writing {}", out.display()))?;

    Ok(PackageInfo {
        version: version.to_string(),
        target: target.to_string(),
        archive: out.display().to_string(),
        rattle_sha256,
        antt_sha256,
        archive_sha256,
        size_bytes: archive.len() as u64,
    })
}

/// Result of `maraca toolchain install`.
#[derive(Debug)]
pub struct InstallReport {
    pub dir: PathBuf,
    pub version: String,
    pub target: String,
    pub rattle_sha256: String,
    #[allow(dead_code)] // informational
    pub already_installed: bool,
}

/// Install a toolchain release: download, verify, extract, activate.
pub fn install(
    registry: &Registry,
    version: &str,
    target: &str,
) -> Result<InstallReport> {
    let listing = registry.toolchains()?;
    let rel = listing
        .toolchains
        .iter()
        .find(|t| t.version == version && t.target == target)
        .or_else(|| {
            // Fall back to any release matching the version.
            listing.toolchains.iter().find(|t| t.version == version)
        })
        .with_context(|| {
            format!(
                "no toolchain {} for target {} at {}",
                version,
                target,
                registry.base
            )
        })?
        .clone();

    let dir = crate::registry::toolchain_dir(&rel.version, &rel.target);

    // Handle source-built community toolchains ONLY when no prebuilt archive SHA is published.
    if rel.build_mode == "source" && rel.archive_sha256.is_empty() {
        let repo = if !rel.source_repo.is_empty() {
            rel.source_repo.clone()
        } else if !rel.external_url.is_empty() {
            rel.external_url.clone()
        } else {
            "https://github.com/jiayaoqijia/rattle-arm".to_string()
        };
        eprintln!("Installing Rattle {} ({}) from {}", rel.version, rel.target, repo);
        if !rel.credit.is_empty() {
            eprintln!("  Credit: {}", rel.credit);
        }
        if !rel.caveat.is_empty() {
            eprintln!("  Note:   {}", rel.caveat);
        }
        let native_bin = dir.join("rattle/build/native/rattle");
        let already = native_bin.is_file();
        if !dir.join(".git").exists() {
            if let Some(parent) = dir.parent() {
                fs::create_dir_all(parent)?;
            }
            let status = std::process::Command::new("git")
                .args(["clone", "--depth", "1", &repo, &dir.to_string_lossy()])
                .status()
                .context("spawning git clone for rattle-arm")?;
            if !status.success() {
                bail!("git clone {} failed", repo);
            }
        }
        if !already {
            let build_sh = dir.join("rattle/macos/build.sh");
            if !build_sh.is_file() {
                bail!("expected {} in cloned rattle-arm repo", build_sh.display());
            }
            let bash_bin = if Path::new("/opt/homebrew/bin/bash").is_file() {
                "/opt/homebrew/bin/bash"
            } else {
                "bash"
            };
            eprintln!("Running {} (first build may take several hours and is resumable)...", build_sh.display());
            let status = std::process::Command::new(bash_bin)
                .arg(&build_sh)
                .current_dir(&dir)
                .status()
                .context("running rattle-arm macos/build.sh")?;
            if !status.success() {
                bail!("rattle-arm build.sh failed — you can re-run `maraca toolchain install` to resume");
            }
        } else {
            eprintln!("toolchain {}:{} already built at {}", rel.version, rel.target, dir.display());
        }
        let rattle_sha = if native_bin.is_file() {
            crate::archive::hash_file(&native_bin).unwrap_or_default()
        } else {
            String::new()
        };
        let mut config = crate::registry::Config::load();
        config.set_active(&format!("rattle-{}-{}", rel.version, rel.target))?;
        return Ok(InstallReport {
            dir,
            version: rel.version,
            target: rel.target,
            rattle_sha256: rattle_sha,
            already_installed: already,
        });
    }

    let is_addon_backend = rel.target.starts_with("wasm32-") || rel.build_mode == "wasm-backend" || rel.target.ends_with("-antt");
    let installed_archive_sha = fs::read_to_string(dir.join(".archive_sha256"))
        .ok()
        .map(|s| s.trim().to_string());
    let has_bin = if is_addon_backend {
        dir.is_dir()
    } else {
        find_rattle_binary(&dir).is_some()
    };
    let already = has_bin
        && installed_archive_sha
            .as_deref()
            .map(|s| !rel.archive_sha256.is_empty() && s == rel.archive_sha256)
            .unwrap_or(false);
    let rattle_sha256 = rel.rattle_sha256.clone();

    if !rel.credit.is_empty() {
        eprintln!("  Credit: {}", rel.credit);
    }
    if !rel.caveat.is_empty() {
        eprintln!("  Note:   {}", rel.caveat);
    }

    if !already {
        if has_bin {
            eprintln!(
                "updating toolchain {}:{} to latest bundle ({}...)...",
                rel.version,
                rel.target,
                &rel.archive_sha256.chars().take(12).collect::<String>()
            );
        }
        let bytes = registry.download_toolchain(&rel)?;
        eprintln!("extracting toolchain {}:{}...", rel.version, rel.target);
        // Extract into a staging dir, then move into place atomically-ish.
        let staging = dir.with_file_name(format!(".{}.staging", dir.file_name().unwrap().to_string_lossy()));
        let _ = fs::remove_dir_all(&staging);
        // Auto-detect .tar.gz, .tar.xz, .zip, or .tar.zst purely in-process.
        crate::archive::extract_toolchain_archive(&bytes, &staging)?;
        if !is_addon_backend {
            verify_extracted(&staging, &rattle_sha256)?;
        }
        let _ = fs::write(staging.join(".archive_sha256"), format!("{}\n", rel.archive_sha256));
        let _ = fs::remove_dir_all(&dir);
        fs::rename(&staging, &dir)
            .with_context(|| format!("moving toolchain into {}", dir.display()))?;
    } else {
        eprintln!(
            "toolchain {}:{} already up-to-date at {}",
            rel.version,
            rel.target,
            dir.display()
        );
    }

    if is_addon_backend {
        eprintln!(
            "installed add-on backend {}:{} at {} (kept existing active native Rattle toolchain)",
            rel.version,
            rel.target,
            dir.display()
        );
    } else {
        let mut config = crate::registry::Config::load();
        config.set_active(&format!(
            "rattle-{}-{}",
            rel.version, rel.target
        ))?;
    }

    Ok(InstallReport {
        dir,
        version: rel.version,
        target: rel.target,
        rattle_sha256,
        already_installed: already,
    })
}

/// Locate the Rattle compiler binary inside an installed or extracted toolchain
/// directory (supports maraca Linux/macOS layouts and `rattle-foundation/rattle`
/// `docs/package-layout.md` Linux/Windows preview layouts).
pub fn find_rattle_binary(dir: &Path) -> Option<PathBuf> {
    for rel in [
        "build/rattle",
        "rattle/build/native/rattle",
        "build/native/rattle",
        "rattle",
        "rattle.exe",
        "rattle-x86_64-linux/rattle",
        "rattle-x86_64-windows/rattle.exe",
    ] {
        let p = dir.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    // Generic single top-level directory fallback (e.g. rattle-aarch64-linux/rattle)
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                for name in ["rattle", "rattle.exe"] {
                    let cand = p.join(name);
                    if cand.is_file() {
                        return Some(cand);
                    }
                }
            }
        }
    }
    None
}

fn verify_extracted(dir: &Path, expected_rattle_sha: &str) -> Result<()> {
    let bin = find_rattle_binary(dir).with_context(|| {
        format!(
            "extracted archive in {} has no Rattle compiler binary (expected build/rattle, rattle/build/native/rattle, or rattle-x86_64-*/rattle[.exe])",
            dir.display()
        )
    })?;
    let actual = crate::archive::hash_file(&bin)?;
    if !expected_rattle_sha.is_empty() && actual != expected_rattle_sha {
        bail!(
            "extracted {} sha256 mismatch: expected {} got {}",
            bin.display(),
            expected_rattle_sha,
            actual
        );
    }
    Ok(())
}

/// A toolchain visible to maraca on this machine.
#[derive(Debug)]
pub struct InstalledToolchain {
    pub name: String,
    pub dir: PathBuf,
    pub version: Option<String>,
    pub target: Option<String>,
    pub active: bool,
}

/// List installed toolchains (directories `rattle-<version>-<target>` under
/// `~/.maraca/toolchains`).
pub fn list_installed() -> Result<Vec<InstalledToolchain>> {
    let dir = crate::registry::toolchains_dir();
    let config = crate::registry::Config::load();
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut names: Vec<String> = entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("rattle-") {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();
        names.sort();
        for name in names {
            let rest = &name["rattle-".len()..];
            // `rattle-<version>-<target>`: split on the first `-` after version.
            let (version, target) = match rest.split_once('-') {
                Some((v, t)) => (Some(v.to_string()), Some(t.to_string())),
                None => (Some(rest.to_string()), None),
            };
            let d = dir.join(&name);
            let is_active = config.active_toolchain.as_deref() == Some(name.as_str());
            out.push(InstalledToolchain {
                name,
                dir: d,
                version,
                target,
                active: is_active,
            });
        }
    }
    Ok(out)
}

/// Locate an installed toolchain directory matching `target_triple` (e.g. `x86_64-linux`,
/// `aarch64-darwin`, `wasm32-ygg`, `wasm32-proved`). Prefers the active toolchain if it
/// matches, otherwise picks the highest-versioned installed match.
pub fn find_toolchain_for_target(target_triple: &str) -> Option<PathBuf> {
    let installed = list_installed().ok()?;
    let suffix = format!("-{target_triple}");
    let matches: Vec<&InstalledToolchain> = installed
        .iter()
        .filter(|tc| {
            tc.target.as_deref() == Some(target_triple)
                || tc.name.ends_with(&suffix)
        })
        .collect();
    if let Some(act) = matches.iter().find(|tc| tc.active) {
        return Some(act.dir.clone());
    }
    matches.last().map(|tc| tc.dir.clone())
}

/// Locate a Linux x86-64 Rattle checkout containing `build/rattle` + `library/std`
/// (required by MIR-to-WebAssembly backends via `RATTLE_HOME`).
pub fn find_native_rattle_home() -> Option<PathBuf> {
    if let Some(active) = active_toolchain_dir() {
        if active.join("build/rattle").is_file() && active.join("library/std").is_dir() {
            return Some(active);
        }
    }
    if let Ok(installed) = list_installed() {
        for tc in installed {
            if tc.dir.join("build/rattle").is_file() && tc.dir.join("library/std").is_dir() {
                return Some(tc.dir);
            }
        }
    }
    let fallback = PathBuf::from("/home/akul/DevProjects/rattle/rattle");
    if fallback.join("build/rattle").is_file() {
        return Some(fallback);
    }
    None
}

/// Locate the active Rattle toolchain directory.
///
/// Priority: `MARACA_RATTLE_DIR` env > `~/.maraca/config.toml` active entry >
/// single-installed-toolchain fallback > `/home/akul/DevProjects/rattle/rattle`.
pub fn active_toolchain_dir() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("MARACA_RATTLE_DIR") {
        if !d.is_empty() {
            let p = PathBuf::from(d);
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    let config = crate::registry::Config::load();
    if let Some(name) = config.active_toolchain.as_deref() {
        let p = crate::registry::toolchains_dir().join(name);
        if p.is_dir() {
            return Some(p);
        }
    }
    // Convenience: exactly one installed toolchain -> use it.
    let installed = list_installed().unwrap_or_default();
    if installed.len() == 1 {
        return Some(installed[0].dir.clone());
    }
    let fallback = PathBuf::from("/home/akul/DevProjects/rattle/rattle");
    if fallback.is_dir() {
        return Some(fallback);
    }
    None
}

/// Result of `maraca toolchain build-from-source`.
#[derive(Debug, Serialize)]
pub struct SourceBuildReport {
    pub dir: PathBuf,
    pub name: String,
    pub version: String,
    pub target: String,
    pub repo: String,
    pub rev: String,
    pub rattle_sha256: String,
    pub antt_sha256: String,
}

/// Build the Rattle compiler (`//build:rattle`) directly from upstream Git source
/// with zero third-party prebuilt binaries, compute SHA-256 digests, and activate
/// the resulting toolchain under `~/.maraca/toolchains/`.
pub fn build_from_source(
    repo: &str,
    rev: Option<&str>,
    version: &str,
    target: &str,
    work_dir: Option<&Path>,
) -> Result<SourceBuildReport> {
    let tc_name = format!("rattle-{}-{}-source", version, target);
    let dest = work_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| crate::registry::toolchains_dir().join(&tc_name));

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }

    if !dest.join(".git").exists() {
        eprintln!("Cloning upstream Rattle source from {}...", repo);
        let status = std::process::Command::new("git")
            .args(["clone", repo, &dest.to_string_lossy()])
            .status()
            .context("spawning git clone")?;
        if !status.success() {
            bail!("git clone {} failed", repo);
        }
    } else {
        eprintln!("Reusing existing source checkout at {}", dest.display());
    }

    if let Some(r) = rev {
        if !r.trim().is_empty() {
            eprintln!("Checking out pinned revision {}...", r);
            let status = std::process::Command::new("git")
                .args(["checkout", r])
                .current_dir(&dest)
                .status()
                .context("spawning git checkout")?;
            if !status.success() {
                bail!("git checkout {} failed", r);
            }
        }
    }

    let resolved_rev = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&dest)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| rev.unwrap_or("HEAD").to_string());

    // Upstream repo may place the Bazel root in `<repo>/rattle` or directly at `<repo>`.
    let rattle_root = if dest.join("rattle/MODULE.bazel").is_file() {
        dest.join("rattle")
    } else {
        dest.clone()
    };

    let bazel_bin = crate::bazel::find_bazel()
        .context("building Rattle from source requires Bazel 9 (`bazel` / `bazelisk`)")?;
    eprintln!(
        "Building Rattle from source in {} (rev {}) using {}...",
        rattle_root.display(),
        &resolved_rev[..resolved_rev.len().min(12)],
        bazel_bin.display()
    );
    let mut cmd = std::process::Command::new(&bazel_bin);
    cmd.args(["build", "//build:rattle"])
        .current_dir(&rattle_root);
    for (k, v) in crate::bazel::bazel_extra_env() {
        cmd.env(k, v);
    }
    let status = cmd.status().context("running bazel build //build:rattle")?;
    if !status.success() {
        bail!(
            "upstream `bazel build //build:rattle` failed in {} (rev {})",
            rattle_root.display(),
            resolved_rev
        );
    }

    let rattle_bin = [
        rattle_root.join("build/rattle"),
        rattle_root.join("bazel-bin/build/rattle"),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .with_context(|| {
        format!(
            "build completed but neither build/rattle nor bazel-bin/build/rattle exists in {}",
            rattle_root.display()
        )
    })?;

    // Ensure `build/rattle` exists at the standard location expected by maraca.
    let std_bin = rattle_root.join("build/rattle");
    if rattle_bin != std_bin {
        if let Some(p) = std_bin.parent() {
            fs::create_dir_all(p)?;
        }
        fs::copy(&rattle_bin, &std_bin)?;
    }

    let rattle_sha256 = crate::archive::hash_file(&std_bin)?;
    let antt_bin = rattle_root.join("build/cargo/release/antt");
    let antt_sha256 = if antt_bin.is_file() {
        crate::archive::hash_file(&antt_bin)?
    } else {
        String::new()
    };

    let _ = fs::write(
        rattle_root.join(".source_provenance"),
        format!(
            "repo={}\nrev={}\nrattle_sha256={}\nantt_sha256={}\n",
            repo, resolved_rev, rattle_sha256, antt_sha256
        ),
    );

    if work_dir.is_none() {
        let mut config = crate::registry::Config::load();
        config.set_active(&tc_name)?;
    }

    Ok(SourceBuildReport {
        dir: rattle_root,
        name: tc_name,
        version: version.to_string(),
        target: target.to_string(),
        repo: repo.to_string(),
        rev: resolved_rev,
        rattle_sha256,
        antt_sha256,
    })
}

#[allow(dead_code)] // used by `toolchain install` resolution tests
/// Pick the toolchain release for a project's `[toolchain] rattle = "<ver>"`.
pub fn resolve_release(listing: &[ToolchainRelease], version: &str, target: &str) -> Option<ToolchainRelease> {
    listing
        .iter()
        .find(|t| t.version == version && t.target == target)
        .or_else(|| listing.iter().find(|t| t.version == version))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serializes tests that mutate process-global env vars.
    fn env_lock() -> &'static Mutex<()> {
        crate::registry::tests::env_lock()
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maraca-test-toolchain-{}", name));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn package_bundles_required_files() {
        let d = tmpdir("pkg");
        fs::create_dir_all(d.join("build/cargo/release")).unwrap();
        fs::write(d.join("build/rattle"), b"compiler").unwrap();
        fs::write(d.join("build/cargo/release/antt"), b"prover").unwrap();
        fs::create_dir_all(d.join("library")).unwrap();
        fs::write(d.join("library/std.rt"), b"std").unwrap();
        fs::write(d.join("MODULE.bazel"), b"module(name=\"rattle\")").unwrap();
        fs::write(d.join(".bazelversion"), b"9.3.1\n").unwrap();
        // Junk that must NOT be bundled:
        fs::create_dir_all(d.join("compiler")).unwrap();
        fs::write(d.join("compiler/main.rs"), b"source").unwrap();

        let out = tmpdir("pkg-out");
        let info = package(&d, "0.1.0", "x86_64-linux", &out.join("bundle.tar.zst")).unwrap();
        assert_eq!(info.version, "0.1.0");
        assert_eq!(info.size_bytes, out.join("bundle.tar.zst").metadata().unwrap().len());
        assert_eq!(
            info.rattle_sha256,
            crate::archive::hash_bytes(b"compiler")
        );
        assert_eq!(
            info.antt_sha256,
            crate::archive::hash_bytes(b"prover")
        );
        // Extract and confirm layout + absence of junk.
        let ex = tmpdir("pkg-extract");
        let bytes = fs::read(out.join("bundle.tar.zst")).unwrap();
        crate::archive::extract_tar_zst(&bytes, &ex).unwrap();
        assert!(ex.join("build/rattle").is_file());
        assert!(ex.join("library/std.rt").is_file());
        assert!(ex.join("MODULE.bazel").is_file());
        assert!(!ex.join("compiler").exists());
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&out);
        let _ = fs::remove_dir_all(&ex);
    }

    #[test]
    fn package_requires_compiler() {
        let d = tmpdir("pkg-bad");
        let out = tmpdir("pkg-bad-out");
        assert!(package(&d, "0.1.0", "x86_64-linux", &out.join("b.tar.zst")).is_err());
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn list_and_active_with_maraca_home() {
        let _g = env_lock().lock().unwrap();
        let home = tmpdir("home");
        std::env::set_var("MARACA_HOME", &home);
        std::env::remove_var("MARACA_RATTLE_DIR");

        let tc = home.join("toolchains/rattle-0.1.0-x86_64-linux");
        fs::create_dir_all(&tc).unwrap();

        let installed = list_installed().unwrap();
        assert_eq!(installed.len(), 1);
        assert!(installed[0].active == false);

        // No active config, but exactly one installed -> fallback picks it.
        assert_eq!(active_toolchain_dir(), Some(tc.clone()));

        // Explicit config entry wins.
        let mut c = crate::registry::Config::load();
        c.set_active("rattle-0.1.0-x86_64-linux").unwrap();
        let installed = list_installed().unwrap();
        assert!(installed[0].active);
        assert_eq!(active_toolchain_dir(), Some(tc.clone()));

        // Env var wins over everything.
        let env_dir = tmpdir("env-rattle");
        std::env::set_var("MARACA_RATTLE_DIR", &env_dir);
        assert_eq!(active_toolchain_dir(), Some(env_dir.clone()));
        std::env::remove_var("MARACA_RATTLE_DIR");

        std::env::remove_var("MARACA_HOME");
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&env_dir);
    }

    #[test]
    fn resolve_release_prefers_exact_target() {
        let mk = |v: &str, t: &str| ToolchainRelease {
            version: v.into(),
            target: t.into(),
            rattle_sha256: "a".into(),
            antt_sha256: "b".into(),
            archive_sha256: "c".into(),
            size_bytes: 1,
            published_at: String::new(),
            download_url: String::new(),
            external_url: String::new(),
            build_mode: String::new(),
            source_repo: String::new(),
            credit: String::new(),
            caveat: String::new(),
        };
        let listing = vec![mk("0.1.0", "aarch64-linux"), mk("0.1.0", "x86_64-linux")];
        let r = resolve_release(&listing, "0.1.0", "x86_64-linux").unwrap();
        assert_eq!(r.target, "x86_64-linux");
        let r = resolve_release(&listing, "0.1.0", "riscv64-linux").unwrap();
        assert_eq!(r.target, "aarch64-linux"); // any release with the version
        assert!(resolve_release(&listing, "9.9.9", "x86_64-linux").is_none());
    }

    #[test]
    fn default_target_is_sane() {
        let t = default_target();
        assert!(t.contains("linux") || t.contains("darwin") || t.contains("windows"));
    }
}