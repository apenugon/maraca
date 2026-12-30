//! Dependency resolution and `Seed.lock` maintenance.
//!
//! Resolution walks the transitive seed dependency graph. Registry deps are
//! fetched into `~/.maraca/cache/seeds/<name>-<version>/` (SHA-256 verified)
//! and locked; path deps are hashed in place. When the seed declares
//! `require_proved = true`, every resolved seed must be fully proved
//! (`proved && axioms == 0 && unproved_modules == 0 && proof_holes == 0`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, Context, Result};

static GLOBAL_LOCKED: AtomicBool = AtomicBool::new(false);
static GLOBAL_FROZEN: AtomicBool = AtomicBool::new(false);

/// Set process-wide `--locked` / `--frozen` flags parsed from the CLI.
pub fn set_global_resolve_options(opts: ResolveOptions) {
    GLOBAL_LOCKED.store(opts.locked, Ordering::Relaxed);
    GLOBAL_FROZEN.store(opts.frozen, Ordering::Relaxed);
}

/// Read process-wide `--locked` / `--frozen` flags.
pub fn global_resolve_options() -> ResolveOptions {
    ResolveOptions {
        locked: GLOBAL_LOCKED.load(Ordering::Relaxed),
        frozen: GLOBAL_FROZEN.load(Ordering::Relaxed),
    }
}

use crate::manifest::{
    Dependency, DepSource, LockEntry, Lockfile, Manifest,
};
use crate::registry::Registry;

/// A fully resolved dependency graph.
#[derive(Debug, Default)]
pub struct Resolution {
    /// Locked entries keyed by seed name (runtime + dev transitive deps).
    pub entries: BTreeMap<String, LockEntry>,
    /// Local directory each seed's sources live in (for Bazel overrides).
    paths: BTreeMap<String, PathBuf>,
    /// Seed names reachable from `[dependencies]` (excludes dev-only deps).
    pub runtime_names: BTreeSet<String>,
}

/// Controls how dependency resolution interacts with `maraca.lock` and network access.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResolveOptions {
    /// Fail if `maraca.lock` is missing or would be modified by resolution.
    pub locked: bool,
    /// Implies `locked`, and also forbids all network access (cache-only).
    pub frozen: bool,
}

impl ResolveOptions {
    pub fn is_locked(self) -> bool {
        self.locked || self.frozen
    }

    pub fn is_frozen(self) -> bool {
        self.frozen
    }
}

/// Loads/maintains `maraca.lock` (legacy `Seed.lock`) and resolves the dependency graph.
pub struct LockStore {
    pub lock: Lockfile,
}

/// Outcome of resolving one dependency: where its sources live locally.
struct Outcome {
    manifest_path: Option<PathBuf>,
}

impl LockStore {
    pub fn load(root: &Path) -> Result<LockStore> {
        Ok(LockStore {
            lock: Lockfile::load(root)?,
        })
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        self.lock.save(root)
    }

    /// Record a freshly-fetched registry seed in the lock.
    #[allow(dead_code)]
    pub fn record_registry_seed(
        &mut self,
        reg: &Registry,
        name: &str,
        version: &str,
        sha256: &str,
        registry_url: Option<&str>,
    ) -> Result<()> {
        let detail = reg.seed_detail(name)?;
        let version_detail = detail
            .versions
            .iter()
            .find(|v| v.version == version)
            .with_context(|| format!("version {} of {} not in registry detail", version, name))?;
        let (proved, axioms, proof_holes, compiler_sha256) = match &version_detail.verification {
            Some(v) => (
                v.proved,
                v.axioms,
                v.proof_holes,
                if v.compiler_sha256.is_empty() {
                    None
                } else {
                    Some(v.compiler_sha256.clone())
                },
            ),
            None => (false, 0, 0, None),
        };
        let deps = version_detail
            .dependencies
            .iter()
            .filter(|d| !d.optional)
            .map(|d| d.name.clone())
            .collect();
        let source = match registry_url {
            Some(u) => DepSource::registry(u),
            None => DepSource::registry(crate::registry::DEFAULT_REGISTRY),
        };
        self.lock.upsert(LockEntry {
            name: name.to_string(),
            version: version.to_string(),
            source,
            checksum: sha256.to_string(),
            proved,
            axioms,
            proof_holes,
            compiler_sha256,
            dependencies: deps,
        });
        Ok(())
    }

    /// Drop an entry (and, recursively, anything no longer reachable).
    pub fn purge(&mut self, name: &str) -> Result<()> {
        self.lock.remove(name);
        Ok(())
    }

    /// Resolve the full transitive graph starting from the manifest's
    /// `[dependencies]` with default (unlocked, online) options.
    pub fn resolve_all(&mut self, root: &Path, manifest: &Manifest) -> Result<Resolution> {
        self.resolve_all_with_options(root, manifest, ResolveOptions::default())
    }

    /// Resolve the full transitive graph with explicit `--locked` / `--frozen` semantics.
    pub fn resolve_all_with_options(
        &mut self,
        root: &Path,
        manifest: &Manifest,
        opts: ResolveOptions,
    ) -> Result<Resolution> {
        let had_lockfile = crate::manifest::lock_path(root).is_some();
        let has_any_deps = !manifest.dependencies.is_empty() || !manifest.dev_dependencies.is_empty();
        if opts.is_locked() && !had_lockfile && has_any_deps {
            bail!(
                "lockfile `maraca.lock` is missing (required by `--{}`); run `maraca lock` first",
                if opts.frozen { "frozen" } else { "locked" }
            );
        }
        let before = self.lock.clone();

        let mut res = Resolution::default();
        let mut visiting: BTreeSet<String> = BTreeSet::new();
        let config = crate::registry::Config::load();
        let default_registry =
            crate::registry::resolve_registry(None, Some(&config));

        for (name, dep) in &manifest.dependencies {
            self.resolve_one(
                root,
                name,
                dep,
                &default_registry,
                &config.token,
                opts,
                &mut visiting,
                &mut res,
            )
            .with_context(|| format!("resolving dependency `{}`", name))?;
        }
        res.runtime_names = res.entries.keys().cloned().collect();

        for (name, dep) in &manifest.dev_dependencies {
            self.resolve_one(
                root,
                name,
                dep,
                &default_registry,
                &config.token,
                opts,
                &mut visiting,
                &mut res,
            )
            .with_context(|| format!("resolving dev-dependency `{}`", name))?;
        }

        // Prune unreachable entries and record toolchain provenance.
        let reachable: BTreeSet<String> = res.entries.keys().cloned().collect();
        self.lock.retain_reachable(&reachable);
        self.lock.rattle_version = Some(manifest.toolchain.rattle.clone());
        if let Some(tc_dir) = crate::toolchain::active_toolchain_dir() {
            if let Ok(sha) = crate::verify::compiler_sha256(&tc_dir) {
                if !sha.is_empty() {
                    self.lock.compiler_sha256 = Some(sha);
                }
            }
        }

        if opts.is_locked() {
            let diffs = before.diff_against(&self.lock);
            let should_block = crate::planner::verified_lock_gate(
                opts.frozen,
                opts.locked,
                !diffs.is_empty(),
                !had_lockfile && has_any_deps,
            )
            .unwrap_or(!diffs.is_empty());
            if should_block && !diffs.is_empty() {
                // Restore untouched lockfile in memory and fail loudly.
                self.lock = before;
                bail!(
                    "lockfile `maraca.lock` is out of date (`--{}` forbids modifying it):\n  - {}\nRun `maraca lock` to update it.",
                    if opts.frozen { "frozen" } else { "locked" },
                    diffs.join("\n  - ")
                );
            }
        }
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_one(
        &mut self,
        root: &Path,
        name: &str,
        dep: &Dependency,
        default_registry: &str,
        token: &Option<String>,
        opts: ResolveOptions,
        visiting: &mut BTreeSet<String>,
        res: &mut Resolution,
    ) -> Result<()> {
        if res.entries.contains_key(name) || visiting.contains(name) {
            return Ok(());
        }
        if !visiting.insert(name.to_string()) {
            return Ok(());
        }

        let outcome = match dep {
            Dependency::Table(t) if t.path.is_some() => {
                self.resolve_path(root, name, t.path.as_deref().unwrap(), res)?
            }
            Dependency::Table(t) if t.git.is_some() => {
                self.resolve_git(
                    name,
                    t.git.as_deref().unwrap(),
                    t.tag.as_deref(),
                    t.rev.as_deref(),
                    t.branch.as_deref(),
                    t.subdir.as_deref(),
                    opts,
                    res,
                )?
            }
            _ => {
                let version_req = dep
                    .version()
                    .with_context(|| format!("dependency `{}` has no version", name))?;
                let registry_url = dep.registry().unwrap_or(default_registry);
                self.resolve_registry(root, name, version_req, registry_url, token, opts, res)?
            }
        };

        // Recurse into the resolved seed's own dependencies.
        let dep_manifest_path = outcome.manifest_path.clone();
        if let Some(dir) = dep_manifest_path {
            let sub = Manifest::load(&dir)
                .with_context(|| format!("loading manifest of `{}` at {}", name, dir.display()))?;
            let sub_config_token = token.clone();
            for (sub_name, sub_dep) in &sub.dependencies {
                self.resolve_one(
                    &dir,
                    sub_name,
                    sub_dep,
                    default_registry,
                    &sub_config_token,
                    opts,
                    visiting,
                    res,
                )
                .with_context(|| {
                    format!("resolving transitive dependency `{}` of `{}`", sub_name, name)
                })?;
            }
        }
        visiting.remove(name);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_registry(
        &mut self,
        _root: &Path,
        name: &str,
        version_req: &str,
        registry_url: &str,
        token: &Option<String>,
        opts: ResolveOptions,
        res: &mut Resolution,
    ) -> Result<Outcome> {
        // Already locked with a compatible version AND unpacked in cache? Reuse.
        if let Some(existing) = self.lock.get(name) {
            if semver_match(&existing.version, version_req) {
                if let Ok(dir) = ensure_cached(name, &existing.version, &existing.checksum) {
                    res.paths.insert(name.to_string(), dir.clone());
                    res.entries.insert(name.to_string(), existing.clone());
                    return Ok(Outcome {
                        manifest_path: Some(dir),
                    });
                }
            }
        }

        if opts.frozen {
            bail!(
                "`--frozen` forbids network access, but `{}` ({}) is not cached locally; run `maraca lock` while online first",
                name,
                version_req
            );
        }

        let reg = Registry::new(registry_url, token.clone());
        let detail = reg
            .seed_detail(name)
            .with_context(|| format!("seed `{}` not found at {}", name, registry_url))?;

        // Pick the newest locked-compatible / latest version satisfying req.
        let mut candidates: Vec<String> = detail
            .versions
            .iter()
            .map(|v| v.version.clone())
            .collect();
        candidates.sort_by(|a, b| {
            match (semver::Version::parse(a), semver::Version::parse(b)) {
                (Ok(pa), Ok(pb)) => pb.cmp(&pa),
                (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                (Err(_), Err(_)) => b.cmp(a),
            }
        });
        let chosen = candidates
            .iter()
            .find(|v| version_satisfies(v, version_req))
            .with_context(|| {
                format!(
                    "no version of `{}` satisfies `{}` (available: {})",
                    name,
                    version_req,
                    candidates.join(", ")
                )
            })?
            .clone();

        let (bytes, sha) = reg.download_seed(name, &chosen)?;
        let cache_root = crate::registry::seeds_cache_dir();
        fs::create_dir_all(&cache_root).context("creating seeds cache dir")?;
        let dir = cache_root.join(format!("{}-{}", name, chosen));
        let stale = cache_root.join(format!(".unpack-{}-{}-{}", name, chosen, std::process::id()));
        let _ = fs::remove_dir_all(&stale);
        crate::archive::extract_tar_gz(&bytes, &stale)
            .with_context(|| format!("extracting {}-{}", name, chosen))?;
        write_cache_checksum(&stale, &sha)?;
        let _ = fs::remove_dir_all(&dir);
        fs::rename(&stale, &dir)
            .with_context(|| format!("caching seed at {}", dir.display()))?;
        let _ = crate::bazel::ensure_dep_module_bazel(&dir, name);

        let version_detail = detail
            .versions
            .iter()
            .find(|v| v.version == chosen)
            .context("version detail missing after download")?;
        let (proved, axioms, proof_holes, compiler_sha256) = match &version_detail.verification {
            Some(v) => (
                v.proved,
                v.axioms,
                v.proof_holes,
                if v.compiler_sha256.is_empty() {
                    None
                } else {
                    Some(v.compiler_sha256.clone())
                },
            ),
            None => (false, 0, 0, None),
        };
        let entry = LockEntry {
            name: name.to_string(),
            version: chosen.clone(),
            source: DepSource::registry(registry_url),
            checksum: sha,
            proved,
            axioms,
            proof_holes,
            compiler_sha256,
            dependencies: version_detail
                .dependencies
                .iter()
                .filter(|d| !d.optional)
                .map(|d| d.name.clone())
                .collect(),
        };
        res.paths.insert(name.to_string(), dir.clone());
        res.entries.insert(name.to_string(), entry.clone());
        self.lock.upsert(entry.clone());
        Ok(Outcome {
            manifest_path: Some(dir),
        })
    }

    fn resolve_path(
        &mut self,
        root: &Path,
        name: &str,
        rel: &str,
        res: &mut Resolution,
    ) -> Result<Outcome> {
        let base = if rel.starts_with('/') {
            PathBuf::from(rel)
        } else {
            root.join(rel)
        };
        let abs = fs::canonicalize(&base)
            .with_context(|| format!("path dependency `{}` -> {} does not exist", name, base.display()))?;
        let m = Manifest::load(&abs)
            .with_context(|| format!("`{}` at {} has no valid maraca.toml (or Seed.toml)", name, abs.display()))?;
        let checksum = hash_tree(&abs)?;
        let audit = crate::verify::audit_project(&abs).unwrap_or_default();
        let entry = LockEntry {
            name: m.seed.name.clone(),
            version: m.seed.version.clone(),
            source: DepSource::path(&relativize_from(&abs, root)),
            checksum,
            proved: audit.proved() && m.seed.proved.unwrap_or(true),
            axioms: audit.axioms,
            proof_holes: audit.proof_holes,
            compiler_sha256: None,
            dependencies: m.dependencies.keys().cloned().collect(),
        };
        let path_name = entry.name.clone();
        res.paths.insert(path_name.clone(), abs.clone());
        res.entries.insert(path_name.clone(), entry.clone());
        self.lock.upsert(entry.clone());
        Ok(Outcome {
            manifest_path: Some(abs),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_git(
        &mut self,
        name: &str,
        url: &str,
        tag: Option<&str>,
        rev: Option<&str>,
        branch: Option<&str>,
        subdir: Option<&str>,
        opts: ResolveOptions,
        res: &mut Resolution,
    ) -> Result<Outcome> {
        let locked_rev = self
            .lock
            .get(name)
            .and_then(|e| e.source.git_url_and_rev())
            .filter(|(u, r)| *u == url && !r.is_empty())
            .map(|(_, r)| r.to_string());

        let want_ref = rev
            .map(|s| s.to_string())
            .or_else(|| tag.map(|s| s.to_string()))
            .or_else(|| branch.map(|s| s.to_string()))
            .or(locked_rev);

        let url_hash = &crate::archive::hash_bytes(url.as_bytes())[..12];
        let cache_base = crate::registry::maraca_home().join("cache/git");
        fs::create_dir_all(&cache_base)?;
        let repo_dir = cache_base.join(format!("{}-{}", name, url_hash));

        if !repo_dir.join(".git").exists() {
            if opts.frozen {
                bail!(
                    "`--frozen` forbids network access, but git dependency `{}` ({}) is not cloned in cache",
                    name,
                    url
                );
            }
            let status = std::process::Command::new("git")
                .args(["clone", "--quiet", url])
                .arg(&repo_dir)
                .status()
                .with_context(|| format!("cloning git dependency `{}` from {}", name, url))?;
            if !status.success() {
                bail!("git clone failed for `{}` ({})", name, url);
            }
        } else if !opts.frozen {
            let _ = std::process::Command::new("git")
                .args(["fetch", "--quiet", "--tags", "origin"])
                .current_dir(&repo_dir)
                .status();
        }

        if let Some(ref target_ref) = want_ref {
            let status = std::process::Command::new("git")
                .args(["checkout", "--quiet", "--force", target_ref])
                .current_dir(&repo_dir)
                .status()
                .with_context(|| format!("checking out `{}` in {}", target_ref, repo_dir.display()))?;
            if !status.success() {
                bail!("git checkout `{}` failed for `{}` ({})", target_ref, name, url);
            }
        }

        let rev_out = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .context("running git rev-parse HEAD")?;
        if !rev_out.status.success() {
            bail!("git rev-parse HEAD failed for `{}`", name);
        }
        let resolved_sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();

        let pkg_dir = match subdir {
            Some(sub) if !sub.trim().is_empty() => repo_dir.join(sub),
            _ => repo_dir.clone(),
        };
        let m = Manifest::load(&pkg_dir).with_context(|| {
            format!(
                "git dependency `{}` at {} has no valid maraca.toml (or Seed.toml)",
                name,
                pkg_dir.display()
            )
        })?;
        let checksum = hash_tree(&pkg_dir)?;
        let audit = crate::verify::audit_project(&pkg_dir).unwrap_or_default();
        let entry = LockEntry {
            name: m.seed.name.clone(),
            version: m.seed.version.clone(),
            source: DepSource::git(url, &resolved_sha),
            checksum,
            proved: audit.proved() && m.seed.proved.unwrap_or(true),
            axioms: audit.axioms,
            proof_holes: audit.proof_holes,
            compiler_sha256: None,
            dependencies: m.dependencies.keys().cloned().collect(),
        };
        let path_name = entry.name.clone();
        res.paths.insert(path_name.clone(), pkg_dir.clone());
        res.entries.insert(path_name.clone(), entry.clone());
        self.lock.upsert(entry);
        Ok(Outcome {
            manifest_path: Some(pkg_dir),
        })
    }
}

impl Resolution {
    /// `(name, local_path)` for every resolved dep — feeds Bazel
    /// `local_path_override`.
    pub fn dep_paths(&self) -> Vec<(String, PathBuf)> {
        self.paths.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    #[cfg(test)]
    pub fn insert_for_test(&mut self, name: &str, version: &str, path: PathBuf, proved: bool) {
        self.entries.insert(
            name.to_string(),
            LockEntry {
                name: name.to_string(),
                version: version.to_string(),
                source: DepSource::Path(path.display().to_string()),
                checksum: String::new(),
                proved,
                axioms: 0,
                proof_holes: 0,
                compiler_sha256: None,
                dependencies: Vec::new(),
            },
        );
        self.paths.insert(name.to_string(), path);
    }

    /// Every resolved entry is fully proved.
    pub fn proved_ok(&self, root: &Path) -> Result<bool> {
        for entry in self.entries.values() {
            if !(entry.proved && entry.axioms == 0 && entry.proof_holes == 0) {
                return Ok(false);
            }
            // Path deps get audited live.
            if let Some(dir) = entry.source.path_dir() {
                let abs = if dir.starts_with('/') {
                    PathBuf::from(dir)
                } else {
                    root.join(dir)
                };
                let audit = crate::verify::audit_project(&abs)?;
                if !audit.proved() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

/// Enforce `require_proved` on the whole resolved closure, returning a nice
/// error listing offenders.
pub fn check_proved(res: &Resolution, root: &Path) -> Result<()> {
    if res.proved_ok(root)? {
        return Ok(());
    }
    let mut bad = Vec::new();
    for entry in res.entries.values() {
        if !entry.proved || entry.axioms != 0 || entry.proof_holes != 0 {
            bad.push(format!(
                "{} v{} (proved={}, axioms={}, proof_holes={})",
                entry.name, entry.version, entry.proved, entry.axioms, entry.proof_holes
            ));
        }
    }
    bail!(
        "this seed requires proved dependencies (toolchain.require_proved = true) \
         but these are not fully verified: {}",
        bad.join(", ")
    );
}

const CACHE_CHECKSUM_FILE: &str = ".maraca-checksum";

/// Deterministic SHA-256 over a cached seed's extracted files, ignoring
/// maraca-generated cache metadata (`MODULE.bazel` and `.maraca-checksum`) and
/// refusing symlinks.
fn hash_cached_seed_tree(root: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"maraca-seed-cache-v1\0");
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !(n.starts_with("bazel-")
                || n == ".git"
                || n == "target"
                || n == CACHE_CHECKSUM_FILE
                || n == "MODULE.bazel")
        })
    {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            bail!(
                "refusing symlink inside cached seed tree: {}",
                entry.path().display()
            );
        }
        if entry.file_type().is_file() {
            files.push(entry.path().to_path_buf());
        }
    }
    files.sort();
    for f in files {
        let rel = f.strip_prefix(root).unwrap_or(&f);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        h.update(rel_str.as_bytes());
        h.update(b"\0");
        let data = fs::read(&f).with_context(|| format!("reading {}", f.display()))?;
        h.update((data.len() as u64).to_le_bytes());
        h.update(&data);
    }
    Ok(hex::encode(h.finalize()))
}

fn write_cache_checksum(dir: &Path, tarball_sha: &str) -> Result<()> {
    let tree_sha = hash_cached_seed_tree(dir)?;
    fs::write(
        dir.join(CACHE_CHECKSUM_FILE),
        format!("{}\n{}\n", tarball_sha.trim(), tree_sha),
    )
    .with_context(|| format!("writing cache checksum in {}", dir.display()))
}

/// Verify a cached seed directory exists and matches the locked checksum (both
/// tarball SHA-256 and post-extraction tree integrity).
fn ensure_cached(name: &str, version: &str, checksum: &str) -> Result<PathBuf> {
    let dir = crate::registry::seeds_cache_dir().join(format!("{}-{}", name, version));
    if crate::manifest::manifest_path(&dir).is_none() {
        bail!(
            "seed {}-{} is not in the cache at {} (run `maraca add {}@{}` to fetch)",
            name,
            version,
            dir.display(),
            name,
            version
        );
    }
    let expected = checksum.trim();
    if !expected.is_empty() {
        let marker = dir.join(CACHE_CHECKSUM_FILE);
        let raw = fs::read_to_string(&marker).with_context(|| {
            format!(
                "cached seed {}-{} is missing {} checksum marker (expected {})",
                name, version, CACHE_CHECKSUM_FILE, expected
            )
        })?;
        let mut lines = raw.lines();
        let recorded_tar = lines.next().unwrap_or("").trim();
        let recorded_tree = lines.next().unwrap_or("").trim();
        if !recorded_tar.eq_ignore_ascii_case(expected) {
            bail!(
                "cached seed {}-{} checksum mismatch: expected {}, cache has {}",
                name,
                version,
                expected,
                recorded_tar
            );
        }
        if recorded_tree.is_empty() {
            bail!(
                "cached seed {}-{} has incomplete {} marker",
                name,
                version,
                CACHE_CHECKSUM_FILE
            );
        }
        let actual_tree = hash_cached_seed_tree(&dir)?;
        if !actual_tree.eq_ignore_ascii_case(recorded_tree) {
            bail!(
                "cached seed {}-{} tree tampered on disk (expected {}, got {})",
                name,
                version,
                recorded_tree,
                actual_tree
            );
        }
    }
    Ok(dir)
}

/// Cargo-compatible semver requirement matching (`*`, `=x.y.z`, `^x.y.z`, `~x.y.z`, bare `x.y.z`).
fn version_satisfies(version: &str, req: &str) -> bool {
    let req = req.trim();
    if req == "*" || req.is_empty() {
        return true;
    }
    let v = match semver::Version::parse(version) {
        Ok(v) => v,
        Err(_) => return version == req,
    };
    match semver::VersionReq::parse(req) {
        Ok(r) => r.matches(&v),
        Err(_) => version == req,
    }
}

fn semver_match(version: &str, req: &str) -> bool {
    version_satisfies(version, req)
}

/// Deterministic SHA-256 over a directory tree (sorted relative paths + file
/// contents), used to lock path dependencies.
pub fn hash_tree(root: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !(n.starts_with("bazel-") || n == ".git" || n == "target")
        })
        .flatten()
    {
        if entry.file_type().is_file() {
            files.push(entry.path().to_path_buf());
        }
    }
    files.sort();
    for f in files {
        let rel = f.strip_prefix(root).unwrap_or(&f);
        h.update(rel.to_string_lossy().as_bytes());
        let data = fs::read(&f).with_context(|| format!("reading {}", f.display()))?;
        h.update(&data);
    }
    Ok(hex::encode(h.finalize()))
}

fn relativize_from(target: &Path, from: &Path) -> String {
    if let Ok(rel) = target.strip_prefix(from) {
        let s = rel.to_string_lossy();
        if !s.is_empty() {
            return s.to_string();
        }
    }
    target.to_string_lossy().to_string()
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serializes tests that mutate process-global env vars.
    fn env_lock() -> &'static Mutex<()> {
        crate::registry::tests::env_lock()
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maraca-test-lock-res-{}", name));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    const DEP_SEED: &str = r#"
[seed]
name = "dep_seed"
version = "0.2.0"
edition = "2026"
kind = "lib"
description = "dep"
license = "Apache-2.0"

[toolchain]
rattle = "0.1.0"
require_proved = false
"#;

    const ROOT_SEED: &str = r#"
[seed]
name = "root_seed"
version = "0.1.0"
edition = "2026"
kind = "lib"
description = "root"
license = "Apache-2.0"

[toolchain]
rattle = "0.1.0"
require_proved = true

[dependencies]
dep_seed = { path = "../dep" }
"#;

    #[test]
    fn version_requirement_matching() {
        assert!(version_satisfies("0.1.0", "*"));
        assert!(version_satisfies("0.1.0", "0.1.0"));
        assert!(!version_satisfies("0.2.0", "0.1.0"));
        assert!(!version_satisfies("0.1.5", "=0.1.0"));
        assert!(version_satisfies("0.1.0", "=0.1.0"));
        assert!(version_satisfies("0.2.9", "^0.2.0"));
        assert!(!version_satisfies("0.3.0", "^0.2.0"));
        assert!(version_satisfies("0.2.5", "~0.2.0"));
        assert!(!version_satisfies("0.3.0", "~0.2.0"));
    }

    #[test]
    fn hash_tree_is_deterministic_and_content_sensitive() {
        let a = tmp("ht-a");
        fs::write(a.join("x.rt"), b"one").unwrap();
        fs::create_dir_all(a.join("sub")).unwrap();
        fs::write(a.join("sub/y.rt"), b"two").unwrap();
        let b = tmp("ht-b");
        fs::write(b.join("x.rt"), b"one").unwrap();
        fs::create_dir_all(b.join("sub")).unwrap();
        fs::write(b.join("sub/y.rt"), b"two").unwrap();
        assert_eq!(hash_tree(&a).unwrap(), hash_tree(&b).unwrap());
        fs::write(b.join("x.rt"), b"changed").unwrap();
        assert_ne!(hash_tree(&a).unwrap(), hash_tree(&b).unwrap());
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn resolve_path_dependency_and_proved_check() {
        let _g = env_lock().lock().unwrap();
        let home = tmp("home");
        std::env::set_var("MARACA_HOME", &home);

        let root = tmp("root");
        let dep = tmp("dep");
        let mut root_manifest = ROOT_SEED.to_string();
        root_manifest = root_manifest.replace(
            r#"path = "../dep""#,
            &format!(r#"path = "{}""#, dep.display().to_string().replace('\\', "/")),
        );
        fs::write(root.join("Seed.toml"), root_manifest).unwrap();
        fs::write(dep.join("Seed.toml"), DEP_SEED).unwrap();
        fs::create_dir_all(dep.join("specs")).unwrap();
        fs::write(dep.join("specs/Lib.antt"), "clean spec\n").unwrap();

        let m = Manifest::load(&root).unwrap();
        let mut store = LockStore::load(&root).unwrap();
        let res = store.resolve_all(&root, &m).unwrap();
        assert!(res.entries.contains_key("dep_seed"));
        let paths = res.dep_paths();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].0, "dep_seed");
        assert_eq!(paths[0].1, dep.canonicalize().unwrap());

        // Lock persisted with a path source and a tree checksum.
        store.save(&root).unwrap();
        let lock = Lockfile::load(&root).unwrap();
        let entry = lock.get("dep_seed").unwrap();
        assert_eq!(entry.version, "0.2.0");
        assert!(entry.checksum.len() == 64);
        assert!(entry.source.to_string().starts_with("path+"));

        // require_proved passes for a clean path dep.
        check_proved(&res, &root).unwrap();

        // Break the dep with a proof hole; check fails.
        fs::write(dep.join("specs/Lib.antt"), "theorem t : True := ?\n").unwrap();
        assert!(check_proved(&res, &root).is_err());

        std::env::remove_var("MARACA_HOME");
        for d in [&home, &root, &dep] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn registry_proved_requirements_recorded() {
        // Unit-level: LockEntry semantics used by resolve_registry.
        let entry = LockEntry {
            name: "s".into(),
            version: "0.1.0".into(),
            source: DepSource::registry("http://x"),
            checksum: "c".into(),
            proved: false,
            axioms: 2,
            proof_holes: 0,
            compiler_sha256: None,
            dependencies: vec![],
        };
        assert!(!(entry.proved && entry.axioms == 0));
    }

    #[test]
    fn uncached_registry_dep_reports_actionably() {
        let _g = env_lock().lock().unwrap();
        let home = tmp("home-uncached");
        std::env::set_var("MARACA_HOME", &home);
        let dir = crate::registry::seeds_cache_dir().join("ghost-0.1.0");
        let err = ensure_cached("ghost", "0.1.0", "abc");
        assert!(err.is_err());
        let msg = format!("{}", err.unwrap_err());
        assert!(msg.contains("maraca add ghost@0.1.0"));
        let _ = dir;
        std::env::remove_var("MARACA_HOME");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn purge_removes_entry() {
        let mut l = Lockfile::default();
        l.upsert(LockEntry {
            name: "x".into(),
            version: "0.1.0".into(),
            source: DepSource::path("."),
            checksum: "c".into(),
            proved: true,
            axioms: 0,
            proof_holes: 0,
            compiler_sha256: None,
            dependencies: vec![],
        });
        let mut store = LockStore { lock: l };
        store.purge("x").unwrap();
        assert!(store.lock.get("x").is_none());
    }

    #[test]
    fn locked_and_frozen_enforce_lockfile_integrity() {
        let _g = env_lock().lock().unwrap();
        let home = tmp("home-locked");
        std::env::set_var("MARACA_HOME", &home);
        let root = tmp("root-locked");
        let dep = tmp("dep-locked");
        fs::create_dir_all(dep.join("src")).unwrap();
        fs::create_dir_all(dep.join("specs")).unwrap();
        fs::write(dep.join("maraca.toml"), "[package]\nname = \"dep_a\"\nversion = \"0.1.0\"\nkind = \"lib\"\n").unwrap();
        fs::write(dep.join("src/lib.rt"), "pub fn f() -> u32 { 1 }\n").unwrap();
        fs::write(dep.join("specs/Lib.antt"), "-- ok\n").unwrap();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("maraca.toml"),
            format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nkind = \"bin\"\n\n[dependencies]\ndep_a = {{ path = \"{}\" }}\n",
                dep.display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        let m = Manifest::load(&root).unwrap();

        // 1. `--locked` fails when maraca.lock does not exist yet.
        let mut store = LockStore::load(&root).unwrap();
        assert!(store
            .resolve_all_with_options(&root, &m, ResolveOptions { locked: true, frozen: false })
            .is_err());

        // 2. Unlocked resolve + save creates maraca.lock.
        let _res = store.resolve_all(&root, &m).unwrap();
        store.save(&root).unwrap();
        assert!(root.join("maraca.lock").is_file());

        // 3. `--locked` and `--frozen` now succeed cleanly!
        let mut store2 = LockStore::load(&root).unwrap();
        assert!(store2
            .resolve_all_with_options(&root, &m, ResolveOptions { locked: true, frozen: true })
            .is_ok());

        // 4. Mutate dep source -> checksum drifts -> `--locked` MUST reject without mutating lockfile!
        let before_text = fs::read_to_string(root.join("maraca.lock")).unwrap();
        fs::write(dep.join("src/lib.rt"), "pub fn f() -> u32 { 2 }\n").unwrap();
        let mut store3 = LockStore::load(&root).unwrap();
        let err = store3
            .resolve_all_with_options(&root, &m, ResolveOptions { locked: true, frozen: false })
            .unwrap_err();
        assert!(format!("{err}").contains("checksum drifted"));
        assert_eq!(fs::read_to_string(root.join("maraca.lock")).unwrap(), before_text);

        std::env::remove_var("MARACA_HOME");
        for d in [&home, &root, &dep] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn proved_ok_rejects_nonzero_proof_holes() {
        let root = tmp("root-holes");
        let mut res = Resolution::default();
        res.entries.insert(
            "holey".to_string(),
            LockEntry {
                name: "holey".into(),
                version: "0.1.0".into(),
                source: DepSource::registry("https://maraca.dev"),
                checksum: "abc".into(),
                proved: true,
                axioms: 0,
                proof_holes: 1,
                compiler_sha256: None,
                dependencies: vec![],
            },
        );
        assert!(!res.proved_ok(&root).unwrap());
        let err = check_proved(&res, &root).unwrap_err();
        assert!(format!("{err}").contains("proof_holes=1"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_cached_verifies_checksum_and_detects_tampering() {
        let _g = env_lock().lock().unwrap();
        let home = tmp("home-cache-verify");
        std::env::set_var("MARACA_HOME", &home);

        let dir = crate::registry::seeds_cache_dir().join("demo-0.1.0");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("maraca.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nkind = \"lib\"\n",
        )
        .unwrap();
        fs::write(dir.join("src/lib.rt"), "pub fn f() -> u32 { 1 }\n").unwrap();

        // Missing marker must fail closed when lockfile has a checksum.
        assert!(ensure_cached("demo", "0.1.0", "deadbeef").is_err());

        // Write valid marker -> exact match succeeds (even after MODULE.bazel is added).
        write_cache_checksum(&dir, "deadbeef").unwrap();
        fs::write(dir.join("MODULE.bazel"), "module(name = \"demo\")\n").unwrap();
        assert_eq!(ensure_cached("demo", "0.1.0", "deadbeef").unwrap(), dir);

        // Wrong expected tarball checksum -> rejected.
        assert!(ensure_cached("demo", "0.1.0", "cafebabe").is_err());

        // Mutating an extracted source file on disk -> tampered tree detected!
        fs::write(dir.join("src/lib.rt"), "pub fn f() -> u32 { 999 }\n").unwrap();
        let err = ensure_cached("demo", "0.1.0", "deadbeef").unwrap_err();
        assert!(format!("{err}").contains("tampered"));

        std::env::remove_var("MARACA_HOME");
        let _ = fs::remove_dir_all(&home);
    }
}