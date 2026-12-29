//! Automated dependency bisection (`maraca bisect`): binary-search changed
//! dependency versions between a known-good lockfile (file path or git revision)
//! and the current `maraca.lock` to pinpoint the exact package & version that
//! broke a formal proof, enriched with zero-download `maraca-version-diff-v1`
//! contract weakening and capability escalation diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::manifest::{
    normalize_seed_name, DepSource, Dependency, Lockfile, Manifest, LEGACY_LOCK_FILE,
    LEGACY_MANIFEST_FILE, LOCK_FILE, MANIFEST_FILE,
};

pub const BISECT_SCHEMA: &str = "maraca-bisect-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ProbeVerdict {
    Pass,
    Fail { reason: String },
    Timeout,
    Unreachable { reason: String },
    Inconclusive { reason: String },
}

impl ProbeVerdict {
    pub fn short_label(&self) -> &'static str {
        match self {
            ProbeVerdict::Pass => "PASS",
            ProbeVerdict::Fail { .. } => "FAIL",
            ProbeVerdict::Timeout => "TIMEOUT",
            ProbeVerdict::Unreachable { .. } => "UNREACHABLE",
            ProbeVerdict::Inconclusive { .. } => "INCONCLUSIVE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedPackage {
    pub name: String,
    pub good_version: String,
    pub bad_version: String,
    pub is_registry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriedState {
    pub step: usize,
    pub label: String,
    pub overrides: BTreeMap<String, String>,
    pub verdict: ProbeVerdict,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CulpritInfo {
    pub package: String,
    pub last_good_version: String,
    pub first_bad_version: String,
    pub pin_command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_diff: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum BisectOutcome {
    NothingBroken,
    Found { culprit: CulpritInfo },
    Inconclusive { reason: String },
    ProjectBroken { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BisectReport {
    pub schema: String,
    pub good_source: String,
    pub changed_packages: Vec<ChangedPackage>,
    pub states: Vec<TriedState>,
    pub outcome: BisectOutcome,
}

impl BisectReport {
    /// Process exit code following standard bisect conventions:
    /// - `0`: project already verifies (nothing broken)
    /// - `2`: culprit package & version boundary found
    /// - `3`: inconclusive (timeout / unreachable version / tool error)
    /// - `4`: project itself is broken (fails even with `--good` lockfile)
    pub fn exit_code(&self) -> i32 {
        match &self.outcome {
            BisectOutcome::NothingBroken => 0,
            BisectOutcome::Found { .. } => 2,
            BisectOutcome::Inconclusive { .. } => 3,
            BisectOutcome::ProjectBroken { .. } => 4,
        }
    }
}

/// Load the known-good lockfile either from a filesystem path or a git revision
/// (e.g. `HEAD~1`, a tag, or a commit SHA). Returns `(resolved_source_label, Lockfile)`.
pub fn load_good_lockfile(project_root: &Path, good: &str) -> Result<(String, Lockfile)> {
    let direct = Path::new(good);
    if direct.is_file() {
        let text = fs::read_to_string(direct)
            .with_context(|| format!("reading good lockfile {}", direct.display()))?;
        let lock = Lockfile::from_str(&text)
            .with_context(|| format!("parsing good lockfile {}", direct.display()))?;
        return Ok((format!("file:{}", direct.display()), lock));
    }

    let rel_to_root = project_root.join(good);
    if rel_to_root.is_file() {
        let text = fs::read_to_string(&rel_to_root)
            .with_context(|| format!("reading good lockfile {}", rel_to_root.display()))?;
        let lock = Lockfile::from_str(&text)
            .with_context(|| format!("parsing good lockfile {}", rel_to_root.display()))?;
        return Ok((format!("file:{}", rel_to_root.display()), lock));
    }

    // Fall back to resolving `good` as a git revision containing maraca.lock / Seed.lock.
    let top_out = Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args(["rev-parse", "--show-toplevel"])
        .output();
    let top_out = match top_out {
        Ok(o) if o.status.success() => o,
        _ => {
            bail!(
                "`--good {good}` is neither an existing lockfile path nor a valid git revision in {}",
                project_root.display()
            );
        }
    };
    let git_top = PathBuf::from(String::from_utf8_lossy(&top_out.stdout).trim());
    let canon_root = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let canon_top = fs::canonicalize(&git_top).unwrap_or(git_top);
    let prefix = canon_root
        .strip_prefix(&canon_top)
        .unwrap_or_else(|_| Path::new(""));

    let mut last_err = String::new();
    for lock_name in [LOCK_FILE, LEGACY_LOCK_FILE] {
        let rel = if prefix.as_os_str().is_empty() {
            lock_name.to_string()
        } else {
            format!(
                "{}/{}",
                prefix.to_string_lossy().replace('\\', "/"),
                lock_name
            )
        };
        let spec = format!("{good}:{rel}");
        let out = Command::new("git")
            .arg("-C")
            .arg(project_root)
            .args(["show", &spec])
            .output()
            .with_context(|| format!("running `git show {spec}`"))?;
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let lock = Lockfile::from_str(&text)
                .with_context(|| format!("parsing lockfile from git revision `{spec}`"))?;
            return Ok((format!("git:{spec}"), lock));
        }
        last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    }

    bail!(
        "could not load `{LOCK_FILE}` or `{LEGACY_LOCK_FILE}` from `--good {good}` \
         (neither a readable file nor a git revision with a lockfile: {last_err})"
    )
}

/// Compare `good` and `current` lockfiles and return every dependency whose
/// locked version changed, deterministically sorted by normalized package name.
pub fn diff_lockfiles(
    good: &Lockfile,
    current: &Lockfile,
    dep_filter: Option<&str>,
) -> Result<Vec<ChangedPackage>> {
    let mut good_map: BTreeMap<String, &crate::manifest::LockEntry> = BTreeMap::new();
    for entry in &good.seed {
        good_map.insert(normalize_seed_name(&entry.name), entry);
    }

    let mut changed = Vec::new();
    for entry in &current.seed {
        let norm = normalize_seed_name(&entry.name);
        if let Some(prev) = good_map.get(&norm) {
            if prev.version != entry.version {
                changed.push(ChangedPackage {
                    name: norm,
                    good_version: prev.version.clone(),
                    bad_version: entry.version.clone(),
                    is_registry: matches!(entry.source, DepSource::Registry(_)),
                });
            }
        }
    }
    changed.sort_by(|a, b| a.name.cmp(&b.name));

    if let Some(dep) = dep_filter {
        let target = normalize_seed_name(dep);
        changed.retain(|c| c.name == target);
        if changed.is_empty() {
            bail!(
                "dependency `{dep}` did not change version between `--good` and current lockfile"
            );
        }
    }

    Ok(changed)
}

/// Return sorted unique registry versions strictly between `good_version` and
/// `bad_version`, ordered from `good_version` toward `bad_version`.
pub fn intermediate_versions(
    all_versions: &[String],
    good_version: &str,
    bad_version: &str,
) -> Vec<String> {
    let (Ok(gv), Ok(bv)) = (
        semver::Version::parse(good_version),
        semver::Version::parse(bad_version),
    ) else {
        return Vec::new();
    };
    if gv == bv {
        return Vec::new();
    }
    let ascending = gv < bv;
    let (lo, hi) = if ascending { (&gv, &bv) } else { (&bv, &gv) };

    let mut seen = BTreeSet::new();
    let mut parsed: Vec<(semver::Version, String)> = Vec::new();
    for raw in all_versions {
        if let Ok(v) = semver::Version::parse(raw) {
            if &v > lo && &v < hi && seen.insert(v.clone()) {
                parsed.push((v, raw.clone()));
            }
        }
    }
    if ascending {
        parsed.sort_by(|a, b| a.0.cmp(&b.0));
    } else {
        parsed.sort_by(|a, b| b.0.cmp(&a.0));
    }
    parsed.into_iter().map(|(_, s)| s).collect()
}

fn build_overrides(changed: &[ChangedPackage], bad_prefix_len: usize) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (idx, pkg) in changed.iter().enumerate() {
        let ver = if idx < bad_prefix_len {
            &pkg.bad_version
        } else {
            &pkg.good_version
        };
        map.insert(pkg.name.clone(), ver.clone());
    }
    map
}

fn verdict_inconclusive_reason(verdict: &ProbeVerdict) -> String {
    match verdict {
        ProbeVerdict::Timeout => "verification timed out".to_string(),
        ProbeVerdict::Unreachable { reason } => format!("version unreachable: {reason}"),
        ProbeVerdict::Inconclusive { reason } => reason.clone(),
        ProbeVerdict::Fail { reason } => reason.clone(),
        ProbeVerdict::Pass => "unexpected pass".to_string(),
    }
}

/// Core deterministic binary-search engine.
///
/// Decoupled from the filesystem, compiler, and HTTP client via three closures:
/// - `probe(label, overrides)` -> `(ProbeVerdict, duration_ms)`
/// - `list_versions(pkg_name)` -> `Vec<String>` (registry versions for version-level bisect)
/// - `fetch_diff(pkg_name, from, to)` -> `Option<serde_json::Value>` (`maraca-version-diff-v1`)
pub fn run_bisect<P, L, D>(
    good_source: &str,
    changed: &[ChangedPackage],
    mut probe: P,
    mut list_versions: L,
    mut fetch_diff: D,
) -> BisectReport
where
    P: FnMut(&str, &BTreeMap<String, String>) -> (ProbeVerdict, u64),
    L: FnMut(&str) -> Vec<String>,
    D: FnMut(&str, &str, &str) -> Option<serde_json::Value>,
{
    let mut states: Vec<TriedState> = Vec::new();
    let mut record = |label: String,
                      overrides: BTreeMap<String, String>,
                      probe_fn: &mut P|
     -> ProbeVerdict {
        let step = states.len() + 1;
        let (verdict, duration_ms) = probe_fn(&label, &overrides);
        states.push(TriedState {
            step,
            label,
            overrides,
            verdict: verdict.clone(),
            duration_ms,
        });
        verdict
    };

    // 1. Probe current state (all changed packages at their current/bad versions).
    let current_overrides = build_overrides(changed, changed.len());
    let cur_verdict = record("current".to_string(), current_overrides, &mut probe);
    match &cur_verdict {
        ProbeVerdict::Pass => {
            return BisectReport {
                schema: BISECT_SCHEMA.to_string(),
                good_source: good_source.to_string(),
                changed_packages: changed.to_vec(),
                states,
                outcome: BisectOutcome::NothingBroken,
            };
        }
        ProbeVerdict::Fail { .. } => {}
        other => {
            return BisectReport {
                schema: BISECT_SCHEMA.to_string(),
                good_source: good_source.to_string(),
                changed_packages: changed.to_vec(),
                states,
                outcome: BisectOutcome::Inconclusive {
                    reason: format!("current state gave no verdict: {}", verdict_inconclusive_reason(other)),
                },
            };
        }
    }

    if changed.is_empty() {
        return BisectReport {
            schema: BISECT_SCHEMA.to_string(),
            good_source: good_source.to_string(),
            changed_packages: Vec::new(),
            states,
            outcome: BisectOutcome::ProjectBroken {
                reason: "current project fails verification and no dependency versions changed since `--good`".to_string(),
            },
        };
    }

    // 2. Probe known-good state (all changed packages at their good versions).
    let good_overrides = build_overrides(changed, 0);
    let good_verdict = record("good".to_string(), good_overrides, &mut probe);
    match &good_verdict {
        ProbeVerdict::Pass => {}
        ProbeVerdict::Fail { reason } => {
            return BisectReport {
                schema: BISECT_SCHEMA.to_string(),
                good_source: good_source.to_string(),
                changed_packages: changed.to_vec(),
                states,
                outcome: BisectOutcome::ProjectBroken {
                    reason: format!("project also fails with `--good` dependency versions: {reason}"),
                },
            };
        }
        other => {
            return BisectReport {
                schema: BISECT_SCHEMA.to_string(),
                good_source: good_source.to_string(),
                changed_packages: changed.to_vec(),
                states,
                outcome: BisectOutcome::Inconclusive {
                    reason: format!("`--good` state gave no verdict: {}", verdict_inconclusive_reason(other)),
                },
            };
        }
    }

    // 3. Binary search across changed packages to isolate the single flipping package.
    // Invariant: prefix 0..lo passes, prefix 0..=hi fails.
    let mut lo: usize = 0;
    let mut hi: usize = changed.len() - 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let overrides = build_overrides(changed, mid + 1);
        let label = format!("pkg-bisect[0..={mid}]");
        match record(label, overrides, &mut probe) {
            ProbeVerdict::Fail { .. } => hi = mid,
            ProbeVerdict::Pass => lo = mid + 1,
            other => {
                return BisectReport {
                    schema: BISECT_SCHEMA.to_string(),
                    good_source: good_source.to_string(),
                    changed_packages: changed.to_vec(),
                    states,
                    outcome: BisectOutcome::Inconclusive {
                        reason: format!(
                            "package bisection interrupted: {}",
                            verdict_inconclusive_reason(&other)
                        ),
                    },
                };
            }
        }
    }

    let culprit_pkg = &changed[lo];

    // 4. Version-level binary search for the culprit package along the exact
    // boundary where it flipped (0..lo at bad_version, lo+1.. at good_version).
    let mut chain = vec![culprit_pkg.good_version.clone()];
    if culprit_pkg.is_registry {
        let available = list_versions(&culprit_pkg.name);
        chain.extend(intermediate_versions(
            &available,
            &culprit_pkg.good_version,
            &culprit_pkg.bad_version,
        ));
    }
    chain.push(culprit_pkg.bad_version.clone());

    let mut g: usize = 0;
    let mut b: usize = chain.len() - 1;
    while g + 1 < b {
        let m = g + (b - g) / 2;
        let mut overrides = build_overrides(changed, lo);
        overrides.insert(culprit_pkg.name.clone(), chain[m].clone());
        let label = format!("ver-bisect:{}@{}", culprit_pkg.name, chain[m]);
        match record(label, overrides, &mut probe) {
            ProbeVerdict::Pass => g = m,
            ProbeVerdict::Fail { .. } => b = m,
            other => {
                return BisectReport {
                    schema: BISECT_SCHEMA.to_string(),
                    good_source: good_source.to_string(),
                    changed_packages: changed.to_vec(),
                    states,
                    outcome: BisectOutcome::Inconclusive {
                        reason: format!(
                            "version bisection on `{}@{}` interrupted: {}",
                            culprit_pkg.name,
                            chain[m],
                            verdict_inconclusive_reason(&other)
                        ),
                    },
                };
            }
        }
    }

    let last_good = chain[g].clone();
    let first_bad = chain[b].clone();
    let version_diff = if culprit_pkg.is_registry {
        fetch_diff(&culprit_pkg.name, &last_good, &first_bad)
    } else {
        None
    };
    let pin_command = format!("maraca add {}@={}", culprit_pkg.name, last_good);

    BisectReport {
        schema: BISECT_SCHEMA.to_string(),
        good_source: good_source.to_string(),
        changed_packages: changed.to_vec(),
        states,
        outcome: BisectOutcome::Found {
            culprit: CulpritInfo {
                package: culprit_pkg.name.clone(),
                last_good_version: last_good,
                first_bad_version: first_bad,
                pin_command,
                version_diff,
            },
        },
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_project_clean(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | ".maraca-build" | "node_modules"
        ) || name_s.starts_with("bazel-")
        {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_project_clean(&from, &to)?;
        } else if ft.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Apply exact version overrides (`=<ver>`) to direct dependencies in a
/// temporary copy of `maraca.toml` / `Seed.toml` and remove any stale lockfile
/// so the isolated probe resolves & verifies the pinned dependency set.
fn apply_overrides_to_temp_manifest(
    temp_root: &Path,
    overrides: &BTreeMap<String, String>,
) -> Result<()> {
    if !temp_root.join(MANIFEST_FILE).is_file() && !temp_root.join(LEGACY_MANIFEST_FILE).is_file() {
        bail!("no `{MANIFEST_FILE}` or `{LEGACY_MANIFEST_FILE}` found in project root");
    }

    let mut manifest = Manifest::load(temp_root)?;
    for (dep_name, ver) in overrides {
        let exact = format!("={ver}");
        for map in [&mut manifest.dependencies, &mut manifest.dev_dependencies] {
            if let Some(existing) = map.get_mut(dep_name) {
                match existing {
                    Dependency::Simple(s) => *s = exact.clone(),
                    Dependency::Table(t) => {
                        t.version = Some(exact.clone());
                    }
                }
            }
        }
    }
    manifest.save(temp_root)?;

    // Drop lockfiles in the isolated temp copy so `maraca shake` resolves the
    // exact overridden version set cleanly without mutating the user's repo.
    for lock_name in [LOCK_FILE, LEGACY_LOCK_FILE] {
        let p = temp_root.join(lock_name);
        if p.exists() {
            let _ = fs::remove_file(p);
        }
    }
    Ok(())
}

/// Distinguish transient registry/network outages (`Inconclusive`) from missing
/// or yanked versions (`Unreachable`) and real compile/proof failures (`Fail`).
pub fn classify_probe_failure(snippet: &str) -> ProbeVerdict {
    let lower = snippet.to_ascii_lowercase();
    let is_outage = lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("failed to connect")
        || lower.contains("network is unreachable")
        || lower.contains("dns error")
        || lower.contains("timed out")
        || lower.contains("service unavailable")
        || lower.contains("bad gateway")
        || lower.contains("gateway timeout")
        || lower.contains("status 500")
        || lower.contains("status 502")
        || lower.contains("status 503")
        || lower.contains("status 504")
        || lower.contains("http 502")
        || lower.contains("http 503")
        || lower.contains("http 504");
    if is_outage {
        return ProbeVerdict::Inconclusive {
            reason: format!("registry outage / network error: {snippet}"),
        };
    }
    if lower.contains("not found")
        || lower.contains("404")
        || lower.contains("no version")
        || lower.contains("yanked")
    {
        return ProbeVerdict::Unreachable {
            reason: snippet.to_string(),
        };
    }
    ProbeVerdict::Fail {
        reason: snippet.to_string(),
    }
}

/// Run `maraca shake --json` in a fresh isolated copy of `project_root` with
/// `overrides` pinned, enforcing `timeout_secs`. Never modifies `project_root`.
pub fn probe_project_isolated(
    project_root: &Path,
    overrides: &BTreeMap<String, String>,
    timeout_secs: u64,
    registry_url: &str,
) -> (ProbeVerdict, u64) {
    let started = Instant::now();
    let unique = format!(
        "maraca-bisect-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let temp_dir = std::env::temp_dir().join(unique);
    let _guard = TempDirGuard(temp_dir.clone());

    if let Err(e) = copy_project_clean(project_root, &temp_dir) {
        return (
            ProbeVerdict::Inconclusive {
                reason: format!("failed to create isolated workspace copy: {e}"),
            },
            started.elapsed().as_millis() as u64,
        );
    }
    if let Err(e) = apply_overrides_to_temp_manifest(&temp_dir, overrides) {
        return (
            ProbeVerdict::Inconclusive {
                reason: format!("failed to pin overrides in isolated copy: {e}"),
            },
            started.elapsed().as_millis() as u64,
        );
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            return (
                ProbeVerdict::Inconclusive {
                    reason: format!("could not locate maraca executable: {e}"),
                },
                started.elapsed().as_millis() as u64,
            );
        }
    };

    let mut cmd = Command::new(exe);
    cmd.current_dir(&temp_dir)
        .args(["shake", "--json", "--registry", registry_url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                ProbeVerdict::Inconclusive {
                    reason: format!("failed to spawn `maraca shake`: {e}"),
                },
                started.elapsed().as_millis() as u64,
            );
        }
    };

    let deadline = Duration::from_secs(timeout_secs.max(1));
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = match child.wait_with_output() {
                    Ok(o) => o,
                    Err(e) => {
                        return (
                            ProbeVerdict::Inconclusive {
                                reason: format!("failed to collect shake output: {e}"),
                            },
                            started.elapsed().as_millis() as u64,
                        );
                    }
                };
                let elapsed = started.elapsed().as_millis() as u64;
                if output.status.success() {
                    return (ProbeVerdict::Pass, elapsed);
                }
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let snippet = if !stderr.is_empty() {
                    stderr.lines().last().unwrap_or(&stderr).to_string()
                } else if !stdout.is_empty() {
                    stdout.lines().last().unwrap_or(&stdout).to_string()
                } else {
                    format!("exited with status {}", output.status)
                };
                return (classify_probe_failure(&snippet), elapsed);
            }
            Ok(None) => {
                if started.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (ProbeVerdict::Timeout, started.elapsed().as_millis() as u64);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                return (
                    ProbeVerdict::Inconclusive {
                        reason: format!("error waiting on `maraca shake`: {e}"),
                    },
                    started.elapsed().as_millis() as u64,
                );
            }
        }
    }
}

/// Render a human-readable bisect report, optionally embedding the formatted
/// `maraca-version-diff-v1` explanation for the culprit upgrade.
pub fn format_bisect_report(
    report: &BisectReport,
    format_diff: fn(&serde_json::Value) -> String,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "maraca bisect (good: {}, changed deps: {})\n",
        report.good_source,
        report.changed_packages.len()
    ));

    if !report.changed_packages.is_empty() {
        for c in &report.changed_packages {
            out.push_str(&format!(
                "  • {} : {} -> {}\n",
                c.name, c.good_version, c.bad_version
            ));
        }
    }

    if !report.states.is_empty() {
        out.push_str("\nSteps:\n");
        for st in &report.states {
            out.push_str(&format!(
                "  [{}] {:<28} {:<12} ({} ms)\n",
                st.step,
                st.label,
                st.verdict.short_label(),
                st.duration_ms
            ));
        }
    }

    out.push('\n');
    match &report.outcome {
        BisectOutcome::NothingBroken => {
            out.push_str("✓ Nothing broken — current dependency set verifies cleanly.\n");
        }
        BisectOutcome::ProjectBroken { reason } => {
            out.push_str(&format!("✗ Project itself is broken: {reason}\n"));
        }
        BisectOutcome::Inconclusive { reason } => {
            out.push_str(&format!("? Bisection inconclusive: {reason}\n"));
        }
        BisectOutcome::Found { culprit } => {
            out.push_str(&format!(
                "✗ Culprit found: `{}` {} -> {}\n",
                culprit.package, culprit.last_good_version, culprit.first_bad_version
            ));
            out.push_str(&format!("  Pin to last good version:\n    {}\n", culprit.pin_command));
            if let Some(diff_doc) = &culprit.version_diff {
                out.push_str("\nContract & Capability Diff (zero-download from registry):\n");
                for line in format_diff(diff_doc).lines() {
                    out.push_str("  ");
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::LockEntry;

    fn make_entry(name: &str, version: &str) -> LockEntry {
        LockEntry {
            name: name.to_string(),
            version: version.to_string(),
            source: DepSource::Registry("https://maraca.dev".to_string()),
            checksum: "0".repeat(64),
            proved: true,
            axioms: 0,
            proof_holes: 0,
            compiler_sha256: None,
            dependencies: Vec::new(),
        }
    }

    fn make_lock(entries: &[(&str, &str)]) -> Lockfile {
        Lockfile {
            seed: entries.iter().map(|(n, v)| make_entry(n, v)).collect(),
            ..Lockfile::default()
        }
    }

    #[test]
    fn nothing_broken_returns_exit_zero() {
        let changed = vec![ChangedPackage {
            name: "alpha".to_string(),
            good_version: "0.1.0".to_string(),
            bad_version: "0.2.0".to_string(),
            is_registry: true,
        }];
        let rep = run_bisect(
            "git:HEAD~1:maraca.lock",
            &changed,
            |_, _| (ProbeVerdict::Pass, 5),
            |_| vec![],
            |_, _, _| None,
        );
        assert_eq!(rep.exit_code(), 0);
        assert_eq!(rep.outcome, BisectOutcome::NothingBroken);
        assert_eq!(rep.states.len(), 1);
    }

    #[test]
    fn project_broken_returns_exit_four() {
        let changed = vec![ChangedPackage {
            name: "alpha".to_string(),
            good_version: "0.1.0".to_string(),
            bad_version: "0.2.0".to_string(),
            is_registry: true,
        }];
        let rep = run_bisect(
            "file:old.lock",
            &changed,
            |_, _| {
                (
                    ProbeVerdict::Fail {
                        reason: "own proof fails".to_string(),
                    },
                    7,
                )
            },
            |_| vec![],
            |_, _, _| None,
        );
        assert_eq!(rep.exit_code(), 4);
        assert!(matches!(rep.outcome, BisectOutcome::ProjectBroken { .. }));
        assert_eq!(rep.states.len(), 2);
    }

    #[test]
    fn binary_search_isolates_culprit_package_and_exact_intermediate_version_with_diff() {
        // 5 changed packages; culprit is `gamma`, which broke specifically at 0.4.0.
        let changed = vec![
            ChangedPackage {
                name: "alpha".into(),
                good_version: "0.1.0".into(),
                bad_version: "0.2.0".into(),
                is_registry: true,
            },
            ChangedPackage {
                name: "beta".into(),
                good_version: "0.1.0".into(),
                bad_version: "0.3.0".into(),
                is_registry: true,
            },
            ChangedPackage {
                name: "gamma".into(),
                good_version: "0.1.0".into(),
                bad_version: "0.6.0".into(),
                is_registry: true,
            },
            ChangedPackage {
                name: "delta".into(),
                good_version: "1.0.0".into(),
                bad_version: "1.2.0".into(),
                is_registry: true,
            },
            ChangedPackage {
                name: "epsilon".into(),
                good_version: "2.0.0".into(),
                bad_version: "2.1.0".into(),
                is_registry: true,
            },
        ];

        let mut diff_args: Option<(String, String, String)> = None;
        let rep = run_bisect(
            "git:HEAD~1:maraca.lock",
            &changed,
            |_, overrides| {
                let gv = semver::Version::parse(overrides.get("gamma").unwrap()).unwrap();
                let broken_at = semver::Version::parse("0.4.0").unwrap();
                if gv >= broken_at {
                    (
                        ProbeVerdict::Fail {
                            reason: "proof obligation failed".to_string(),
                        },
                        10,
                    )
                } else {
                    (ProbeVerdict::Pass, 10)
                }
            },
            |pkg| {
                assert_eq!(pkg, "gamma");
                vec![
                    "0.1.0".into(),
                    "0.2.0".into(),
                    "0.3.0".into(),
                    "0.4.0".into(),
                    "0.5.0".into(),
                    "0.6.0".into(),
                ]
            },
            |pkg, from, to| {
                diff_args = Some((pkg.to_string(), from.to_string(), to.to_string()));
                Some(serde_json::json!({
                    "schema": "maraca-version-diff-v1",
                    "seed": pkg,
                    "from_version": from,
                    "to_version": to,
                    "upgrade_safe": false,
                    "risk_reasons": ["contracts weakened"]
                }))
            },
        );

        assert_eq!(rep.exit_code(), 2);
        assert_eq!(
            diff_args,
            Some(("gamma".into(), "0.3.0".into(), "0.4.0".into()))
        );
        match &rep.outcome {
            BisectOutcome::Found { culprit } => {
                assert_eq!(culprit.package, "gamma");
                assert_eq!(culprit.last_good_version, "0.3.0");
                assert_eq!(culprit.first_bad_version, "0.4.0");
                assert_eq!(culprit.pin_command, "maraca add gamma@=0.3.0");
                assert_eq!(
                    culprit.version_diff.as_ref().unwrap()["schema"],
                    "maraca-version-diff-v1"
                );
            }
            other => panic!("expected Found, got {other:?}"),
        }
        // 2 endpoint probes + ceil(log2(5))=3 pkg probes + ceil(log2(5))=3 ver probes = 8 max
        assert!(rep.states.len() <= 8, "too many probes: {}", rep.states.len());
    }

    #[test]
    fn inconclusive_timeout_returns_exit_three() {
        let changed = vec![
            ChangedPackage {
                name: "alpha".into(),
                good_version: "0.1.0".into(),
                bad_version: "0.2.0".into(),
                is_registry: true,
            },
            ChangedPackage {
                name: "beta".into(),
                good_version: "0.1.0".into(),
                bad_version: "0.2.0".into(),
                is_registry: true,
            },
        ];
        let rep = run_bisect(
            "file:good.lock",
            &changed,
            |label, _| {
                if label == "current" {
                    (ProbeVerdict::Fail { reason: "fail".into() }, 1)
                } else if label == "good" {
                    (ProbeVerdict::Pass, 1)
                } else {
                    (ProbeVerdict::Timeout, 180_000)
                }
            },
            |_| vec![],
            |_, _, _| None,
        );
        assert_eq!(rep.exit_code(), 3);
        assert!(matches!(rep.outcome, BisectOutcome::Inconclusive { .. }));
    }

    #[test]
    fn dep_filter_and_intermediate_versions_ordering() {
        let good = make_lock(&[("alpha", "0.1.0"), ("beta", "0.2.0"), ("same", "1.0.0")]);
        let cur = make_lock(&[("alpha", "0.5.0"), ("beta", "0.3.0"), ("same", "1.0.0")]);

        let all = diff_lockfiles(&good, &cur, None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].name, "alpha");
        assert_eq!(all[1].name, "beta");

        let only_beta = diff_lockfiles(&good, &cur, Some("beta")).unwrap();
        assert_eq!(only_beta.len(), 1);
        assert_eq!(only_beta[0].name, "beta");

        assert!(diff_lockfiles(&good, &cur, Some("same")).is_err());

        let between = intermediate_versions(
            &[
                "0.0.9".into(),
                "0.1.0".into(),
                "0.4.0".into(),
                "0.2.0".into(),
                "0.2.0".into(),
                "0.5.0".into(),
                "0.6.0".into(),
            ],
            "0.1.0",
            "0.5.0",
        );
        assert_eq!(between, vec!["0.2.0", "0.4.0"]);

        // Also supports reverse/downgrade bisection cleanly.
        let rev = intermediate_versions(
            &["0.1.0".into(), "0.2.0".into(), "0.3.0".into(), "0.4.0".into()],
            "0.4.0",
            "0.1.0",
        );
        assert_eq!(rev, vec!["0.3.0", "0.2.0"]);
    }

    #[test]
    fn load_good_lockfile_from_file_and_git_revision() {
        let tmp = std::env::temp_dir().join(format!(
            "maraca-bisect-git-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let _guard = TempDirGuard(tmp.clone());

        let lock_v1 = make_lock(&[("sha256", "0.1.0")]);
        let lock_v2 = make_lock(&[("sha256", "0.2.0")]);
        lock_v1.save(&tmp).unwrap();

        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&tmp)
                .args(args)
                .output()
                .expect("git must be installed");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "test@maraca.dev"]);
        run_git(&["config", "user.name", "Maraca Test"]);
        run_git(&["add", LOCK_FILE]);
        run_git(&["commit", "-q", "-m", "v1"]);

        // Save v1 to a side file and commit v2 as HEAD.
        let old_file = tmp.join("old.lock");
        fs::write(&old_file, lock_v1.to_toml().unwrap()).unwrap();
        lock_v2.save(&tmp).unwrap();
        run_git(&["add", LOCK_FILE]);
        run_git(&["commit", "-q", "-m", "v2"]);

        let (src_file, loaded_file) = load_good_lockfile(&tmp, "old.lock").unwrap();
        assert!(src_file.starts_with("file:"));
        assert_eq!(loaded_file.seed[0].version, "0.1.0");

        let (src_git, loaded_git) = load_good_lockfile(&tmp, "HEAD~1").unwrap();
        assert_eq!(src_git, "git:HEAD~1:maraca.lock");
        assert_eq!(loaded_git.seed[0].version, "0.1.0");
    }

    #[test]
    fn apply_overrides_pins_temp_manifest_and_clears_lockfile() {
        let tmp = std::env::temp_dir().join(format!(
            "maraca-bisect-pin-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let _guard = TempDirGuard(tmp.clone());

        let mut m = Manifest::new("app", crate::manifest::SeedKind::Lib);
        m.dependencies
            .insert("sha256".to_string(), Dependency::Simple("0.4.0".to_string()));
        m.save(&tmp).unwrap();
        make_lock(&[("sha256", "0.4.0")]).save(&tmp).unwrap();

        let mut ov = BTreeMap::new();
        ov.insert("sha256".to_string(), "0.2.0".to_string());
        apply_overrides_to_temp_manifest(&tmp, &ov).unwrap();

        assert!(!tmp.join(LOCK_FILE).exists());
        let updated = Manifest::load(&tmp).unwrap();
        assert!(matches!(
            updated.dependencies.get("sha256"),
            Some(Dependency::Simple(s)) if s == "=0.2.0"
        ));
    }

    #[test]
    fn classify_probe_failure_distinguishes_outage_from_missing_and_proof_fail() {
        assert!(matches!(
            classify_probe_failure("HTTP 503 Service Unavailable from maraca.dev"),
            ProbeVerdict::Inconclusive { .. }
        ));
        assert!(matches!(
            classify_probe_failure("connection refused talking to registry"),
            ProbeVerdict::Inconclusive { .. }
        ));
        assert!(matches!(
            classify_probe_failure("404 not found: foo@0.1.2"),
            ProbeVerdict::Unreachable { .. }
        ));
        assert!(matches!(
            classify_probe_failure("error[E3001]: proof obligation failed in proofs/Lib.antt:42"),
            ProbeVerdict::Fail { .. }
        ));
    }
}
