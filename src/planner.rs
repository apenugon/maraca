//! Integration bridge to `maraca_planner` — the whole-program formally verified
//! x86-64 Linux ELF planner binary built on `maraca_core` (0 axioms, 0 holes,
//! verified in AnTT against Linux 6.18 syscall semantics).
//!
//! When `maraca_planner` is installed (via `maraca install maraca_planner` or
//! bundled alongside `maraca`), `maraca` delegates pure planning and security
//! verdicts (DAG topological waves, zero-Bazel build step ordering, cache purge,
//! zero-trust policy checks, and contract-weakening classifications) to the
//! formally verified Rattle ELF, while the Rust host executes only child OS
//! processes (`rattle`, `antt`, `git`, test harnesses) that upstream Rattle
//! 0.1.0 intentionally excludes from its single-process syscall theorem.

use std::path::PathBuf;
use std::process::Command;

use serde::Deserialize;

/// Locate the formally verified `maraca_planner` ELF binary, if installed.
pub fn find_verified_planner() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("MARACA_PLANNER") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("maraca_planner");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local_bin = PathBuf::from(home).join(".local/bin/maraca_planner");
        if local_bin.is_file() {
            return Some(local_bin);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("maraca_planner");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn run_planner(args: &[String]) -> Option<String> {
    let bin = find_verified_planner()?;
    let out = Command::new(bin).args(args).output().ok()?;
    let s = String::from_utf8(out.stdout).ok()?;
    let trimmed = s.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

#[derive(Debug, Deserialize)]
struct VersionResp {
    ok: bool,
    version: Option<String>,
    verified: Option<bool>,
}

/// Returns `(path, version)` if a working formally verified `maraca_planner` ELF is active.
pub fn active_planner_info() -> Option<(PathBuf, String)> {
    let bin = find_verified_planner()?;
    let raw = run_planner(&["--version".to_string()])?;
    let resp: VersionResp = serde_json::from_str(&raw).ok()?;
    if resp.ok && resp.verified.unwrap_or(false) {
        Some((bin, resp.version.unwrap_or_else(|| "0.1.0".to_string())))
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
struct DagWavesResp {
    ok: bool,
    order: Option<Vec<usize>>,
    waves: Option<Vec<usize>>,
    cycle: Option<bool>,
}

/// Compute topological order and parallel swarm waves via the formally verified
/// `maraca_planner` Rattle ELF. Returns `Some(Ok((order, waves)))` on valid DAG,
/// `Some(Err(()))` if `maraca_planner` proved a cycle exists, or `None` if the
/// verified planner ELF is not installed.
pub fn verified_dag_waves(
    n: usize,
    edges: &[(usize, usize)],
) -> Option<Result<(Vec<usize>, Vec<usize>), ()>> {
    if n > 4096 {
        return None;
    }
    let mut args = Vec::with_capacity(2 + edges.len());
    args.push("dag-waves".to_string());
    args.push(n.to_string());
    for (u, v) in edges {
        args.push(format!("{u}:{v}"));
    }
    let raw = run_planner(&args)?;
    let resp: DagWavesResp = serde_json::from_str(&raw).ok()?;
    if resp.ok {
        Some(Ok((resp.order?, resp.waves?)))
    } else if resp.cycle.unwrap_or(false) {
        Some(Err(()))
    } else {
        None
    }
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct PlanStepsResp {
    ok: bool,
    monotone: Option<bool>,
    steps: Option<Vec<String>>,
}

/// Compute the deterministic zero-Bazel step plan via `maraca_planner`.
#[allow(dead_code)]
pub fn verified_plan_steps(
    is_bin: bool,
    proved: bool,
    run_tests: bool,
    cache_stale: bool,
    recheck_core: bool,
) -> Option<(bool, Vec<String>)> {
    let b = |x: bool| if x { "1".to_string() } else { "0".to_string() };
    let args = vec![
        "plan-steps".to_string(),
        b(is_bin),
        b(proved),
        b(run_tests),
        b(cache_stale),
        b(recheck_core),
    ];
    let raw = run_planner(&args)?;
    let resp: PlanStepsResp = serde_json::from_str(&raw).ok()?;
    if resp.ok {
        Some((resp.monotone.unwrap_or(false), resp.steps?))
    } else {
        None
    }
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct RouteResp {
    ok: bool,
    subcommand: Option<String>,
    needs_toolchain: Option<bool>,
    enforces_policy: Option<bool>,
}

/// Query subcommand routing metadata via `maraca_planner`.
#[allow(dead_code)]
pub fn verified_route(cmd: &str) -> Option<(String, bool, bool)> {
    let raw = run_planner(&["route".to_string(), cmd.to_string()])?;
    let resp: RouteResp = serde_json::from_str(&raw).ok()?;
    if resp.ok {
        Some((
            resp.subcommand?,
            resp.needs_toolchain?,
            resp.enforces_policy?,
        ))
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
struct AuditDepResp {
    ok: bool,
    allowed: Option<bool>,
}

/// Evaluate a dependency's zero-trust policy verdict via `maraca_planner`.
#[allow(clippy::too_many_arguments)]
pub fn verified_audit_dep(
    level: &str,
    proved: bool,
    axioms: usize,
    holes: usize,
    unproved: usize,
    foreign: usize,
    unsafe_cnt: usize,
    unconfined_cnt: usize,
    vacuous_cnt: usize,
    pub_fns: usize,
    contract_fns: usize,
    unverified_called: usize,
) -> Option<bool> {
    let args = vec![
        "audit-dep".to_string(),
        level.to_string(),
        if proved { "1" } else { "0" }.to_string(),
        axioms.to_string(),
        holes.to_string(),
        unproved.to_string(),
        foreign.to_string(),
        unsafe_cnt.to_string(),
        unconfined_cnt.to_string(),
        vacuous_cnt.to_string(),
        pub_fns.to_string(),
        contract_fns.to_string(),
        unverified_called.to_string(),
    ];
    let raw = run_planner(&args)?;
    let resp: AuditDepResp = serde_json::from_str(&raw).ok()?;
    if resp.ok {
        resp.allowed
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
struct DiffVerdictResp {
    ok: bool,
    verdict: Option<String>,
}

/// Classify whether a version upgrade weakens contracts via `maraca_planner`.
pub fn verified_diff_weakened(
    removed_ensures: bool,
    added_requires: bool,
    lost_total: bool,
    gained_unconfined: bool,
    added_trust_risk: bool,
) -> Option<bool> {
    let b = |x: bool| if x { "1".to_string() } else { "0".to_string() };
    let raw = run_planner(&[
        "diff-verdict".to_string(),
        b(removed_ensures),
        b(added_requires),
        b(lost_total),
        b(gained_unconfined),
        b(added_trust_risk),
    ])?;
    let resp: DiffVerdictResp = serde_json::from_str(&raw).ok()?;
    if resp.ok {
        Some(resp.verdict.as_deref() == Some("weakened"))
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
struct LockEntryResp {
    ok: bool,
    verdict: Option<String>,
}

/// Evaluate a proof-pinned `maraca.lock` entry via the formally verified `maraca_planner` ELF.
#[allow(dead_code)]
pub fn verified_lock_entry(
    version_matches: bool,
    source_matches: bool,
    checksum_matches: bool,
    compiler_matches: bool,
    proved: bool,
    axioms: usize,
    proof_holes: usize,
) -> Option<String> {
    let b = |x: bool| if x { "1".to_string() } else { "0".to_string() };
    let raw = run_planner(&[
        "lock-entry".to_string(),
        b(version_matches),
        b(source_matches),
        b(checksum_matches),
        b(compiler_matches),
        b(proved),
        axioms.to_string(),
        proof_holes.to_string(),
    ])?;
    let resp: LockEntryResp = serde_json::from_str(&raw).ok()?;
    if resp.ok {
        resp.verdict
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
struct LockGateResp {
    ok: bool,
    block: Option<bool>,
}

/// Evaluate whether `--frozen` / `--locked` must block the build via `maraca_planner`.
pub fn verified_lock_gate(
    frozen: bool,
    locked: bool,
    has_drift: bool,
    missing_lockfile: bool,
) -> Option<bool> {
    let b = |x: bool| if x { "1".to_string() } else { "0".to_string() };
    let raw = run_planner(&[
        "lock-gate".to_string(),
        b(frozen),
        b(locked),
        b(has_drift),
        b(missing_lockfile),
    ])?;
    let resp: LockGateResp = serde_json::from_str(&raw).ok()?;
    if resp.ok {
        resp.block
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_planner_agrees_with_rust_when_installed() {
        if active_planner_info().is_none() {
            // Skip cleanly in CI environments where maraca_planner isn't preinstalled.
            return;
        }
        // 1. Subcommand routing
        assert_eq!(
            verified_route("shake"),
            Some(("verify".to_string(), true, true))
        );
        assert_eq!(
            verified_route("audit"),
            Some(("audit".to_string(), false, true))
        );
        assert_eq!(
            verified_route("mcp"),
            Some(("mcp".to_string(), false, false))
        );
        assert_eq!(
            verified_route("lock"),
            Some(("lock".to_string(), false, true))
        );
        assert_eq!(
            verified_route("doctor"),
            Some(("doctor".to_string(), false, false))
        );
        assert_eq!(verified_route("nonexistent"), None);

        // 2. Zero-Bazel build step plan monotonicity
        let (mono, steps) = verified_plan_steps(true, true, true, true, true).unwrap();
        assert!(mono);
        assert_eq!(steps.first().map(|s| s.as_str()), Some("purge_stale_cache"));
        assert_eq!(steps.last().map(|s| s.as_str()), Some("core_recheck"));
        assert_eq!(steps.len(), 10);

        // 3. DAG waves & cycle rejection
        let (ord, waves) = verified_dag_waves(4, &[(0, 1), (0, 2), (1, 3), (2, 3)])
            .unwrap()
            .unwrap();
        assert_eq!(ord, vec![0, 1, 2, 3]);
        assert_eq!(waves, vec![0, 1, 1, 2]);
        assert!(verified_dag_waves(2, &[(0, 1), (1, 0)]).unwrap().is_err());

        // 4. Zero-trust policy levels
        assert_eq!(
            verified_audit_dep("used_functional", true, 0, 0, 0, 0, 0, 0, 0, 37, 13, 0),
            Some(true)
        );
        // 5. Proof-pinned lockfile verification (maraca_planner >= 0.1.1)
        assert_eq!(
            verified_lock_entry(true, true, true, true, true, 0, 0).as_deref(),
            Some("match")
        );
        assert_eq!(
            verified_lock_entry(true, true, false, true, true, 0, 0).as_deref(),
            Some("checksum_drift")
        );
        assert_eq!(
            verified_lock_entry(true, true, true, false, true, 0, 0).as_deref(),
            Some("compiler_drift")
        );
        assert_eq!(
            verified_lock_entry(true, true, true, true, true, 1, 0).as_deref(),
            Some("proof_regression")
        );
        assert_eq!(verified_lock_gate(true, false, true, false), Some(true));
        assert_eq!(verified_lock_gate(false, false, true, true), Some(false));
        assert_eq!(verified_lock_gate(true, true, false, false), Some(false));
        assert_eq!(
            verified_audit_dep("used_functional", true, 0, 0, 0, 0, 0, 0, 0, 37, 13, 1),
            Some(false)
        );
        assert_eq!(
            verified_audit_dep("full_functional", true, 0, 0, 0, 0, 0, 0, 0, 37, 13, 0),
            Some(false)
        );
        assert_eq!(
            verified_audit_dep("strict", true, 0, 0, 0, 0, 1, 0, 0, 15, 15, 0),
            Some(false)
        );
        assert_eq!(
            verified_audit_dep("strict", true, 0, 0, 0, 0, 0, 0, 0, 15, 15, 0),
            Some(true)
        );

        // 5. Contract-weakening classification
        assert_eq!(
            verified_diff_weakened(false, false, false, false, false),
            Some(false)
        );
        assert_eq!(
            verified_diff_weakened(true, false, false, false, false),
            Some(true)
        );
        assert_eq!(
            verified_diff_weakened(false, true, false, false, false),
            Some(true)
        );
    }
}
