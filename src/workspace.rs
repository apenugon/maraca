//! Multi-crate `[workspace]` discovery and topological dependency ordering.
//!
//! Supports both virtual workspaces (a root `maraca.toml` with only `[workspace]`)
//! and root-package workspaces (both `[package]`/`[seed]` and `[workspace]`),
//! expanding exact paths and single-level globs like `crates/*`.
//!
//! Ordering uses deterministic Kahn's topological sort (lexicographic tie-breaking)
//! so `maraca shake --workspace` and `maraca publish --workspace` process leaf
//! crates strictly before their dependents.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::manifest::{self, Manifest};

#[derive(Debug, Clone)]
pub struct WorkspaceMember {
    pub name: String,
    pub version: String,
    pub dir: PathBuf,
    pub manifest: Manifest,
}

/// A parallel execution wave of independent workspace members for agent swarms / CI.
#[derive(Debug, Clone, Serialize)]
pub struct PlanWave {
    pub wave: usize,
    pub members: Vec<PlanNode>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanNode {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub dir: String,
    pub workspace_deps: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspacePlan {
    pub total_members: usize,
    pub verified_planner: bool,
    pub waves: Vec<PlanWave>,
}

/// Compute deterministic parallel execution waves (level-order topological DAG).
/// Delegates wave assignment to the formally verified `maraca_planner` Rattle
/// ELF when installed, falling back transparently to the identical Rust solver.
pub fn compute_parallel_plan(root: &Path) -> Result<WorkspacePlan> {
    let ordered = load_workspace_ordered(root)?;
    let member_names: BTreeSet<String> = ordered.iter().map(|m| m.name.clone()).collect();
    let name_to_idx: BTreeMap<String, usize> = ordered
        .iter()
        .enumerate()
        .map(|(i, m)| (m.name.clone(), i))
        .collect();

    let mut edges: Vec<(usize, usize)> = Vec::new();
    let mut ws_deps_per_member: Vec<Vec<String>> = Vec::with_capacity(ordered.len());
    for (idx, m) in ordered.iter().enumerate() {
        let mut ws_deps: Vec<String> = m
            .manifest
            .dependencies
            .keys()
            .filter(|d| member_names.contains(*d))
            .cloned()
            .collect();
        ws_deps.sort();
        for d in &ws_deps {
            if let Some(&dep_idx) = name_to_idx.get(d) {
                edges.push((dep_idx, idx));
            }
        }
        ws_deps_per_member.push(ws_deps);
    }

    let mut verified_planner = false;
    let depths: Vec<usize> = match crate::planner::verified_dag_waves(ordered.len(), &edges) {
        Some(Ok((_ord, waves))) if waves.len() == ordered.len() => {
            verified_planner = true;
            waves
        }
        _ => {
            let mut depth_of: BTreeMap<String, usize> = BTreeMap::new();
            let mut out = Vec::with_capacity(ordered.len());
            for (idx, m) in ordered.iter().enumerate() {
                let w = ws_deps_per_member[idx]
                    .iter()
                    .filter_map(|d| depth_of.get(d))
                    .max()
                    .map(|x| x + 1)
                    .unwrap_or(0);
                depth_of.insert(m.name.clone(), w);
                out.push(w);
            }
            out
        }
    };

    let mut wave_map: BTreeMap<usize, Vec<PlanNode>> = BTreeMap::new();
    for (idx, m) in ordered.iter().enumerate() {
        wave_map.entry(depths[idx]).or_default().push(PlanNode {
            name: m.name.clone(),
            version: m.version.clone(),
            kind: m.manifest.seed.kind.as_str().to_string(),
            dir: m.dir.display().to_string(),
            workspace_deps: ws_deps_per_member[idx].clone(),
        });
    }

    let waves = wave_map
        .into_iter()
        .map(|(wave, members)| PlanWave { wave, members })
        .collect();
    Ok(WorkspacePlan {
        total_members: ordered.len(),
        verified_planner,
        waves,
    })
}

/// Discover all workspace members starting from `root` and return them in
/// deterministic topological order (dependencies before dependents).
pub fn load_workspace_ordered(root: &Path) -> Result<Vec<WorkspaceMember>> {
    let root_manifest = Manifest::load(root)
        .with_context(|| format!("loading workspace manifest in {}", root.display()))?;

    let mut dirs = Vec::new();
    let mut seen_dirs = BTreeSet::new();

    // If the root itself is also a concrete package (not a virtual workspace), include it.
    if !root_manifest.seed.name.is_empty() {
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if seen_dirs.insert(canon.clone()) {
            dirs.push(canon);
        }
    }

    let exclude_set: BTreeSet<PathBuf> = root_manifest
        .workspace
        .exclude
        .iter()
        .filter_map(|ex| fs::canonicalize(root.join(ex)).ok())
        .collect();

    for pattern in &root_manifest.workspace.members {
        for cand in expand_member_pattern(root, pattern)? {
            let canon = fs::canonicalize(&cand).unwrap_or(cand);
            if exclude_set.contains(&canon) {
                continue;
            }
            if manifest::manifest_path(&canon).is_some() && seen_dirs.insert(canon.clone()) {
                dirs.push(canon);
            }
        }
    }

    if dirs.is_empty() {
        bail!(
            "workspace in {} has no valid members (add `[workspace] members = [...]` to maraca.toml)",
            root.display()
        );
    }

    let mut by_name: BTreeMap<String, WorkspaceMember> = BTreeMap::new();
    for dir in dirs {
        let m = Manifest::load(&dir)
            .with_context(|| format!("loading workspace member in {}", dir.display()))?;
        if m.seed.name.is_empty() {
            continue;
        }
        if by_name.contains_key(&m.seed.name) {
            bail!(
                "duplicate workspace member package name `{}` (at {})",
                m.seed.name,
                dir.display()
            );
        }
        by_name.insert(
            m.seed.name.clone(),
            WorkspaceMember {
                name: m.seed.name.clone(),
                version: m.seed.version.clone(),
                dir,
                manifest: m,
            },
        );
    }

    topo_sort_members(by_name)
}

fn expand_member_pattern(root: &Path, pattern: &str) -> Result<Vec<PathBuf>> {
    let trimmed = pattern.trim().trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/*") {
        let parent = root.join(prefix);
        if !parent.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&parent)
            .with_context(|| format!("reading workspace glob dir {}", parent.display()))?
        {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() && manifest::manifest_path(&p).is_some() {
                out.push(p);
            }
        }
        out.sort();
        Ok(out)
    } else if trimmed == "*" {
        let mut out = Vec::new();
        for entry in fs::read_dir(root)? {
            let p = entry?.path();
            if p.is_dir() && manifest::manifest_path(&p).is_some() {
                out.push(p);
            }
        }
        out.sort();
        Ok(out)
    } else {
        let p = root.join(trimmed);
        if !p.is_dir() {
            bail!("workspace member `{}` does not exist at {}", pattern, p.display());
        }
        Ok(vec![p])
    }
}

/// Deterministic Kahn's topological sort over workspace members.
fn topo_sort_members(
    members: BTreeMap<String, WorkspaceMember>,
) -> Result<Vec<WorkspaceMember>> {
    let names: BTreeSet<String> = members.keys().cloned().collect();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for name in &names {
        in_degree.insert(name.clone(), 0);
        dependents.insert(name.clone(), Vec::new());
    }

    for (name, m) in &members {
        for dep in m.manifest.dependencies.keys() {
            if names.contains(dep) {
                *in_degree.get_mut(name).unwrap() += 1;
                dependents.get_mut(dep).unwrap().push(name.clone());
            }
        }
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(n, _)| n.clone())
        .collect();

    let mut order = Vec::with_capacity(members.len());
    while let Some(next) = ready.iter().next().cloned() {
        ready.remove(&next);
        order.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for child in children {
                let deg = in_degree.get_mut(child).unwrap();
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(child.clone());
                }
            }
        }
    }

    if order.len() != members.len() {
        let stuck: Vec<String> = in_degree
            .into_iter()
            .filter(|(_, deg)| *deg > 0)
            .map(|(n, _)| n)
            .collect();
        bail!(
            "cyclic workspace dependency detected involving: {}",
            stuck.join(", ")
        );
    }

    let mut map = members;
    Ok(order
        .into_iter()
        .filter_map(|n| map.remove(&n))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_pkg(dir: &Path, name: &str, deps: &[&str]) {
        fs::create_dir_all(dir.join("src")).unwrap();
        let mut toml = format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2026\"\nkind = \"lib\"\ndescription = \"Workspace member {}\"\nlicense = \"Apache-2.0\"\n\n[dependencies]\n",
            name, name
        );
        for d in deps {
            toml.push_str(&format!("{} = \"^0.1.0\"\n", d));
        }
        fs::write(dir.join("maraca.toml"), toml).unwrap();
    }

    #[test]
    fn workspace_glob_and_topological_order() {
        let root = std::env::temp_dir().join("maraca-test-ws-topo");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates")).unwrap();
        fs::write(
            root.join("maraca.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();

        // app -> net -> core, app -> sync -> core
        mk_pkg(&root.join("crates/app"), "ws_app", &["ws_net", "ws_sync"]);
        mk_pkg(&root.join("crates/net"), "ws_net", &["ws_core"]);
        mk_pkg(&root.join("crates/sync"), "ws_sync", &["ws_core"]);
        mk_pkg(&root.join("crates/core"), "ws_core", &[]);

        let ordered = load_workspace_ordered(&root).unwrap();
        let names: Vec<&str> = ordered.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names.len(), 4);
        assert_eq!(names[0], "ws_core");
        assert_eq!(names[3], "ws_app");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn workspace_rejects_cycles() {
        let root = std::env::temp_dir().join("maraca-test-ws-cycle");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates")).unwrap();
        fs::write(
            root.join("maraca.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        mk_pkg(&root.join("crates/a"), "cyc_a", &["cyc_b"]);
        mk_pkg(&root.join("crates/b"), "cyc_b", &["cyc_a"]);

        let err = load_workspace_ordered(&root).unwrap_err();
        assert!(err.to_string().contains("cyclic"));
        let _ = fs::remove_dir_all(&root);
    }
}
