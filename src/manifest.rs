//! `Seed.toml` / `Seed.lock` manifest and lockfile model for maraca.
//!
//! A Rattle *seed* is a small, published, optionally-verified Rattle package.
//! Its manifest is `Seed.toml`; resolved dependency versions and checksums are
//! pinned in `Seed.lock`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use toml;

/// Where a locked dependency came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DepSource {
    /// `registry+http://127.0.0.1:8787`
    Registry(String),
    /// `path+../money`
    Path(String),
}

impl DepSource {
    pub fn registry(url: &str) -> Self {
        DepSource::Registry(format!("registry+{}", url))
    }

    pub fn path(p: &str) -> Self {
        DepSource::Path(format!("path+{}", p))
    }

    pub fn git(url: &str, rev: &str) -> Self {
        DepSource::Registry(format!("git+{}#{}", url, rev))
    }

    pub fn as_str(&self) -> &str {
        match self {
            DepSource::Registry(s) | DepSource::Path(s) => s.as_str(),
        }
    }

    /// URL part of a registry source.
    #[allow(dead_code)] // public API surface
    pub fn registry_url(&self) -> Option<&str> {
        self.as_str().strip_prefix("registry+")
    }

    /// Filesystem part of a path source.
    pub fn path_dir(&self) -> Option<&str> {
        self.as_str().strip_prefix("path+")
    }

    /// `(url, rev)` for a `git+<url>#<rev>` source.
    pub fn git_url_and_rev(&self) -> Option<(&str, &str)> {
        let rest = self.as_str().strip_prefix("git+")?;
        match rest.split_once('#') {
            Some((u, r)) => Some((u, r)),
            None => Some((rest, "")),
        }
    }
}

impl fmt::Display for DepSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DepSource::Registry(s) => write!(f, "{}", s),
            DepSource::Path(s) => write!(f, "{}", s),
        }
    }
}

/// Whether a package is an executable Rattle seed (`lib` / `bin`) or a pure AnTT proof library (`root`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeedKind {
    Lib,
    Bin,
    Root,
}

impl SeedKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SeedKind::Lib => "lib",
            SeedKind::Bin => "bin",
            SeedKind::Root => "root",
        }
    }
}

impl Default for SeedKind {
    fn default() -> Self {
        SeedKind::Lib
    }
}

impl fmt::Display for SeedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `[seed]` table of `Seed.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SeedMeta {
    pub name: String,
    /// Optional Rattle crate / Bazel target name when distinct from registry package `name`
    /// (so `myproj_grid` can compile with `--crate-name grid` and `Rattle.grid` AnTT namespace unmodified).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub crate_name: String,
    /// Optional custom root source file path (e.g. `lib.rt` or `src/float.rt`).
    /// Defaults to `src/lib.rt` / `src/main.rt`, or root-level `lib.rt` / `main.rt` if `src/` has none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root: String,
    /// Optional Bazel `crate_features` for `.rs` crates using `#[cfg(feature = "...")]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crate_features: Vec<String>,
    /// Optional Rust edition (`"2015"`, `"2018"`, `"2021"`, `"2024"`) for `.rs` crates.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub crate_edition: String,
    /// Optional Bazel `unproved_tests` module list (`rattle_library`/`rattle_binary`).
    /// Only affects `name.tests` (`keeps_tests = True`); the library itself stays proved in full.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unproved_tests: Vec<String>,
    pub version: String,
    pub edition: String,
    pub kind: SeedKind,
    pub description: String,
    pub license: String,
    #[serde(default)]
    pub repository: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub homepage: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub documentation: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub readme: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    /// Optional installed binary name for `kind = "bin"` (defaults to `name`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bin_name: String,
    /// Enable `const_eval = True` in generated Bazel rule (for cross-crate `const fn`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub const_eval: bool,
    /// Enable `o3 = True` in generated `rattle_binary` rule.
    #[serde(default, skip_serializing_if = "is_false")]
    pub o3: bool,
    /// Omit `@rattle//library/std` from default deps (for `no_std` crates).
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_std: bool,
    /// For `kind = "bin"`, explicitly opt out of AnTT proofs (`proved = false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proved: Option<bool>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// Verification trust level enforced by `[policy]` (or `[audit]`) in `maraca.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Highest tier: everything in `Strict` PLUS every public function in the root
    /// crate and every dependency must pass static `full_spec` compliance (true
    /// mathematical value-level contracts, zero bounds/shape-only stubs).
    FullSpec,
    /// Zero axioms, 0 holes, 0 unproved, 0 foreign, 0 unsafe, 0 unconfined,
    /// AND 100% of every dependency's public functions must carry functional AnTT contracts.
    Strict,
    /// Zero axioms, 0 holes, 0 unproved, 0 foreign, AND 100% of every dependency's
    /// public functions must carry functional AnTT contracts.
    FullFunctional,
    /// Default: 0 axioms, 0 holes, 0 unproved, 0 foreign, AND every dependency function
    /// actually called by your crate must carry functional AnTT contracts
    /// (partially verified crates are allowed as long as the functions you call are verified).
    #[default]
    UsedFunctional,
    /// 0 axioms, 0 holes, 0 unproved, 0 foreign (Rattle-proved memory/bounds safe).
    Proved,
    /// Allows unproved/compiled-only dependencies while still reporting all trust assumptions.
    Permissive,
}

impl TrustLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrustLevel::FullSpec => "full_spec",
            TrustLevel::Strict => "strict",
            TrustLevel::FullFunctional => "full_functional",
            TrustLevel::UsedFunctional => "used_functional",
            TrustLevel::Proved => "proved",
            TrustLevel::Permissive => "permissive",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "full_spec" | "spec" => Ok(TrustLevel::FullSpec),
            "strict" => Ok(TrustLevel::Strict),
            "full_functional" | "full" => Ok(TrustLevel::FullFunctional),
            "used_functional" | "used" => Ok(TrustLevel::UsedFunctional),
            "proved" | "safe" => Ok(TrustLevel::Proved),
            "permissive" | "any" => Ok(TrustLevel::Permissive),
            other => bail!(
                "unknown trust policy level `{}` (expected full_spec, strict, full_functional, used_functional, proved, or permissive)",
                other
            ),
        }
    }
}

/// `[policy]` (alias `[audit]`) zero-trust dependency audit policy in `Seed.toml`.
///
/// A dependency's own `[policy]` table is always ignored — only the root project's
/// policy governs the build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditPolicy {
    /// Minimum trust level enforced across dependencies.
    #[serde(default)]
    pub level: TrustLevel,
    /// Axiom names (e.g. `"Prim.Axiom.lem"`) or package names permitted to declare axioms.
    #[serde(default, alias = "allow-axioms", skip_serializing_if = "Vec::is_empty")]
    pub allow_axioms: Vec<String>,
    /// Package names permitted to declare foreign (`extern`) FFI calls/contracts.
    #[serde(default, alias = "allow-foreign", skip_serializing_if = "Vec::is_empty")]
    pub allow_foreign: Vec<String>,
    /// Package names permitted to be unproved (`proved = false` or unproved modules).
    #[serde(default, alias = "allow-unproved", skip_serializing_if = "Vec::is_empty")]
    pub allow_unproved: Vec<String>,
    /// Package names permitted to contain `unsafe` blocks (enforced in `strict` or with `deny_unsafe = true`).
    #[serde(default, alias = "allow-unsafe", skip_serializing_if = "Vec::is_empty")]
    pub allow_unsafe: Vec<String>,
    /// Package names permitted to declare `#[unconfined]` IO functions (enforced in `strict` or with `deny_unconfined = true`).
    #[serde(default, alias = "allow-unconfined", skip_serializing_if = "Vec::is_empty")]
    pub allow_unconfined: Vec<String>,
    /// Package names exempt from `full_functional` / `used_functional` contract requirements.
    #[serde(default, alias = "allow-partial-deps", skip_serializing_if = "Vec::is_empty")]
    pub allow_partial_deps: Vec<String>,
    /// Require all dependencies to be verified under the same compiler SHA-256 ("Verified Together").
    #[serde(default, alias = "require-same-compiler", skip_serializing_if = "is_false")]
    pub require_same_compiler: bool,
    /// Deny `unsafe` blocks in dependencies unless listed in `allow_unsafe`.
    #[serde(default, alias = "deny-unsafe", skip_serializing_if = "is_false")]
    pub deny_unsafe: bool,
    /// Deny `#[unconfined]` IO functions in dependencies unless listed in `allow_unconfined`.
    #[serde(default, alias = "deny-unconfined", skip_serializing_if = "is_false")]
    pub deny_unconfined: bool,
    /// Deny vacuous/trivial contracts such as `ensures { true }` / `ensures { ⊤ }` / `requires { false }`.
    #[serde(default, alias = "deny-vacuous", skip_serializing_if = "is_false")]
    pub deny_vacuous: bool,
    /// Supply-chain cooldown in hours: reject unpinned registry versions published more recently
    /// than `cooldown_hours` ago (0 = disabled; e.g. `72` for a 3-day cooldown).
    #[serde(default, alias = "cooldown-hours", skip_serializing_if = "is_zero_u64")]
    pub cooldown_hours: u64,
    /// Licenses a dependency may declare (empty = any license permitted). Matching is
    /// case-insensitive exact, or splitting an `" OR "` expression where at least one
    /// branch is allowed. Enforced by `maraca audit`.
    #[serde(default, alias = "allowed-licenses", skip_serializing_if = "Vec::is_empty")]
    pub allowed_licenses: Vec<String>,
}

impl Default for AuditPolicy {
    fn default() -> Self {
        AuditPolicy {
            level: TrustLevel::UsedFunctional,
            allow_axioms: Vec::new(),
            allow_foreign: Vec::new(),
            allow_unproved: Vec::new(),
            allow_unsafe: Vec::new(),
            allow_unconfined: Vec::new(),
            allow_partial_deps: Vec::new(),
            require_same_compiler: false,
            deny_unsafe: false,
            deny_unconfined: false,
            deny_vacuous: false,
            cooldown_hours: 0,
            allowed_licenses: Vec::new(),
        }
    }
}

impl AuditPolicy {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `[toolchain]` table of `Seed.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ToolchainReq {
    pub rattle: String,
    #[serde(default)]
    pub require_proved: bool,
}

impl SeedMeta {
    /// Effective Rattle crate & Bazel target name (`crate_name` if set, otherwise `name`).
    pub fn effective_crate_name(&self) -> &str {
        if self.crate_name.is_empty() {
            &self.name
        } else {
            &self.crate_name
        }
    }

    /// Resolve a non-default root source file (explicit `[seed] root` or root-level `lib.rt`/`main.rt`).
    pub fn effective_root_file(&self, dir: &Path) -> Option<String> {
        if !self.root.is_empty() {
            return Some(self.root.clone());
        }
        match self.kind {
            SeedKind::Lib => {
                if dir.join("src/lib.rt").is_file() || dir.join("src/lib.rs").is_file() {
                    None
                } else if dir.join("lib.rt").is_file() {
                    Some("lib.rt".to_string())
                } else if dir.join("lib.rs").is_file() {
                    Some("lib.rs".to_string())
                } else {
                    None
                }
            }
            SeedKind::Bin => {
                if dir.join("src/main.rt").is_file() || dir.join("src/main.rs").is_file() {
                    None
                } else if dir.join("main.rt").is_file() {
                    Some("main.rt".to_string())
                } else if dir.join("main.rs").is_file() {
                    Some("main.rs".to_string())
                } else {
                    None
                }
            }
            SeedKind::Root => None,
        }
    }
}

impl Default for SeedMeta {
    fn default() -> Self {
        SeedMeta {
            name: String::new(),
            crate_name: String::new(),
            root: String::new(),
            crate_features: Vec::new(),
            crate_edition: String::new(),
            unproved_tests: Vec::new(),
            version: String::new(),
            edition: "2026".to_string(),
            kind: SeedKind::Lib,
            description: String::new(),
            license: String::new(),
            repository: String::new(),
            authors: Vec::new(),
            homepage: String::new(),
            documentation: String::new(),
            readme: String::new(),
            categories: Vec::new(),
            keywords: Vec::new(),
            bin_name: String::new(),
            const_eval: false,
            o3: false,
            no_std: false,
            proved: None,
        }
    }
}

impl Default for Manifest {
    fn default() -> Self {
        Manifest {
            seed: SeedMeta::default(),
            toolchain: ToolchainReq::default(),
            dependencies: BTreeMap::new(),
            dev_dependencies: BTreeMap::new(),
            policy: AuditPolicy::default(),
            workspace: WorkspaceSpec::default(),
        }
    }
}

impl Default for ToolchainReq {
    fn default() -> Self {
        ToolchainReq {
            rattle: "0.1.0".to_string(),
            require_proved: true,
        }
    }
}

/// A single `[dependencies]` entry.
///
/// Accepts the simple form `dep = "1.2.3"` (a bare version requirement) or the
/// table form:
///
/// ```toml
/// dep = { version = "1.2.3", registry = "http://127.0.0.1:8787" }
/// dep = { path = "../money" }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Dependency {
    Simple(String),
    Table(DepTable),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepTable {
    /// Version requirement; absent for pure path or git dependencies.
    #[serde(default)]
    pub version: Option<String>,
    /// Registry URL to fetch from.
    #[serde(default)]
    pub registry: Option<String>,
    /// Local path dependency (takes precedence over registry).
    #[serde(default)]
    pub path: Option<String>,
    /// Git repository URL (`https://...` or local bare repo path).
    #[serde(default)]
    pub git: Option<String>,
    /// Git tag to check out (when `git` is set).
    #[serde(default)]
    pub tag: Option<String>,
    /// Exact Git commit SHA to check out (when `git` is set).
    #[serde(default)]
    pub rev: Option<String>,
    /// Git branch to check out (when `git` is set).
    #[serde(default)]
    pub branch: Option<String>,
    /// Optional subdirectory inside a multi-crate Git repository.
    #[serde(default)]
    pub subdir: Option<String>,
}

/// `[workspace]` table of `maraca.toml` for multi-crate repositories.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WorkspaceSpec {
    /// Member directories or single-level globs (e.g. `["crates/*", "cli"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// Member paths to exclude from glob expansion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

impl WorkspaceSpec {
    pub fn is_empty(&self) -> bool {
        self.members.is_empty() && self.exclude.is_empty()
    }
}

impl Dependency {
    pub fn version(&self) -> Option<&str> {
        match self {
            Dependency::Simple(v) => Some(v),
            Dependency::Table(t) => t.version.as_deref(),
        }
    }

    pub fn registry(&self) -> Option<&str> {
        match self {
            Dependency::Simple(_) => None,
            Dependency::Table(t) => t.registry.as_deref(),
        }
    }

    #[allow(dead_code)] // public API surface
    pub fn path(&self) -> Option<&str> {
        match self {
            Dependency::Simple(_) => None,
            Dependency::Table(t) => t.path.as_deref(),
        }
    }
}

/// Primary manifest filename (`maraca.toml`), legacy fallback (`Seed.toml`),
/// and `cargo rattle` / RFC 0000 manifest fallback (`Rattle.json`).
pub const MANIFEST_FILE: &str = "maraca.toml";
pub const LEGACY_MANIFEST_FILE: &str = "Seed.toml";
pub const RATTLE_JSON_FILE: &str = "Rattle.json";
/// Bazel Starlark manifest accepted by `maraca init --from BUILD.bazel`.
pub const BUILD_BAZEL_FILE: &str = "BUILD.bazel";
/// Primary lockfile filename (`maraca.lock`) and legacy fallback (`Seed.lock`).
pub const LOCK_FILE: &str = "maraca.lock";
pub const LEGACY_LOCK_FILE: &str = "Seed.lock";

/// Locate an existing manifest in `dir` (`maraca.toml` > `Seed.toml` > `Rattle.json`).
pub fn manifest_path(dir: &Path) -> Option<PathBuf> {
    let primary = dir.join(MANIFEST_FILE);
    if primary.is_file() {
        return Some(primary);
    }
    let legacy = dir.join(LEGACY_MANIFEST_FILE);
    if legacy.is_file() {
        return Some(legacy);
    }
    let rattle_json = dir.join(RATTLE_JSON_FILE);
    if rattle_json.is_file() {
        return Some(rattle_json);
    }
    None
}

/// Target path when saving a manifest into `dir`: uses `maraca.toml` for new projects
/// or when `maraca.toml` exists, and updates legacy `Seed.toml` in place when only
/// `Seed.toml` exists.
pub fn manifest_save_path(dir: &Path) -> PathBuf {
    let primary = dir.join(MANIFEST_FILE);
    if primary.is_file() {
        return primary;
    }
    let legacy = dir.join(LEGACY_MANIFEST_FILE);
    if legacy.is_file() {
        return legacy;
    }
    primary
}

/// Locate an existing lockfile in `dir` (`maraca.lock` takes precedence over `Seed.lock`).
pub fn lock_path(dir: &Path) -> Option<PathBuf> {
    let primary = dir.join(LOCK_FILE);
    if primary.is_file() {
        return Some(primary);
    }
    let legacy = dir.join(LEGACY_LOCK_FILE);
    if legacy.is_file() {
        return Some(legacy);
    }
    None
}

/// Target path when saving a lockfile into `dir`.
pub fn lock_save_path(dir: &Path) -> PathBuf {
    let primary = dir.join(LOCK_FILE);
    if primary.is_file() {
        return primary;
    }
    let legacy = dir.join(LEGACY_LOCK_FILE);
    if legacy.is_file() {
        return legacy;
    }
    if dir.join(LEGACY_MANIFEST_FILE).is_file() && !dir.join(MANIFEST_FILE).is_file() {
        return legacy;
    }
    primary
}

/// The full parsed `maraca.toml` (or legacy `Seed.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Manifest {
    #[serde(alias = "package")]
    pub seed: SeedMeta,
    #[serde(default)]
    pub toolchain: ToolchainReq,
    #[serde(default)]
    pub dependencies: BTreeMap<String, Dependency>,
    /// Test-only dependencies (`[dev-dependencies]` → Bazel `test_deps = [...]`).
    #[serde(
        default,
        rename = "dev-dependencies",
        alias = "dev_dependencies",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub dev_dependencies: BTreeMap<String, Dependency>,
    /// Zero-trust dependency audit policy (`[policy]` or alias `[audit]`).
    #[serde(default, alias = "audit", skip_serializing_if = "AuditPolicy::is_default")]
    pub policy: AuditPolicy,
    /// Optional `[workspace]` table for multi-crate repositories.
    #[serde(default, skip_serializing_if = "WorkspaceSpec::is_empty")]
    pub workspace: WorkspaceSpec,
}

impl Manifest {
    /// Parse a `maraca.toml` (or legacy `Seed.toml`) string.
    pub fn from_str(s: &str) -> Result<Manifest> {
        let m: Manifest =
            toml::from_str(s).with_context(|| "failed to parse maraca.toml")?;
        validate(&m).context("invalid maraca.toml")?;
        Ok(m)
    }

    /// Parse `path/maraca.toml` (falling back to legacy `path/Seed.toml` or `path/Rattle.json`).
    pub fn load(path: &Path) -> Result<Manifest> {
        let file = manifest_path(path).unwrap_or_else(|| path.join(MANIFEST_FILE));
        let text = fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        if file
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n == RATTLE_JSON_FILE)
            .unwrap_or(false)
        {
            Manifest::from_rattle_json(&text, Some(path))
        } else {
            Manifest::from_str(&text)
        }
    }

    /// Parse a `cargo rattle` / RFC 0000 `Rattle.json` manifest into a maraca [`Manifest`].
    pub fn from_rattle_json(s: &str, dir: Option<&Path>) -> Result<Manifest> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum CrateDef {
            PathOnly(String),
            Table {
                #[serde(default)]
                path: String,
                #[serde(default)]
                deps: Option<Vec<String>>,
                #[serde(default)]
                kind: String,
            },
        }

        #[derive(Deserialize)]
        struct RattleJson {
            name: String,
            version: String,
            #[serde(default)]
            crates: BTreeMap<String, CrateDef>,
            #[serde(default)]
            requires: BTreeMap<String, String>,
            #[serde(default)]
            rattle: Option<String>,
            #[serde(default)]
            description: String,
            #[serde(default)]
            license: String,
            #[serde(default)]
            repository: String,
            #[serde(default)]
            edition: String,
        }

        let rj: RattleJson =
            serde_json::from_str(s).with_context(|| "failed to parse Rattle.json")?;
        let norm_name = rj.name.trim().replace('-', "_");

        // Inspect primary crate entry (matching package name, normalized name, or single entry).
        let primary_crate = rj
            .crates
            .get(&rj.name)
            .or_else(|| rj.crates.get(&norm_name))
            .or_else(|| rj.crates.values().next());

        let (mut kind, mut no_std) = (SeedKind::Lib, false);
        if let Some(cdef) = primary_crate {
            match cdef {
                CrateDef::PathOnly(p) => {
                    if p.ends_with("main.rt") || p.ends_with("main.rs") {
                        kind = SeedKind::Bin;
                    }
                }
                CrateDef::Table { path, deps, kind: k } => {
                    if k.eq_ignore_ascii_case("bin")
                        || path.ends_with("main.rt")
                        || path.ends_with("main.rs")
                    {
                        kind = SeedKind::Bin;
                    } else if k.eq_ignore_ascii_case("root") {
                        kind = SeedKind::Root;
                    }
                    if let Some(dlist) = deps {
                        if !dlist.iter().any(|d| d == "std") {
                            no_std = true;
                        }
                    }
                }
            }
        }
        // If path was "." (or omitted), detect bin vs lib from `src/main.rt` vs `src/lib.rt`.
        if kind == SeedKind::Lib {
            if let Some(d) = dir {
                let has_lib = d.join("src/lib.rt").is_file() || d.join("src/lib.rs").is_file();
                let has_main = d.join("src/main.rt").is_file() || d.join("src/main.rs").is_file();
                if has_main && !has_lib {
                    kind = SeedKind::Bin;
                }
            }
        }

        let mut dependencies = BTreeMap::new();
        for (dep_raw, ver_req) in rj.requires {
            let dep_name = dep_raw.trim().replace('-', "_");
            if dep_name.is_empty() || dep_name == "std" || dep_name == norm_name {
                continue;
            }
            dependencies.insert(dep_name, Dependency::Simple(ver_req));
        }

        let rattle_ver = rj
            .rattle
            .as_deref()
            .filter(|v| semver::Version::parse(v).is_ok())
            .unwrap_or("0.1.0")
            .to_string();

        let m = Manifest {
            seed: SeedMeta {
                name: norm_name,
                crate_name: String::new(),
                root: String::new(),
                crate_features: Vec::new(),
                crate_edition: String::new(),
                unproved_tests: Vec::new(),
                version: rj.version.trim().to_string(),
                edition: if rj.edition.is_empty() {
                    "2026".to_string()
                } else {
                    rj.edition
                },
                kind,
                description: rj.description,
                license: if rj.license.is_empty() {
                    "Apache-2.0".to_string()
                } else {
                    rj.license
                },
                repository: rj.repository,
                authors: Vec::new(),
                homepage: String::new(),
                documentation: String::new(),
                readme: String::new(),
                categories: Vec::new(),
                keywords: Vec::new(),
                bin_name: String::new(),
                const_eval: false,
                o3: false,
                no_std,
                proved: None,
            },
            toolchain: ToolchainReq {
                rattle: rattle_ver,
                require_proved: true,
            },
            dependencies,
            dev_dependencies: BTreeMap::new(),
            policy: AuditPolicy::default(),
            workspace: WorkspaceSpec::default(),
        };
        validate(&m).context("invalid Rattle.json")?;
        Ok(m)
    }

    /// Serialize back to TOML text.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serializing maraca.toml")
    }

    /// Write `maraca.toml` into `dir` (or update legacy `Seed.toml` in place if only it exists).
    pub fn save(&self, dir: &Path) -> Result<()> {
        let target = manifest_save_path(dir);
        fs::write(&target, self.to_toml()?)
            .with_context(|| format!("writing {}", target.display()))
    }

    /// Build a fresh manifest for `maraca new` / `maraca init`.
    pub fn new(name: &str, kind: SeedKind) -> Manifest {
        Manifest {
            seed: SeedMeta {
                name: name.to_string(),
                crate_name: String::new(),
                root: String::new(),
                crate_features: Vec::new(),
                crate_edition: String::new(),
                unproved_tests: Vec::new(),
                version: "0.1.0".to_string(),
                edition: "2026".to_string(),
                kind,
                description: format!("A verified Rattle {} seed: {}", kind, name),
                license: "Apache-2.0".to_string(),
                repository: String::new(),
                authors: Vec::new(),
                homepage: String::new(),
                documentation: String::new(),
                readme: String::new(),
                categories: Vec::new(),
                keywords: Vec::new(),
                bin_name: String::new(),
                const_eval: false,
                o3: false,
                no_std: false,
                proved: None,
            },
            toolchain: ToolchainReq {
                rattle: "0.1.0".to_string(),
                require_proved: true,
            },
            dependencies: BTreeMap::new(),
            dev_dependencies: BTreeMap::new(),
            policy: AuditPolicy::default(),
            workspace: WorkspaceSpec::default(),
        }
    }

    /// Add (or replace) a dependency entry, returning the TOML text written.
    pub fn add_dependency(&mut self, name: &str, dep: Dependency) {
        self.dependencies.insert(name.to_string(), dep);
    }

    /// Remove a dependency; returns true if it existed.
    pub fn remove_dependency(&mut self, name: &str) -> bool {
        self.dependencies.remove(name).is_some()
    }
}

/// Normalize a foreign package name into a valid maraca seed name: lowercase,
/// `-` → `_`, and every other character outside `[a-z0-9_]` replaced with `_`
/// (RFC 0000 keeps `__`/`___` reserved for owners/internal crates, so repeated
/// separators collapse and leading/trailing underscores are trimmed).
pub fn normalize_seed_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for c in raw.chars() {
        let mapped = if c.is_ascii_uppercase() {
            c.to_ascii_lowercase()
        } else if c.is_ascii_alphanumeric() {
            c
        } else {
            '_'
        };
        if mapped == '_' {
            // Collapse runs of underscores and skip leading ones (RFC 0000
            // reserves `__`/`___` for owners/internal crates).
            if prev_underscore || out.is_empty() {
                continue;
            }
            prev_underscore = true;
        } else {
            prev_underscore = false;
        }
        out.push(mapped);
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Coerce a semver-ish version string (e.g. `1`, `0.4`, `v0.4.0`) into a valid
/// semver `major.minor.patch` string, keeping a leading `^` / `~` / `=` prefix.
pub fn normalize_semver(raw: &str) -> String {
    let trimmed = raw.trim();
    let (prefix, rest) = trimmed
        .strip_prefix('^')
        .map(|r| ("^", r))
        .or_else(|| trimmed.strip_prefix('~').map(|r| ("~", r)))
        .or_else(|| trimmed.strip_prefix('=').map(|r| ("", r)))
        .unwrap_or(("", trimmed));
    let rest = rest.trim_start_matches('v');
    let parts: Vec<&str> = rest.split('.').collect();
    match parts.len() {
        0 => format!("{prefix}0.0.0"),
        1 => format!("{prefix}{}.0.0", parts[0]),
        2 => format!("{prefix}{}.{}.0", parts[0], parts[1]),
        _ => format!("{prefix}{rest}"),
    }
}

/// Coerce an edition string to a bare year (e.g. `"rust-2021"` → `"2021"`),
/// falling back to `2026` when unparseable.
pub fn normalize_edition(raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    match digits.len() {
        4 => digits,
        _ => "2026".to_string(),
    }
}

/// Read `rattle`, `edition`, and `requires` (map of dep → version) from a JSON
/// object, accepting either the RFC 0000 top-level layout or a nested `package`
/// table, plus the `deps` / `dependencies` / `rattlebell` aliases for deps.
fn json_package_fields(v: &JsonValue) -> (String, String, BTreeMap<String, String>) {
    let mut rattle = String::new();
    let mut edition = String::new();
    let mut requires: BTreeMap<String, String> = BTreeMap::new();
    fn visit(
        val: &JsonValue,
        rattle: &mut String,
        edition: &mut String,
        requires: &mut BTreeMap<String, String>,
    ) {
        let Some(obj) = val.as_object() else { return };
        if rattle.is_empty() {
            if let Some(r) = obj.get("rattle").and_then(|r| r.as_str()) {
                *rattle = r.to_string();
            }
        }
        if edition.is_empty() {
            if let Some(e) = obj.get("edition").and_then(|e| e.as_str()) {
                *edition = e.to_string();
            }
        }
        for key in ["requires", "deps", "dependencies"] {
            if let Some(map) = obj.get(key).and_then(|m| m.as_object()) {
                for (dep_name, dep_val) in map {
                    let ver = match dep_val {
                        JsonValue::String(s) => s.clone(),
                        JsonValue::Object(o) => o
                            .get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("*")
                            .to_string(),
                        _ => continue,
                    };
                    requires.entry(dep_name.clone()).or_insert(ver);
                }
            }
        }
    }
    visit(v, &mut rattle, &mut edition, &mut requires);
    if let Some(pkg) = v.get("package") {
        visit(pkg, &mut rattle, &mut edition, &mut requires);
    }
    (rattle, edition, requires)
}

/// Extract `[seed]`/`[package]`-style fields (name/version/description/license/
/// repository/edition) plus `[dependencies]` from a parsed TOML document.
fn toml_package_fields(doc: &toml::Value) -> (BTreeMap<String, String>, BTreeMap<String, toml::Value>) {
    let mut meta: BTreeMap<String, String> = BTreeMap::new();
    let mut deps: BTreeMap<String, toml::Value> = BTreeMap::new();
    for table_key in ["package", "seed"] {
        if let Some(t) = doc.get(table_key).and_then(|t| t.as_table()) {
            for (k, v) in t {
                if let Some(s) = v.as_str() {
                    meta.entry(k.clone()).or_insert_with(|| s.to_string());
                }
            }
        }
    }
    // Flat `rack.toml` (rattlerack/cans) stores name/version/description/license/repository
    // directly at the top level alongside `[dependencies]` / `[deps]`.
    if let Some(root) = doc.as_table() {
        for (k, v) in root {
            if let Some(s) = v.as_str() {
                meta.entry(k.clone()).or_insert_with(|| s.to_string());
            }
        }
    }
    for table_key in ["dependencies", "deps"] {
        if let Some(t) = doc.get(table_key).and_then(|t| t.as_table()) {
            for (k, v) in t {
                deps.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
    }
    (meta, deps)
}

/// Build a `Dependency` from a TOML dependency value: either a bare version
/// string or a `{ version = "...", path = "...", git = "..." }` table.
fn dep_from_toml(name: &str, val: &toml::Value) -> Result<Dependency> {
    if let Some(s) = val.as_str() {
        return Ok(Dependency::Simple(normalize_semver(s)));
    }
    let tbl = val
        .as_table()
        .with_context(|| format!("dependency `{name}` must be a version string or table"))?;
    let mut table = DepTable::default();
    if let Some(v) = tbl.get("version").and_then(|v| v.as_str()) {
        table.version = Some(normalize_semver(v));
    }
    if let Some(p) = tbl.get("path").and_then(|v| v.as_str()) {
        table.path = Some(p.to_string());
    }
    if let Some(g) = tbl.get("git").and_then(|v| v.as_str()) {
        table.git = Some(g.to_string());
    }
    if let Some(r) = tbl.get("registry").and_then(|v| v.as_str()) {
        table.registry = Some(r.to_string());
    }
    if table.version.is_none() && table.path.is_none() && table.registry.is_none() && table.git.is_none() {
        bail!("dependency `{name}` has an empty table form (add a version, path, or git field)");
    }
    Ok(Dependency::Table(table))
}

/// Convert an existing Rattle project manifest into a clean maraca [`Manifest`].
///
/// Auto-detects the source format by filename and key layout:
/// - `Rattle.json` — RFC 0000 / `cargo-rattle` (top-level or `package` table).
/// - `rattlebell.json` — flat JSON with `dependencies` map and optional `kind`/`entry`/`bin`.
/// - `rtly.toml` / `Rattle.toml` — TOML `[package]` or `[seed]` + `[dependencies]`.
/// - `Seed.toml` — native maraca manifest (delegates to [`Manifest::from_str`]).
/// - `BUILD.bazel` — Starlark `rattle_library` / `rattle_binary` / `antt_library`
///   rule (delegates to [`crate::bazel_interop`], never shells out to Bazel).
pub fn import_foreign_manifest(path: &Path) -> Result<Manifest> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let dir = path.parent();
    let m = if file_name.ends_with(".json") {
        import_json_manifest(&text, dir)?
    } else if file_name.ends_with(".toml") {
        import_toml_manifest(&text, dir, &file_name)?
    } else if file_name == BUILD_BAZEL_FILE.to_ascii_lowercase() {
        import_build_bazel_manifest(path, &dir)?
    } else {
        bail!(
            "unrecognized manifest `{}`: expected a .json, .toml, or BUILD.bazel file \
             (Rattle.json, rattlebell.json, rtly.toml, Rattle.toml, Seed.toml, or BUILD.bazel)",
            path.display()
        );
    };
    validate(&m).with_context(|| format!("invalid imported manifest {}", path.display()))?;
    Ok(m)
}

/// Machine-readable source-format tag reported by `maraca init --from <file> --json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForeignManifestFormat {
    RattleJson,
    RattlebellJson,
    RtlyToml,
    RackToml,
    SeedToml,
    BuildBazel,
}

impl ForeignManifestFormat {
    /// Wire value emitted in the `format` field of the JSON import report.
    pub fn as_str(self) -> &'static str {
        match self {
            ForeignManifestFormat::RattleJson => "rattle_json",
            ForeignManifestFormat::RattlebellJson => "rattlebell_json",
            ForeignManifestFormat::RtlyToml => "rtly_toml",
            ForeignManifestFormat::RackToml => "rack_toml",
            ForeignManifestFormat::SeedToml => "seed_toml",
            ForeignManifestFormat::BuildBazel => "build_bazel",
        }
    }

    /// Detect the source format of a `--from` file without parsing it twice.
    pub fn detect(path: &Path) -> Option<Self> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name == BUILD_BAZEL_FILE.to_ascii_lowercase() {
            return Some(ForeignManifestFormat::BuildBazel);
        }
        if name.ends_with(".json") {
            return Some(if name == RATTLE_JSON_FILE.to_ascii_lowercase() {
                ForeignManifestFormat::RattleJson
            } else {
                ForeignManifestFormat::RattlebellJson
            });
        }
        if name.ends_with(".toml") {
            return Some(if name == LEGACY_MANIFEST_FILE.to_ascii_lowercase() {
                ForeignManifestFormat::SeedToml
            } else if name == "rack.toml" {
                ForeignManifestFormat::RackToml
            } else {
                ForeignManifestFormat::RtlyToml
            });
        }
        None
    }
}

/// `BUILD.bazel` import: parse the Starlark rules in `path`'s directory (and the
/// sibling `MODULE.bazel`, when present) into a manifest. Pure parsing — Bazel is
/// never executed and nothing is written.
fn import_build_bazel_manifest(path: &Path, dir: &Option<&Path>) -> Result<Manifest> {
    let base = match dir {
        Some(d) => d.to_path_buf(),
        None => PathBuf::from("."),
    };
    let (m, rule_name, _module_bazel) =
        crate::bazel_interop::manifest_from_build_bazel(&base)?;
    if rule_name.is_none() {
        bail!(
            "no rattle_library, rattle_binary, or antt_library rule found in {} \
             (add one, or import from a JSON/TOML manifest instead)",
            path.display()
        );
    }
    Ok(m)
}
fn import_json_manifest(text: &str, dir: Option<&Path>) -> Result<Manifest> {
    let v: JsonValue =
        serde_json::from_str(text).with_context(|| "failed to parse JSON manifest (expected a JSON object)")?;
    let obj = v
        .as_object()
        .context("JSON manifest must be an object with a `name` and `version` field")?;

    let pkg = obj.get("package");
    let name_raw = obj
        .get("name")
        .or_else(|| pkg.and_then(|p| p.get("name")))
        .and_then(|n| n.as_str())
        .with_context(|| "JSON manifest is missing a `name` field (add \"name\": \"<crate>\")")?;
    let version_raw = obj
        .get("version")
        .or_else(|| pkg.and_then(|p| p.get("version")))
        .and_then(|n| n.as_str())
        .with_context(|| "JSON manifest is missing a `version` field (add \"version\": \"0.1.0\")")?;

    let (mut kind, mut no_std) = (SeedKind::Lib, false);

    // RFC 0000 `crates` table: infer kind from the primary crate entry.
    if let Some(crates) = obj.get("crates").and_then(|c| c.as_object()) {
        let primary = crates
            .get(name_raw)
            .or_else(|| crates.get(&name_raw.replace('-', "_")))
            .or_else(|| crates.values().next());
        if let Some(cdef) = primary {
            let (path, deps_list, crate_kind) = match cdef {
                JsonValue::String(p) => (p.clone(), None, None),
                JsonValue::Object(o) => (
                    o.get("path").and_then(|p| p.as_str()).unwrap_or("").to_string(),
                    o.get("deps").and_then(|d| d.as_array()).map(|a| {
                        a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect::<Vec<_>>()
                    }),
                    o.get("kind").and_then(|k| k.as_str()).map(|s| s.to_string()),
                ),
                _ => (String::new(), None, None),
            };
            if crate_kind.as_deref().map(|k| k.eq_ignore_ascii_case("bin")).unwrap_or(false)
                || path.ends_with("main.rt")
                || path.ends_with("main.rs")
            {
                kind = SeedKind::Bin;
            } else if crate_kind.as_deref().map(|k| k.eq_ignore_ascii_case("root")).unwrap_or(false) {
                kind = SeedKind::Root;
            }
            if let Some(dlist) = deps_list {
                if !dlist.iter().any(|d| d == "std") {
                    no_std = true;
                }
            }
        }
    }
    // rattlebell.json / flat JSON hints.
    for key in ["kind", "entry", "bin"] {
        if let Some(k) = obj.get(key).and_then(|k| k.as_str()) {
            if k.eq_ignore_ascii_case("bin") {
                kind = SeedKind::Bin;
            } else if k.eq_ignore_ascii_case("root") {
                kind = SeedKind::Root;
            }
        }
    }
    if kind == SeedKind::Lib {
        if let Some(d) = dir {
            let has_lib = d.join("src/lib.rt").is_file() || d.join("src/lib.rs").is_file();
            let has_main = d.join("src/main.rt").is_file() || d.join("src/main.rs").is_file();
            if has_main && !has_lib {
                kind = SeedKind::Bin;
            }
        }
    }

    let (rattle_ver, edition_raw, requires) = json_package_fields(&v);
    let description = obj
        .get("description")
        .or_else(|| pkg.and_then(|p| p.get("description")))
        .and_then(|d| d.as_str())
        .unwrap_or("")
        .to_string();
    let license = obj
        .get("license")
        .or_else(|| pkg.and_then(|p| p.get("license")))
        .and_then(|l| l.as_str())
        .unwrap_or("")
        .to_string();
    let repository = obj
        .get("repository")
        .or_else(|| pkg.and_then(|p| p.get("repository")))
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string();

    let mut dependencies = BTreeMap::new();
    for (dep_raw, ver_req) in requires {
        let dep_name = normalize_seed_name(&dep_raw);
        if dep_name.is_empty() || dep_name == "std" || dep_name == normalize_seed_name(name_raw) {
            continue;
        }
        dependencies.insert(dep_name, Dependency::Simple(normalize_semver(&ver_req)));
    }

    let rattle_ver = if semver::Version::parse(&rattle_ver).is_ok() {
        rattle_ver
    } else {
        "0.1.0".to_string()
    };

    let m = Manifest {
        seed: SeedMeta {
            name: normalize_seed_name(name_raw),
            crate_name: String::new(),
            root: String::new(),
            crate_features: Vec::new(),
            crate_edition: String::new(),
            unproved_tests: Vec::new(),
            version: normalize_semver(version_raw),
            edition: normalize_edition(&edition_raw),
            kind,
            description,
            license: if license.is_empty() { "Apache-2.0".to_string() } else { license },
            repository,
            authors: Vec::new(),
            homepage: String::new(),
            documentation: String::new(),
            readme: String::new(),
            categories: Vec::new(),
            keywords: Vec::new(),
            bin_name: String::new(),
            const_eval: false,
            o3: false,
            no_std,
            proved: None,
        },
        toolchain: ToolchainReq {
            rattle: rattle_ver,
            require_proved: true,
        },
        dependencies,
        dev_dependencies: BTreeMap::new(),
        policy: AuditPolicy::default(),
        workspace: WorkspaceSpec::default(),
    };
    Ok(m)
}

fn import_toml_manifest(text: &str, dir: Option<&Path>, file_name: &str) -> Result<Manifest> {
    // Seed.toml is already a native maraca manifest: delegate to the stock parser.
    if file_name == "seed.toml" {
        return Manifest::from_str(text);
    }
    let doc: toml::Value = toml::from_str(text)
        .with_context(|| format!("failed to parse {file_name} (expected TOML with a [package] or [seed] table)"))?;
    let (meta, deps) = toml_package_fields(&doc);
    let name_raw = meta
        .get("name")
        .with_context(|| format!("{file_name} is missing a `[package].name` (or `[seed].name`) field"))?;
    let version_raw = meta
        .get("version")
        .with_context(|| format!("{file_name} is missing a `version` field in its `[package]`/`[seed]` table"))?;

    let mut kind = SeedKind::Lib;
    if let Some(k) = meta.get("kind") {
        if k.eq_ignore_ascii_case("bin") {
            kind = SeedKind::Bin;
        } else if k.eq_ignore_ascii_case("root") {
            kind = SeedKind::Root;
        }
    } else if let Some(d) = dir {
        let has_lib = d.join("src/lib.rt").is_file() || d.join("src/lib.rs").is_file();
        let has_main = d.join("src/main.rt").is_file() || d.join("src/main.rs").is_file();
        if has_main && !has_lib {
            kind = SeedKind::Bin;
        }
    }

    let mut dependencies = BTreeMap::new();
    for (dep_name_raw, dep_val) in &deps {
        let dep_name = normalize_seed_name(dep_name_raw);
        if dep_name.is_empty() || dep_name == "std" || dep_name == normalize_seed_name(name_raw) {
            continue;
        }
        dependencies.insert(dep_name, dep_from_toml(dep_name_raw, dep_val)?);
    }

    let rattle_ver = meta
        .get("rattle")
        .filter(|v| semver::Version::parse(v).is_ok())
        .cloned()
        .unwrap_or_else(|| "0.1.0".to_string());

    let edition_raw = meta.get("edition").cloned().unwrap_or_default();
    let license = meta.get("license").cloned().unwrap_or_default();

    let m = Manifest {
        seed: SeedMeta {
            name: normalize_seed_name(name_raw),
            crate_name: String::new(),
            root: String::new(),
            crate_features: Vec::new(),
            crate_edition: String::new(),
            unproved_tests: Vec::new(),
            version: normalize_semver(version_raw),
            edition: normalize_edition(&edition_raw),
            kind,
            description: meta.get("description").cloned().unwrap_or_default(),
            license: if license.is_empty() { "Apache-2.0".to_string() } else { license },
            repository: meta.get("repository").cloned().unwrap_or_default(),
            authors: Vec::new(),
            homepage: String::new(),
            documentation: String::new(),
            readme: String::new(),
            categories: Vec::new(),
            keywords: Vec::new(),
            bin_name: String::new(),
            const_eval: false,
            o3: false,
            no_std: false,
            proved: None,
        },
        toolchain: ToolchainReq {
            rattle: rattle_ver,
            require_proved: true,
        },
        dependencies,
        dev_dependencies: BTreeMap::new(),
        policy: AuditPolicy::default(),
        workspace: WorkspaceSpec::default(),
    };
    Ok(m)
}

/// Compiler-reserved crate names that cannot be used as package names (upstream #1307).
const COMPILER_RESERVED_CRATE_NAMES: &[&str] = &["crate", "extern", "self", "super", "use"];

/// The 49 Rattle language keywords from `rattle/compiler/syntax/src/keyword.rt`
/// (excluding the 5 compiler-reserved names above), refused as package names per
/// upstream `rattle-foundation/rattle#1307` because `.rt` files cannot name a crate
/// whose identifier is a keyword.
const RATTLE_KEYWORDS: &[&str] = &[
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "do",
    "dyn", "else", "ensures", "enum", "false", "final", "fn", "for", "gen", "ghost", "if",
    "impl", "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override", "priv",
    "pub", "ref", "requires", "return", "static", "struct", "trait", "true", "try", "type",
    "typeof", "unsafe", "unsized", "virtual", "where", "while", "yield",
];

/// Validate a parsed manifest for internal consistency.
/// Pre-flight RFC 0000 (#972 / #978 / #1307) publish name validation: enforces `1..=64` ASCII
/// `[a-z0-9_-]`, no leading/trailing `_` or `-`, no consecutive underscores (with `-`
/// counted as `_`, reserving `__` for owners and `___` for internal crates), and refuses
/// compiler-reserved crate names and Rattle keywords.
pub fn validate_publish_name(name: &str) -> Result<()> {
    let norm = name.replace('-', "_");
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        || norm.starts_with('_')
        || norm.ends_with('_')
        || norm.contains("__")
    {
        bail!(
            "invalid publish seed name `{name}`: must match `[a-z0-9_-]+` (1..=64 chars), \
             with no leading/trailing `_`/`-` or consecutive underscores (RFC 0000)"
        );
    }
    if COMPILER_RESERVED_CRATE_NAMES.contains(&norm.as_str()) {
        bail!(
            "invalid publish seed name `{name}`: `{norm}` is reserved by the Rattle compiler"
        );
    }
    if RATTLE_KEYWORDS.contains(&norm.as_str()) {
        bail!(
            "invalid publish seed name `{name}`: `{norm}` is a keyword of Rattle, \
             so no `.rt` file could name its crate (rattle#1307)"
        );
    }
    Ok(())
}

pub fn validate(m: &Manifest) -> Result<()> {
    // Allow a virtual workspace manifest (only `[workspace]`, no `[package]`/`[seed]`).
    if m.seed.name.is_empty() && !m.workspace.members.is_empty() {
        return Ok(());
    }
    if m.seed.name.is_empty() {
        bail!("seed.name must not be empty");
    }
    if !m.seed.name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!(
            "seed.name `{}` must contain only ASCII alphanumerics or `_` \
             (it becomes a Bazel module name)",
            m.seed.name
        );
    }
    if !m.seed.crate_name.is_empty()
        && (!m
            .seed
            .crate_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
            || m.seed
                .crate_name
                .chars()
                .next()
                .map(|c| !(c.is_ascii_alphabetic() || c == '_'))
                .unwrap_or(true))
    {
        bail!(
            "seed.crate_name `{}` must be a valid ASCII Rattle identifier (`[a-zA-Z_][a-zA-Z0-9_]*`)",
            m.seed.crate_name
        );
    }
    if m.seed.version.is_empty() {
        bail!("seed.version must not be empty");
    }
    semver::Version::parse(&m.seed.version)
        .with_context(|| format!("seed.version `{}` is not valid semver", m.seed.version))?;
    if m.toolchain.rattle.is_empty() {
        bail!("toolchain.rattle must not be empty");
    }
    for (name, dep) in &m.dependencies {
        if name == &m.seed.name {
            bail!("seed `{}` cannot depend on itself", name);
        }
        match dep {
            Dependency::Simple(_) => {}
            Dependency::Table(t) => {
                if t.version.is_none()
                    && t.path.is_none()
                    && t.registry.is_none()
                    && t.git.is_none()
                {
                    bail!("dependency `{}` has an empty table form", name);
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// maraca.lock (legacy Seed.lock)
// ---------------------------------------------------------------------------

pub const LOCKFILE_VERSION: u32 = 1;

fn default_lockfile_version() -> u32 {
    LOCKFILE_VERSION
}

/// One `[[package]]` (legacy `[[seed]]`) entry in `maraca.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockEntry {
    pub name: String,
    pub version: String,
    /// `"registry+https://..."`, `"git+https://...#<sha>"`, or `"path+..."`.
    pub source: DepSource,
    /// SHA-256 (hex) of the package's `.tar.gz` tarball (or source tree hash for
    /// path/git dependencies).
    pub checksum: String,
    /// Whether the package is proof-verified.
    #[serde(default)]
    pub proved: bool,
    /// Number of admitted axioms (0 when fully proved).
    #[serde(default)]
    pub axioms: u32,
    /// Number of proof holes (0 when fully proved).
    #[serde(default)]
    pub proof_holes: u32,
    /// Stage-5 Rattle compiler SHA-256 that verified this package (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_sha256: Option<String>,
    /// Names of direct dependencies of this entry.
    #[serde(default)]
    pub dependencies: Vec<String>,
}

/// The parsed proof-pinned `maraca.lock` (legacy `Seed.lock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lockfile {
    #[serde(default = "default_lockfile_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rattle_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_sha256: Option<String>,
    #[serde(default, rename = "package", alias = "seed")]
    pub seed: Vec<LockEntry>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self {
            version: LOCKFILE_VERSION,
            rattle_version: None,
            compiler_sha256: None,
            seed: Vec::new(),
        }
    }
}

impl Lockfile {
    pub fn from_str(s: &str) -> Result<Lockfile> {
        let l: Lockfile = toml::from_str(s).with_context(|| "failed to parse maraca.lock")?;
        Ok(l)
    }

    pub fn load(path: &Path) -> Result<Lockfile> {
        let Some(file) = lock_path(path) else {
            return Ok(Lockfile::default());
        };
        let text =
            fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
        Lockfile::from_str(&text)
    }

    pub fn to_toml(&self) -> Result<String> {
        let mut normalized = self.clone();
        normalized.version = LOCKFILE_VERSION;
        normalized.seed.sort_by(|a, b| a.name.cmp(&b.name));
        for e in &mut normalized.seed {
            e.dependencies.sort();
            e.dependencies.dedup();
        }
        let body = toml::to_string_pretty(&normalized).context("serializing maraca.lock")?;
        Ok(format!(
            "# This file is automatically @generated by maraca.\n\
             # It pins exact dependency versions, SHA-256 content digests, and proof provenance.\n\
             # Commit maraca.lock for Programs/applications; optional for libraries.\n\n{}",
            body
        ))
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let target = lock_save_path(dir);
        fs::write(&target, self.to_toml()?)
            .with_context(|| format!("writing {}", target.display()))
    }

    /// Replace the entry for `name` (or append).
    pub fn upsert(&mut self, mut entry: LockEntry) {
        entry.dependencies.sort();
        entry.dependencies.dedup();
        match self.seed.iter_mut().find(|e| e.name == entry.name) {
            Some(slot) => *slot = entry,
            None => self.seed.push(entry),
        }
        self.seed.sort_by(|a, b| a.name.cmp(&b.name));
    }

    /// Retain only entries whose names appear in `reachable`.
    pub fn retain_reachable(&mut self, reachable: &std::collections::BTreeSet<String>) {
        self.seed.retain(|e| reachable.contains(&e.name));
        self.seed.sort_by(|a, b| a.name.cmp(&b.name));
    }

    /// Describe every difference between `self` (the existing lockfile) and `resolved`
    /// (the freshly resolved graph). Empty vec means the lockfile is 100% up-to-date.
    pub fn diff_against(&self, resolved: &Lockfile) -> Vec<String> {
        let mut diffs = Vec::new();
        let old_map: BTreeMap<&str, &LockEntry> =
            self.seed.iter().map(|e| (e.name.as_str(), e)).collect();
        let new_map: BTreeMap<&str, &LockEntry> =
            resolved.seed.iter().map(|e| (e.name.as_str(), e)).collect();

        for (name, new_e) in &new_map {
            match old_map.get(name) {
                None => diffs.push(format!("added `{} v{}`", name, new_e.version)),
                Some(old_e) => {
                    if old_e.version != new_e.version {
                        diffs.push(format!(
                            "`{}` version changed: {} -> {}",
                            name, old_e.version, new_e.version
                        ));
                    }
                    if old_e.source.to_string() != new_e.source.to_string() {
                        diffs.push(format!(
                            "`{}` source changed: {} -> {}",
                            name, old_e.source, new_e.source
                        ));
                    }
                    if old_e.checksum != new_e.checksum {
                        diffs.push(format!(
                            "`{}` checksum drifted: {} -> {}",
                            name,
                            &old_e.checksum[..old_e.checksum.len().min(12)],
                            &new_e.checksum[..new_e.checksum.len().min(12)]
                        ));
                    }
                    if old_e.proved != new_e.proved
                        || old_e.axioms != new_e.axioms
                        || old_e.proof_holes != new_e.proof_holes
                    {
                        diffs.push(format!(
                            "`{}` proof status changed (proved: {} -> {}, axioms: {} -> {}, holes: {} -> {})",
                            name,
                            old_e.proved,
                            new_e.proved,
                            old_e.axioms,
                            new_e.axioms,
                            old_e.proof_holes,
                            new_e.proof_holes
                        ));
                    }
                }
            }
        }
        for (name, old_e) in &old_map {
            if !new_map.contains_key(name) {
                diffs.push(format!("removed `{} v{}`", name, old_e.version));
            }
        }
        diffs
    }

    pub fn get(&self, name: &str) -> Option<&LockEntry> {
        self.seed.iter().find(|e| e.name == name)
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.seed.len();
        self.seed.retain(|e| e.name != name);
        self.seed.len() != before
    }
}

/// Find the nearest ancestor directory (starting at `start`) that contains a
/// `maraca.toml` (or legacy `Seed.toml`).
pub fn find_manifest_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if manifest_path(&cur).is_some() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
[seed]
name = "fin_money"
version = "0.1.0"
edition = "2026"
kind = "lib"
description = "Money"
license = "Apache-2.0"
keywords = ["finance"]

[toolchain]
rattle = "0.1.0"
require_proved = true

[dependencies]
fin_other = "0.2.0"
local = { path = "../local" }
rem = { version = "0.1.0", registry = "http://127.0.0.1:8787" }
"#;

    #[test]
    fn parses_full_manifest() {
        let m = Manifest::from_str(GOOD).unwrap();
        assert_eq!(m.seed.name, "fin_money");
        assert_eq!(m.seed.kind, SeedKind::Lib);
        assert_eq!(m.toolchain.rattle, "0.1.0");
        assert!(m.toolchain.require_proved);
        assert_eq!(m.dependencies.len(), 3);
        assert_eq!(
            m.dependencies["fin_other"].version(),
            Some("0.2.0")
        );
        assert_eq!(m.dependencies["local"].path(), Some("../local"));
        assert_eq!(
            m.dependencies["rem"].registry(),
            Some("http://127.0.0.1:8787")
        );
    }

    #[test]
    fn parses_minimal_manifest_with_defaults() {
        let m = Manifest::from_str(
            r#"
[seed]
name = "hello"
version = "0.1.0"
edition = "2026"
"#,
        )
        .unwrap();
        assert_eq!(m.seed.kind, SeedKind::Lib);
        assert!(m.dependencies.is_empty());
        assert_eq!(m.toolchain.rattle, "0.1.0");
    }

    #[test]
    fn roundtrips_through_toml() {
        let m = Manifest::from_str(GOOD).unwrap();
        let text = m.to_toml().unwrap();
        let m2 = Manifest::from_str(&text).unwrap();
        assert_eq!(m.seed.name, m2.seed.name);
        assert_eq!(m.dependencies.len(), m2.dependencies.len());
    }

    #[test]
    fn rejects_bad_names_and_versions() {
        let bad = GOOD.replace("name = \"fin_money\"", "name = \"not a name!\"");
        assert!(Manifest::from_str(&bad).is_err());
        let badv = GOOD.replace("version = \"0.1.0\"", "version = \"one\"");
        assert!(Manifest::from_str(&badv).is_err());
        assert!(validate_publish_name("fin_money").is_ok());
        assert!(validate_publish_name("rattle-tls").is_ok());
        assert!(validate_publish_name("acme__http").is_err());
        assert!(validate_publish_name("http___codec").is_err());
        assert!(validate_publish_name("trailing_").is_err());
        assert!(validate_publish_name("_leading").is_err());
        assert!(validate_publish_name("UpperCase").is_err());
        // Upstream rattle#1307: compiler-reserved names and Rattle keywords
        for reserved in ["crate", "extern", "self", "super", "use"] {
            assert!(validate_publish_name(reserved).is_err(), "expected {reserved} to fail");
        }
        for kw in ["match", "type", "try", "ghost", "yield", "ensures", "requires", "loop"] {
            assert!(validate_publish_name(kw).is_err(), "expected keyword {kw} to fail");
        }
        for ok in ["union", "auto", "matches", "type-names", "looping"] {
            assert!(validate_publish_name(ok).is_ok(), "expected {ok} to pass");
        }
    }

    #[test]
    fn rejects_self_dependency() {
        let mut m = Manifest::from_str(GOOD).unwrap();
        m.dependencies
            .insert("fin_money".into(), Dependency::Simple("0.1.0".into()));
        assert!(validate(&m).is_err());
    }

    #[test]
    fn add_and_remove_dependencies() {
        let mut m = Manifest::from_str(GOOD).unwrap();
        m.add_dependency("brand_new", Dependency::Simple("1.0.0".into()));
        assert!(m.dependencies.contains_key("brand_new"));
        assert!(m.remove_dependency("brand_new"));
        assert!(!m.remove_dependency("brand_new"));
        let text = m.to_toml().unwrap();
        assert!(!text.contains("brand_new"));
    }

    #[test]
    fn sources_display() {
        let r = DepSource::registry("http://127.0.0.1:8787");
        assert_eq!(r.to_string(), "registry+http://127.0.0.1:8787");
        assert_eq!(r.registry_url(), Some("http://127.0.0.1:8787"));
        let p = DepSource::path("../money");
        assert_eq!(p.to_string(), "path+../money");
        assert_eq!(p.path_dir(), Some("../money"));
    }

    #[test]
    fn lockfile_upsert_and_sort() {
        let mut l = Lockfile::default();
        l.upsert(LockEntry {
            name: "zeta".into(),
            version: "0.1.0".into(),
            source: DepSource::registry("http://x"),
            checksum: "aa".into(),
            proved: true,
            axioms: 0,
            proof_holes: 0,
            compiler_sha256: Some("deadbeef".into()),
            dependencies: vec![],
        });
        l.upsert(LockEntry {
            name: "alpha".into(),
            version: "0.2.0".into(),
            source: DepSource::path("../a"),
            checksum: "bb".into(),
            proved: false,
            axioms: 3,
            proof_holes: 1,
            compiler_sha256: None,
            dependencies: vec!["zeta".into()],
        });
        // Second upsert of alpha replaces, not duplicates.
        l.upsert(l.seed[1].clone());
        assert_eq!(l.seed.len(), 2);
        assert_eq!(l.seed[0].name, "alpha");
        assert_eq!(l.seed[1].name, "zeta");
        let text = l.to_toml().unwrap();
        assert!(text.contains("[[package]]"));
        assert!(text.contains("version = 1"));
        let l2 = Lockfile::from_str(&text).unwrap();
        assert_eq!(l2.seed.len(), 2);
        assert_eq!(l2.get("zeta").unwrap().checksum, "aa");
        assert_eq!(l2.get("zeta").unwrap().compiler_sha256.as_deref(), Some("deadbeef"));
        assert!(l.diff_against(&l2).is_empty());
        assert!(l.remove("alpha"));
        assert!(!l.remove("alpha"));
        assert!(!l.diff_against(&l2).is_empty());

        // Legacy [[seed]] format remains fully readable.
        let legacy = "[[seed]]\nname = \"old\"\nversion = \"0.1.0\"\nsource = \"path+.\"\nchecksum = \"11\"\nproved = true\naxioms = 0\ndependencies = []\n";
        let l_old = Lockfile::from_str(legacy).unwrap();
        assert_eq!(l_old.seed.len(), 1);
        assert_eq!(l_old.seed[0].name, "old");
    }

    #[test]
    fn lockfile_roundtrip_via_tmpdir() {
        let dir = std::env::temp_dir().join("maraca-test-lock");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut l = Lockfile::default();
        l.upsert(LockEntry {
            name: "s".into(),
            version: "0.1.0".into(),
            source: DepSource::path("."),
            checksum: "cc".into(),
            proved: true,
            axioms: 0,
            proof_holes: 0,
            compiler_sha256: None,
            dependencies: vec![],
        });
        l.save(&dir).unwrap();
        let l2 = Lockfile::load(&dir).unwrap();
        assert_eq!(l2.seed[0].name, "s");
        // Missing maraca.lock yields empty lockfile, not an error.
        let empty = std::env::temp_dir().join("maraca-test-lock-empty");
        let _ = fs::remove_dir_all(&empty);
        fs::create_dir_all(&empty).unwrap();
        assert!(Lockfile::load(&empty).unwrap().seed.is_empty());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&empty);
    }

    #[test]
    fn finds_manifest_dir() {
        let dir = std::env::temp_dir().join("maraca-test-find");
        let nested = dir.join("a/b/c");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&nested).unwrap();
        fs::write(dir.join("Seed.toml"), GOOD).unwrap();
        assert_eq!(find_manifest_dir(&nested), Some(dir.clone()));
        assert_eq!(find_manifest_dir(&dir), Some(dir.clone()));
        let nowhere = std::env::temp_dir().join("maraca-test-nowhere-xyz");
        let _ = fs::remove_dir_all(&nowhere);
        fs::create_dir_all(&nowhere).unwrap();
        assert_eq!(find_manifest_dir(&nowhere), None);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&nowhere);
    }

    #[test]
    fn new_manifest_defaults() {
        let m = Manifest::new("hello", SeedKind::Bin);
        assert_eq!(m.seed.name, "hello");
        assert_eq!(m.seed.kind, SeedKind::Bin);
        assert_eq!(m.seed.edition, "2026");
        assert!(m.toolchain.require_proved);
        let text = m.to_toml().unwrap();
        assert!(text.contains("hello"));
    }

    #[test]
    fn maraca_toml_primary_and_seed_toml_fallback() {
        let dir = std::env::temp_dir().join("maraca-test-maraca-toml");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // New project saves to maraca.toml
        let m = Manifest::new("demo_pkg", SeedKind::Bin);
        m.save(&dir).unwrap();
        assert!(dir.join("maraca.toml").is_file());
        assert!(!dir.join("Seed.toml").exists());
        assert_eq!(find_manifest_dir(&dir), Some(dir.clone()));

        // `[package]` alias parses cleanly
        let pkg_toml = r#"
[package]
name = "demo_pkg"
version = "0.2.0"
edition = "2026"
kind = "bin"
description = "Demo program using maraca.toml"
license = "Apache-2.0"
"#;
        fs::write(dir.join("maraca.toml"), pkg_toml).unwrap();
        let loaded = Manifest::load(&dir).unwrap();
        assert_eq!(loaded.seed.name, "demo_pkg");
        assert_eq!(loaded.seed.version, "0.2.0");

        // Legacy Seed.toml-only directory loads and updates in place
        let legacy = std::env::temp_dir().join("maraca-test-legacy-seed-toml");
        let _ = fs::remove_dir_all(&legacy);
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join("Seed.toml"), GOOD).unwrap();
        let l = Manifest::load(&legacy).unwrap();
        assert_eq!(l.seed.name, "fin_money");
        l.save(&legacy).unwrap();
        assert!(legacy.join("Seed.toml").is_file());
        assert!(!legacy.join("maraca.toml").exists());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&legacy);
    }

    #[test]
    fn rattle_json_fallback_manifest_loading() {
        let dir = std::env::temp_dir().join("maraca-test-rattle-json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rt"), "pub fn ok() -> bool { true }\n").unwrap();

        let rj = r#"{
  "name": "my-hmac",
  "version": "0.4.0",
  "crates": {
    "my-hmac": {
      "path": "src/lib.rt",
      "deps": ["std", "sha256"]
    }
  },
  "requires": {
    "sha-256": "0.4.0"
  },
  "rattle": "3237c1496bb7",
  "unknown_future_field": true
}"#;
        fs::write(dir.join("Rattle.json"), rj).unwrap();

        assert_eq!(find_manifest_dir(&dir), Some(dir.clone()));
        let loaded = Manifest::load(&dir).unwrap();
        assert_eq!(loaded.seed.name, "my_hmac");
        assert_eq!(loaded.seed.version, "0.4.0");
        assert_eq!(loaded.seed.kind, SeedKind::Lib);
        assert!(!loaded.seed.no_std);
        assert_eq!(loaded.dependencies["sha_256"].version(), Some("0.4.0"));
        assert_eq!(loaded.toolchain.rattle, "0.1.0");

        // Binary detection via src/main.rt when path is "." and no_std when std omitted
        let bin_dir = std::env::temp_dir().join("maraca-test-rattle-json-bin");
        let _ = fs::remove_dir_all(&bin_dir);
        fs::create_dir_all(bin_dir.join("src")).unwrap();
        fs::write(bin_dir.join("src/main.rt"), "pub fn main() {}\n").unwrap();
        fs::write(
            bin_dir.join("Rattle.json"),
            r#"{"name":"sift","version":"0.1.0","crates":{"sift":{"path":".","deps":["core"]}}}"#,
        )
        .unwrap();
        let bl = Manifest::load(&bin_dir).unwrap();
        assert_eq!(bl.seed.name, "sift");
        assert_eq!(bl.seed.kind, SeedKind::Bin);
        assert!(bl.seed.no_std);

        // maraca.toml takes precedence over Rattle.json when both exist
        fs::write(
            dir.join("maraca.toml"),
            "[seed]\nname = \"override_name\"\nversion = \"1.0.0\"\nedition = \"2026\"\n",
        )
        .unwrap();
        let ov = Manifest::load(&dir).unwrap();
        assert_eq!(ov.seed.name, "override_name");

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&bin_dir);
    }

    #[test]
    fn import_foreign_rattle_json() {
        let dir = std::env::temp_dir().join("maraca-test-import-rattle-json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rt"), "pub fn ok() -> bool { true }\n").unwrap();
        fs::write(
            dir.join("Rattle.json"),
            r#"{
  "name": "my-hmac",
  "version": "0.4.0",
  "description": "HMAC toolkit",
  "license": "MIT",
  "repository": "https://github.com/acme/my-hmac",
  "edition": "2024",
  "crates": {
    "my-hmac": { "path": "src/lib.rt", "deps": ["std", "sha256"] }
  },
  "requires": {
    "sha-256": "0.4.0",
    "crypto-core": "1.2"
  },
  "rattle": "3237c1496bb7"
}"#,
        )
        .unwrap();
        let m = import_foreign_manifest(&dir.join("Rattle.json")).unwrap();
        assert_eq!(m.seed.name, "my_hmac");
        assert_eq!(m.seed.version, "0.4.0");
        assert_eq!(m.seed.description, "HMAC toolkit");
        assert_eq!(m.seed.license, "MIT");
        assert_eq!(m.seed.repository, "https://github.com/acme/my-hmac");
        assert_eq!(m.seed.edition, "2024");
        assert_eq!(m.seed.kind, SeedKind::Lib);
        assert!(!m.seed.no_std);
        // RFC 0000 toolchain SHA is not semver: falls back to 0.1.0.
        assert_eq!(m.toolchain.rattle, "0.1.0");
        // Non-semver dep version "1.2" is normalized to 1.2.0; dashes become underscores.
        assert_eq!(m.dependencies["sha_256"].version(), Some("0.4.0"));
        assert_eq!(m.dependencies["crypto_core"].version(), Some("1.2.0"));
        // The generated maraca.toml must load cleanly through the stock parser.
        let text = m.to_toml().unwrap();
        let round = Manifest::from_str(&text).unwrap();
        assert_eq!(round.seed.name, m.seed.name);
        assert_eq!(round.dependencies.len(), m.dependencies.len());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_foreign_rattlebell_json() {
        let dir = std::env::temp_dir().join("maraca-test-import-rattlebell");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("rattlebell.json"),
            r#"{
  "name": "sift-tool",
  "version": "1.0.0",
  "description": "file finder",
  "license": "Apache-2.0",
  "repository": "https://github.com/acme/sift",
  "dependencies": {
    "ignore": "0.4.0",
    "walkdir": { "version": "2.5.0", "features": ["parallel"] }
  },
  "kind": "bin",
  "entry": "src/main.rt"
}"#,
        )
        .unwrap();
        let m = import_foreign_manifest(&dir.join("rattlebell.json")).unwrap();
        assert_eq!(m.seed.name, "sift_tool");
        assert_eq!(m.seed.version, "1.0.0");
        assert_eq!(m.seed.kind, SeedKind::Bin);
        assert_eq!(m.dependencies["ignore"].version(), Some("0.4.0"));
        assert_eq!(m.dependencies["walkdir"].version(), Some("2.5.0"));
        let text = m.to_toml().unwrap();
        let round = Manifest::from_str(&text).unwrap();
        assert_eq!(round.seed.name, "sift_tool");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_foreign_rtly_toml() {
        let dir = std::env::temp_dir().join("maraca-test-import-rtly");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("rtly.toml"),
            r#"[package]
name = "rtly-demo"
version = "0.3.1"
description = "rtly manifest"
license = "MIT"
repository = "https://github.com/acme/rtly-demo"
edition = "2026"
kind = "lib"

[dependencies]
fin_money = "0.2.0"
local = { version = "0.1.0", path = "../local" }
remote = { version = "1.0.0", registry = "http://127.0.0.1:8787" }
"#,
        )
        .unwrap();
        let m = import_foreign_manifest(&dir.join("rtly.toml")).unwrap();
        assert_eq!(m.seed.name, "rtly_demo");
        assert_eq!(m.seed.version, "0.3.1");
        assert_eq!(m.seed.license, "MIT");
        assert_eq!(m.dependencies["fin_money"].version(), Some("0.2.0"));
        assert_eq!(m.dependencies["local"].path(), Some("../local"));
        assert_eq!(m.dependencies["remote"].registry(), Some("http://127.0.0.1:8787"));
        let text = m.to_toml().unwrap();
        let round = Manifest::from_str(&text).unwrap();
        assert_eq!(round.seed.name, "rtly_demo");
        assert_eq!(round.dependencies.len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_foreign_seed_toml() {
        let dir = std::env::temp_dir().join("maraca-test-import-seed-toml");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Seed.toml"), GOOD).unwrap();
        let m = import_foreign_manifest(&dir.join("Seed.toml")).unwrap();
        assert_eq!(m.seed.name, "fin_money");
        assert_eq!(m.seed.version, "0.1.0");
        assert_eq!(m.dependencies.len(), 3);
        assert_eq!(m.dependencies["fin_other"].version(), Some("0.2.0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_foreign_build_bazel() {
        let dir = std::env::temp_dir().join("maraca-test-import-build-bazel");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rt"), "pub fn ok() -> bool { true }\n").unwrap();
        fs::write(
            dir.join("MODULE.bazel"),
            r#"module(
    name = "grid_ops",
    version = "0.5.1",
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
            dir.join("BUILD.bazel"),
            r#"load("@rattle//bazel:rules.bzl", "rattle_library")

package(default_visibility = ["//visibility:public"])

rattle_library(
    name = "grid_ops",
    srcs = ["src/lib.rt"],
    crate_name = "grid",
    crate_edition = "2024",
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

        // Format auto-detection must tag the file as a Bazel manifest.
        assert_eq!(
            ForeignManifestFormat::detect(&dir.join("BUILD.bazel")),
            Some(ForeignManifestFormat::BuildBazel)
        );
        assert_eq!(
            ForeignManifestFormat::detect(&dir.join("BUILD.bazel")).map(|f| f.as_str()),
            Some("build_bazel")
        );

        let m = import_foreign_manifest(&dir.join("BUILD.bazel")).unwrap();
        // `name`, `crate_name`, and `crate_edition` map cleanly. `srcs` matching
        // the default layout is intentionally left unset so `effective_root_file`
        // keeps doing automatic detection.
        assert_eq!(m.seed.name, "grid_ops");
        assert_eq!(m.seed.version, "0.5.1");
        assert_eq!(m.seed.kind, SeedKind::Lib);
        assert_eq!(m.seed.root, "", "default src/lib.rt must not be pinned");
        assert_eq!(m.seed.effective_root_file(&dir), None);
        assert_eq!(m.seed.crate_name, "grid");
        assert_eq!(m.seed.crate_edition, "2024");
        assert!(m.seed.const_eval);
        assert!(!m.seed.no_std, "@rattle//library/std is present so std is used");
        assert_eq!(m.dependencies["crc32"].version(), Some("0.1.0"));
        assert_eq!(m.dependencies["local_helper"].path(), Some("../local_helper"));
        // The generated maraca.toml must round-trip through the stock parser.
        let text = m.to_toml().unwrap();
        let round = Manifest::from_str(&text).unwrap();
        assert_eq!(round.seed.name, "grid_ops");
        assert_eq!(round.seed.crate_name, "grid");
        assert_eq!(round.dependencies.len(), 2);

        // A non-default `root` attribute IS pinned into the manifest.
        let root_dir = std::env::temp_dir().join("maraca-test-import-build-bazel-root");
        let _ = fs::remove_dir_all(&root_dir);
        fs::create_dir_all(root_dir.join("src")).unwrap();
        fs::write(
            root_dir.join("BUILD.bazel"),
            r#"load("@rattle//bazel:rules.bzl", "rattle_library")

rattle_library(
    name = "float_ops",
    root = "src/float.rt",
    deps = ["@rattle//library/std"],
)
"#,
        )
        .unwrap();
        let rm = import_foreign_manifest(&root_dir.join("BUILD.bazel")).unwrap();
        assert_eq!(rm.seed.root, "src/float.rt");
        assert_eq!(rm.seed.effective_root_file(&root_dir), Some("src/float.rt".to_string()));

        // `rattle_binary` maps to `kind = "bin"`, and a rule-less directory errors.
        let bin_dir = std::env::temp_dir().join("maraca-test-import-build-bazel-bin");
        let _ = fs::remove_dir_all(&bin_dir);
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(
            bin_dir.join("BUILD.bazel"),
            r#"load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "sift-tool",
    srcs = ["src/main.rt"],
    deps = ["@rattle//library/std"],
)
"#,
        )
        .unwrap();
        let bm = import_foreign_manifest(&bin_dir.join("BUILD.bazel")).unwrap();
        assert_eq!(bm.seed.name, "sift_tool");
        assert_eq!(bm.seed.kind, SeedKind::Bin);
        assert_eq!(bm.seed.root, "", "default src/main.rt must not be pinned");
        assert!(bm.dependencies.is_empty());

        // No Rattle rule and no src/ layout: a clean, actionable error.
        let bad_dir = std::env::temp_dir().join("maraca-test-import-build-bazel-bad");
        let _ = fs::remove_dir_all(&bad_dir);
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join("BUILD.bazel"), "# nothing here\n").unwrap();
        let err = import_foreign_manifest(&bad_dir.join("BUILD.bazel")).unwrap_err();
        assert!(
            err.to_string().contains("rattle_library"),
            "error must name the expected rules: {err:#}"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&root_dir);
        let _ = fs::remove_dir_all(&bin_dir);
        let _ = fs::remove_dir_all(&bad_dir);
    }

    #[test]
    fn foreign_manifest_format_detect_covers_every_source() {
        assert_eq!(
            ForeignManifestFormat::detect(Path::new("Rattle.json")),
            Some(ForeignManifestFormat::RattleJson)
        );
        assert_eq!(
            ForeignManifestFormat::detect(Path::new("rattlebell.json")),
            Some(ForeignManifestFormat::RattlebellJson)
        );
        assert_eq!(
            ForeignManifestFormat::detect(Path::new("rtly.toml")),
            Some(ForeignManifestFormat::RtlyToml)
        );
        assert_eq!(
            ForeignManifestFormat::detect(Path::new("rack.toml")),
            Some(ForeignManifestFormat::RackToml)
        );
        assert_eq!(
            ForeignManifestFormat::detect(Path::new("Seed.toml")),
            Some(ForeignManifestFormat::SeedToml)
        );
        // Case-insensitive, as Windows/WSL2 users type it.
        assert_eq!(
            ForeignManifestFormat::detect(Path::new("build.BAZEL")),
            Some(ForeignManifestFormat::BuildBazel)
        );
        assert_eq!(ForeignManifestFormat::detect(Path::new("manifest.yaml")), None);
        let tags: Vec<&str> = [
            ForeignManifestFormat::RattleJson,
            ForeignManifestFormat::RattlebellJson,
            ForeignManifestFormat::RtlyToml,
            ForeignManifestFormat::RackToml,
            ForeignManifestFormat::SeedToml,
            ForeignManifestFormat::BuildBazel,
        ]
        .iter()
        .map(|f| f.as_str())
        .collect();
        assert_eq!(
            tags,
            vec![
                "rattle_json",
                "rattlebell_json",
                "rtly_toml",
                "rack_toml",
                "seed_toml",
                "build_bazel"
            ]
        );
    }

    #[test]
    fn import_foreign_rack_toml_flat_fields() {
        let dir = std::env::temp_dir().join(format!("maraca-rack-toml-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rack = dir.join("rack.toml");
        fs::write(
            &rack,
            r#"name = "copperhead"
version = "0.5.95"
description = "Verified codec"
license = "Apache-2.0"
repository = "https://github.com/example/copperhead"
toolchain = "0.27.376"

[dependencies]
mimic = "0.2.66"
"#,
        )
        .unwrap();
        let m = import_foreign_manifest(&rack).unwrap();
        assert_eq!(m.seed.name, "copperhead");
        assert_eq!(m.seed.version, "0.5.95");
        assert_eq!(m.seed.license, "Apache-2.0");
        assert_eq!(m.seed.repository, "https://github.com/example/copperhead");
        assert_eq!(m.toolchain.rattle, "0.1.0");
        assert!(m.dependencies.contains_key("mimic"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_foreign_rejects_invalid_files() {
        let dir = std::env::temp_dir().join("maraca-test-import-bad");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Unknown extension.
        fs::write(dir.join("manifest.yaml"), "name: x\n").unwrap();
        assert!(import_foreign_manifest(&dir.join("manifest.yaml")).is_err());
        // JSON without a name.
        fs::write(dir.join("rattlebell.json"), r#"{"version": "1.0.0"}"#).unwrap();
        let err = import_foreign_manifest(&dir.join("rattlebell.json")).unwrap_err();
        assert!(err.to_string().contains("name"), "error must mention `name`: {err:#}");
        // TOML without [package]/[seed].
        fs::write(dir.join("rtly.toml"), "[dependencies]\nx = \"1.0.0\"\n").unwrap();
        assert!(import_foreign_manifest(&dir.join("rtly.toml")).is_err());
        // Nonexistent file.
        assert!(import_foreign_manifest(&dir.join("missing.json")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_seed_name_helpers() {
        assert_eq!(normalize_seed_name("my-hmac"), "my_hmac");
        assert_eq!(normalize_seed_name("My Cool-Pkg!!"), "my_cool_pkg");
        assert_eq!(normalize_seed_name("_leading_"), "leading");
        assert_eq!(normalize_semver("1"), "1.0.0");
        assert_eq!(normalize_semver("0.4"), "0.4.0");
        assert_eq!(normalize_semver("v0.4.0"), "0.4.0");
        assert_eq!(normalize_semver("^1.2.3"), "^1.2.3");
        assert_eq!(normalize_edition("rust-2021"), "2021");
        assert_eq!(normalize_edition("nonsense"), "2026");
    }
}