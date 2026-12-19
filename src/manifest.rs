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

    /// URL part of a registry source.
    #[allow(dead_code)] // public API surface
    pub fn registry_url(&self) -> Option<&str> {
        match self {
            DepSource::Registry(s) => s.strip_prefix("registry+"),
            DepSource::Path(_) => None,
        }
    }

    /// Filesystem part of a path source.
    pub fn path_dir(&self) -> Option<&str> {
        match self {
            DepSource::Path(s) => s.strip_prefix("path+"),
            DepSource::Registry(_) => None,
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
    pub version: String,
    pub edition: String,
    pub kind: SeedKind,
    pub description: String,
    pub license: String,
    #[serde(default)]
    pub repository: String,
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

/// `[toolchain]` table of `Seed.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ToolchainReq {
    pub rattle: String,
    #[serde(default)]
    pub require_proved: bool,
}

impl Default for SeedMeta {
    fn default() -> Self {
        SeedMeta {
            name: String::new(),
            version: String::new(),
            edition: "2026".to_string(),
            kind: SeedKind::Lib,
            description: String::new(),
            license: String::new(),
            repository: String::new(),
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepTable {
    /// Version requirement; absent for pure path dependencies.
    #[serde(default)]
    pub version: Option<String>,
    /// Registry URL to fetch from.
    #[serde(default)]
    pub registry: Option<String>,
    /// Local path dependency (takes precedence over registry).
    #[serde(default)]
    pub path: Option<String>,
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

/// The full parsed `Seed.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Manifest {
    pub seed: SeedMeta,
    #[serde(default)]
    pub toolchain: ToolchainReq,
    #[serde(default)]
    pub dependencies: BTreeMap<String, Dependency>,
}

impl Manifest {
    /// Parse a `Seed.toml` file.
    pub fn from_str(s: &str) -> Result<Manifest> {
        let m: Manifest =
            toml::from_str(s).with_context(|| "failed to parse Seed.toml")?;
        validate(&m).context("invalid Seed.toml")?;
        Ok(m)
    }

    /// Parse `path/Seed.toml`.
    pub fn load(path: &Path) -> Result<Manifest> {
        let file = path.join("Seed.toml");
        let text = fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        Manifest::from_str(&text)
    }

    /// Serialize back to TOML text.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serializing Seed.toml")
    }

    /// Write `Seed.toml` into `dir`.
    pub fn save(&self, dir: &Path) -> Result<()> {
        fs::write(dir.join("Seed.toml"), self.to_toml()?)
            .with_context(|| format!("writing {}", dir.join("Seed.toml").display()))
    }

    /// Build a fresh manifest for `maraca new` / `maraca init`.
    pub fn new(name: &str, kind: SeedKind) -> Manifest {
        Manifest {
            seed: SeedMeta {
                name: name.to_string(),
                version: "0.1.0".to_string(),
                edition: "2026".to_string(),
                kind,
                description: format!("A verified Rattle {} seed: {}", kind, name),
                license: "Apache-2.0".to_string(),
                repository: String::new(),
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

/// Validate a parsed manifest for internal consistency.
pub fn validate(m: &Manifest) -> Result<()> {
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
                if t.version.is_none() && t.path.is_none() && t.registry.is_none() {
                    bail!("dependency `{}` has an empty table form", name);
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Seed.lock
// ---------------------------------------------------------------------------

/// One `[[seed]]` entry in `Seed.lock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEntry {
    pub name: String,
    pub version: String,
    /// `"registry+http://..."` or `"path+..."`.
    pub source: DepSource,
    /// SHA-256 (hex) of the seed's `.tar.gz` tarball (or source tree hash for
    /// path dependencies).
    pub checksum: String,
    /// Whether the seed is proof-verified.
    #[serde(default)]
    pub proved: bool,
    /// Number of admitted axioms (0 when fully proved).
    #[serde(default)]
    pub axioms: u32,
    /// Names of direct seed dependencies of this entry.
    #[serde(default)]
    pub dependencies: Vec<String>,
}

/// The parsed `Seed.lock`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Lockfile {
    #[serde(default)]
    pub seed: Vec<LockEntry>,
}

impl Lockfile {
    pub fn from_str(s: &str) -> Result<Lockfile> {
        let l: Lockfile = toml::from_str(s).with_context(|| "failed to parse Seed.lock")?;
        Ok(l)
    }

    pub fn load(path: &Path) -> Result<Lockfile> {
        let file = path.join("Seed.lock");
        if !file.exists() {
            return Ok(Lockfile::default());
        }
        let text =
            fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
        Lockfile::from_str(&text)
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serializing Seed.lock")
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        fs::write(dir.join("Seed.lock"), self.to_toml()?)
            .with_context(|| format!("writing {}", dir.join("Seed.lock").display()))
    }

    /// Replace the entry for `name` (or append).
    pub fn upsert(&mut self, entry: LockEntry) {
        match self.seed.iter_mut().find(|e| e.name == entry.name) {
            Some(slot) => *slot = entry,
            None => self.seed.push(entry),
        }
        self.seed.sort_by(|a, b| a.name.cmp(&b.name));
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
/// `Seed.toml`.
pub fn find_manifest_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if cur.join("Seed.toml").is_file() {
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
            dependencies: vec![],
        });
        l.upsert(LockEntry {
            name: "alpha".into(),
            version: "0.2.0".into(),
            source: DepSource::path("../a"),
            checksum: "bb".into(),
            proved: false,
            axioms: 3,
            dependencies: vec!["zeta".into()],
        });
        // Second upsert of alpha replaces, not duplicates.
        l.upsert(l.seed[1].clone());
        assert_eq!(l.seed.len(), 2);
        assert_eq!(l.seed[0].name, "alpha");
        assert_eq!(l.seed[1].name, "zeta");
        let text = l.to_toml().unwrap();
        let l2 = Lockfile::from_str(&text).unwrap();
        assert_eq!(l2.seed.len(), 2);
        assert_eq!(l2.get("zeta").unwrap().checksum, "aa");
        assert!(l.remove("alpha"));
        assert!(!l.remove("alpha"));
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
            dependencies: vec![],
        });
        l.save(&dir).unwrap();
        let l2 = Lockfile::load(&dir).unwrap();
        assert_eq!(l2.seed[0].name, "s");
        // Missing Seed.lock yields empty lockfile, not an error.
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
}