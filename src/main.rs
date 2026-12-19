//! `maraca` — Cargo + rustup package and toolchain manager for the Rattle
//! language.
//!
//! Modules:
//! - [`manifest`]: `Seed.toml` / `Seed.lock` model
//! - [`lockfile`]: dependency resolution + lockfile maintenance
//! - [`registry`]: maraca-registry HTTP client + `~/.maraca/config.toml`
//! - [`archive`]: `.tar.gz` / `.tar.zst` helpers + SHA-256
//! - [`bazel`]: generated Bazel workspace files
//! - [`verify`]: static Antt audit + Verification Certificate
//! - [`toolchain`]: toolchain packaging / publishing / installation

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcCommand;

use anyhow::{bail, Context, Result};
use base64::Engine;
use chrono::Utc;
use clap::{Parser, Subcommand};

mod archive;
mod bazel;
mod lockfile;
mod manifest;
mod registry;
mod toolchain;
mod verify;

use manifest::{Dependency, Manifest, SeedKind};

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// CLI definition
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "maraca",
    version = CLI_VERSION,
    about = "Package and toolchain manager for the Rattle language",
    long_about = "maraca drives Rattle through Bazel transparently: it manages seed \
                  dependencies (Seed.toml / Seed.lock), generates the Bazel workspace, \
                  runs builds/tests, audits proofs, publishes verified seeds to the \
                  maraca registry, and installs Rattle toolchains."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new seed or root project in <name>/
    New {
        /// Package name (also the Bazel module name)
        name: String,
        /// Create a binary seed (default, like `cargo new`)
        #[arg(long)]
        bin: bool,
        /// Create a library seed (src/lib.rt + rattle_library)
        #[arg(long)]
        lib: bool,
        /// Create a pure AnTT proof/mathlib root (antt-project.json + src/Lib.antt + antt_library)
        #[arg(long)]
        root: bool,
    },
    /// Initialize a Seed.toml in the current directory
    Init {
        /// Create a binary seed (default)
        #[arg(long)]
        bin: bool,
        /// Create a library seed
        #[arg(long)]
        lib: bool,
        /// Create a pure AnTT proof/mathlib root
        #[arg(long)]
        root: bool,
        /// Package name (defaults to the directory name)
        #[arg(long)]
        name: Option<String>,
    },
    /// Add a seed or root dependency to Seed.toml
    Add {
        /// Dependency spec: name or name@version
        spec: String,
        /// Explicitly mark as an AnTT root proof library dependency
        #[arg(long)]
        root: bool,
        /// Path dependency instead of registry fetch
        #[arg(long, conflicts_with = "spec")]
        path: Option<PathBuf>,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Remove a dependency from Seed.toml
    Remove {
        /// Dependency name
        name: String,
    },
    /// Generate Bazel files (if appropriate) and run `bazel build //...`
    Build {
        /// Do not generate Bazel files
        #[arg(long)]
        no_gen: bool,
        /// Regenerate Bazel files even if a custom MODULE.bazel exists
        #[arg(long)]
        regen: bool,
        /// Re-verify Rattle's stdlib and logic proofs locally instead of taking pre-checked release proofs
        #[arg(long)]
        recheck_std: bool,
    },
    /// Run `bazel test //... --test_output=all`
    Test {
        /// Do not generate Bazel files
        #[arg(long)]
        no_gen: bool,
        /// Regenerate Bazel files even if a custom MODULE.bazel exists
        #[arg(long)]
        regen: bool,
        /// Re-verify Rattle's stdlib and logic proofs locally instead of taking pre-checked release proofs
        #[arg(long)]
        recheck_std: bool,
    },
    /// Run the seed binary via `bazel build` + direct execution (only program output unless `-v`)
    Run {
        /// Do not generate Bazel files
        #[arg(long)]
        no_gen: bool,
        /// Regenerate Bazel files even if a custom MODULE.bazel exists
        #[arg(long)]
        regen: bool,
        /// Re-verify Rattle's stdlib and logic proofs locally instead of taking pre-checked release proofs
        #[arg(long)]
        recheck_std: bool,
        /// Show Bazel build logs and generated workspace files
        #[arg(short, long)]
        verbose: bool,
        /// Arguments passed to the binary
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Static proof audit + build + test, printing a Verification Certificate
    #[command(visible_alias = "shake")]
    Verify {
        /// Emit the certificate as JSON
        #[arg(long)]
        json: bool,
        /// Compact error output: strips verbose AnTT proof-state dumps to file:line, goals, and hints
        #[arg(long)]
        brief: bool,
        /// Skip `bazel build` / `bazel test` (static audit only)
        #[arg(long)]
        skip_bazel: bool,
        /// Do not generate Bazel files
        #[arg(long)]
        no_gen: bool,
        /// Regenerate Bazel files even if a custom MODULE.bazel exists
        #[arg(long)]
        regen: bool,
        /// Re-verify Rattle's stdlib and logic proofs locally instead of taking pre-checked release proofs
        #[arg(long)]
        recheck_std: bool,
    },
    /// Search the seed registry
    Search {
        /// Query string
        query: Option<String>,
        /// Only show proof-verified seeds
        #[arg(long)]
        verified_only: bool,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show registry details for a seed
    Info {
        /// Seed name
        name: String,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show a seed's public API signatures, requires/ensures contracts, and specs/*.antt
    Inspect {
        /// Seed name
        name: String,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Verify and publish the seed to the registry
    Publish {
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Bearer token (also reads MARACA_TOKEN env var)
        #[arg(long)]
        token: Option<String>,
        /// Project directory (defaults to cwd)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Skip the local verify step before uploading (the registry still verifies server-side)
        #[arg(long)]
        skip_verify: bool,
        /// Path to the active Rattle toolchain (for the compiler sha)
        #[arg(long)]
        rattle_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Delete/yank a seed (or a specific version) you own from the registry
    Yank {
        /// Seed name
        name: String,
        /// Specific version to remove (omit to remove the entire seed)
        #[arg(long)]
        version: Option<String>,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Bearer token
        #[arg(long)]
        token: Option<String>,
    },
    /// Manage Rattle toolchains
    Toolchain {
        #[command(subcommand)]
        command: ToolchainCommand,
    },
    /// Save registry credentials to ~/.maraca/config.toml
    Login {
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// API token from https://maraca.dev/#/tokens (if omitted, prompts interactively)
        #[arg(long)]
        token: Option<String>,
    },
    /// Show the currently authenticated maraca.dev account
    Whoami {
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
    },
}

#[derive(Subcommand)]
enum ToolchainCommand {
    /// Bundle a Rattle checkout into a .tar.zst release archive
    Package {
        /// Path to the Rattle checkout (contains build/rattle)
        #[arg(long)]
        rattle_dir: PathBuf,
        /// Toolchain version
        #[arg(long)]
        version: String,
        /// Target triple
        #[arg(long)]
        target: Option<String>,
        /// Output .tar.zst path
        #[arg(long)]
        out: PathBuf,
    },
    /// Upload a packaged toolchain bundle
    Publish {
        /// Path to the .tar.zst bundle
        #[arg(long)]
        bundle: PathBuf,
        /// Toolchain version
        #[arg(long)]
        version: String,
        /// Target triple
        #[arg(long)]
        target: Option<String>,
        /// sha256 of build/rattle (from `toolchain package`)
        #[arg(long)]
        rattle_sha256: String,
        /// sha256 of build/cargo/release/antt (from `toolchain package`)
        #[arg(long)]
        antt_sha256: String,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Bearer token
        #[arg(long)]
        token: Option<String>,
    },
    /// Download and activate a toolchain from the registry
    Install {
        /// Toolchain version (defaults to the active/installed one or 0.1.0)
        version: Option<String>,
        /// Target triple (defaults to the host)
        #[arg(long)]
        target: Option<String>,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
    },
    /// List installed toolchains
    List,
    /// Show the active toolchain and its compiler sha256
    Active,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::New { name, bin, lib, root } => cmd_new(&name, bin, lib, root),
        Command::Init { bin, lib, root, name } => cmd_init(bin, lib, root, name.as_deref()),
        Command::Add { spec, root: _, path, registry, json } => cmd_add(Some(spec.as_str()), path, &registry, json),
        Command::Remove { name } => cmd_remove(&name),
        Command::Build { no_gen, regen, recheck_std } => {
            cmd_bazel_run(no_gen, regen, recheck_std, Phase::Build)
        }
        Command::Test { no_gen, regen, recheck_std } => {
            cmd_bazel_run(no_gen, regen, recheck_std, Phase::Test)
        }
        Command::Run { no_gen, regen, recheck_std, verbose, args } => {
            cmd_run(no_gen, regen, recheck_std, verbose, &args)
        }
        Command::Verify { json, brief, skip_bazel, no_gen, regen, recheck_std } => {
            cmd_verify(json, brief, skip_bazel, no_gen, regen, recheck_std)
        }
        Command::Search { query, verified_only, registry, json } => {
            cmd_search(query.as_deref().unwrap_or(""), verified_only, &registry, json)
        }
        Command::Info { name, registry, json } => cmd_info(&name, &registry, json),
        Command::Inspect { name, registry, json } => cmd_inspect(&name, &registry, json),
        Command::Publish { registry, token, dir, skip_verify, rattle_dir, json } => {
            cmd_publish(&registry, &token, dir.as_deref(), skip_verify, rattle_dir.as_deref(), json)
        }
        Command::Yank { name, version, registry, token } => {
            cmd_yank(&name, version.as_deref(), &registry, &token)
        }
        Command::Toolchain { command } => match command {
            ToolchainCommand::Package { rattle_dir, version, target, out } => {
                cmd_toolchain_package(&rattle_dir, &version, target.as_deref(), &out)
            }
            ToolchainCommand::Publish { bundle, version, target, rattle_sha256, antt_sha256, registry, token } => {
                cmd_toolchain_publish(&bundle, &version, target.as_deref(), &rattle_sha256, &antt_sha256, &registry, &token)
            }
            ToolchainCommand::Install { version, target, registry } => {
                cmd_toolchain_install(version.as_deref(), target.as_deref(), &registry)
            }
            ToolchainCommand::List => cmd_toolchain_list(),
            ToolchainCommand::Active => cmd_toolchain_active(),
        },
        Command::Login { registry, token } => cmd_login(&registry, &token),
        Command::Whoami { registry } => cmd_whoami(&registry),
    }
}

// ---------------------------------------------------------------------------
// new / init
// ---------------------------------------------------------------------------

fn project_kind(bin: bool, lib: bool, root: bool) -> SeedKind {
    if root {
        return SeedKind::Root;
    }
    if bin && lib {
        eprintln!("note: both --bin and --lib given; using --bin");
        return SeedKind::Bin;
    }
    if lib {
        SeedKind::Lib
    } else {
        SeedKind::Bin
    }
}

fn lib_template(name: &str) -> String {
    format!(
        r#"#![targets("x86_64-linux")]

//! {name} — a formally verified Rattle library seed.

/// Checked addition with a machine-checked functional contract:
/// whenever `checked_add(a, b)` returns `Some(sum)`, `sum` is proved equal
/// to the exact mathematical integer sum `a +ℤ b` (no silent wraparound).
#[total]
pub fn checked_add(a: i64, b: i64) -> Option<i64>
    ensures {{ (s : ℤ) → result ≡ Some s → s ≡ a +ℤ b }}
{{
    a.checked_add(b)
}}

#[test]
pub fn test_checked_add() {{
    assert_eq!(checked_add(2, 3), Some(5));
    assert_eq!(checked_add(0, 5), Some(5));
    assert_eq!(checked_add(i64::MAX, 1), None);
}}
"#
    )
}

fn root_project_json(name: &str) -> String {
    format!("{{\n  \"name\": \"{name}\",\n  \"mounts\": {{\"std\": \"../antt/lib\"}}\n}}\n")
}

fn root_lib_template(name: &str) -> String {
    format!(
        r#"-- Copyright 2026 maraca contributors
-- SPDX-License-Identifier: Apache-2.0

-- {name} — a pure AnTT proof library (root).
from std.Path use ◌≡◌, refl

pub id_refl {{ℓ}} : (A : Type ℓ) (x : A) → x ≡ x
id_refl A x = refl
"#
    )
}

fn bin_template(name: &str) -> String {
    format!(
        r#"#![targets("x86_64-linux")]

//! {name} — a formally verified Rattle binary seed.

/// Checked addition with a machine-checked functional contract:
/// whenever `checked_add(a, b)` returns `Some(sum)`, `sum` is proved equal
/// to the exact mathematical integer sum `a +ℤ b` (no silent wraparound).
#[total]
pub fn checked_add(a: i64, b: i64) -> Option<i64>
    ensures {{ (s : ℤ) → result ≡ Some s → s ≡ a +ℤ b }}
{{
    a.checked_add(b)
}}

#[unconfined]
pub fn main() {{
    match checked_add(2, 3) {{
        Some(sum) => println!("hello from {name} — verified checked_add(2, 3) = {{}}", sum),
        None => println!("overflow"),
    }}
}}

#[test]
pub fn test_checked_add() {{
    assert_eq!(checked_add(2, 3), Some(5));
    assert_eq!(checked_add(0, 5), Some(5));
    assert_eq!(checked_add(i64::MAX, 1), None);
}}
"#
    )
}

const SPEC_TEMPLATE: &str = r#"-- Copyright 2026 maraca contributors
-- SPDX-License-Identifier: Apache-2.0

-- Specifications for this seed.
"#;

const PROOF_TEMPLATE: &str = r#"-- Copyright 2026 maraca contributors
-- SPDX-License-Identifier: Apache-2.0

-- Proofs for this seed.
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
"#;

const GITIGNORE: &str = "/target\n/bazel-*\n/MODULE.bazel.lock\n";

/// Scaffold template files that `new`/`init` creates (never overwriting
/// existing ones). Returns the list of created paths.
fn scaffold(dir: &Path, name: &str, kind: SeedKind) -> Result<Vec<PathBuf>> {
    let mut created = Vec::new();
    let mut write = |path: PathBuf, contents: &str| -> Result<()> {
        if path.exists() {
            eprintln!("note: {} already exists, leaving it alone", path.display());
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::write(&path, contents).with_context(|| format!("writing {}", path.display()))?;
        created.push(path);
        Ok(())
    };
    match kind {
        SeedKind::Lib => {
            write(dir.join("src/lib.rt"), &lib_template(name))?;
            write(dir.join("specs/Lib.antt"), SPEC_TEMPLATE)?;
            write(dir.join("proofs/Lib.antt"), PROOF_TEMPLATE)?;
        }
        SeedKind::Bin => {
            write(dir.join("src/main.rt"), &bin_template(name))?;
            write(dir.join("specs/Lib.antt"), SPEC_TEMPLATE)?;
            write(dir.join("proofs/Lib.antt"), PROOF_TEMPLATE)?;
        }
        SeedKind::Root => {
            write(dir.join("antt-project.json"), &root_project_json(name))?;
            write(dir.join("src/Lib.antt"), &root_lib_template(name))?;
        }
    }
    write(dir.join(".gitignore"), GITIGNORE)?;
    Ok(created)
}

fn cmd_new(name: &str, bin: bool, lib: bool, root: bool) -> Result<()> {
    let kind = project_kind(bin, lib, root);
    // Validate the name early (it becomes the module name).
    Manifest::new(name, kind);
    let dir = PathBuf::from(name);
    if dir.join("Seed.toml").exists() {
        bail!("{} already contains a Seed.toml", dir.display());
    }
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let m = Manifest::new(name, kind);
    m.save(&dir)?;
    let created = scaffold(&dir, name, kind)?;
    println!("created {} project `{}` ({})", if kind == SeedKind::Root { "root" } else { "seed" }, name, kind);
    for p in created {
        println!("  {}", p.display());
    }
    println!("  Seed.toml");
    println!("\nnext: cd {} && maraca shake", name);
    Ok(())
}

fn cmd_init(bin: bool, lib: bool, root: bool, name: Option<&str>) -> Result<()> {
    let kind = project_kind(bin, lib, root);
    let cwd = std::env::current_dir().context("reading cwd")?;
    let default_name = cwd
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
        .context("cannot infer seed name from cwd")?;
    let seed_name = name.unwrap_or(&default_name);
    if !seed_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!(
            "seed name `{}` must be ASCII alphanumerics or `_` (use --name)",
            seed_name
        );
    }
    if cwd.join("Seed.toml").exists() {
        bail!("Seed.toml already exists in {}", cwd.display());
    }
    let m = Manifest::new(seed_name, kind);
    m.save(&cwd)?;
    let created = scaffold(&cwd, seed_name, kind)?;
    println!("initialized seed `{}` ({}) in {}", seed_name, kind, cwd.display());
    for p in created {
        println!("  {}", p.display());
    }
    println!("  Seed.toml");
    Ok(())
}

// ---------------------------------------------------------------------------
// add / remove
// ---------------------------------------------------------------------------

fn cmd_add(spec: Option<&str>, path: Option<PathBuf>, registry_flag: &Option<String>, json: bool) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no Seed.toml found in this directory or any parent")?;
    let mut m = Manifest::load(&root)?;
    let config = registry::Config::load();
    let registry_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));

    let (name, (ver, _checksum)) = if let Some(p) = path {
        // Path dependency: validate it looks like a seed, lock with a tree hash.
        let abs = std::fs::canonicalize(&p)
            .with_context(|| format!("path dependency {} does not exist", p.display()))?;
        let dep_manifest = Manifest::load(&abs)
            .with_context(|| format!("{} is not a seed (no valid Seed.toml)", abs.display()))?;
        let dep_name = dep_manifest.seed.name.clone();
        let checksum = lockfile::hash_tree(&abs)?;
        let rel = relativize(&abs, &root);
        m.add_dependency(
            &dep_name,
            Dependency::Table(manifest::DepTable {
                version: Some(dep_manifest.seed.version.clone()),
                registry: None,
                path: Some(rel),
            }),
        );
        (dep_name, (dep_manifest.seed.version, checksum))
    } else {
        let spec = spec.context("`maraca add <spec>` requires a spec or --path")?;
        let (name, version) = split_spec(spec);
        // Fetch from the registry: verifies checksum and locks the entry.
        let token = config.token.clone();
        let reg = registry::Registry::new(&registry_url, token);
        let detail = reg
            .seed_detail(name)
            .with_context(|| format!("seed `{}` not found at {}", name, registry_url))?;
        let version = version
            .unwrap_or_else(|| detail.latest_version.clone());
        if !detail.versions.iter().any(|v| v.version == version) {
            bail!(
                "seed `{}` has no version {} (available: {})",
                name,
                version,
                detail
                    .versions
                    .iter()
                    .map(|v| v.version.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let entry_dep = if let Some(r) = registry_flag.as_deref() {
            Dependency::Table(manifest::DepTable {
                version: Some(version.clone()),
                registry: Some(r.trim_end_matches('/').to_string()),
                path: None,
            })
        } else {
            Dependency::Simple(version.clone())
        };
        m.add_dependency(name, entry_dep);
        (name.to_string(), (version, String::new()))
    };

    m.save(&root)?;
    // Re-resolve everything so transitive deps land in the lock too.
    let mut lock = lockfile::LockStore::load(&root)?;
    let resolution = lock.resolve_all(&root, &mut m)?;
    lock.save(&root)?;
    let cached_path = resolution
        .dep_paths()
        .into_iter()
        .find(|(n, _)| n == &name)
        .map(|(_, p)| p);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "added": name,
                "version": ver,
                "source": cached_path.as_ref().map(|p| p.display().to_string()),
                "import": format!("use {}::...;", name),
            }))?
        );
    } else {
        println!("added {} v{} to Seed.toml and Seed.lock", name, ver);
        if let Some(p) = &cached_path {
            println!("  source: {}", p.display());
        }
        println!("  import: `use {}::...;` in src/main.rt or src/lib.rt", name);
        println!("  next:   `maraca shake` (wires Bazel deps + verifies proofs/tests)");
    }
    Ok(())
}

/// Parse `name` or `name@version`.
fn split_spec(spec: &str) -> (&str, Option<String>) {
    match spec.split_once('@') {
        Some((n, v)) => (n, Some(v.to_string())),
        None => (spec, None),
    }
}

fn relativize(target: &Path, from: &Path) -> String {
    if let Ok(rel) = target.strip_prefix(from) {
        return rel.to_string_lossy().to_string();
    }
    target.to_string_lossy().to_string()
}

fn cmd_remove(name: &str) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no Seed.toml found in this directory or any parent")?;
    let mut m = Manifest::load(&root)?;
    if !m.remove_dependency(name) {
        bail!("`{}` is not a dependency of this seed", name);
    }
    m.save(&root)?;
    let mut lock = lockfile::LockStore::load(&root)?;
    lock.purge(name)?;
    lock.resolve_all(&root, &mut m)?;
    lock.save(&root)?;
    println!("removed {} from Seed.toml and Seed.lock", name);
    Ok(())
}

// ---------------------------------------------------------------------------
// build / test / run
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq)]
enum Phase {
    Build,
    Test,
}

fn cmd_bazel_run(no_gen: bool, regen: bool, recheck_std: bool, phase: Phase) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no Seed.toml found in this directory or any parent")?;
    let m = Manifest::load(&root)?;
    ensure_workspace(&root, &m, no_gen, regen)?;
    let bazel_bin = bazel::find_bazel()?;
    let extra_env = bazel::bazel_extra_env();
    let mut cmd = ProcCommand::new(&bazel_bin);
    match phase {
        Phase::Build => {
            cmd.args(["build", "//..."]);
        }
        Phase::Test => {
            cmd.args(["test", "//...", "--build_tests_only=false", "--test_output=all"]);
        }
    }
    if recheck_std {
        cmd.arg("--define=checked=off");
    }
    cmd.current_dir(&root);
    for (k, v) in &extra_env {
        cmd.env(k, v);
    }
    let status = cmd.status().context("running bazel")?;
    if !status.success() {
        bail!(
            "bazel {} failed",
            if phase == Phase::Build { "build" } else { "test" }
        );
    }
    Ok(())
}

fn cmd_run(
    no_gen: bool,
    regen: bool,
    recheck_std: bool,
    verbose: bool,
    args: &[String],
) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no Seed.toml found in this directory or any parent")?;
    let m = Manifest::load(&root)?;
    ensure_workspace_inner(&root, &m, no_gen, regen, verbose)?;
    let target = format!("//:{}", m.seed.name);
    let bazel_bin = bazel::find_bazel()?;
    let extra_env = bazel::bazel_extra_env();

    // Build the binary target first (silently unless --verbose or build fails).
    let mut build_args: Vec<&str> = vec!["build", &target];
    if recheck_std {
        build_args.push("--define=checked=off");
    }
    let bazel_str = bazel_bin.to_string_lossy().to_string();
    let (ok, build_out) =
        verify::run_stream_capture_env(&root, &bazel_str, &build_args, &extra_env, verbose)?;
    if !ok {
        if !verbose {
            eprint!("{}", build_out);
        }
        bail!("bazel build {} failed", target);
    }

    // Execute the built binary directly so stdout/stderr contain ONLY the program's output.
    let bin_path = root.join("bazel-bin").join(&m.seed.name);
    if bin_path.is_file() {
        let status = ProcCommand::new(&bin_path)
            .args(args)
            .current_dir(&root)
            .status()
            .with_context(|| format!("running {}", bin_path.display()))?;
        if !status.success() {
            if let Some(code) = status.code() {
                std::process::exit(code);
            }
            bail!("{} exited abnormally", bin_path.display());
        }
        return Ok(());
    }

    // Fallback if binary lives at a non-standard bazel-bin path.
    let mut cmd = ProcCommand::new(&bazel_bin);
    cmd.arg("run");
    if !verbose {
        cmd.args(["--ui_event_filters=-info", "--noshow_progress"]);
    }
    if recheck_std {
        cmd.arg("--define=checked=off");
    }
    cmd.arg(&target).current_dir(&root);
    for (k, v) in &extra_env {
        cmd.env(k, v);
    }
    cmd.arg("--");
    cmd.args(args);
    let status = cmd.status().context("running bazel run")?;
    if !status.success() {
        bail!("bazel run {} failed", target);
    }
    Ok(())
}

/// Resolve dependencies, generate Bazel files, and make sure the lock is fresh.
/// Shared by build/test/run/verify/publish.
fn ensure_workspace(
    root: &Path,
    m: &Manifest,
    no_gen: bool,
    regen: bool,
) -> Result<lockfile::Resolution> {
    ensure_workspace_inner(root, m, no_gen, regen, true)
}

fn ensure_workspace_inner(
    root: &Path,
    m: &Manifest,
    no_gen: bool,
    regen: bool,
    verbose: bool,
) -> Result<lockfile::Resolution> {
    let config = registry::Config::load();
    let _registry_url = registry::resolve_registry(None, Some(&config));
    let mut lock = lockfile::LockStore::load(root)?;
    let resolution = lock.resolve_all(root, m)?;

    // Verify proved requirements when the seed demands it.
    if m.toolchain.require_proved {
        lockfile::check_proved(&resolution, &root)?;
    }

    if !no_gen {
        let rattle_dir = toolchain::active_toolchain_dir().unwrap_or_else(|| PathBuf::from("."));
        if bazel::may_generate(root, regen) {
            let dep_paths = resolution.dep_paths();
            let deps: Vec<(&str, PathBuf)> = dep_paths
                .iter()
                .map(|(n, p)| (n.as_str(), p.clone()))
                .collect();
            let ctx = bazel::GenContext {
                root,
                name: &m.seed.name,
                version: &m.seed.version,
                kind: m.seed.kind.as_str(),
                rattle_dir: &rattle_dir,
                deps,
            };
            let written = bazel::generate(&ctx)?;
            if verbose {
                for w in &written {
                    println!("generated {}", w.display());
                }
            }
        } else if verbose {
            println!(
                "note: custom MODULE.bazel present; leaving it untouched (use --regen to overwrite)"
            );
        }
    }
    lock.save(root)?;
    Ok(resolution)
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

fn cmd_verify(
    json: bool,
    brief: bool,
    skip_bazel: bool,
    no_gen: bool,
    regen: bool,
    recheck_std: bool,
) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no Seed.toml found in this directory or any parent")?;
    let mut m = Manifest::load(&root)?;

    let resolution = if skip_bazel && no_gen {
        lockfile::LockStore::load(&root)?.resolve_all(&root, &mut m)?
    } else {
        ensure_workspace_inner(&root, &m, no_gen, regen, !json && !brief)?
    };

    // Static audit.
    let audit = verify::audit_project(&root)?;

    // Bazel build + test in a single pass with live progress streaming.
    let mut build_ok = true;
    let mut test_ok = true;
    let mut tests_passed = 0u32;
    let mut failures = Vec::new();
    if !skip_bazel {
        let bazel_bin = bazel::find_bazel()?;
        let bazel_str = bazel_bin.to_string_lossy().to_string();
        let extra_env = bazel::bazel_extra_env();
        if !json && !brief {
            if let Ok(home) = std::env::var("HOME") {
                let cache = PathBuf::from(home).join(".cache/maraca-bazel");
                if !cache.exists() {
                    eprintln!("note: first build warms ~/.cache/maraca-bazel (subsequent runs take ~1-2s)...");
                }
            }
        }
        let mut bazel_args: Vec<&str> = vec![
            "test",
            "//...",
            "--build_tests_only=false",
            "--test_output=all",
        ];
        if recheck_std {
            bazel_args.push("--define=checked=off");
        }
        let (ok, out) = verify::run_stream_capture_env(
            &root,
            &bazel_str,
            &bazel_args,
            &extra_env,
            !json && !brief,
        )?;
        tests_passed = verify::count_passed_tests(&out);
        if !ok {
            let build_failed = out.contains("Build did NOT complete successfully")
                || out.contains("FAILED TO BUILD")
                || out.contains("Analysis failed")
                || out.contains("stub-ld")
                || out.contains("NixOS cannot run dynamically linked executables");
            build_ok = !build_failed;
            test_ok = false;
            if brief && !json {
                let diag = verify::extract_brief_diagnostics(&out);
                if !diag.is_empty() {
                    eprintln!("{diag}");
                }
            } else if !json {
                if out.contains("stub-ld")
                    || out.contains("NixOS cannot run dynamically linked executables")
                {
                    eprintln!("\n  hint: NixOS stub-ld blocked a generic Bazelisk-downloaded Bazel binary.");
                    eprintln!("        Re-run `curl -fsSL https://maraca.dev/install.sh | sh` (installs native nixpkgs#bazel_9)");
                    eprintln!("        or run inside `nix-shell -p bazel_9 gcc`.");
                }
            }
            if !build_ok {
                failures.push("bazel build //... failed".to_string());
            }
            failures.push("bazel test //... failed".to_string());
            if json && brief {
                let diag = verify::extract_brief_diagnostics(&out);
                if !diag.is_empty() {
                    failures.push(diag);
                }
            }
        }
    }

    // Compiler + toolchain metadata.
    let rattle_dir = toolchain::active_toolchain_dir();
    let compiler_sha = match &rattle_dir {
        Some(d) => verify::compiler_sha256(d)?,
        None => verify::compiler_sha256(Path::new("."))?,
    };
    let rattle_version = m.toolchain.rattle.clone();

    // Proved check across the transitive closure.
    let proved = audit.proved() && resolution.proved_ok(&root)?;
    if !proved {
        if audit.axioms > 0 {
            failures.push(format!("{} axiom(s) admitted", audit.axioms));
        }
        if audit.unproved_modules > 0 {
            failures.push(format!(
                "{} unproved module(s)",
                audit.unproved_modules
            ));
        }
        if audit.proof_holes > 0 {
            failures.push(format!("{} proof hole(s)", audit.proof_holes));
        }
    }

    let cert = verify::Certificate {
        seed: m.seed.name.clone(),
        version: m.seed.version.clone(),
        proved,
        axioms: audit.axioms,
        unproved_modules: audit.unproved_modules,
        proof_holes: audit.proof_holes,
        spec_files: audit.spec_files,
        proof_files: audit.proof_files,
        tests_passed,
        rattle_version,
        compiler_sha256: compiler_sha,
        verified_at: Utc::now().to_rfc3339(),
        build_ok,
        test_ok,
        failures: failures.clone(),
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&cert)?);
    } else {
        print!("{}", verify::render_certificate(&cert));
    }

    if !cert.is_valid() {
        bail!("verification failed");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// search / info
// ---------------------------------------------------------------------------

fn cmd_search(query: &str, verified_only: bool, registry_flag: &Option<String>, json: bool) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, registry::resolve_token(None, Some(&config)));
    let resp = reg.search(query, verified_only)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }
    if resp.seeds.is_empty() {
        println!("no seeds found{}", if query.is_empty() { "" } else { " for this query" });
        return Ok(());
    }
    println!("{:<24} {:<10} {:<10} {:>9}  {}", "NAME", "VERSION", "VERIFIED", "DOWNLOADS", "DESCRIPTION");
    for s in &resp.seeds {
        println!(
            "{:<24} {:<10} {:<10} {:>9}  {}",
            s.name,
            s.latest_version,
            if s.verified { "yes" } else { "no" },
            s.downloads,
            truncate(&s.description, 40)
        );
    }
    println!("\n{} seed(s) at {}", resp.total, url);
    Ok(())
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let cut: String = s.chars().take(n.saturating_sub(1)).collect();
        format!("{}…", cut)
    }
}

fn cmd_info(name: &str, registry_flag: &Option<String>, json: bool) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, registry::resolve_token(None, Some(&config)));
    let d = reg.seed_detail(name)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&d)?);
        return Ok(());
    }
    println!("{}", d.name);
    println!("  latest:   {}", d.latest_version);
    println!("  license:  {}", if d.license.is_empty() { "-" } else { &d.license });
    println!(
        "  repo:     {}",
        if d.repository.is_empty() { "-" } else { &d.repository }
    );
    println!("  downloads: {}", d.downloads);
    if !d.keywords.is_empty() {
        println!("  keywords: {}", d.keywords.join(", "));
    }
    println!("\n{}", d.description);
    if !d.versions.is_empty() {
        println!("\nversions:");
        for v in &d.versions {
            let ver = match &v.verification {
                Some(vf) if vf.proved => format!("{} (verified)", v.version),
                Some(_) => format!("{} (unverified)", v.version),
                None => v.version.clone(),
            };
            println!("  {}  kind={}  license={}", ver, v.kind, v.license);
            if !v.dependencies.is_empty() {
                let deps: Vec<String> = v
                    .dependencies
                    .iter()
                    .map(|x| format!("{} {}", x.name, x.version_req))
                    .collect();
                println!("      deps: {}", deps.join(", "));
            }
        }
    }
    if !d.readme.is_empty() {
        println!("\n--- README ---\n{}\n--------------", d.readme);
    }
    Ok(())
}

fn cmd_inspect(name: &str, registry_flag: &Option<String>, json: bool) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, registry::resolve_token(None, Some(&config)));
    let iface = reg.seed_interface(name)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&iface)?);
        return Ok(());
    }
    let sname = iface["name"].as_str().unwrap_or(name);
    let ver = iface["version"].as_str().unwrap_or("?");
    let kind = iface["kind"].as_str().unwrap_or("lib");
    let desc = iface["description"].as_str().unwrap_or("");
    let vt = iface["closure_verification"]["verified_together"]
        .as_bool()
        .unwrap_or(false);
    println!("{} v{} ({}){}", sname, ver, kind, if vt { "  [✓ Verified Together]" } else { "" });
    if !desc.is_empty() {
        println!("  {}", desc);
    }
    if let Some(deps) = iface["dependencies"].as_array() {
        if !deps.is_empty() {
            let names: Vec<String> = deps
                .iter()
                .filter_map(|d| Some(format!("{} {}", d["name"].as_str()?, d["version_req"].as_str()?)))
                .collect();
            println!("  deps: {}", names.join(", "));
        }
    }
    if let Some(ps) = iface.get("proof_summary") {
        if let Some(label) = ps["proof_tier_label"].as_str() {
            println!("\nProof Tier: {}", label);
        }
        if let Some(expl) = ps["proof_tier_explanation"].as_str() {
            if !expl.is_empty() {
                println!("  {}", expl);
            }
        }
        if let Some(gs) = ps["guarantees"].as_array() {
            println!("\nWhat Is Proven:");
            for g in gs {
                if let Some(s) = g.as_str() {
                    println!("  ✓ {}", s);
                }
            }
        }
        if let Some(np) = ps["not_proven"].as_array() {
            if !np.is_empty() {
                println!("\nScope / Not Proved by AnTT:");
                for n in np {
                    if let Some(s) = n.as_str() {
                        println!("  ℹ {}", s);
                    }
                }
            }
        }
    }
    if let Some(exports) = iface["exports"].as_array() {
        for file_obj in exports {
            let file = file_obj["file"].as_str().unwrap_or("src/lib.rt");
            println!("\n--- {} ---", file);
            if let Some(decls) = file_obj["declarations"].as_array() {
                for d in decls {
                    if let Some(s) = d.as_str() {
                        println!("{}\n", s);
                    }
                }
            }
        }
    }
    if let Some(specs) = iface["specs"].as_array() {
        for spec_obj in specs {
            let file = spec_obj["file"].as_str().unwrap_or("specs/Lib.antt");
            println!("\n--- {} ---", file);
            if let Some(c) = spec_obj["content"].as_str() {
                println!("{}", c.trim_end());
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// publish (seed)
// ---------------------------------------------------------------------------

fn cmd_publish(
    registry_flag: &Option<String>,
    token_flag: &Option<String>,
    dir: Option<&Path>,
    skip_verify: bool,
    rattle_dir_flag: Option<&Path>,
    json: bool,
) -> Result<()> {
    let root = match dir {
        Some(d) => {
            let d = manifest::find_manifest_dir(d)
                .or_else(|| if d.join("Seed.toml").is_file() { Some(d.to_path_buf()) } else { None })
                .with_context(|| format!("no Seed.toml found at {}", d.display()))?;
            d
        }
        None => manifest::find_manifest_dir(&std::env::current_dir()?)
            .context("no Seed.toml found in this directory or any parent")?,
    };
    let m = Manifest::load(&root)?;
    // Publish guardrails: only library seeds (`lib`) and AnTT proof roots (`root`) are publishable.
    if m.seed.kind == SeedKind::Bin {
        bail!(
            "binary seeds (`kind = \"bin\"`) cannot be published yet — only library seeds (`kind = \"lib\"`, created with `maraca new <name> --lib`) and AnTT roots (`--root`) are publishable."
        );
    }
    let desc = m.seed.description.trim();
    let default_placeholder = format!("A verified Rattle {} seed: {}", m.seed.kind.as_str(), m.seed.name);
    if desc.len() < 10 || desc.eq_ignore_ascii_case(&default_placeholder) {
        bail!(
            "please set a real `description` (>= 10 characters) in Seed.toml before publishing."
        );
    }
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let token = registry::resolve_token(token_flag.as_deref(), Some(&config));

    // 1. Verify first (unless skipped).
    let mut verification = if skip_verify {
        default_verification(&m)?
    } else {
        if !json {
            println!("running verification before publish...\n");
        }
        let root_arg = root.clone();
        let out = ProcCommand::new(std::env::current_exe()?)
            .args(["verify", "--json"])
            .current_dir(&root_arg)
            .output()
            .context("running maraca verify --json")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            eprintln!("{}{}", stdout, stderr);
            bail!("verification failed; fix it or pass --skip-verify");
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        // Extract JSON object (lines starting with '{' to end) in case Bazel generation printed lines first.
        let json_slice = stdout
            .find('{')
            .map(|idx| &stdout[idx..])
            .unwrap_or(stdout.as_ref());
        let cert: verify::Certificate = serde_json::from_str(json_slice)
            .with_context(|| format!("parsing maraca verify --json output:\n{}", stdout))?;
        println!("{}", verify::render_certificate(&cert));
        registry::Verification {
            proved: cert.proved,
            axioms: cert.axioms,
            unproved_modules: cert.unproved_modules,
            proof_holes: cert.proof_holes,
            spec_files: cert.spec_files,
            proof_files: cert.proof_files,
            tests_passed: cert.tests_passed,
            rattle_version: cert.rattle_version,
            compiler_sha256: cert.compiler_sha256,
            verified_at: cert.verified_at,
        }
    };
    if verification.rattle_version.is_empty() {
        verification.rattle_version = m.toolchain.rattle.clone();
    }

    // 2. Build the tarball.
    let mut include: Vec<&Path> = vec![
        Path::new("Seed.toml"),
        Path::new("Seed.lock"),
        Path::new("antt-project.json"),
        Path::new("src"),
        Path::new("specs"),
        Path::new("proofs"),
        Path::new("README.md"),
        Path::new("LICENSE"),
    ];
    // Include a generated BUILD.bazel if the project doesn't ship one, so
    // downstream `local_path_override` can depend on @<name>//:<name>.
    let have_build = root.join("BUILD.bazel").is_file();
    let generated_build: Option<PathBuf>;
    if !have_build {
        let dep_names: Vec<String> = m.dependencies.keys().cloned().collect();
        let p =
            bazel::write_publish_build_bazel(&root, &m.seed.name, m.seed.kind.as_str(), &dep_names)?;
        if !json {
            println!("generated {} for publish", p.display());
        }
        generated_build = Some(p);
    } else {
        generated_build = None;
    }
    include.push(Path::new("BUILD.bazel"));
    let readme = fs::read_to_string(root.join("README.md")).unwrap_or_default();
    let tarball = archive::create_seed_tarball(&root, &include)?;
    let sha = archive::hash_bytes(&tarball);

    // 3. PUT.
    if !json {
        println!("uploading & running sandboxed server-side verification on {}...", url);
    }
    let reg = registry::Registry::new(&url, token);
    let req = registry::PublishRequest {
        name: m.seed.name.clone(),
        version: m.seed.version.clone(),
        edition: m.seed.edition.clone(),
        kind: m.seed.kind.as_str().to_string(),
        description: m.seed.description.clone(),
        license: m.seed.license.clone(),
        repository: m.seed.repository.clone(),
        keywords: m.seed.keywords.clone(),
        readme,
        dependencies: m
            .dependencies
            .iter()
            .map(|(name, dep)| registry::DepSummary {
                name: name.clone(),
                version_req: dep.version().unwrap_or("*").to_string(),
                optional: false,
            })
            .collect(),
        verification,
        tarball_base64: base64::engine::general_purpose::STANDARD.encode(&tarball),
        tarball_sha256: sha.clone(),
    };
    let resp = reg.publish(&req)?;
    if let Some(p) = generated_build {
        let _ = fs::remove_file(p);
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "name": resp.name,
                "version": resp.version,
                "bytes": tarball.len(),
                "sha256": resp.sha256,
                "registry": url,
            }))?
        );
    } else {
        println!(
            "published {} v{} ({} bytes, sha256 {})",
            resp.name, resp.version, tarball.len(), resp.sha256
        );
    }
    Ok(())
}

fn cmd_yank(
    name: &str,
    version: Option<&str>,
    registry_flag: &Option<String>,
    token_flag: &Option<String>,
) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let token = registry::resolve_token(token_flag.as_deref(), Some(&config));
    if token.is_none() {
        bail!(
            "not logged in. Get an API token at {}/#/tokens and run `maraca login`.",
            url.trim_end_matches('/')
        );
    }
    let reg = registry::Registry::new(&url, token);
    let deleted = reg.yank_seed(name, version)?;
    println!(
        "yanked {} (version(s): {}) from {}",
        name,
        deleted.join(", "),
        url
    );
    Ok(())
}

/// A verification block with everything zeroed (used with --skip-verify).
fn default_verification(m: &Manifest) -> Result<registry::Verification> {
    let root = manifest::find_manifest_dir(&std::env::current_dir().unwrap_or_default())
        .unwrap_or_else(|| PathBuf::from("."));
    let audit = verify::audit_project(&root).unwrap_or_default();
    let rattle_dir = toolchain::active_toolchain_dir();
    Ok(registry::Verification {
        proved: audit.proved(),
        axioms: audit.axioms,
        unproved_modules: audit.unproved_modules,
        proof_holes: audit.proof_holes,
        spec_files: audit.spec_files,
        proof_files: audit.proof_files,
        tests_passed: 0,
        rattle_version: m.toolchain.rattle.clone(),
        compiler_sha256: match &rattle_dir {
            Some(d) => verify::compiler_sha256(d).unwrap_or_default(),
            None => String::new(),
        },
        verified_at: Utc::now().to_rfc3339(),
    })
}

/// Recompute certificate fields from the project (for publish).
fn certificate_from_project(
    root: &Path,
    m: &Manifest,
    rattle_dir_flag: Option<&Path>,
) -> Result<registry::Verification> {
    let audit = verify::audit_project(root)?;
    let rattle_dir = rattle_dir_flag.map(|p| p.to_path_buf()).or_else(toolchain::active_toolchain_dir);
    Ok(registry::Verification {
        proved: audit.proved(),
        axioms: audit.axioms,
        unproved_modules: audit.unproved_modules,
        proof_holes: audit.proof_holes,
        spec_files: audit.spec_files,
        proof_files: audit.proof_files,
        tests_passed: 0,
        rattle_version: m.toolchain.rattle.clone(),
        compiler_sha256: match &rattle_dir {
            Some(d) => verify::compiler_sha256(d)?,
            None => String::new(),
        },
        verified_at: Utc::now().to_rfc3339(),
    })
}

// ---------------------------------------------------------------------------
// toolchain commands
// ---------------------------------------------------------------------------

fn cmd_toolchain_package(
    rattle_dir: &Path,
    version: &str,
    target: Option<&str>,
    out: &Path,
) -> Result<()> {
    let target = target.map(|t| t.to_string()).unwrap_or_else(toolchain::default_target);
    let info = toolchain::package(rattle_dir, version, &target, out)?;
    println!("packaged toolchain {} for {}", info.version, info.target);
    println!("  archive:        {}", info.archive);
    println!("  size_bytes:     {}", info.size_bytes);
    println!("  rattle_sha256:  {}", info.rattle_sha256);
    println!("  antt_sha256:    {}", info.antt_sha256);
    println!("  archive_sha256: {}", info.archive_sha256);
    Ok(())
}

fn cmd_toolchain_publish(
    bundle: &Path,
    version: &str,
    target: Option<&str>,
    rattle_sha256: &str,
    antt_sha256: &str,
    registry_flag: &Option<String>,
    token_flag: &Option<String>,
) -> Result<()> {
    let target = target.map(|t| t.to_string()).unwrap_or_else(toolchain::default_target);
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let token = token_flag.clone().or(config.token);
    let bytes = fs::read(bundle)
        .with_context(|| format!("reading bundle {}", bundle.display()))?;
    let archive_sha256 = archive::hash_bytes(&bytes);
    let reg = registry::Registry::new(&url, token);
    reg.publish_toolchain(version, &target, &bytes, rattle_sha256, antt_sha256, &archive_sha256)?;
    println!(
        "published toolchain {} {} ({} bytes) to {}",
        version, target, bytes.len(), url
    );
    Ok(())
}

fn cmd_toolchain_install(version: Option<&str>, target: Option<&str>, registry_flag: &Option<String>) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, config.token);
    let target = target.map(|t| t.to_string()).unwrap_or_else(toolchain::default_target);

    // Resolve the version: flag > Seed.toml of cwd > already-active > 0.1.0.
    let version = match version {
        Some(v) => v.to_string(),
        None => match manifest::find_manifest_dir(&std::env::current_dir()?) {
            Some(dir) => Manifest::load(&dir)
                .map(|m| m.toolchain.rattle.clone())
                .unwrap_or_else(|_| "0.1.0".to_string()),
            None => "0.1.0".to_string(),
        },
    };

    let report = toolchain::install(&reg, &version, &target)?;
    println!(
        "installed toolchain {} {} at {}",
        report.version,
        report.target,
        report.dir.display()
    );
    println!("  rattle_sha256: {}", report.rattle_sha256);
    println!("  activated as active toolchain");
    Ok(())
}

fn cmd_toolchain_list() -> Result<()> {
    let installed = toolchain::list_installed()?;
    if installed.is_empty() {
        println!("no toolchains installed under {}", registry::toolchains_dir().display());
        println!("install one with: maraca toolchain install <version>");
        return Ok(());
    }
    println!("{:<36} {:<14} {:<16} {}", "NAME", "VERSION", "TARGET", "ACTIVE");
    for t in installed {
        println!(
            "{:<36} {:<14} {:<16} {}",
            t.name,
            t.version.unwrap_or_else(|| "?".into()),
            t.target.unwrap_or_else(|| "?".into()),
            if t.active { "*" } else { "" }
        );
    }
    Ok(())
}

fn cmd_toolchain_active() -> Result<()> {
    match toolchain::active_toolchain_dir() {
        Some(dir) => {
            println!("active toolchain: {}", dir.display());
            let sha = verify::compiler_sha256(&dir)?;
            println!("compiler sha256:  {}", sha);
            let bin = dir.join("build/rattle");
            println!(
                "build/rattle:     {}",
                if bin.is_file() { "present" } else { "MISSING" }
            );
            Ok(())
        }
        None => {
            println!("no active toolchain.");
            println!("install one with: maraca toolchain install <version>");
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

fn cmd_login(registry_flag: &Option<String>, token_flag: &Option<String>) -> Result<()> {
    use std::io::{self, Write};

    let mut config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    if registry_flag.is_some() {
        config.registry = Some(url.clone());
    }
    let token = match token_flag {
        Some(t) => t.trim().to_string(),
        None => {
            println!("Create an API token at {}/#/tokens", url.trim_end_matches('/'));
            print!("Paste API token (mrc_...): ");
            io::stdout().flush()?;
            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            let trimmed = input.trim().to_string();
            if trimmed.is_empty() {
                bail!("no token entered; pass --token <mrc_...> or paste one interactively");
            }
            trimmed
        }
    };

    // Validate the token against GET /api/v1/me before saving.
    let reg = registry::Registry::new(&url, Some(token.clone()));
    let profile = reg
        .me()
        .with_context(|| format!("authenticating against {}/api/v1/me (is the token valid and not revoked?)", url))?;

    config.token = Some(token);
    config.save()?;
    println!(
        "logged in as @{} ({}) on {}",
        profile.username, profile.email, url
    );
    println!("saved credentials to {}", registry::Config::path().display());
    Ok(())
}

fn cmd_whoami(registry_flag: &Option<String>) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let token = registry::resolve_token(None, Some(&config));
    if token.is_none() {
        bail!(
            "not logged in. Get an API token at {}/#/tokens and run `maraca login` (or set MARACA_TOKEN).",
            url.trim_end_matches('/')
        );
    }
    let reg = registry::Registry::new(&url, token);
    let profile = reg
        .me()
        .with_context(|| format!("checking credentials against {}", url))?;
    println!(
        "@{} ({}) — {} published seed(s), {} active token(s)",
        profile.username,
        profile.email,
        profile.seeds.len(),
        profile.active_tokens
    );
    Ok(())
}

