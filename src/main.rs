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
use jiff::Timestamp;
use clap::{CommandFactory, Parser, Subcommand};

mod archive;
mod audit;
mod bazel;
mod bazel_interop;
mod bisect;
mod cabi;
mod contract_list;
mod couplet;
mod rattle_guard;
mod diff;
mod docgen;
mod installed;
mod lemmas;
mod lockfile;
mod manifest;
mod mcp;
mod mcp_install;
mod mutate;
mod native;
mod planner;
mod registry;
mod spec_strength;
mod target;
mod tlog;
mod toolchain;
mod update_check;
mod verify;
mod workspace;

use manifest::{Dependency, Manifest, SeedKind};

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// CLI definition
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "maraca",
    version = CLI_VERSION,
    about = "Zero-Bazel package manager, formal proof verifier & MCP server for Rattle + AnTT",
    long_about = "maraca is the toolchain and package manager for the formally verified Rattle \
                  language and AnTT proof assistant. It manages seed dependencies (maraca.toml / \
                  maraca.lock), drives Rattle/AnTT natively without Bazel (~2s builds), audits \
                  proofs and Couplet spec uniqueness, publishes verified seeds to maraca.dev, \
                  and serves a 16-tool MCP server (`maraca mcp`).",
    after_help = "Registry: https://maraca.dev  ·  Source & issues: https://github.com/apenugon/maraca"
)]
struct Cli {
    /// Assert that `maraca.lock` exists and is up-to-date without modifying it
    #[arg(long, global = true)]
    locked: bool,
    /// Implies `--locked` and forbids any network access (cache-only reproducible builds)
    #[arg(long, global = true)]
    frozen: bool,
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
    /// Initialize a maraca.toml in the current directory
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
        /// Import metadata and dependencies from an existing Rattle.json, rattlebell.json, rtly.toml, Seed.toml, or BUILD.bazel
        #[arg(long, value_name = "PATH")]
        from: Option<PathBuf>,
        /// With `--from`, emit a structured JSON import report on stdout instead of human-readable notes
        #[arg(long)]
        json: bool,
        /// Also write `.github/workflows/maraca-publish.yml` for secretless GitHub OIDC publishing
        #[arg(long)]
        ci: bool,
        /// Also write `AGENTS.md` with Rattle + maraca agent instructions (never overwrites an existing AGENTS.md)
        #[arg(long)]
        agents: bool,
    },
    /// Add a dependency to maraca.toml
    Add {
        /// Dependency spec: name or name@version (or package name when using --git)
        spec: Option<String>,
        /// Explicitly mark as an AnTT root proof library dependency
        #[arg(long)]
        root: bool,
        /// Path dependency instead of registry fetch
        #[arg(long)]
        path: Option<PathBuf>,
        /// Git repository URL dependency (pinned by commit SHA in maraca.lock)
        #[arg(long)]
        git: Option<String>,
        /// Git tag (used with --git)
        #[arg(long)]
        tag: Option<String>,
        /// Git commit SHA (used with --git)
        #[arg(long)]
        rev: Option<String>,
        /// Git branch (used with --git)
        #[arg(long)]
        branch: Option<String>,
        /// Subdirectory inside a multi-crate Git repo (used with --git)
        #[arg(long)]
        subdir: Option<String>,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Minimum release age in hours before auto-selecting latest version (overrides `[policy].cooldown_hours`)
        #[arg(long)]
        cooldown: Option<u64>,
        /// Bypass supply-chain cooldown policy for this command
        #[arg(long)]
        ignore_cooldown: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Remove a dependency from maraca.toml
    Remove {
        /// Dependency name
        name: String,
    },
    /// Download, verify/build, and install a published binary seed (like `cargo install`)
    Install {
        /// Binary seed spec: name or name@version
        spec: Option<String>,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Target bin directory (defaults to $MARACA_INSTALL_DIR or ~/.local/bin)
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Rebuild and overwrite even if the binary is already installed
        #[arg(long)]
        force: bool,
        /// Show full Bazel/Rattle build output
        #[arg(short, long)]
        verbose: bool,
        /// List globally installed verified Rattle programs
        #[arg(long)]
        list: bool,
        /// Check for updates to installed programs (with zero-download capability/contract safety preview)
        #[arg(long)]
        check: bool,
        /// Upgrade outdated installed programs (respects --dry-run; skips risky upgrades unless --force)
        #[arg(long)]
        upgrade: bool,
        /// Preview upgrades or restores without installing (with --upgrade, --check, or --restore)
        #[arg(long)]
        dry_run: bool,
        /// Export globally installed verified programs to a portable JSON bundle (`-` or omit path for stdout)
        #[arg(long, value_name = "PATH", num_args = 0..=1, default_missing_value = "-")]
        export: Option<PathBuf>,
        /// Restore globally installed verified programs from an exported bundle or installed.json (`-` for stdin)
        #[arg(long, value_name = "PATH")]
        restore: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Measure and optionally publish hardware-tagged function benchmarks to maraca.dev
    Bench {
        /// Seed name (defaults to Seed.toml in current directory)
        #[arg(long)]
        seed: Option<String>,
        /// Seed version (defaults to Seed.toml or registry latest)
        #[arg(long)]
        version: Option<String>,
        /// Function name to record (for single-measurement submission)
        #[arg(long = "fn")]
        function: Option<String>,
        /// Measured latency in nanoseconds per call (paired with --fn)
        #[arg(long)]
        ns: Option<f64>,
        /// Workload description (e.g. "64 KiB buffer")
        #[arg(long)]
        label: Option<String>,
        /// Measured throughput in MB/s (optional)
        #[arg(long)]
        throughput: Option<f64>,
        /// Comparison baseline name (e.g. "etherparse 0.16 (Rust)")
        #[arg(long)]
        baseline: Option<String>,
        /// Comparison baseline latency in ns/op (computes speedup_x automatically)
        #[arg(long)]
        baseline_ns: Option<f64>,
        /// Load a JSON array of benchmark entries from a file
        #[arg(long)]
        from_json: Option<PathBuf>,
        /// Optional notes describing benchmark methodology or flags
        #[arg(long)]
        notes: Option<String>,
        /// Publish the hardware-tagged benchmark run to maraca.dev (requires API token)
        #[arg(long)]
        publish: bool,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Bearer API token (also reads MARACA_TOKEN or ~/.maraca/config.toml)
        #[arg(long)]
        token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Build the package natively or for a specific target (`--target linux|mac|windows|wasm|wasm32-*`)
    Build {
        /// Target platform or backend (linux, mac/macos, windows, wasm/wasm32, wasm32-ygg, wasm32-sdk, wasm32-llvm, wasm32-proved)
        #[arg(long, value_name = "TARGET")]
        target: Option<String>,
        /// Build every member in `[workspace]` in topological dependency order
        #[arg(long)]
        workspace: bool,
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
    /// Run the package's tests natively (or every workspace member with --workspace)
    Test {
        /// Build every member in `[workspace]` in topological dependency order
        #[arg(long)]
        workspace: bool,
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
    /// Run the seed binary natively or as WebAssembly (`--target wasm`)
    Run {
        /// Target platform or backend (linux, mac/macos, windows, wasm/wasm32, wasm32-ygg)
        #[arg(long, value_name = "TARGET")]
        target: Option<String>,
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
        /// Verify every member in `[workspace]` in topological dependency order
        #[arg(long)]
        workspace: bool,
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
        /// Independently re-verify theorem outputs with the elaborator-free `antt-core` second kernel
        #[arg(long)]
        recheck_core: bool,
        /// Run AnTT proof-level mutation testing to detect weak or under-specified contracts
        #[arg(long)]
        mutate: bool,
        /// Maximum number of proof mutants to test with --mutate (default: 24)
        #[arg(long, default_value_t = 24)]
        max_mutants: usize,
        /// Require Couplet (github.com/notrabbits/rattle-couplet) uniqueness verification (fails if Couplet/Bazel is unavailable)
        #[arg(long)]
        couplet: bool,
        /// Skip default Couplet uniqueness verification during rapid local iteration
        #[arg(long)]
        no_couplet: bool,
    },
    /// Run a zero-trust dependency policy, contract-strength, and optional proof-mutation audit
    Audit {
        /// Audit every member in `[workspace]`
        #[arg(long)]
        workspace: bool,
        /// Override trust policy level (strict, full_spec, full_functional, used_functional, proved, permissive)
        #[arg(long)]
        level: Option<String>,
        /// Check locked versions online against maraca.dev for yanks, SHA-256, and compiler provenance
        #[arg(long)]
        online: bool,
        /// Fail the audit only on advisories at or above this severity (informational, low, medium, high, critical); all matching advisories are still shown
        #[arg(long, value_name = "LEVEL")]
        severity: Option<String>,
        /// Plan (and, without --dry-run, apply) safe advisory-driven upgrades; requires --online
        #[arg(long)]
        fix: bool,
        /// With --fix: print the plan without modifying maraca.toml / the lockfile
        #[arg(long)]
        dry_run: bool,
        /// Registry URL (used with --online)
        #[arg(long)]
        registry: Option<String>,
        /// Run AnTT proof-level mutation testing on this crate's public contracts
        #[arg(long)]
        mutate: bool,
        /// Maximum number of proof mutants to test with --mutate (default: 24)
        #[arg(long, default_value_t = 24)]
        max_mutants: usize,
        /// Independently re-run local Rattle + AnTT proof verification on every locked dependency
        #[arg(long)]
        reprove: bool,
        /// Run Couplet (github.com/notrabbits/rattle-couplet) formal contract-uniqueness verification
        #[arg(long)]
        couplet: bool,
        /// Contract-freeze gate (credit: mysticriverx/maracas): fail if `specs/**/*.antt` changed or any public contract weakened vs `<git-ref>`
        #[arg(long, value_name = "GIT_REF")]
        protect_specs: Option<String>,
        /// Emit SARIF 2.1.0 report for GitHub Code Scanning / CI (credit: Krshs90/rattle-guard)
        #[arg(long)]
        sarif: bool,
        /// Emit machine-readable JSON audit report
        #[arg(long)]
        json: bool,
    },
    /// Diff public contracts (requires/ensures) and AnTT specs between two versions or local directories
    Diff {
        /// Package name (for registry diff)
        name: Option<String>,
        /// Old version on registry (e.g. 0.1.0)
        old_version: Option<String>,
        /// New version on registry (e.g. 0.2.0)
        new_version: Option<String>,
        /// Compare a local old package directory instead of registry
        #[arg(long)]
        old_dir: Option<PathBuf>,
        /// Compare a local new package directory instead of registry
        #[arg(long)]
        new_dir: Option<PathBuf>,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Exit with status 1 if any contract was weakened, removed, or made vacuous
        #[arg(long)]
        fail_on_weakening: bool,
        /// Prove upgrade refinement obligations (`old_requires -> new_requires` and `old_requires /\ new_ensures -> old_ensures`) in the AnTT kernel (credit: Zdgsd/rattle-pm, dhruvildarji/rattle-audit)
        #[arg(long)]
        prove: bool,
        /// Fetch server-side `maraca-version-diff-v1` diff without downloading tarballs; allows omitting `old_version` and/or `new_version` so the registry compares the two latest versions!
        #[arg(long)]
        remote: bool,
        /// Exit with status 1 if `capability_escalated` or `transitive_capability_escalated` is true (only with `--remote`)
        #[arg(long)]
        fail_on_escalation: bool,
        /// Emit machine-readable JSON diff report
        #[arg(long)]
        json: bool,
    },
    /// Binary-search changed dependency versions against a known-good lockfile (path or git revision) to pinpoint which upgrade broke a proof, with automatic zero-download contract diff
    Bisect {
        /// Earlier known-good lockfile path (e.g. old.lock) OR git revision (e.g. HEAD~1, v0.1.0)
        #[arg(long)]
        good: String,
        /// Restrict bisection to a single dependency name
        #[arg(long)]
        dep: Option<String>,
        /// Per-probe verification timeout in seconds
        #[arg(long, default_value_t = 180)]
        timeout: u64,
        /// Registry URL for intermediate version lookup & zero-download contract diff
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON bisect report (`maraca-bisect-v1`)
        #[arg(long)]
        json: bool,
    },
    /// Format .antt spec and proof files using the active toolchain's `antt fmt`
    Fmt {
        /// Check formatting without modifying files (exits 1 if changes needed)
        #[arg(long)]
        check: bool,
    },
    /// Generate contract-first API documentation (Markdown or self-contained HTML)
    Doc {
        /// Output directory (defaults to target/doc)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit styled self-contained HTML instead of Markdown
        #[arg(long)]
        html: bool,
    },
    /// Compute deterministic parallel workspace execution waves for CI and AI agent swarms
    Plan {
        /// Emit machine-readable JSON DAG plan
        #[arg(long)]
        json: bool,
    },
    /// Display the resolved dependency tree with verification tiers and proof-pin badges
    Tree {
        /// Maximum traversal depth (default: unlimited)
        #[arg(long)]
        depth: Option<usize>,
        /// Annotate each crate with its I/O & FFI surface (#[unconfined], unsafe, extern)
        #[arg(long)]
        io: bool,
        /// Emit machine-readable JSON dependency tree
        #[arg(long)]
        json: bool,
    },
    /// Show the IO/unsafe/FFI capability surface of the local package and its dependencies
    Capabilities {
        /// Project directory to inspect (defaults to the current directory unless --remote is set)
        path: Option<PathBuf>,
        /// Remote seed spec: name[@version] to fetch capabilities from registry
        #[arg(long, value_name = "SEED[@VERSION]")]
        remote: Option<String>,
        /// Registry URL (used with --remote)
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON capability report
        #[arg(long)]
        json: bool,
    },
    /// Search exported AnTT lemmas, theorems, and specs across the toolchain, deps, and local crate
    Lemmas {
        /// Search query (space-separated tokens matched against name, module, and signature)
        query: Option<String>,
        /// Rank lemmas for an open proof goal expression using MePo IDF symbol overlap
        #[arg(long)]
        for_goal: Option<String>,
        /// Search scope: all (default), toolchain, local, deps
        #[arg(long, default_value = "all")]
        scope: String,
        /// Maximum number of results to display (default: 20)
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Emit machine-readable JSON search results
        #[arg(long)]
        json: bool,
    },
    /// Reverse-DAG workspace impact analysis: list downstream crates affected by changes to member(s)
    Impact {
        /// Changed workspace member name(s)
        #[arg(required = true)]
        members: Vec<String>,
        /// Emit machine-readable JSON impact report
        #[arg(long)]
        json: bool,
    },
    /// Upgrade dependencies with automatic contract-weakening checks (Proof-Checked SemVer)
    Update {
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Show planned upgrades and contract diffs without modifying maraca.toml
        #[arg(long)]
        dry_run: bool,
        /// Allow upgrades even if a contract was weakened (NOT recommended)
        #[arg(long)]
        allow_weakening: bool,
        /// Emit machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Generate a C99/C++ `.h` header for `#[unsafe(no_mangle)] pub extern "C" fn` exports
    ExportHeader {
        /// Output header path (prints to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Generate a `maraca.toml` from an existing Bazel Rattle workspace (`BUILD.bazel` / `MODULE.bazel`) without disturbing Bazel files
    ImportBazel {
        /// Project directory (defaults to cwd)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Preview the generated `maraca.toml` without writing it
        #[arg(long)]
        dry_run: bool,
        /// Overwrite an existing `maraca.toml`
        #[arg(long)]
        force: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Export pinned Bazel consumer files (`MODULE.bazel` + `BUILD.bazel` with SHA-256 `http_archive` entries) from `maraca.toml` + `maraca.lock`
    ExportBazel {
        /// Output directory (if omitted, prints both files to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Registry base URL for `http_archive` download URLs
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Start built-in Model Context Protocol (MCP) JSON-RPC 2.0 stdio server, or install/remove maraca MCP in coding agents
    Mcp {
        /// Restrict the stdio MCP server to tools with `annotations.readOnlyHint == true`
        #[arg(long)]
        read_only: bool,
        #[command(subcommand)]
        action: Option<McpCommand>,
    },
    /// Query OSV 1.6.0-compatible security advisories from the registry
    Advisories {
        /// Optional seed name (e.g. `maraca advisories rattle_pg`) — omit for registry-wide scope
        seed: Option<String>,
        /// Filter by severity: critical, high, medium, low, informational
        #[arg(long)]
        severity: Option<String>,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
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
        /// Seed name (optionally followed by @version when --contracts is used)
        name: String,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Fetch and display the Contracts Document (maraca-contracts-v1)
        #[arg(long)]
        contracts: bool,
    },
    /// Show a seed's deterministic 0-100 verification-first quality score and breakdown
    Score {
        /// Seed name
        name: String,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show top-ranked seeds by quality score, downloads, newest, or verification tier
    Rankings {
        /// Sort order: score (default), downloads, newest, or verified
        #[arg(long, default_value = "score")]
        sort: String,
        /// Filter by proof tier (e.g. full_spec, partial_spec, memory_safe_total)
        #[arg(long)]
        tier: Option<String>,
        /// Filter by seed kind (lib, bin, root)
        #[arg(long)]
        kind: Option<String>,
        /// Optional search query filter
        #[arg(short, long)]
        query: Option<String>,
        /// Maximum number of ranked entries to display (1-100)
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Verify and publish the seed to the registry
    Publish {
        /// Publish every member in `[workspace]` in topological dependency order
        #[arg(long)]
        workspace: bool,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Bearer token (also reads MARACA_TOKEN env var)
        #[arg(long)]
        token: Option<String>,
        /// Authenticate via GitHub Actions OIDC (zero stored secrets; requires `id-token: write`)
        #[arg(long)]
        oidc: bool,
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
    /// Inspect toolchain, compiler SHA-256, formally verified maraca_planner ELF, and project health
    Doctor {
        /// Emit machine-readable JSON health report
        #[arg(long)]
        json: bool,
    },
    /// Generate, refresh, or verify the proof-pinned `maraca.lock` lockfile
    Lock {
        /// Verify `maraca.lock` is present and up-to-date without modifying it (exits 1 on drift)
        #[arg(long)]
        check: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Cryptographically verify Ed25519 checkpoints and RFC 6962 Merkle inclusion proofs against the public transparency log
    VerifyLog {
        /// Optional `name@version` to verify (if omitted, verifies every registry package in `maraca.lock`)
        spec: Option<String>,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON verification report
        #[arg(long)]
        json: bool,
    },
    /// Independent transparency-log witness: verify monotonic checkpoint growth, reject rollback/equivocation, and optionally cosign
    Witness {
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Witness state file path (defaults to `~/.maraca/witness_state.json`)
        #[arg(long)]
        state: Option<PathBuf>,
        /// Generate a fresh local Ed25519 witness signing key at this path and exit
        #[arg(long)]
        init_key: Option<PathBuf>,
        /// Optional 32-byte hex Ed25519 witness key file to emit a signed cosignature JSON
        #[arg(long)]
        cosign_key: Option<PathBuf>,
        /// Emit machine-readable JSON witness report
        #[arg(long)]
        json: bool,
    },
    /// Manage GitHub Actions OIDC trusted publishers for secretless CI publishing
    Trust {
        #[command(subcommand)]
        command: TrustCommand,
    },
    /// Generate shell tab-completion scripts (bash, zsh, fish, powershell, elvish)
    Completions {
        /// Target shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum TrustCommand {
    /// Link a GitHub repository (and optional workflow/environment) as a trusted publisher for a seed
    Add {
        /// Seed name
        seed: String,
        /// GitHub repository in `owner/repo` format
        #[arg(long)]
        repo: String,
        /// Optional workflow filename (e.g. `maraca-publish.yml`)
        #[arg(long, default_value = "")]
        workflow: String,
        /// Optional GitHub Actions deployment environment (e.g. `production`)
        #[arg(long, default_value = "")]
        environment: String,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Bearer token
        #[arg(long)]
        token: Option<String>,
    },
    /// List trusted publishers configured for a seed
    List {
        /// Seed name
        seed: String,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Remove a trusted publisher rule by ID
    Remove {
        /// Seed name
        seed: String,
        /// Rule ID (from `maraca trust list <seed>`)
        id: i64,
        /// Registry URL
        #[arg(long)]
        registry: Option<String>,
        /// Bearer token
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum McpCommand {
    /// Install maraca MCP server into detected coding agents (Claude Code, Cursor, Windsurf, Gemini CLI, Codex, Copilot CLI)
    Install {
        /// Target agent(s): claude, cursor, windsurf, gemini, codex, copilot, or all (auto-detects installed agents when omitted)
        #[arg(long)]
        agent: Vec<String>,
        /// Configure hosted remote HTTP MCP (https://maraca.dev/mcp) instead of local stdio (`maraca mcp`)
        #[arg(long)]
        remote: bool,
        /// Show what would be configured without modifying any files
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Remove maraca MCP server entries from coding agent configurations
    Remove {
        /// Target agent(s): claude, cursor, windsurf, gemini, codex, copilot, or all (checks all when omitted)
        #[arg(long)]
        agent: Vec<String>,
        /// Show what would be removed without modifying any files
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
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
    /// Build the Rattle compiler directly from upstream Git source (zero prebuilt third-party binaries)
    BuildFromSource {
        /// Upstream Rattle Git repository URL
        #[arg(long, default_value = "https://github.com/anthropics/rattle")]
        repo: String,
        /// Optional Git commit SHA, tag, or branch to pin
        #[arg(long)]
        rev: Option<String>,
        /// Version label for the installed toolchain
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Target triple (defaults to the host)
        #[arg(long)]
        target: Option<String>,
        /// Optional custom build directory instead of `~/.maraca/toolchains/...`
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// List installed toolchains
    List,
    /// Show the active toolchain and its compiler sha256
    Active,
}

fn main() {
    if let Err(err) = run_cli() {
        print_structured_error(&err);
        std::process::exit(1);
    }
}

fn print_structured_error(err: &anyhow::Error) {
    let msg = format!("{:#}", err);
    let lower = msg.to_ascii_lowercase();
    let (code, fix) = if lower.contains("dependency audit failed") || lower.contains("policy") {
        (
            "E2001",
            "Run `maraca audit` to inspect trust violations, or adjust `[policy]` in maraca.toml.",
        )
    } else if lower.contains("contract weakening") || lower.contains("vacuous") {
        (
            "E2002",
            "Review changes with `maraca diff <pkg> <old> <new>` before accepting the upgrade.",
        )
    } else if msg.lines().any(|l| {
        l.contains("module `Rattle.")
            && !l.contains("module `Rattle.core.")
            && (l.contains("has no `") || l.contains("not found") || l.contains("no module"))
    }) {
        (
            "E3002",
            "Specs/proofs reference a `Rattle.<name>` namespace that does not match `name`/`crate_name` in maraca.toml or a declared dependency. Set `crate_name = \"<name>\"` in [package] (to keep a prefixed registry seed name with unmodified specs/proofs) or add the missing dependency in [dependencies].",
        )
    } else if lower.contains("verification failed") || lower.contains("theorem") || lower.contains("proof") {
        (
            "E3001",
            "Run `maraca shake --brief` for compact file:line goals and proof stubs.",
        )
    } else if lower.contains("no active toolchain") || lower.contains("rattle binary") || lower.contains("antt-core") {
        (
            "E4001",
            "Run `maraca toolchain install 0.1.0` or set `MARACA_RATTLE_DIR=/path/to/rattle/rattle`.",
        )
    } else if lower.contains("maraca.lock") || lower.contains("lockfile") || lower.contains("--frozen") || lower.contains("--locked") {
        (
            "E1002",
            "Run `maraca lock` to generate/refresh `maraca.lock`, or verify offline cache before using `--frozen`.",
        )
    } else if lower.contains("no maraca.toml") || lower.contains("no seed.toml") || lower.contains("invalid maraca.toml") {
        (
            "E1001",
            "Run `maraca init` or `maraca new <name>` to create a valid maraca.toml.",
        )
    } else if lower.contains("cyclic workspace") || lower.contains("workspace") {
        (
            "E6001",
            "Inspect `[workspace].members` in maraca.toml and run `maraca plan`.",
        )
    } else if lower.contains("http") || lower.contains("registry") || lower.contains("token") {
        (
            "E5001",
            "Check connectivity to maraca.dev or run `maraca login --token <TOKEN>`.",
        )
    } else {
        ("E0001", "Run with `--help` or `maraca shake --brief` for details.")
    };
    eprintln!("error[{}]: {}", code, msg);
    eprintln!("  fix: {}", fix);
}

fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    lockfile::set_global_resolve_options(lockfile::ResolveOptions {
        locked: cli.locked,
        frozen: cli.frozen,
    });
    let should_check_updates = !cli.frozen && command_allows_update_notice(&cli.command);
    let result = match cli.command {
        Command::New { name, bin, lib, root } => cmd_new(&name, bin, lib, root),
        Command::Init { bin, lib, root, name, from, ci, agents, json } => cmd_init(bin, lib, root, name.as_deref(), from.as_deref(), ci, agents, json),
        Command::Add { spec, root: _, path, git, tag, rev, branch, subdir, registry, cooldown, ignore_cooldown, json } => {
            cmd_add(spec.as_deref(), path, git.as_deref(), tag.as_deref(), rev.as_deref(), branch.as_deref(), subdir.as_deref(), &registry, cooldown, ignore_cooldown, json)
        }
        Command::Remove { name } => cmd_remove(&name),
        Command::Install { spec, registry, bin_dir, force, verbose, list, check, upgrade, dry_run, export, restore, json } => {
            cmd_install_dispatch(spec, registry, bin_dir.as_deref(), force, verbose, list, check, upgrade, dry_run, export.as_deref(), restore.as_deref(), json)
        }
        Command::Bench {
            seed,
            version,
            function,
            ns,
            label,
            throughput,
            baseline,
            baseline_ns,
            from_json,
            notes,
            publish,
            registry,
            token,
            json,
        } => cmd_bench(
            seed.as_deref(),
            version.as_deref(),
            function.as_deref(),
            ns,
            label.as_deref(),
            throughput,
            baseline.as_deref(),
            baseline_ns,
            from_json.as_deref(),
            notes.as_deref(),
            publish,
            &registry,
            &token,
            json,
        ),
        Command::Build { target, workspace, no_gen, regen, recheck_std } => {
            if workspace {
                let target_ref = target.clone();
                run_over_workspace(|dir| {
                    let prev = std::env::current_dir()?;
                    std::env::set_current_dir(dir)?;
                    let r = cmd_build_target(target_ref.as_deref(), no_gen, regen, recheck_std);
                    let _ = std::env::set_current_dir(prev);
                    r
                })
            } else {
                cmd_build_target(target.as_deref(), no_gen, regen, recheck_std)
            }
        }
        Command::Test { workspace, no_gen, regen, recheck_std } => {
            if workspace {
                run_over_workspace(|dir| {
                    let prev = std::env::current_dir()?;
                    std::env::set_current_dir(dir)?;
                    let r = cmd_bazel_run(no_gen, regen, recheck_std, Phase::Test);
                    let _ = std::env::set_current_dir(prev);
                    r
                })
            } else {
                cmd_bazel_run(no_gen, regen, recheck_std, Phase::Test)
            }
        }
        Command::Run { target, no_gen, regen, recheck_std, verbose, args } => {
            cmd_run_target(target.as_deref(), no_gen, regen, recheck_std, verbose, &args)
        }
        Command::Verify { workspace, json, brief, skip_bazel, no_gen, regen, recheck_std, recheck_core, mutate, max_mutants, couplet, no_couplet } => {
            if workspace {
                run_over_workspace(|dir| {
                    let prev = std::env::current_dir()?;
                    std::env::set_current_dir(dir)?;
                    let r = cmd_verify(json, brief, skip_bazel, no_gen, regen, recheck_std, recheck_core, mutate, max_mutants, couplet, no_couplet);
                    let _ = std::env::set_current_dir(prev);
                    r
                })
            } else {
                cmd_verify(json, brief, skip_bazel, no_gen, regen, recheck_std, recheck_core, mutate, max_mutants, couplet, no_couplet)
            }
        }
        Command::Audit { workspace, level, online, registry, severity, fix, dry_run, mutate, max_mutants, reprove, couplet, protect_specs, sarif, json } => {
            if workspace {
                run_over_workspace(|dir| {
                    let prev = std::env::current_dir()?;
                    std::env::set_current_dir(dir)?;
                    let r = cmd_audit(level.as_deref(), online, &registry, severity.as_deref(), fix, dry_run, mutate, max_mutants, reprove, couplet, protect_specs.as_deref(), sarif, json);
                    let _ = std::env::set_current_dir(prev);
                    r
                })
            } else {
                cmd_audit(level.as_deref(), online, &registry, severity.as_deref(), fix, dry_run, mutate, max_mutants, reprove, couplet, protect_specs.as_deref(), sarif, json)
            }
        }
        Command::Diff { name, old_version, new_version, old_dir, new_dir, registry, fail_on_weakening, prove, remote, fail_on_escalation, json } => {
            cmd_diff(
                name.as_deref(),
                old_version.as_deref(),
                new_version.as_deref(),
                old_dir.as_deref(),
                new_dir.as_deref(),
                &registry,
                fail_on_weakening,
                prove,
                remote,
                fail_on_escalation,
                json,
            )
        }
        Command::Bisect { good, dep, timeout, registry, json } => {
            cmd_bisect(&good, dep.as_deref(), timeout, registry.as_deref(), json)
        }
        Command::Fmt { check } => cmd_fmt(check),
        Command::Doc { out, html } => cmd_doc(out.as_deref(), html),
        Command::Plan { json } => cmd_plan(json),
        Command::Tree { depth, io, json } => cmd_tree(depth, io, json),
        Command::Capabilities { path, remote, registry, json } => cmd_capabilities(path.as_deref(), remote.as_deref(), registry.as_deref(), json),
        Command::Lemmas { query, for_goal, scope, limit, json } => {
            cmd_lemmas(query.as_deref().unwrap_or(""), for_goal.as_deref(), &scope, limit, json)
        }
        Command::Impact { members, json } => cmd_impact(&members, json),
        Command::Update { registry, dry_run, allow_weakening, json } => {
            cmd_update(&registry, dry_run, allow_weakening, json)
        }
        Command::ExportHeader { out } => cmd_export_header(out.as_deref()),
        Command::ImportBazel { dir, dry_run, force, json } => {
            cmd_import_bazel(dir.as_deref(), dry_run, force, json)
        }
        Command::ExportBazel { out, registry, json } => {
            cmd_export_bazel(out.as_deref(), &registry, json)
        }
        Command::Mcp { read_only, action } => match action {
            None => {
                let cfg = mcp::McpServerConfig {
                    workspace_root: std::env::current_dir()?,
                    read_only,
                };
                mcp::run_stdio_with_config(&cfg)
            }
            Some(McpCommand::Install { agent, remote, dry_run, json }) => {
                mcp_install::cmd_mcp_install(&agent, remote, dry_run, json)
            }
            Some(McpCommand::Remove { agent, dry_run, json }) => {
                mcp_install::cmd_mcp_remove(&agent, dry_run, json)
            }
        },
        Command::Search { query, verified_only, registry, json } => {
            cmd_search(query.as_deref().unwrap_or(""), verified_only, &registry, json)
        }
        Command::Advisories { seed, severity, registry, json } => {
            cmd_advisories(seed.as_deref(), severity.as_deref(), &registry, json)
        }
        Command::Info { name, registry, json } => cmd_info(&name, &registry, json),
        Command::Inspect { name, registry, json, contracts } => cmd_inspect(&name, &registry, json, contracts),
        Command::Score { name, registry, json } => cmd_score(&name, &registry, json),
        Command::Rankings {
            sort,
            tier,
            kind,
            query,
            limit,
            registry,
            json,
        } => cmd_rankings(
            &sort,
            tier.as_deref(),
            kind.as_deref(),
            query.as_deref(),
            limit,
            &registry,
            json,
        ),
        Command::Publish { workspace, registry, token, oidc, dir, skip_verify, rattle_dir, json } => {
            if workspace {
                run_over_workspace(|member_dir| {
                    cmd_publish(&registry, &token, oidc, Some(member_dir), skip_verify, rattle_dir.as_deref(), json)
                })
            } else {
                cmd_publish(&registry, &token, oidc, dir.as_deref(), skip_verify, rattle_dir.as_deref(), json)
            }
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
            ToolchainCommand::BuildFromSource { repo, rev, version, target, dir } => {
                cmd_toolchain_build_from_source(&repo, rev.as_deref(), &version, target.as_deref(), dir.as_deref())
            }
            ToolchainCommand::List => cmd_toolchain_list(),
            ToolchainCommand::Active => cmd_toolchain_active(),
        },
        Command::Login { registry, token } => cmd_login(&registry, &token),
        Command::Whoami { registry } => cmd_whoami(&registry),
        Command::Doctor { json } => cmd_doctor(json),
        Command::Lock { check, json } => cmd_lock(check, json),
        Command::VerifyLog { spec, registry, json } => {
            cmd_verify_log(spec.as_deref(), &registry, json)
        }
        Command::Witness { registry, state, init_key, cosign_key, json } => {
            cmd_witness(&registry, state.as_deref(), init_key.as_deref(), cosign_key.as_deref(), json)
        }
        Command::Trust { command } => match command {
            TrustCommand::Add { seed, repo, workflow, environment, registry, token } => {
                cmd_trust_add(&seed, &repo, &workflow, &environment, &registry, &token)
            }
            TrustCommand::List { seed, registry, json } => {
                cmd_trust_list(&seed, &registry, json)
            }
            TrustCommand::Remove { seed, id, registry, token } => {
                cmd_trust_remove(&seed, id, &registry, &token)
            }
        },
        Command::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "maraca", &mut std::io::stdout());
            Ok(())
        }
    };
    if result.is_ok() && should_check_updates {
        let cfg = registry::Config::load();
        let url = registry::resolve_registry(None, Some(&cfg));
        update_check::maybe_notify_update(CLI_VERSION, &url);
    }
    result
}

fn command_allows_update_notice(cmd: &Command) -> bool {
    match cmd {
        Command::Mcp { action: None, .. } => false,
        Command::Mcp { action: Some(McpCommand::Install { json, .. }), .. }
        | Command::Mcp { action: Some(McpCommand::Remove { json, .. }), .. } => !json,
        Command::Audit { json, sarif, .. } => !json && !sarif,
        Command::Add { json, .. }
        | Command::Bench { json, .. }
        | Command::Verify { json, .. }
        | Command::Plan { json, .. }
        | Command::Search { json, .. }
        | Command::Advisories { json, .. }
        | Command::Info { json, .. }
        | Command::Inspect { json, .. }
        | Command::Score { json, .. }
        | Command::Rankings { json, .. }
        | Command::Diff { json, .. }
        | Command::Bisect { json, .. }
        | Command::Publish { json, .. }
        | Command::Doctor { json, .. }
        | Command::Lock { json, .. }
        | Command::VerifyLog { json, .. }
        | Command::Witness { json, .. }
        | Command::ImportBazel { json, .. }
        | Command::ExportBazel { json, .. }
        | Command::Capabilities { json, .. } => !*json,
        // `--json` on `init` means "structured import report"; plain scaffolding
        // (no `--from`) keeps the human-readable notice path.
        Command::Init { json: false, from: None, .. } => true,
        Command::Init { json, .. } => !*json,
        Command::Trust {
            command: TrustCommand::List { json, .. },
        } => !*json,
        // Suppress update notice when `maraca install` is used with `--json`
        Command::Install { json, .. } => !*json,
        Command::Completions { .. } => false,
        _ => true,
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

/// Exact checked addition: returns `Some(a + b)` if and only if the
/// mathematical integer sum `a +ℤ b` fits in `i64`, and `None` otherwise.
#[total]
pub fn checked_add(a: i64, b: i64) -> Option<i64>
    ensures {{ specs.SomeIf result (specs.Fits 64 (a +ℤ b)) (a +ℤ b) }}
{{
    a.checked_add(b)
}}

#[test]
fn test_checked_add() {{
    assert_eq!(checked_add(2, 3), Some(5));
    assert_eq!(checked_add(0, 5), Some(5));
    assert_eq!(checked_add(i64::MAX, 1), None);
}}
"#
    )
}

fn root_project_json(name: &str) -> String {
    format!(
        "{{\n  \"name\": \"{name}\",\n  \"native-extensions\": [\"nat\"],\n  \"mounts\": {{\n    \"std\": \"../antt/lib\",\n    \"native\": \"../antt/lib/native\"\n  }}\n}}\n"
    )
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

/// Exact checked addition: returns `Some(a + b)` if and only if the
/// mathematical integer sum `a +ℤ b` fits in `i64`, and `None` otherwise.
#[total]
pub fn checked_add(a: i64, b: i64) -> Option<i64>
    ensures {{ specs.SomeIf result (specs.Fits 64 (a +ℤ b)) (a +ℤ b) }}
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
fn test_checked_add() {{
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
pub from Rattle.core.specs.int use SomeIf, Fits
"#;

const PROOF_TEMPLATE: &str = r#"-- Copyright 2026 maraca contributors
-- SPDX-License-Identifier: Apache-2.0

-- Proofs for this seed.
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
"#;

const GITIGNORE: &str = "/target\n/bazel-*\n/MODULE.bazel.lock\n";

/// Contents of the LF-normalizing `.gitattributes` seeded by `new`/`init`.
/// Cross-platform rule: all tracked text sources MUST use LF in the repo
/// (no CRLF on Windows checkouts).
const LF_GITATTRIBUTES: &str = "*.rt text eol=lf\n*.antt text eol=lf\n*.toml text eol=lf\n*.sh text eol=lf\n";

/// Ensure `dir/.gitattributes` exists with LF-normalization rules.
/// Creates the file ONLY when it does not already exist — an existing
/// `.gitattributes` is never clobbered or appended to.
pub fn ensure_lf_gitattributes(dir: &Path) -> Result<()> {
    let path = dir.join(".gitattributes");
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    fs::write(&path, LF_GITATTRIBUTES)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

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
    if manifest::manifest_path(&dir).is_some() {
        bail!("{} already contains a maraca.toml (or Seed.toml)", dir.display());
    }
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let m = Manifest::new(name, kind);
    m.save(&dir)?;
    let created = scaffold(&dir, name, kind)?;
    ensure_lf_gitattributes(&dir)?;
    let wrote_agents = mcp_install::write_agents_md(&dir, name)?;
    println!("created {} project `{}` ({})", if kind == SeedKind::Root { "root" } else { "seed" }, name, kind);
    for p in created {
        println!("  {}", p.display());
    }
    if wrote_agents {
        println!("  AGENTS.md");
    }
    println!("  maraca.toml");
    println!("\nnext: cd {} && maraca shake", name);
    Ok(())
}

/// Infer the project kind for `maraca init` when the user did not explicitly
/// pass `--bin`, `--lib`, or `--root`. Prevents `maraca init` inside an
/// existing library crate (e.g. a Bazel Rattle crate with `src/lib.rt`) from
/// dropping a stray `src/main.rt` starter template on top of it.
fn infer_init_kind(cwd: &Path, bin: bool, lib: bool, root: bool) -> SeedKind {
    if bin || lib || root {
        return project_kind(bin, lib, root);
    }
    let has_lib = cwd.join("src/lib.rt").is_file() || cwd.join("src/lib.rs").is_file();
    let has_bin = cwd.join("src/main.rt").is_file() || cwd.join("src/main.rs").is_file();
    if has_lib && !has_bin {
        eprintln!("note: detected existing library source in src/; initializing as `lib` (pass --bin to override)");
        return SeedKind::Lib;
    }
    if cwd.join("antt-project.json").is_file() && !has_lib && !has_bin {
        eprintln!("note: detected existing antt-project.json; initializing as `root`");
        return SeedKind::Root;
    }
    SeedKind::Bin
}

/// Detect immediate child directories that look like Rattle crates (e.g. a
/// multi-crate Bazel tree like `examples/zlib/` containing `bytes/`, `common/`,
/// `lemmas/`). Used by `maraca init` to avoid scaffolding a stray `src/main.rt`
/// at a multi-crate parent root.
fn detect_subcrate_dirs(cwd: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(rd) = fs::read_dir(cwd) else {
        return found;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || matches!(name, "target" | "src" | "specs" | "proofs" | "tests" | "benches") {
            continue;
        }
        let is_crate = p.join("src/lib.rt").is_file()
            || p.join("src/main.rt").is_file()
            || p.join("src/lib.rs").is_file()
            || p.join("src/main.rs").is_file()
            || p.join("maraca.toml").is_file()
            || p.join("Seed.toml").is_file()
            || (p.join("BUILD.bazel").is_file() && p.join("src").is_dir());
        if is_crate {
            found.push(name.to_string());
        }
    }
    found.sort();
    found
}

fn cmd_init(
    bin: bool,
    lib: bool,
    root: bool,
    name: Option<&str>,
    from: Option<&Path>,
    ci: bool,
    agents: bool,
    json: bool,
) -> Result<()> {
    if let Some(from_path) = from {
        return cmd_init_from(from_path, name, ci, agents, json);
    }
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
    if manifest::manifest_path(&cwd).is_some() {
        if ci || agents {
            if ci {
                write_oidc_ci_workflow(&cwd, seed_name)?;
            }
            if agents {
                if mcp_install::write_agents_md(&cwd, seed_name)? {
                    println!("  AGENTS.md (Rattle + maraca coding-agent guide)");
                } else {
                    println!("  AGENTS.md already exists (left unchanged)");
                }
            }
            return Ok(());
        }
        bail!("maraca.toml (or Seed.toml) already exists in {}", cwd.display());
    }
    if !bin && !lib && !root && !cwd.join("src").is_dir() && !cwd.join("antt-project.json").is_file() {
        let subcrates = detect_subcrate_dirs(&cwd);
        if !subcrates.is_empty() {
            let preview = if subcrates.len() > 6 {
                format!("{}, ...", subcrates[..6].join(", "))
            } else {
                subcrates.join(", ")
            };
            bail!(
                "{} looks like a multi-crate directory (no src/ here; found subcrates: {}). Run `maraca init` inside a specific crate subdirectory (or pass `--bin`/`--lib` explicitly to scaffold at this root).",
                cwd.display(),
                preview
            );
        }
    }
    let kind = infer_init_kind(&cwd, bin, lib, root);
    let m = Manifest::new(seed_name, kind);
    m.save(&cwd)?;
    let created = scaffold(&cwd, seed_name, kind)?;
    ensure_lf_gitattributes(&cwd)?;
    println!("initialized `{}` ({}) in {}", seed_name, kind, cwd.display());
    for p in created {
        println!("  {}", p.display());
    }
    println!("  maraca.toml");
    if ci {
        write_oidc_ci_workflow(&cwd, seed_name)?;
    }
    if agents {
        if mcp_install::write_agents_md(&cwd, seed_name)? {
            println!("  AGENTS.md (Rattle + maraca coding-agent guide)");
        } else {
            println!("  AGENTS.md already exists (left unchanged)");
        }
    }
    Ok(())
}

/// `maraca init --from <PATH>`: convert an existing Rattle project manifest
/// (`Rattle.json`, `rattlebell.json`, `rtly.toml`, `Rattle.toml`, `Seed.toml`, or
/// `BUILD.bazel`) into a clean `maraca.toml`, never clobbering existing files.
///
/// With `json`, prints a single machine-readable `maraca-init-report-v1` object
/// on stdout instead of the human-readable notes (every other line goes to
/// stderr, so the JSON stream stays parseable).
fn cmd_init_from(
    from_path: &Path,
    name: Option<&str>,
    ci: bool,
    agents: bool,
    json: bool,
) -> Result<()> {
    let cwd = std::env::current_dir().context("reading cwd")?;
    if cwd.join(manifest::MANIFEST_FILE).is_file() {
        bail!(
            "{} already exists in {}; remove or rename it first, or run `maraca init --from <file>` elsewhere",
            manifest::MANIFEST_FILE,
            cwd.display()
        );
    }
    let from_abs = std::fs::canonicalize(from_path)
        .with_context(|| format!("import manifest {} does not exist", from_path.display()))?;
    let format = manifest::ForeignManifestFormat::detect(&from_abs)
        .unwrap_or(manifest::ForeignManifestFormat::RattlebellJson);
    let mut m = manifest::import_foreign_manifest(&from_abs)
        .with_context(|| format!("importing {}", from_path.display()))?;
    if let Some(rename_to) = name {
        if !rename_to
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            bail!(
                "seed name `{}` must be ASCII alphanumerics or `_` (use --name)",
                rename_to
            );
        }
        m.seed.name = rename_to.to_string();
        m.seed.crate_name = String::new();
    }
    manifest::validate(&m).context("invalid imported manifest")?;
    let seed_name = m.seed.name.clone();
    let kind = m.seed.kind;
    // Write maraca.toml directly: never clobber an existing maraca.toml/Seed.toml
    // and never touch the source manifest or existing src/ files.
    let target = cwd.join(manifest::MANIFEST_FILE);
    fs::write(&target, m.to_toml()?).with_context(|| format!("writing {}", target.display()))?;

    /// Report a follow-up on stderr while `--json` owns stdout.
    macro_rules! note {
        ($($arg:tt)*) => {{
            if json {
                eprintln!($($arg)*);
            } else {
                println!($($arg)*);
            }
        }};
    }

    if !json {
        println!(
            "imported `{}` ({}) from {}",
            seed_name,
            kind,
            from_abs.display()
        );
        println!("  {}", manifest::MANIFEST_FILE);
    }
    // Scaffold src/ templates for missing source files (never overwrites existing ones).
    let created = scaffold(&cwd, &seed_name, kind)?;
    ensure_lf_gitattributes(&cwd)?;

    let mut created_files: Vec<String> = vec![manifest::MANIFEST_FILE.to_string()];
    for p in &created {
        note!("  {}", p.display());
        created_files.push(relative_report_path(&cwd, p));
    }
    if let Ok(ga) = std::fs::canonicalize(cwd.join(".gitattributes")) {
        created_files.push(relative_report_path(&cwd, &ga));
    }

    if ci {
        write_oidc_ci_workflow(&cwd, &seed_name)?;
        created_files.push(".github/workflows/maraca-publish.yml".to_string());
    }
    if agents {
        let wrote = mcp_install::write_agents_md(&cwd, &seed_name)?;
        if json {
            eprintln!(
                "  {}",
                if wrote {
                    "AGENTS.md (Rattle + maraca coding-agent guide)"
                } else {
                    "AGENTS.md already exists (left unchanged)"
                }
            );
        } else if wrote {
            println!("  AGENTS.md (Rattle + maraca coding-agent guide)");
        } else {
            println!("  AGENTS.md already exists (left unchanged)");
        }
        created_files.push("AGENTS.md".to_string());
    }

    if json {
        let report = serde_json::json!({
            "schema": "maraca-init-report-v1",
            "manifest": manifest::MANIFEST_FILE,
            "source": relative_report_path(&cwd, &from_abs),
            "format": format.as_str(),
            "imported": {
                "name": m.seed.name,
                "version": m.seed.version,
                "kind": m.seed.kind.as_str(),
                "license": m.seed.license,
                "repository": m.seed.repository,
                "dependencies_count": m.dependencies.len(),
            },
            "left_to_decide": import_follow_ups(&m, &from_abs, format),
            "created_files": created_files,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}

/// Best-effort repo-relative path for JSON report output (falls back to the
/// absolute path when `path` is not underneath `root`, e.g. across drives on
/// Windows). Always uses `/` separators so reports are portable.
fn relative_report_path(root: &Path, path: &Path) -> String {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if rel.is_empty() { ".".to_string() } else { rel }
}

/// Human follow-ups a maintainer still owes after a successful `--from` import:
/// unverified/local dependencies, unmapped Bazel metadata, and anything the
/// importer deliberately left for a human. Empty when the mapping was clean.
fn import_follow_ups(m: &Manifest, from_abs: &Path, format: manifest::ForeignManifestFormat) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut local_unpinned: Vec<String> = Vec::new();
    let mut unversioned: Vec<String> = Vec::new();
    for (dep_name, dep) in &m.dependencies {
        match dep {
            Dependency::Table(t) => {
                if t.path.is_some() {
                    local_unpinned.push(dep_name.clone());
                } else if t.git.is_some() {
                    if t.rev.is_none() && t.tag.is_none() && t.branch.is_none() {
                        unversioned.push(format!("`{dep_name}` (git dep with no --rev/--tag pin)"));
                    }
                } else if t.version.is_none() {
                    unversioned.push(format!("`{dep_name}` (no version requirement)"));
                }
            }
            Dependency::Simple(req) => {
                if req.trim().is_empty() || req.trim() == "*" {
                    unversioned.push(format!("`{dep_name}` (unpinned `{req}` requirement)"));
                }
            }
        }
    }
    if !local_unpinned.is_empty() {
        local_unpinned.sort();
        out.push(format!(
            "local path dependencies ({}) were imported as-is; confirm the paths resolve for every contributor and CI runner",
            local_unpinned.join(", ")
        ));
    }
    if !unversioned.is_empty() {
        unversioned.sort();
        out.push(format!(
            "{} unpinned {} — run `maraca lock` to pin exact versions and SHA-256 checksums",
            unversioned.len(),
            unversioned.join(", ")
        ));
    }
    if m.seed.repository.is_empty() {
        out.push("`[seed] repository` is empty; set it before `maraca publish`".to_string());
    }
    if format == manifest::ForeignManifestFormat::BuildBazel {
        out.push(format!(
            "`{}` Bazel metadata (BUILD.bazel / MODULE.bazel) was left untouched; review it against the generated {manifest}",
            from_abs.display(),
            manifest = manifest::MANIFEST_FILE
        ));
        if m.seed.crate_edition.is_empty() {
            out.push("`[seed] crate_edition` was not set by the Bazel rule; confirm the Rattle crate edition".to_string());
        }
    }
    out
}

fn write_oidc_ci_workflow(root: &Path, seed_name: &str) -> Result<()> {
    let wf_dir = root.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir)?;
    let wf_path = wf_dir.join("maraca-publish.yml");
    let yaml = format!(
        r#"name: Publish {seed_name} to maraca.dev

on:
  push:
    tags:
      - "v*"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install maraca CLI & Rattle toolchain
        run: |
          curl -fsSL https://maraca.dev/install.sh | sh
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"
          maraca toolchain install 0.1.0
      - name: Verify & publish via GitHub OIDC (no stored secrets)
        run: maraca publish --oidc
"#
    );
    fs::write(&wf_path, yaml).with_context(|| format!("writing {}", wf_path.display()))?;
    println!("  .github/workflows/maraca-publish.yml (GitHub Actions secretless OIDC)");
    println!("  Next: link your repo once with `maraca trust add {seed_name} --repo <owner/repo> --workflow maraca-publish.yml`");
    Ok(())
}

// ---------------------------------------------------------------------------
// add / remove
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn cmd_add(
    spec: Option<&str>,
    path: Option<PathBuf>,
    git: Option<&str>,
    tag: Option<&str>,
    rev: Option<&str>,
    branch: Option<&str>,
    subdir: Option<&str>,
    registry_flag: &Option<String>,
    cooldown_flag: Option<u64>,
    ignore_cooldown: bool,
    json: bool,
) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let mut m = Manifest::load(&root)?;
    let config = registry::Config::load();
    let registry_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));

    let (name, (ver, _checksum)) = if let Some(ref p) = path {
        // Path dependency: validate it looks like a seed, lock with a tree hash.
        let abs = std::fs::canonicalize(&p)
            .with_context(|| format!("path dependency {} does not exist", p.display()))?;
        let dep_manifest = Manifest::load(&abs)
            .with_context(|| format!("{} has no valid maraca.toml (or Seed.toml)", abs.display()))?;
        let dep_name = dep_manifest.seed.name.clone();
        let checksum = lockfile::hash_tree(&abs)?;
        let rel = relativize(&abs, &root);
        m.add_dependency(
            &dep_name,
            Dependency::Table(manifest::DepTable {
                version: Some(dep_manifest.seed.version.clone()),
                registry: None,
                path: Some(rel),
                git: None,
                tag: None,
                rev: None,
                branch: None,
                subdir: None,
            }),
        );
        (dep_name, (dep_manifest.seed.version, checksum))
    } else if let Some(git_url) = git {
        let inferred_name = spec
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                git_url
                    .trim_end_matches('/')
                    .trim_end_matches(".git")
                    .rsplit('/')
                    .next()
                    .unwrap_or("git_dep")
                    .replace('-', "_")
            });
        m.add_dependency(
            &inferred_name,
            Dependency::Table(manifest::DepTable {
                version: None,
                registry: None,
                path: None,
                git: Some(git_url.to_string()),
                tag: tag.map(|s| s.to_string()),
                rev: rev.map(|s| s.to_string()),
                branch: branch.map(|s| s.to_string()),
                subdir: subdir.map(|s| s.to_string()),
            }),
        );
        (inferred_name, (tag.or(rev).or(branch).unwrap_or("HEAD").to_string(), String::new()))
    } else {
        let spec = spec.context("`maraca add <spec>` requires a package name, --path, or --git")?;
        let (name, version) = split_spec(spec);
        // Fetch from the registry: verifies checksum and locks the entry.
        let token = config.token.clone();
        let reg = registry::Registry::new(&registry_url, token);
        let detail = reg
            .seed_detail(name)
            .with_context(|| format!("seed `{}` not found at {}", name, registry_url))?;
        let effective_cooldown = if ignore_cooldown {
            0
        } else {
            cooldown_flag.unwrap_or(m.policy.cooldown_hours)
        };
        let version = match version {
            Some(pinned) => pinned,
            None => {
                if effective_cooldown > 0 {
                    let now = Timestamp::now();
                    let mut sorted = detail.versions.clone();
                    sorted.sort_by(|a, b| {
                        match (semver::Version::parse(&a.version), semver::Version::parse(&b.version)) {
                            (Ok(pa), Ok(pb)) => pb.cmp(&pa),
                            _ => b.version.cmp(&a.version),
                        }
                    });
                    if let Some(eligible) = sorted.iter().find(|v| {
                        registry::cooldown_age_if_blocked(&v.published_at, effective_cooldown, now).is_none()
                    }) {
                        eligible.version.clone()
                    } else {
                        let newest = sorted.first();
                        let age_desc = newest
                            .and_then(|v| registry::cooldown_age_if_blocked(&v.published_at, effective_cooldown, now))
                            .map(|h| format!("{:.1}h old", h))
                            .unwrap_or_else(|| "recently published".to_string());
                        bail!(
                            "supply-chain cooldown policy ({}h) blocked `{}`@{} ({}): no older release outside cooldown. Pin explicitly (`maraca add {}@{}`) or pass `--ignore-cooldown`.",
                            effective_cooldown,
                            name,
                            detail.latest_version,
                            age_desc,
                            name,
                            detail.latest_version
                        );
                    }
                } else {
                    detail.latest_version.clone()
                }
            }
        };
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
                git: None,
                tag: None,
                rev: None,
                branch: None,
                subdir: None,
            })
        } else {
            Dependency::Simple(version.clone())
        };
        m.add_dependency(name, entry_dep);
        (name.to_string(), (version, String::new()))
    };

    let manifest_file = manifest::manifest_save_path(&root);
    let orig_manifest = fs::read_to_string(&manifest_file).ok();
    let restore_manifest = |orig: &Option<String>| {
        if let Some(prev) = orig {
            let _ = fs::write(&manifest_file, prev);
        }
    };
    m.save(&root)?;
    // Re-resolve everything so transitive deps land in the lock too.
    // Restore the pre-command manifest on ANY failure (e.g. self-dependency cycle,
    // missing dep, or policy rejection) so failed `maraca add` never mutates maraca.toml.
    let mut lock = match lockfile::LockStore::load(&root) {
        Ok(l) => l,
        Err(err) => {
            restore_manifest(&orig_manifest);
            return Err(err);
        }
    };
    let resolution = match lock.resolve_all(&root, &mut m) {
        Ok(r) => r,
        Err(err) => {
            restore_manifest(&orig_manifest);
            return Err(err);
        }
    };
    // Enforce zero-trust [policy] / [audit] if configured (or default proved gate).
    if let Err(err) = enforce_workspace_policy(&root, &m, &resolution) {
        restore_manifest(&orig_manifest);
        return Err(err);
    }
    if let Err(err) = lock.save(&root) {
        restore_manifest(&orig_manifest);
        return Err(err);
    }
    let cached_path = resolution
        .dep_paths()
        .into_iter()
        .find(|(n, _)| n == &name)
        .map(|(_, p)| p);
    // Capability-gain notice (stderr only: never pollutes `--json` stdout).
    if let Some(dir) = &cached_path {
        let caps = audit::scan_package_capabilities(&name, Some(ver.clone()), dir, false);
        if caps.inspected && caps.has_capabilities() {
            eprintln!(
                "note: dependency `{}` declares capabilities: {} (run `maraca capabilities` to inspect)",
                name,
                audit::capability_summary_short(&caps)
            );
        }
    }
    // Post-add security-advisory warning (registry deps only, never when frozen).
    // Best-effort: network/registry errors must never fail `maraca add`. stderr
    // only so `--json` stdout stays pure JSON.
    if path.is_none() && git.is_none() && !lockfile::global_resolve_options().is_frozen() {
        let config = registry::Config::load();
        let reg_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
        let reg = registry::Registry::new(&reg_url, config.token.clone());
        if let Ok(resp) = reg.seed_advisories(&name) {
            let matching: Vec<String> = resp
                .advisories
                .iter()
                .filter(|a| audit::advisory_affects_version(a, &ver))
                .map(|a| a.id.clone())
                .collect();
            if !matching.is_empty() {
                eprintln!(
                    "warning: `{name}@{ver}` is affected by {} security advisory(ies): {} (run `maraca audit --online --fix`)",
                    matching.len(),
                    matching.join(", ")
                );
            }
        }
    }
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
        let mname = manifest_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("maraca.toml");
        let lname = manifest::lock_save_path(&root)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("maraca.lock")
            .to_string();
        println!("added {} v{} to {} and {}", name, ver, mname, lname);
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

fn cmd_build_target(
    target_flag: Option<&str>,
    no_gen: bool,
    regen: bool,
    recheck_std: bool,
) -> Result<()> {
    let Some(raw) = target_flag else {
        return cmd_bazel_run(no_gen, regen, recheck_std, Phase::Build);
    };
    let parsed = target::BuildTarget::parse(raw)?;
    match parsed {
        target::BuildTarget::Wasm(backend) => {
            let root = manifest::find_manifest_dir(&std::env::current_dir()?)
                .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
            let m = Manifest::load(&root)?;
            let resolution = ensure_workspace_inner(&root, &m, true, false, false)?;
            let _ = target::build_wasm(&root, &m, &resolution, backend.as_deref())?;
            Ok(())
        }
        native_target => {
            let tc_dir = target::resolve_native_toolchain_for_target(&native_target)?;
            let prev = std::env::var_os("MARACA_RATTLE_DIR");
            std::env::set_var("MARACA_RATTLE_DIR", &tc_dir);
            let res = cmd_bazel_run(no_gen, regen, recheck_std, Phase::Build);
            match prev {
                Some(v) => std::env::set_var("MARACA_RATTLE_DIR", v),
                None => std::env::remove_var("MARACA_RATTLE_DIR"),
            }
            res
        }
    }
}

fn cmd_run_target(
    target_flag: Option<&str>,
    no_gen: bool,
    regen: bool,
    recheck_std: bool,
    verbose: bool,
    args: &[String],
) -> Result<()> {
    let Some(raw) = target_flag else {
        return cmd_run(no_gen, regen, recheck_std, verbose, args);
    };
    let parsed = target::BuildTarget::parse(raw)?;
    match parsed {
        target::BuildTarget::Wasm(backend) => {
            let root = manifest::find_manifest_dir(&std::env::current_dir()?)
                .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
            let m = Manifest::load(&root)?;
            let resolution = ensure_workspace_inner(&root, &m, true, false, verbose)?;
            target::run_wasm(&root, &m, &resolution, backend.as_deref(), args)
        }
        native_target => {
            let tc_dir = target::resolve_native_toolchain_for_target(&native_target)?;
            let prev = std::env::var_os("MARACA_RATTLE_DIR");
            std::env::set_var("MARACA_RATTLE_DIR", &tc_dir);
            let res = cmd_run(no_gen, regen, recheck_std, verbose, args);
            match prev {
                Some(v) => std::env::set_var("MARACA_RATTLE_DIR", v),
                None => std::env::remove_var("MARACA_RATTLE_DIR"),
            }
            res
        }
    }
}

fn cmd_bazel_run(no_gen: bool, regen: bool, recheck_std: bool, phase: Phase) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no Seed.toml found in this directory or any parent")?;
    let m = Manifest::load(&root)?;
    if !recheck_std {
        if let Some(rattle_dir) = toolchain::active_toolchain_dir() {
            if native::can_use_native(&rattle_dir, &root, &m) {
                let resolution = ensure_workspace_inner(&root, &m, true, false, false)?;
                let run_proofs = cfg!(target_os = "linux");
                let res = native::run_native(
                    &root,
                    &m,
                    &resolution,
                    &rattle_dir,
                    run_proofs,
                    phase == Phase::Test,
                    true,
                )?;
                if !res.ok {
                    eprint!("{}", res.output);
                    bail!(
                        "rattle {} failed",
                        if phase == Phase::Build { "build" } else { "test" }
                    );
                }
                return Ok(());
            }
        }
    }
    // Validate lockfile & policy with zero filesystem side effects first.
    let _ = ensure_workspace_inner(&root, &m, true, false, false)?;
    let rattle_arm_py = toolchain::active_toolchain_dir()
        .and_then(|d| bazel::rattle_arm_script(&d));
    // Preflight Bazel before generating any build files when not using rattle-arm.
    let bazel_bin = if rattle_arm_py.is_none() {
        Some(bazel::find_bazel()?)
    } else {
        None
    };
    let (_res, newly_created) = ensure_workspace_tracking(&root, &m, no_gen, regen, true)?;
    let cleanup_created = |paths: &[PathBuf]| {
        for p in paths.iter().rev() {
            let _ = fs::remove_file(p);
        }
    };
    if let Some(rattle_py) = rattle_arm_py {
        let sub = if phase == Phase::Build { "build" } else { "verdict" };
        let target = format!("//:{}", m.seed.effective_crate_name());
        let status = match ProcCommand::new("python3")
            .arg(&rattle_py)
            .arg(sub)
            .arg(&target)
            .current_dir(&root)
            .status()
            .context("running rattle-arm rattle.py")
        {
            Ok(s) => s,
            Err(err) => {
                cleanup_created(&newly_created);
                return Err(err);
            }
        };
        if !status.success() {
            cleanup_created(&newly_created);
            bail!("rattle.py {} {} failed", sub, target);
        }
        return Ok(());
    }
    let bazel_bin = bazel_bin.expect("preflighted bazel_bin");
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
    let status = match cmd.status().context("running bazel") {
        Ok(s) => s,
        Err(err) => {
            cleanup_created(&newly_created);
            return Err(err);
        }
    };
    if !status.success() {
        cleanup_created(&newly_created);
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
    if !recheck_std {
        if let Some(rattle_dir) = toolchain::active_toolchain_dir() {
            if native::can_use_native(&rattle_dir, &root, &m) {
                let resolution = ensure_workspace_inner(&root, &m, true, false, verbose)?;
                let res = native::run_native(&root, &m, &resolution, &rattle_dir, false, false, verbose)?;
                if !res.ok {
                    eprint!("{}", res.output);
                    bail!("rattle build failed");
                }
                let bin_path = res
                    .binary_path
                    .context("native build succeeded but no binary produced (is kind = \"bin\"?)")?;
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
        }
    }
    let _ = ensure_workspace_inner(&root, &m, true, false, false)?;
    let target = format!("//:{}", m.seed.effective_crate_name());
    let bazel_bin = bazel::find_bazel()?;
    let (_res, newly_created) = ensure_workspace_tracking(&root, &m, no_gen, regen, verbose)?;
    let cleanup_created = |paths: &[PathBuf]| {
        for p in paths.iter().rev() {
            let _ = fs::remove_file(p);
        }
    };
    let extra_env = bazel::bazel_extra_env();

    // Build the binary target first (silently unless --verbose or build fails).
    let mut build_args: Vec<&str> = vec!["build", &target];
    if recheck_std {
        build_args.push("--define=checked=off");
    }
    let bazel_str = bazel_bin.to_string_lossy().to_string();
    let (ok, build_out) = match verify::run_stream_capture_env(&root, &bazel_str, &build_args, &extra_env, verbose) {
        Ok(res) => res,
        Err(err) => {
            cleanup_created(&newly_created);
            return Err(err);
        }
    };
    if !ok {
        cleanup_created(&newly_created);
        if !verbose {
            eprint!("{}", build_out);
        }
        bail!("bazel build {} failed", target);
    }

    // Execute the built binary directly so stdout/stderr contain ONLY the program's output.
    let bin_path = root.join("bazel-bin").join(m.seed.effective_crate_name());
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
#[allow(dead_code)]
fn ensure_workspace(
    root: &Path,
    m: &Manifest,
    no_gen: bool,
    regen: bool,
) -> Result<lockfile::Resolution> {
    ensure_workspace_inner(root, m, no_gen, regen, true)
}

fn cmd_install(
    spec: &str,
    registry_flag: &Option<String>,
    bin_dir_flag: Option<&Path>,
    force: bool,
    verbose: bool,
) -> Result<()> {
    let (name, req_ver) = split_spec(spec);
    let config = registry::Config::load();
    let reg_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&reg_url, config.token.clone());

    let detail = reg
        .seed_detail(name)
        .with_context(|| format!("binary seed `{}` not found at {}", name, reg_url))?;
    let seed_kind = if !detail.kind.is_empty() {
        detail.kind.as_str()
    } else {
        detail
            .versions
            .last()
            .map(|v| v.kind.as_str())
            .unwrap_or("lib")
    };
    if seed_kind != "bin" {
        bail!(
            "`{}` is a {} seed (not a binary). To use it in a project, run: `maraca add {}`",
            name,
            seed_kind,
            name
        );
    }

    let ver_info = match req_ver {
        Some(v) => detail
            .versions
            .iter()
            .find(|sv| sv.version == v)
            .with_context(|| format!("version `{}` of `{}` not found", v, name))?
            .clone(),
        None => detail
            .versions
            .last()
            .with_context(|| format!("seed `{}` has no published versions", name))?
            .clone(),
    };

    let install_dir = match bin_dir_flag {
        Some(d) => d.to_path_buf(),
        None => std::env::var("MARACA_INSTALL_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = registry::user_home_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .to_string_lossy()
                    .to_string();
                PathBuf::from(home).join(".local/bin")
            }),
    };
    fs::create_dir_all(&install_dir)
        .with_context(|| format!("creating {}", install_dir.display()))?;

    println!(
        "Installing {} v{} from {}...",
        name, ver_info.version, reg_url
    );
    if let Some(ref v) = ver_info.verification {
        if v.proved {
            println!(
                "  Proof status: ✓ Verified (0 holes, compiler sha256:{})",
                &v.compiler_sha256.chars().take(12).collect::<String>()
            );
        } else {
            println!("  Proof status: ⚠ Compiled without AnTT proofs (`proved = false`)");
        }
    } else {
        println!("  Proof status: ⚠ Unverified");
    }

    // Download & SHA-256 verify tarball.
    let (bytes, _hdr_sha) = reg.download_seed(name, &ver_info.version)?;
    let actual_sha = archive::hash_bytes(&bytes);
    if !ver_info.sha256.is_empty() && actual_sha != ver_info.sha256 {
        bail!(
            "tarball sha256 mismatch for {}@{}: expected {} got {}",
            name,
            ver_info.version,
            ver_info.sha256,
            actual_sha
        );
    }

    let build_root = registry::maraca_home()
        .join("install-build")
        .join(format!("{}-{}", name, ver_info.version));
    let _ = fs::remove_dir_all(&build_root);
    fs::create_dir_all(&build_root)?;
    archive::extract_tar_gz(&bytes, &build_root)
        .with_context(|| format!("extracting {}@{}", name, ver_info.version))?;

    let mut m = Manifest::load(&build_root)
        .with_context(|| format!("loading Seed.toml for {}@{}", name, ver_info.version))?;
    // Allow unproved bin seeds when their manifest explicitly declares proved = false.
    if m.seed.proved == Some(false) {
        m.toolchain.require_proved = false;
    }

    let bin_name = if !m.seed.bin_name.trim().is_empty() {
        m.seed.bin_name.trim().to_string()
    } else {
        m.seed.name.clone()
    };
    let dest_path = install_dir.join(&bin_name);
    if dest_path.exists() && !force {
        println!(
            "  Replacing existing binary at {} (pass --force to silence)",
            dest_path.display()
        );
    }

    let resolution = ensure_workspace_inner(&build_root, &m, true, false, verbose)?;

    let target = format!("//:{}", m.seed.effective_crate_name());
    let built_bin = if let Some(rattle_dir) = toolchain::active_toolchain_dir()
        .filter(|d| native::can_use_native(d, &build_root, &m))
    {
        let run_proofs = m.seed.proved != Some(false);
        println!("  Building native Rattle binary (zero-Bazel)...");
        let res = native::run_native(
            &build_root,
            &m,
            &resolution,
            &rattle_dir,
            run_proofs,
            false,
            verbose,
        )?;
        if !res.ok {
            eprint!("{}", res.output);
            bail!("native rattle build failed");
        }
        res.binary_path
            .context("native build produced no executable")?
    } else if let Some(rattle_dir) = toolchain::active_toolchain_dir()
        .and_then(|d| bazel::rattle_arm_script(&d).map(|s| (d, s)))
    {
        ensure_workspace_inner(&build_root, &m, false, true, verbose)?;
        let (_dir, rattle_py) = rattle_dir;
        println!("  Building native macOS arm64 binary via rattle-arm...");
        let sub = if m.seed.proved == Some(false) { "build" } else { "verdict" };
        let status = ProcCommand::new("python3")
            .arg(&rattle_py)
            .arg(sub)
            .arg(&target)
            .current_dir(&build_root)
            .status()
            .context("running rattle-arm rattle.py")?;
        if !status.success() {
            bail!("rattle.py {} {} failed", sub, target);
        }
        build_root.join(m.seed.effective_crate_name())
    } else {
        ensure_workspace_inner(&build_root, &m, false, true, verbose)?;
        println!("  Building verified Rattle binary...");
        let bazel_bin = bazel::find_bazel()?;
        let extra_env = bazel::bazel_extra_env();
        let bazel_str = bazel_bin.to_string_lossy().to_string();
        let (ok, build_out) = verify::run_stream_capture_env(
            &build_root,
            &bazel_str,
            &["build", &target],
            &extra_env,
            verbose,
        )?;
        if !ok {
            if !verbose {
                eprint!("{}", build_out);
            }
            bail!("bazel build {} failed", target);
        }
        build_root.join("bazel-bin").join(m.seed.effective_crate_name())
    };

    if !built_bin.is_file() {
        bail!(
            "build succeeded but expected executable not found at {}",
            built_bin.display()
        );
    }

    let tmp_dest = install_dir.join(format!(".{}.tmp", bin_name));
    fs::copy(&built_bin, &tmp_dest)
        .with_context(|| format!("copying {} to {}", built_bin.display(), tmp_dest.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_dest, fs::Permissions::from_mode(0o755))?;
    }
    fs::rename(&tmp_dest, &dest_path)
        .with_context(|| format!("installing binary to {}", dest_path.display()))?;

    println!("Installed `{}` to {}", bin_name, dest_path.display());
    if bin_name != name {
        println!("  (from binary seed `{}`, executable name `{}`)", name, bin_name);
    }

    // Record in installed manifest (best-effort)
    let manifest_path = installed::InstalledManifest::path();
    if let Ok(mut manifest) = installed::InstalledManifest::load_from(&manifest_path) {
        let proof_tier = ver_info
            .verification
            .as_ref()
            .map(|v| {
                if v.proved {
                    format!("verified ({})", v.compiler_sha256.chars().take(12).collect::<String>())
                } else {
                    "unverified".to_string()
                }
            });

        manifest.programs.insert(
            name.to_string(),
            installed::InstalledProgram {
                name: name.to_string(),
                version: ver_info.version.clone(),
                bin_name: bin_name.clone(),
                bin_path: dest_path.display().to_string(),
                registry: reg_url.clone(),
                sha256: ver_info.sha256.clone(),
                proof_tier,
                installed_at: jiff::Timestamp::now().to_string(),
            },
        );

        // Best-effort save
        let _ = manifest.save_to(&manifest_path);
    }

    Ok(())
}

/// Dispatch handler for `maraca install` with all flags.
#[allow(clippy::too_many_arguments)]
fn cmd_install_dispatch(
    spec: Option<String>,
    registry: Option<String>,
    bin_dir: Option<&Path>,
    force: bool,
    verbose: bool,
    list: bool,
    check: bool,
    upgrade: bool,
    dry_run: bool,
    export: Option<&Path>,
    restore: Option<&Path>,
    json: bool,
) -> Result<()> {
    // --export [PATH]: export portable verified-programs bundle
    if let Some(out_path) = export {
        let manifest = installed::InstalledManifest::load_from(&installed::InstalledManifest::path())?;
        let bundle = installed::InstalledBundle::from_manifest(&manifest);
        let payload = serde_json::to_string_pretty(&bundle)?;
        if out_path == Path::new("-") {
            println!("{}", payload);
        } else {
            if let Some(parent) = out_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("creating {}", parent.display()))?;
                }
            }
            fs::write(out_path, format!("{}\n", payload))
                .with_context(|| format!("writing {}", out_path.display()))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema": installed::InstalledBundle::SCHEMA,
                        "path": out_path.display().to_string(),
                        "count": bundle.programs.len(),
                    }))?
                );
            } else {
                println!(
                    "exported {} installed program(s) to {}",
                    bundle.programs.len(),
                    out_path.display()
                );
            }
        }
        return Ok(());
    }

    // --restore <PATH>: restore globally installed verified programs from bundle
    if let Some(in_path) = restore {
        let raw = if in_path == Path::new("-") {
            let mut buf = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
                .context("reading restore bundle from stdin")?;
            buf
        } else {
            fs::read_to_string(in_path)
                .with_context(|| format!("reading restore bundle {}", in_path.display()))?
        };
        let bundle = installed::InstalledBundle::parse_str(&raw)?;
        let current = installed::InstalledManifest::load_from(&installed::InstalledManifest::path())?;
        let plan = installed::plan_restore(&bundle, &current, spec.as_deref(), force);

        if dry_run {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema": "maraca-install-restore-v1",
                        "dry_run": true,
                        "items": plan,
                    }))?
                );
            } else {
                println!("{}", installed::format_restore_plan(&plan));
            }
            return Ok(());
        }

        let mut restored_count = 0usize;
        let mut skipped_count = 0usize;
        for item in &plan {
            if item.action == installed::RestoreAction::UpToDate {
                skipped_count += 1;
                if !json {
                    println!("{}@{} already installed (up-to-date)", item.name, item.target_version);
                }
                continue;
            }
            let effective_reg = registry
                .clone()
                .or_else(|| {
                    if item.registry.is_empty() {
                        None
                    } else {
                        Some(item.registry.clone())
                    }
                });
            // Fail-closed SHA-256 pin check against registry metadata before building unless --force.
            if !item.expected_sha256.is_empty() && !force {
                let reg_url = effective_reg
                    .clone()
                    .unwrap_or_else(|| registry::resolve_registry(None, Some(&registry::Config::load())));
                let reg = registry::Registry::new(&reg_url, None);
                let detail = reg.seed_detail(&item.name).with_context(|| {
                    format!("fetching `{}` metadata from {} for SHA-256 pin verification", item.name, reg_url)
                })?;
                if let Some(ver) = detail.versions.iter().find(|v| v.version == item.target_version) {
                    if !ver.sha256.is_empty() && ver.sha256 != item.expected_sha256 {
                        bail!(
                            "SHA-256 mismatch for {}@{} at {}: bundle pinned {}, registry serves {} (pass --force to override)",
                            item.name,
                            item.target_version,
                            reg_url,
                            item.expected_sha256,
                            ver.sha256
                        );
                    }
                }
            }
            let install_spec = format!("{}@{}", item.name, item.target_version);
            if !json {
                println!("Restoring {}...", install_spec);
            }
            cmd_install(&install_spec, &effective_reg, bin_dir, true, verbose)?;
            restored_count += 1;
        }
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema": "maraca-install-restore-v1",
                    "dry_run": false,
                    "restored": restored_count,
                    "up_to_date": skipped_count,
                    "items": plan,
                }))?
            );
        } else {
            println!(
                "restore complete: {} restored, {} already up-to-date",
                restored_count, skipped_count
            );
        }
        return Ok(());
    }

    // --list: list installed programs
    if list {
        let manifest = installed::InstalledManifest::load_from(&installed::InstalledManifest::path())?;
        if json {
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        } else {
            println!("{}", installed::format_installed_list(&manifest));
        }
        return Ok(());
    }

    // --check or (--upgrade && --dry-run): preview updates
    if check || (upgrade && dry_run) {
        let manifest = installed::InstalledManifest::load_from(&installed::InstalledManifest::path())?;
        if manifest.programs.is_empty() {
            if json {
                println!("{{\"schema\": \"maraca-install-check-v1\", \"items\": []}}");
            } else {
                println!("No programs installed. Nothing to check.");
            }
            return Ok(());
        }

        let reg_override = registry.as_deref();
        let fetch_latest = |name: &str, program_reg: &str| -> Result<String> {
            let effective_reg = reg_override.unwrap_or(program_reg);
            let reg = registry::Registry::new(effective_reg, None);
            let detail = reg
                .seed_detail(name)
                .with_context(|| format!("seed `{}` not found at {}", name, effective_reg))?;
            if detail.latest_version.is_empty() {
                bail!("seed `{}` has no published versions", name);
            }
            Ok(detail.latest_version)
        };

        let fetch_diff = |name: &str, program_reg: &str, from: &str, to: &str| -> Option<serde_json::Value> {
            let effective_reg = reg_override.unwrap_or(program_reg);
            let reg = registry::Registry::new(effective_reg, None);
            reg.get_version_diff(name, Some(from), Some(to)).ok()
        };

        let items = installed::check_program_updates(&manifest, spec.as_deref(), fetch_latest, fetch_diff);

        if json {
            let response = serde_json::json!({
                "schema": "maraca-install-check-v1",
                "items": items
            });
            println!("{}", serde_json::to_string_pretty(&response)?);
        } else {
            println!("{}", installed::format_update_preview(&items));
        }

        return Ok(());
    }

    // --upgrade (without --dry-run): upgrade outdated programs
    if upgrade {
        let manifest = installed::InstalledManifest::load_from(&installed::InstalledManifest::path())?;
        if manifest.programs.is_empty() {
            if json {
                println!("{{\"schema\": \"maraca-install-check-v1\", \"items\": []}}");
            } else {
                println!("No programs installed. Nothing to upgrade.");
            }
            return Ok(());
        }

        let reg_override = registry.as_deref();
        let fetch_latest = |name: &str, program_reg: &str| -> Result<String> {
            let effective_reg = reg_override.unwrap_or(program_reg);
            let reg = registry::Registry::new(effective_reg, None);
            let detail = reg
                .seed_detail(name)
                .with_context(|| format!("seed `{}` not found at {}", name, effective_reg))?;
            if detail.latest_version.is_empty() {
                bail!("seed `{}` has no published versions", name);
            }
            Ok(detail.latest_version)
        };

        let fetch_diff = |name: &str, program_reg: &str, from: &str, to: &str| -> Option<serde_json::Value> {
            let effective_reg = reg_override.unwrap_or(program_reg);
            let reg = registry::Registry::new(effective_reg, None);
            reg.get_version_diff(name, Some(from), Some(to)).ok()
        };

        let items = installed::check_program_updates(&manifest, spec.as_deref(), fetch_latest, fetch_diff);

        for item in items {
            if !item.update_available {
                if !json {
                    println!("{} is up-to-date at {}", item.name, item.installed_version);
                }
                continue;
            }

            let latest_ver = match item.latest_version {
                Some(ref v) => v,
                None => continue,
            };

            // Check if risky upgrade
            let is_risky = item.capability_escalated || item.contracts_weakened;
            if is_risky && !force {
                if !json {
                    eprintln!(
                        "WARNING: {} {} -> {} has risk factors:\n  ",
                        item.name,
                        item.installed_version,
                        latest_ver
                    );
                    for reason in &item.risk_reasons {
                        eprintln!("  - {}", reason);
                    }
                    eprintln!("  Pass --force to upgrade anyway, or inspect with `maraca diff --remote`.");
                }
                continue;
            }

            // Perform upgrade
            if !json {
                println!("Upgrading {} from {} to {}...", item.name, item.installed_version, latest_ver);
            }

            let spec = format!("{}@{}", item.name, latest_ver);
            cmd_install(&spec, &registry, bin_dir, true, verbose)?;
        }

        return Ok(());
    }

    // Normal install: spec must be provided
    match spec {
        Some(s) => cmd_install(&s, &registry, bin_dir, force, verbose),
        None => bail!("maraca install requires a seed spec (e.g., `maraca install my-app`) or one of: --list, --check, --upgrade, --export, --restore"),
    }
}

fn ensure_workspace_inner(
    root: &Path,
    m: &Manifest,
    no_gen: bool,
    regen: bool,
    verbose: bool,
) -> Result<lockfile::Resolution> {
    let (res, _created) = ensure_workspace_tracking(root, m, no_gen, regen, verbose)?;
    Ok(res)
}

fn ensure_workspace_tracking(
    root: &Path,
    m: &Manifest,
    no_gen: bool,
    regen: bool,
    verbose: bool,
) -> Result<(lockfile::Resolution, Vec<PathBuf>)> {
    let config = registry::Config::load();
    let _registry_url = registry::resolve_registry(None, Some(&config));
    let opts = lockfile::global_resolve_options();
    let mut lock = lockfile::LockStore::load(root)?;
    let resolution = lock.resolve_all_with_options(root, m, opts)?;

    // Enforce `[policy]` / `[audit]` zero-trust rules (and legacy require_proved when default policy).
    if m.policy.is_default() && m.toolchain.require_proved {
        lockfile::check_proved(&resolution, &root)?;
    }
    enforce_workspace_policy(root, m, &resolution)?;

    let mut newly_created = Vec::new();
    if !no_gen {
        let rattle_dir = toolchain::active_toolchain_dir().unwrap_or_else(|| PathBuf::from("."));
        if bazel::may_generate(root, regen) {
            let dep_paths = resolution.dep_paths();
            let deps: Vec<(&str, PathBuf)> = dep_paths
                .iter()
                .filter(|(n, _)| resolution.runtime_names.contains(n))
                .map(|(n, p)| (n.as_str(), p.clone()))
                .collect();
            let test_deps: Vec<(&str, PathBuf)> = dep_paths
                .iter()
                .filter(|(n, _)| {
                    m.dev_dependencies.contains_key(n) && !resolution.runtime_names.contains(n)
                })
                .map(|(n, p)| (n.as_str(), p.clone()))
                .collect();
            let extra_module_deps: Vec<(&str, PathBuf)> = dep_paths
                .iter()
                .filter(|(n, _)| {
                    !resolution.runtime_names.contains(n) && !m.dev_dependencies.contains_key(n)
                })
                .map(|(n, p)| (n.as_str(), p.clone()))
                .collect();
            let ctx = bazel::GenContext {
                root,
                name: &m.seed.name,
                crate_name: m.seed.effective_crate_name(),
                version: &m.seed.version,
                kind: m.seed.kind.as_str(),
                rattle_dir: &rattle_dir,
                deps,
                test_deps,
                extra_module_deps,
                const_eval: m.seed.const_eval,
                o3: m.seed.o3,
                no_std: m.seed.no_std,
                proved: m.seed.proved.unwrap_or(true),
            };
            let (written, created) = bazel::generate_tracking_created(&ctx)?;
            newly_created = created;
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
    if !opts.is_locked() {
        lock.save(root)?;
    }
    Ok((resolution, newly_created))
}

// ---------------------------------------------------------------------------
// audit (zero-trust dependency policy)
// ---------------------------------------------------------------------------

fn active_compiler_sha256_opt() -> Option<String> {
    let dir = toolchain::active_toolchain_dir()?;
    let bin = native::detect_layout(&dir)
        .map(|l| l.rattle_bin)
        .unwrap_or_else(|| dir.join("build/rattle"));
    archive::hash_file(&bin).ok()
}

fn enforce_workspace_policy(
    root: &Path,
    m: &Manifest,
    resolution: &lockfile::Resolution,
) -> Result<()> {
    if resolution.dep_paths().is_empty() {
        return Ok(());
    }
    let active_sha = if m.policy.require_same_compiler {
        active_compiler_sha256_opt()
    } else {
        None
    };
    let report = audit::audit_workspace(root, m, resolution, None, active_sha)?;
    if !report.passed {
        audit::print_report(&report);
        bail!(
            "dependency audit failed under `[policy]` level `{}` ({} violation(s))",
            report.policy_level,
            report.violations.len()
        );
    }
    Ok(())
}

fn run_over_workspace<F>(mut action: F) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let members = workspace::load_workspace_ordered(&root)?;
    println!(
        "workspace: running across {} member(s) in topological order: {}",
        members.len(),
        members
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>()
            .join(" -> ")
    );
    for (idx, member) in members.iter().enumerate() {
        println!(
            "\n=== [{}/{}] {} v{} ({}) ===",
            idx + 1,
            members.len(),
            member.name,
            member.version,
            member.dir.display()
        );
        action(&member.dir)
            .with_context(|| format!("workspace member `{}` failed", member.name))?;
    }
    Ok(())
}

fn print_spec_strength_summary(spec_rep: &spec_strength::CrateSpecReport) {
    if spec_rep.pub_fn_count == 0 {
        return;
    }
    println!(
        "  spec compliance  : {}/{} full_spec — {}",
        spec_rep.full_spec_count, spec_rep.pub_fn_count, spec_rep.proof_tier_label
    );
    let weak: Vec<&spec_strength::FnContractReport> = spec_rep
        .functions
        .iter()
        .filter(|f| f.strength != spec_strength::ContractStrength::FullSpec)
        .collect();
    if !weak.is_empty() {
        for f in weak.iter().take(12) {
            println!(
                "    • {} ({}) [{}]: {}",
                f.name,
                f.file,
                f.strength.as_str(),
                f.reason
            );
        }
        if weak.len() > 12 {
            println!("    … and {} more function(s)", weak.len() - 12);
        }
    }
    if !spec_rep.review_warnings.is_empty() {
        println!(
            "  contract review  : {} semantic warning(s) (rattle-guard / rattle-audit rules)",
            spec_rep.review_warnings.len()
        );
        for w in spec_rep.review_warnings.iter().take(12) {
            println!(
                "    ⚠ [{}] {} ({}): {} (credit: {})",
                w.rule_id, w.fn_name, w.file, w.message, w.credit
            );
        }
        if spec_rep.review_warnings.len() > 12 {
            println!(
                "    … and {} more review warning(s)",
                spec_rep.review_warnings.len() - 12
            );
        }
    }
}

/// Contract-freeze gate (MARACA-P1, crediting mysticriverx/maracas):
/// extracts `<git_ref>` into a temp dir and fails if any `specs/**/*.antt` file
/// was modified/deleted OR if any public contract weakened relative to `<git_ref>`.
fn check_protect_specs_gate(root: &Path, pkg_name: &str, git_ref: &str) -> Result<Vec<String>> {
    let tmp = std::env::temp_dir().join(format!(
        "maraca-protect-specs-{}-{}",
        pkg_name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;

    let tar_out = std::process::Command::new("git")
        .args(["archive", "--format=tar", git_ref])
        .current_dir(root)
        .output()
        .context("failed to run `git archive` for `--protect-specs`")?;
    if !tar_out.status.success() {
        let _ = fs::remove_dir_all(&tmp);
        anyhow::bail!(
            "`--protect-specs {}` failed: {}",
            git_ref,
            String::from_utf8_lossy(&tar_out.stderr).trim()
        );
    }

    let mut unpack = std::process::Command::new("tar")
        .args(["-xf", "-", "-C"])
        .arg(&tmp)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn `tar` for `--protect-specs`")?;
    if let Some(mut stdin) = unpack.stdin.take() {
        use std::io::Write;
        stdin.write_all(&tar_out.stdout)?;
    }
    let st = unpack.wait()?;
    if !st.success() {
        let _ = fs::remove_dir_all(&tmp);
        anyhow::bail!("`tar` extraction failed during `--protect-specs {}`", git_ref);
    }

    let mut violations = Vec::new();
    // 1. Check `specs/**/*.antt` byte-for-byte freeze (no edits or deletions allowed).
    let collect_spec_hashes = |base: &Path| -> std::collections::BTreeMap<String, String> {
        let mut map = std::collections::BTreeMap::new();
        let sp = base.join("specs");
        if sp.is_dir() {
            for e in walkdir::WalkDir::new(&sp).into_iter().flatten() {
                let p = e.path();
                if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("antt") {
                    if let Ok(h) = archive::hash_file(p) {
                        let rel = p.strip_prefix(base).unwrap_or(p).to_string_lossy().to_string();
                        map.insert(rel, h);
                    }
                }
            }
        }
        map
    };
    let old_specs = collect_spec_hashes(&tmp);
    let new_specs = collect_spec_hashes(root);
    for (rel, old_h) in &old_specs {
        match new_specs.get(rel) {
            None => violations.push(format!(
                "[MARACA-P1] frozen spec file `{rel}` was deleted vs `{git_ref}` (credit: mysticriverx/maracas)"
            )),
            Some(new_h) if new_h != old_h => violations.push(format!(
                "[MARACA-P1] frozen spec file `{rel}` was modified vs `{git_ref}` (sha256 {} -> {}; credit: mysticriverx/maracas)",
                &old_h[..12.min(old_h.len())],
                &new_h[..12.min(new_h.len())]
            )),
            _ => {}
        }
    }

    // 2. Check for any public contract weakening (`requires`/`ensures`/vacuous/escape hatches).
    let old_snap = diff::snapshot_package_dir(&tmp)?;
    let new_snap = diff::snapshot_package_dir(root)?;
    let drep = diff::diff_snapshots(pkg_name, git_ref, "working-tree", &old_snap, &new_snap);
    if drep.has_weakening {
        violations.push(format!(
            "[MARACA-P1] public contract weakening detected vs `{git_ref}` ({} contract change(s), {} new vacuous clause(s); run `maraca diff --old-dir ...` for details; credit: mysticriverx/maracas)",
            drep.changes.len(),
            drep.new_vacuous.len()
        ));
    }

    let _ = fs::remove_dir_all(&tmp);
    Ok(violations)
}

/// Render an audit + contract-review report as SARIF 2.1.0 JSON
/// (GitHub Code Scanning compatible; credit: Krshs90/rattle-guard).
fn build_sarif_report(
    report: &audit::AuditReport,
    spec_rep: &spec_strength::CrateSpecReport,
    mutation_rep: Option<&mutate::MutationReport>,
) -> serde_json::Value {
    let mut results = Vec::new();
    for v in &report.violations {
        let rule_id = if v.contains("[MARACA-P1]") {
            "MARACA-P1"
        } else if v.contains("Couplet") {
            "MARACA-COUPLET"
        } else {
            "MARACA-POLICY"
        };
        results.push(serde_json::json!({
            "ruleId": rule_id,
            "level": "error",
            "message": { "text": v },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": "maraca.toml" }
                }
            }]
        }));
    }
    for w in &spec_rep.review_warnings {
        results.push(serde_json::json!({
            "ruleId": w.rule_id,
            "level": "warning",
            "message": { "text": format!("`{}`: {} (credit: {})", w.fn_name, w.message, w.credit) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": w.file }
                }
            }]
        }));
    }
    if let Some(mrep) = mutation_rep {
        for r in mrep.results.iter().filter(|r| !r.killed) {
            results.push(serde_json::json!({
                "ruleId": "MARACA-MUT-SURVIVED",
                "level": "error",
                "message": { "text": format!("`{}`: contract allowed sabotaged body ({}) to pass AnTT proof checking", r.fn_name, r.mutation) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": r.file }
                    }
                }]
            }));
        }
        for r in mrep.requires_results.iter().filter(|r| !r.needed) {
            results.push(serde_json::json!({
                "ruleId": "MARACA-REQ-REDUNDANT",
                "level": "warning",
                "message": { "text": format!("`{}`: redundant precondition `{}` — proof still passes when dropped", r.fn_name, r.clause) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": r.file }
                    }
                }]
            }));
        }
    }
    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "maraca",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://maraca.dev",
                    "rules": [
                        { "id": "MARACA-POLICY", "shortDescription": { "text": "Zero-trust dependency or proof-tier policy violation" } },
                        { "id": "MARACA-P1", "shortDescription": { "text": "Contract-freeze violation against base git ref (credit: mysticriverx/maracas)" } },
                        { "id": "MARACA-COUPLET", "shortDescription": { "text": "Couplet contract-uniqueness violation (credit: notrabbits/rattle-couplet)" } },
                        { "id": "MARACA-MUT-SURVIVED", "shortDescription": { "text": "Proof-level mutation survived: contract allowed sabotaged body to pass AnTT" } },
                        { "id": "MARACA-REQ-REDUNDANT", "shortDescription": { "text": "Redundant requires precondition: proof still passes when clause is dropped" } },
                        { "id": "RG013", "shortDescription": { "text": "Vacuous panics_only_if clause (credit: Krshs90/rattle-guard)" } },
                        { "id": "RG014", "shortDescription": { "text": "Result-free postcondition on non-unit return (credit: Krshs90/rattle-guard + dhruvildarji/rattle-audit)" } },
                        { "id": "RG016", "shortDescription": { "text": "Type-redundant unsigned bound in ensures (credit: Krshs90/rattle-guard)" } },
                        { "id": "RG021", "shortDescription": { "text": "Misleading constructor pattern in contract (credit: Krshs90/rattle-guard)" } },
                        { "id": "RG024", "shortDescription": { "text": "Trojan Source / Bidi / homoglyph character detected (credit: Krshs90/rattle-guard)" } },
                        { "id": "RG027", "shortDescription": { "text": "Equality on opaque interior-mutability type (credit: Krshs90/rattle-guard)" } },
                        { "id": "RA-NEW-IN-REQ", "shortDescription": { "text": "Post-state .new referenced in requires (credit: dhruvildarji/rattle-audit)" } },
                        { "id": "RA-OLD-FORGOTTEN", "shortDescription": { "text": "Mutable ensures mentions .new without .old (credit: dhruvildarji/rattle-audit)" } },
                        { "id": "RA-CHANGE-FREE", "shortDescription": { "text": "Mutable function ensures never mentions .new (credit: dhruvildarji/rattle-audit)" } }
                    ]
                }
            },
            "results": results
        }]
    })
}

fn print_mutation_summary(mrep: &mutate::MutationReport) {
    match mrep.kill_rate_pct {
        None => {
            println!(
                "  proof mutation   : 0/0 mutants (N/A — no contract-carrying pub fn mutation candidates)"
            );
        }
        Some(pct) => {
            let icon = if mrep.survived == 0 { "✔" } else { "✘" };
            println!(
                "  proof mutation   : {}/{} mutants killed ({:.1}%) {}",
                mrep.killed, mrep.total_mutants, pct, icon
            );
        }
    }
    for r in mrep.results.iter().filter(|r| !r.killed) {
        println!(
            "    ✘ SURVIVED: {}::{} ({}) — contract allowed sabotaged body to pass AnTT!",
            r.file, r.fn_name, r.mutation
        );
    }
    if mrep.requires_checked > 0 {
        let needed_cnt = mrep.requires_checked.saturating_sub(mrep.redundant_requires);
        let icon = if mrep.redundant_requires == 0 { "✔" } else { "⚠" };
        println!(
            "  requires ablation: {}/{} precondition(s) needed ({} redundant) {}",
            needed_cnt, mrep.requires_checked, mrep.redundant_requires, icon
        );
        for r in mrep.requires_results.iter().filter(|r| !r.needed) {
            println!(
                "    ⚠ REDUNDANT: {}::{} — `{}` (proof still passes if dropped)",
                r.file, r.fn_name, r.clause
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_audit(
    level_flag: Option<&str>,
    online: bool,
    registry_flag: &Option<String>,
    severity_flag: Option<&str>,
    fix: bool,
    dry_run: bool,
    run_mutate: bool,
    max_mutants: usize,
    reprove: bool,
    run_couplet: bool,
    protect_specs: Option<&str>,
    sarif: bool,
    json: bool,
) -> Result<()> {
    // Validate severity locally (offline) so bad input fails fast, matching
    // `maraca advisories --severity`. `--fix` requires `--online`.
    const VALID_SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "informational"];
    let min_rank: Option<u8> = match severity_flag {
        Some(s) => {
            let norm = s.trim().to_ascii_lowercase();
            if !VALID_SEVERITIES.contains(&norm.as_str()) {
                bail!(
                    "invalid --severity `{}`; expected one of: {}",
                    s,
                    VALID_SEVERITIES.join(", ")
                );
            }
            Some(audit::severity_rank(&norm))
        }
        None => None,
    };
    if fix && !online {
        bail!("`--fix` requires `--online` (advisory-driven upgrades need the registry)");
    }
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let mut m = Manifest::load(&root)?;
    let override_level = match level_flag {
        Some(s) => Some(manifest::TrustLevel::parse(s)?),
        None => None,
    };
    let opts = lockfile::global_resolve_options();
    let mut lock = lockfile::LockStore::load(&root)?;
    let resolution = lock.resolve_all_with_options(&root, &m, opts)?;
    if !opts.is_locked() {
        lock.save(&root)?;
    }

    let active_sha = active_compiler_sha256_opt();
    let mut report = audit::audit_workspace(&root, &m, &resolution, override_level, active_sha)?;
    let mut fix_plan: Vec<audit::AdvisoryFixAction> = Vec::new();
    if online {
        let config = registry::Config::load();
        let reg_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
        audit::apply_online_checks(&mut report, &resolution, &reg_url, config.token.as_deref(), min_rank);
        // Advisory-driven auto-fix (`--fix`): for every dependency carrying an
        // active advisory, plan (and optionally apply) the lowest safe upgrade.
        if fix {
            let config = registry::Config::load();
            let reg_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
            let reg = registry::Registry::new(&reg_url, config.token.clone());
            let affected: Vec<String> = report
                .dependencies
                .iter()
                .filter(|d| !d.advisories.is_empty())
                .map(|d| d.name.clone())
                .collect();
            for dep_name in affected {
                let Some(dep_facts) = report.dependencies.iter().find(|d| d.name == dep_name) else {
                    continue;
                };
                let current_version = dep_facts.version.clone();
                // Re-fetch the active advisories for this seed (raw records).
                let advisories: Vec<registry::SeedAdvisory> = match reg.seed_advisories(&dep_name) {
                    Ok(resp) => resp
                        .advisories
                        .into_iter()
                        .filter(|a| {
                            a.status.trim().to_ascii_lowercase() == "active"
                                && audit::advisory_affects_version(a, &current_version)
                        })
                        .collect(),
                    Err(_) => Vec::new(),
                };
                if advisories.is_empty() {
                    continue;
                }
                let available: Vec<String> = match reg.seed_detail(&dep_name) {
                    Ok(detail) => detail.versions.iter().map(|v| v.version.clone()).collect(),
                    Err(_) => Vec::new(),
                };
                // Manifest requirement for this dep, if any (Simple or Table version).
                let req_str = m
                    .dependencies
                    .get(&dep_name)
                    .and_then(|d| d.version())
                    .map(|s| s.to_string());
                let action = audit::plan_advisory_fix(
                    &dep_name,
                    &current_version,
                    req_str.as_deref(),
                    &available,
                    &advisories,
                );
                fix_plan.push(action);
            }
            // Apply the plan (unless `--dry-run`): rewrite pinned manifest
            // requirements for every `Upgrade` and re-run lock resolution.
            if !dry_run {
                let upgrades: Vec<(String, String)> = fix_plan
                    .iter()
                    .filter_map(|a| match a {
                        audit::AdvisoryFixAction::Upgrade { seed, to, .. } => {
                            Some((seed.clone(), to.clone()))
                        }
                        audit::AdvisoryFixAction::Held { .. } => None,
                    })
                    .collect();
                if !upgrades.is_empty() {
                    let mut manifest_changed = false;
                    for (dep_name, new_ver) in &upgrades {
                        if let Some(existing) = m.dependencies.get(dep_name).cloned() {
                            let bump_req = |old: Option<&str>| -> String {
                                match old.map(str::trim) {
                                    Some(o) if o.starts_with('^') => format!("^{new_ver}"),
                                    _ => new_ver.clone(),
                                }
                            };
                            let new_dep = match existing {
                                Dependency::Table(mut t) => {
                                    t.version = Some(bump_req(t.version.as_deref()));
                                    Dependency::Table(t)
                                }
                                Dependency::Simple(old) => Dependency::Simple(bump_req(Some(&old))),
                            };
                            m.add_dependency(dep_name, new_dep);
                            manifest_changed = true;
                        }
                    }
                    if manifest_changed {
                        m.save(&root)?;
                    }
                    let mut lock2 = lockfile::LockStore::load(&root)?;
                    let _ = lock2.resolve_all(&root, &m)?;
                    lock2.save(&root)?;
                }
            }
        }
    }
    let mut reproved_results: Vec<serde_json::Value> = Vec::new();
    if reprove {
        let rattle_dir = toolchain::active_toolchain_dir()
            .context("`--reprove` requires an active Rattle toolchain (`maraca toolchain install` or `maraca toolchain build-from-source`)")?;
        for (dep_name, dep_dir) in resolution.dep_paths() {
            let Ok(dep_manifest) = Manifest::load(&dep_dir) else {
                report.passed = false;
                report.violations.push(format!(
                    "reprove `{}`: missing maraca.toml in cached source {}",
                    dep_name,
                    dep_dir.display()
                ));
                reproved_results.push(serde_json::json!({
                    "name": dep_name,
                    "ok": false,
                    "error": "missing maraca.toml",
                }));
                continue;
            };
            if !json {
                eprintln!("Re-proving dependency `{}` v{} locally with active toolchain...", dep_name, dep_manifest.seed.version);
            }
            let dep_audit = verify::audit_project(&dep_dir)?;
            let mut dep_ok = dep_audit.proved();
            let mut dep_err = if dep_ok {
                String::new()
            } else {
                format!(
                    "static audit failed (axioms={}, holes={}, unproved={})",
                    dep_audit.axioms, dep_audit.proof_holes, dep_audit.unproved_modules
                )
            };
            if dep_ok && native::can_use_native(&rattle_dir, &dep_dir, &dep_manifest) {
                match lockfile::LockStore::load(&dep_dir).and_then(|mut dep_lock| dep_lock.resolve_all(&dep_dir, &dep_manifest)) {
                    Ok(dep_res) => {
                        match native::run_native(&dep_dir, &dep_manifest, &dep_res, &rattle_dir, true, false, false) {
                            Ok(nr) => {
                                if !nr.ok {
                                    dep_ok = false;
                                    dep_err = verify::extract_brief_diagnostics(&nr.output);
                                }
                            }
                            Err(e) => {
                                dep_ok = false;
                                dep_err = format!("{:#}", e);
                            }
                        }
                    }
                    Err(e) => {
                        dep_ok = false;
                        dep_err = format!("resolving dep `{}`: {:#}", dep_name, e);
                    }
                }
            }
            if !dep_ok {
                report.passed = false;
                report.violations.push(format!(
                    "local reprove FAILED for `{}`: {}",
                    dep_name,
                    dep_err.lines().next().unwrap_or("proof error")
                ));
            }
            reproved_results.push(serde_json::json!({
                "name": dep_name,
                "version": dep_manifest.seed.version,
                "ok": dep_ok,
                "error": if dep_err.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(dep_err) },
            }));
        }
    }
    let spec_rep = spec_strength::analyze_crate_spec_strength(&root);
    if let Some(base_ref) = protect_specs {
        let freeze_violations = check_protect_specs_gate(&root, &m.seed.name, base_ref)?;
        if !freeze_violations.is_empty() {
            report.passed = false;
            report.violations.extend(freeze_violations);
        }
    }
    let effective_level = override_level.unwrap_or(m.policy.level);
    if effective_level == manifest::TrustLevel::FullSpec
        && m.seed.kind != manifest::SeedKind::Root
        && !spec_rep.is_fully_spec_verified()
    {
        report.passed = false;
        report.violations.push(format!(
            "root crate `{}` fails `full_spec` policy: {}/{} public functions meet full mathematical spec compliance",
            m.seed.name, spec_rep.full_spec_count, spec_rep.pub_fn_count
        ));
    }
    let mutation_rep = if run_mutate {
        let rattle_dir = toolchain::active_toolchain_dir()
            .context("`--mutate` requires an active Rattle toolchain (`maraca toolchain install`)")?;
        if !json {
            eprintln!("Running AnTT proof-level mutation testing (up to {} mutants)...", max_mutants);
        }
        Some(mutate::run_proof_mutation(
            &root,
            &m,
            &resolution,
            &rattle_dir,
            max_mutants,
            json,
        )?)
    } else {
        None
    };

    let mutation_failed = mutation_rep.as_ref().map(|r| r.survived > 0).unwrap_or(false);
    let couplet_rep = if run_couplet {
        let rattle_dir = toolchain::active_toolchain_dir()
            .context("`--couplet` requires an active Rattle toolchain (`maraca toolchain install`)")?;
        if !json {
            eprintln!("Running Couplet formal contract-uniqueness check (github.com/notrabbits/rattle-couplet)...");
        }
        Some(couplet::run_couplet(&root, &m, &resolution, &rattle_dir)?)
    } else {
        None
    };
    let couplet_failed = couplet_rep.as_ref().map(|r| !r.is_strict_pass()).unwrap_or(false);
    if couplet_failed {
        if let Some(ref cr) = couplet_rep {
            report.passed = false;
            report.violations.push(format!(
                "Couplet (notrabbits/rattle-couplet) strict gate did not pass: {}/{} ONE-LINER, {} COUPLET (loose), {} WRITER'S BLOCK (impossible), {} DRAFT, {} unread_public{}",
                cr.one_liners,
                cr.checked_fns,
                cr.couplets + cr.revised,
                cr.impossible,
                cr.draft_undecided + cr.draft_unsupported,
                cr.unread_public,
                if cr.note.is_empty() { String::new() } else { format!(" ({})", cr.note) }
            ));
        }
    }
    let rg_rep = rattle_guard::run_rattle_guard(&root);
    let rg_failed = if let Some(ref rg) = rg_rep {
        if rg.has_trojan() {
            report.passed = false;
            for f in &rg.trojan_findings {
                report.violations.push(format!(
                    "rattle-guard Trojan Source [{}]: {}:{} — {}",
                    f.rule_id, f.file, f.line, f.message
                ));
            }
            true
        } else if rg.has_blocking() && override_level.unwrap_or(m.policy.level) == manifest::TrustLevel::FullSpec {
            report.passed = false;
            for f in &rg.blocking_findings {
                report.violations.push(format!(
                    "rattle-guard blocks full_spec [{}]: {}:{} — {}",
                    f.rule_id, f.file, f.line, f.message
                ));
            }
            true
        } else {
            false
        }
    } else {
        false
    };
    if sarif {
        let sarif_doc = build_sarif_report(&report, &spec_rep, mutation_rep.as_ref());
        println!("{}", serde_json::to_string_pretty(&sarif_doc)?);
    } else if json {
        let mut out = serde_json::json!({
            "schema_version": 1,
            "spec_compliance": format!("{}/{}", spec_rep.full_spec_count, spec_rep.pub_fn_count),
            "policy_audit": report,
            "spec_strength": spec_rep,
            "mutation": mutation_rep,
            "couplet": couplet_rep,
            "rattle_guard": rg_rep,
            "reproved": if reprove { Some(&reproved_results) } else { None },
            "passed": report.passed && !mutation_failed && !couplet_failed && !rg_failed,
        });
        if fix {
            out["fix_plan"] = serde_json::to_value(&fix_plan)?;
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        audit::print_report(&report);
        print_spec_strength_summary(&spec_rep);
        if reprove {
            let ok_cnt = reproved_results.iter().filter(|r| r["ok"] == true).count();
            println!(
                "  local reprove    : {}/{} dependency crate(s) independently re-verified locally",
                ok_cnt,
                reproved_results.len()
            );
        }
        if let Some(ref mr) = mutation_rep {
            print_mutation_summary(mr);
        }
        if let Some(ref cr) = couplet_rep {
            couplet::print_couplet_summary(cr);
        }
        if let Some(ref rg) = rg_rep {
            rattle_guard::print_rattle_guard_summary(rg);
        }
        if fix {
            print_fix_plan(&fix_plan, dry_run);
        }
    }
    if !report.passed || mutation_failed || couplet_failed || rg_failed {
        std::process::exit(1);
    }
    Ok(())
}

/// Print the `maraca audit --online --fix` plan in human-readable form.
fn print_fix_plan(plan: &[audit::AdvisoryFixAction], dry_run: bool) {
    if plan.is_empty() {
        println!("  advisory fix    : nothing to fix (no affected dependencies)");
        return;
    }
    println!("  advisory fix    : {} planned action(s){}", plan.len(), if dry_run { " (dry-run: not applied)" } else { "" });
    for action in plan {
        match action {
            audit::AdvisoryFixAction::Upgrade { seed, from, to, resolved_advisories } => {
                println!(
                    "    ↑ upgrade {} {} -> {} (resolves: {})",
                    seed,
                    from,
                    to,
                    if resolved_advisories.is_empty() { "-".to_string() } else { resolved_advisories.join(", ") }
                );
            }
            audit::AdvisoryFixAction::Held { seed, current, reason, candidate_outside_range, .. } => {
                println!(
                    "    ⏸ hold {} v{}: {}{}",
                    seed,
                    current,
                    reason,
                    candidate_outside_range
                        .as_ref()
                        .map(|c| format!(" (candidate outside range: {c})"))
                        .unwrap_or_default()
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_diff(
    name: Option<&str>,
    old_version: Option<&str>,
    new_version: Option<&str>,
    old_dir: Option<&Path>,
    new_dir: Option<&Path>,
    registry_flag: &Option<String>,
    fail_on_weakening: bool,
    prove: bool,
    remote: bool,
    fail_on_escalation: bool,
    json: bool,
) -> Result<()> {
    if remote {
        return cmd_diff_remote(
            name,
            old_version,
            new_version,
            old_dir,
            new_dir,
            registry_flag,
            fail_on_weakening,
            prove,
            fail_on_escalation,
            json,
        );
    }
    if fail_on_escalation {
        bail!("`--fail-on-escalation` requires `--remote`");
    }

    let (pkg_name, old_label, new_label, old_snap, new_snap) =
        if let (Some(od), Some(nd)) = (old_dir, new_dir) {
            let m_new = Manifest::load(nd).ok();
            let pname = name
                .map(|s| s.to_string())
                .or_else(|| m_new.map(|m| m.seed.name))
                .unwrap_or_else(|| "package".to_string());
            (
                pname,
                od.display().to_string(),
                nd.display().to_string(),
                diff::snapshot_package_dir(od)?,
                diff::snapshot_package_dir(nd)?,
            )
        } else {
            let pkg = name.context("`maraca diff <name> <old_ver> <new_ver>` (or pass --old-dir and --new-dir)")?;
            let ov = old_version.context("missing <old_version>")?;
            let nv = new_version.context("missing <new_version>")?;
            let config = registry::Config::load();
            let reg_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
            let reg = registry::Registry::new(&reg_url, config.token);
            let tmp = std::env::temp_dir().join(format!(
                "maraca-diff-{}-{}-{}",
                pkg,
                ov,
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&tmp);
            let d1 = tmp.join("old");
            let d2 = tmp.join("new");
            fs::create_dir_all(&d1)?;
            fs::create_dir_all(&d2)?;
            let (b1, _) = reg.download_seed(pkg, ov)?;
            let (b2, _) = reg.download_seed(pkg, nv)?;
            archive::extract_tar_gz(&b1, &d1)?;
            archive::extract_tar_gz(&b2, &d2)?;
            let s1 = diff::snapshot_package_dir(&d1)?;
            let s2 = diff::snapshot_package_dir(&d2)?;
            let _ = fs::remove_dir_all(&tmp);
            (pkg.to_string(), ov.to_string(), nv.to_string(), s1, s2)
        };

    let mut report = diff::diff_snapshots(&pkg_name, &old_label, &new_label, &old_snap, &new_snap);
    if prove {
        let rattle_dir = toolchain::active_toolchain_dir();
        diff::prove_refinements(&mut report, &old_snap, &new_snap, rattle_dir.as_deref())?;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        diff::print_diff_report(&report);
    }
    if fail_on_weakening && report.has_weakening {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_fmt(check_only: bool) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let rattle_dir = toolchain::active_toolchain_dir();
    docgen::run_fmt(&root, rattle_dir.as_deref(), check_only)?;
    Ok(())
}

fn cmd_doc(out_flag: Option<&Path>, html: bool) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let m = Manifest::load(&root)?;
    let out_dir = out_flag
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| root.join("target/doc"));
    let written = docgen::generate_docs(&root, &m, &out_dir, html)?;
    println!("generated contract docs: {}", written.display());
    Ok(())
}

fn cmd_plan(json: bool) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let opts = lockfile::global_resolve_options();
    if opts.is_locked() {
        // Validate lockfile syntax and checksums identically to `maraca tree --locked`
        // without mutating `maraca.lock`.
        if let Ok(m) = Manifest::load(&root) {
            let mut lock = lockfile::LockStore::load(&root)?;
            let _ = lock.resolve_all_with_options(&root, &m, opts)?;
        } else {
            // Virtual workspace root: still validate any root lockfile and member lockfiles.
            let _ = lockfile::LockStore::load(&root)?;
            for member in workspace::load_workspace_ordered(&root)? {
                let mut lock = lockfile::LockStore::load(&member.dir)?;
                let _ = lock.resolve_all_with_options(&member.dir, &member.manifest, opts)?;
            }
        }
    }
    let plan = workspace::compute_parallel_plan(&root)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
    } else {
        println!(
            "Workspace parallel execution plan ({} member(s), {} wave(s){}):",
            plan.total_members,
            plan.waves.len(),
            if plan.verified_planner { ", verified Rattle planner: active" } else { "" }
        );
        for wave in &plan.waves {
            let names: Vec<String> = wave
                .members
                .iter()
                .map(|m| format!("{} v{}", m.name, m.version))
                .collect();
            println!("  wave {}: {}", wave.wave, names.join(", "));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default, serde::Serialize)]
struct IoSurface {
    pure_total: bool,
    unconfined: usize,
    unsafe_blocks: usize,
    extern_decls: usize,
}

fn scan_io_surface(crate_dir: &Path) -> IoSurface {
    let src_dir = crate_dir.join("src");
    let mut surface = IoSurface {
        pure_total: true,
        unconfined: 0,
        unsafe_blocks: 0,
        extern_decls: 0,
    };
    if !src_dir.is_dir() {
        return surface;
    }
    for entry in walkdir::WalkDir::new(&src_dir)
        .sort_by_file_name()
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        if entry.path().extension().and_then(|s| s.to_str()) != Some("rt") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let mut in_block_comment = false;
        for line in raw.lines() {
            // Strip `/* ... */` and `// ...` comments so doc-comments don't cause false positives.
            let mut clean = String::with_capacity(line.len());
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if in_block_comment {
                    if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        in_block_comment = false;
                        i += 2;
                    } else {
                        i += 1;
                    }
                } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                    break;
                } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    in_block_comment = true;
                    i += 2;
                } else {
                    clean.push(bytes[i] as char);
                    i += 1;
                }
            }
            let trimmed = clean.trim();
            if trimmed.contains("#[unconfined") {
                surface.unconfined += trimmed.matches("#[unconfined").count();
            }
            if trimmed.contains("unsafe {") || trimmed.contains("unsafe fn ") || trimmed.starts_with("unsafe ") {
                surface.unsafe_blocks += 1;
            }
            if trimmed.contains("extern \"") || trimmed.contains("extern {") {
                surface.extern_decls += 1;
            }
        }
    }
    surface.pure_total =
        surface.unconfined == 0 && surface.unsafe_blocks == 0 && surface.extern_decls == 0;
    surface
}

#[derive(Debug, Clone, serde::Serialize)]
struct TreeNode {
    name: String,
    version: String,
    kind: String,
    tier: String,
    spec_compliance: String,
    proved: bool,
    axioms: usize,
    proof_holes: usize,
    compiler_sha256: Option<String>,
    io_surface: IoSurface,
    dedup: bool,
    dependencies: Vec<TreeNode>,
}

type TreeFactTuple = (
    String,
    String,
    bool,
    usize,
    usize,
    Option<String>,
    String,
    IoSurface,
);

fn build_tree_node(
    name: &str,
    resolution: &lockfile::Resolution,
    facts_by_name: &std::collections::BTreeMap<String, TreeFactTuple>,
    depth: usize,
    max_depth: Option<usize>,
    visited: &mut std::collections::BTreeSet<String>,
) -> TreeNode {
    let entry = resolution.entries.get(name);
    let version = entry
        .map(|e| e.version.clone())
        .unwrap_or_else(|| "0.0.0".to_string());
    let (tier, spec_compliance, proved, axioms, proof_holes, compiler_sha256, kind, io_surface) =
        facts_by_name.get(name).cloned().unwrap_or_else(|| {
            (
                entry
                    .map(|e| if e.proved { "proved".to_string() } else { "unproved".to_string() })
                    .unwrap_or_else(|| "unknown".to_string()),
                "0/0".to_string(),
                entry.map(|e| e.proved).unwrap_or(false),
                entry.map(|e| e.axioms as usize).unwrap_or(0),
                entry.map(|e| e.proof_holes as usize).unwrap_or(0),
                entry.and_then(|e| e.compiler_sha256.clone()),
                "library".to_string(),
                IoSurface {
                    pure_total: true,
                    ..Default::default()
                },
            )
        });
    let already = !visited.insert(name.to_string());
    let mut children = Vec::new();
    let can_descend = !already && max_depth.map(|d| depth < d).unwrap_or(true);
    if can_descend {
        if let Some(e) = entry {
            let mut dep_names = e.dependencies.clone();
            dep_names.sort();
            dep_names.dedup();
            for dep in dep_names {
                children.push(build_tree_node(
                    &dep,
                    resolution,
                    facts_by_name,
                    depth + 1,
                    max_depth,
                    visited,
                ));
            }
        }
    }
    TreeNode {
        name: name.to_string(),
        version,
        kind,
        tier,
        spec_compliance,
        proved,
        axioms,
        proof_holes,
        compiler_sha256,
        io_surface,
        dedup: already,
        dependencies: children,
    }
}

fn format_tree_badge(node: &TreeNode, show_io: bool) -> String {
    let badge = if !node.proved {
        "✘ unproved"
    } else if node.tier == "full_spec" {
        "★ full_spec"
    } else if node.tier == "strict" || node.tier == "full_functional" {
        "✔ functional"
    } else {
        "✔ proved"
    };
    let sha_part = node
        .compiler_sha256
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| format!(", sha:{}", &s[..s.len().min(8)]))
        .unwrap_or_default();
    let io_part = if show_io {
        if node.io_surface.pure_total {
            " [io:pure]".to_string()
        } else {
            let mut tags = Vec::new();
            if node.io_surface.unconfined > 0 {
                tags.push(format!("unconfined={}", node.io_surface.unconfined));
            }
            if node.io_surface.unsafe_blocks > 0 {
                tags.push(format!("unsafe={}", node.io_surface.unsafe_blocks));
            }
            if node.io_surface.extern_decls > 0 {
                tags.push(format!("extern={}", node.io_surface.extern_decls));
            }
            format!(" [io:{}]", tags.join(","))
        }
    } else {
        String::new()
    };
    let dedup_part = if node.dedup { " (*)" } else { "" };
    format!(
        "{} v{} [{} {}, {} axioms, {} holes{}]{}{}",
        node.name,
        node.version,
        badge,
        node.spec_compliance,
        node.axioms,
        node.proof_holes,
        sha_part,
        io_part,
        dedup_part
    )
}

fn print_tree_children(nodes: &[TreeNode], prefix: &str, show_io: bool) {
    let n = nodes.len();
    for (idx, node) in nodes.iter().enumerate() {
        let is_last = idx + 1 == n;
        let branch = if is_last { "└── " } else { "├── " };
        println!("{}{}{}", prefix, branch, format_tree_badge(node, show_io));
        let next_prefix = format!("{}{}", prefix, if is_last { "    " } else { "│   " });
        print_tree_children(&node.dependencies, &next_prefix, show_io);
    }
}

fn cmd_tree(max_depth: Option<usize>, show_io: bool, json: bool) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let m = Manifest::load(&root)?;
    let opts = lockfile::global_resolve_options();
    let mut lock = lockfile::LockStore::load(&root)?;
    let resolution = lock.resolve_all_with_options(&root, &m, opts)?;
    if !opts.is_locked() {
        lock.save(&root)?;
    }

    let mut facts_by_name = std::collections::BTreeMap::new();
    for (dep_name, dep_dir) in resolution.dep_paths() {
        let entry = resolution.entries.get(&dep_name);
        let version = entry
            .map(|e| e.version.clone())
            .unwrap_or_else(|| "0.0.0".to_string());
        let facts = audit::inspect_dep_dir(&dep_name, &version, &dep_dir, None).ok();
        let spec_rep = spec_strength::analyze_crate_spec_strength(&dep_dir);
        let spec_str = format!("{}/{}", spec_rep.full_spec_count, spec_rep.pub_fn_count);
        let proved = entry.map(|e| e.proved).unwrap_or(true)
            && facts.as_ref().map(|f| f.proved).unwrap_or(true);
        let tier = if !proved {
            "unproved".to_string()
        } else if spec_rep.pub_fn_count > 0 && spec_rep.is_fully_spec_verified() {
            "full_spec".to_string()
        } else {
            facts
                .as_ref()
                .map(|f| f.tier.clone())
                .unwrap_or_else(|| "proved".to_string())
        };
        let axioms = facts
            .as_ref()
            .map(|f| f.axioms.len())
            .unwrap_or_else(|| entry.map(|e| e.axioms as usize).unwrap_or(0));
        let holes = facts
            .as_ref()
            .map(|f| f.proof_holes)
            .unwrap_or_else(|| entry.map(|e| e.proof_holes as usize).unwrap_or(0));
        let csha = entry
            .and_then(|e| e.compiler_sha256.clone())
            .or_else(|| facts.as_ref().and_then(|f| f.compiler_sha256.clone()));
        let kind = facts
            .as_ref()
            .map(|f| f.kind.clone())
            .unwrap_or_else(|| "library".to_string());
        let io_surface = scan_io_surface(&dep_dir);
        facts_by_name.insert(
            dep_name,
            (tier, spec_str, proved, axioms, holes, csha, kind, io_surface),
        );
    }

    let root_spec = spec_strength::analyze_crate_spec_strength(&root);
    let root_tier = if root_spec.pub_fn_count > 0 && root_spec.is_fully_spec_verified() {
        "full_spec".to_string()
    } else {
        "proved".to_string()
    };
    let mut visited = std::collections::BTreeSet::new();
    visited.insert(m.seed.name.clone());
    let mut direct_deps: Vec<String> = m.dependencies.keys().cloned().collect();
    direct_deps.sort();
    let children = if max_depth == Some(0) {
        Vec::new()
    } else {
        direct_deps
            .iter()
            .map(|dep| build_tree_node(dep, &resolution, &facts_by_name, 1, max_depth, &mut visited))
            .collect()
    };

    let root_node = TreeNode {
        name: m.seed.name.clone(),
        version: m.seed.version.clone(),
        kind: m.seed.kind.as_str().to_string(),
        tier: root_tier,
        spec_compliance: format!("{}/{}", root_spec.full_spec_count, root_spec.pub_fn_count),
        proved: true,
        axioms: 0,
        proof_holes: 0,
        compiler_sha256: active_compiler_sha256_opt(),
        io_surface: scan_io_surface(&root),
        dedup: false,
        dependencies: children,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": 1,
                "policy": m.policy.level.as_str(),
                "tree": root_node,
            }))?
        );
    } else {
        println!(
            "{} (policy: {})",
            format_tree_badge(&root_node, show_io),
            m.policy.level.as_str()
        );
        if root_node.dependencies.is_empty() {
            println!("└── (no dependencies)");
        } else {
            print_tree_children(&root_node.dependencies, "", show_io);
        }
    }
    Ok(())
}

/// Parse a seed version spec in the form `name` or `name@version`.
///
/// Returns `(name, Some(version))` or `(name, None)` when no `@version` is present.
pub(crate) fn parse_seed_version_spec(spec: &str) -> Result<(String, Option<String>)> {
    let spec = spec.trim();
    if spec.is_empty() {
        bail!("empty seed spec");
    }
    if let Some((name, version)) = spec.split_once('@') {
        let name = name.trim();
        let version = version.trim();
        if name.is_empty() {
            bail!("seed name cannot be empty in `{}`", spec);
        }
        if version.is_empty() {
            bail!("version cannot be empty in `{}`", spec);
        }
        Ok((name.to_string(), Some(version.to_string())))
    } else {
        Ok((spec.to_string(), None))
    }
}

pub(crate) fn format_remote_capabilities(fallback_name: &str, caps: &serde_json::Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let sname = caps["seed"]
        .as_str()
        .or_else(|| caps["name"].as_str())
        .unwrap_or(fallback_name);
    let ver = caps["version"].as_str().unwrap_or("?");
    let _ = writeln!(out, "capabilities of `{sname}` v{ver}");
    let _ = writeln!(out, "----------------------------------------");

    let pure_confined = caps["is_pure_confined"].as_bool().unwrap_or(false);
    if pure_confined {
        let _ = writeln!(out, "  ✓ pure & confined");
    } else {
        let _ = writeln!(out, "  ⚠ has capabilities");
    }

    let cobj = &caps["capabilities"];
    let unconfined_count = cobj["unconfined_fns"].as_u64().unwrap_or(0);
    let unsafe_count = cobj["unsafe_blocks"].as_u64().unwrap_or(0);
    let extern_count = cobj["extern_fns"].as_u64().unwrap_or(0);
    let foreign_files = cobj["foreign_files"].as_array();
    let foreign_count = foreign_files.map(|a| a.len()).unwrap_or(0);

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  counts: {unconfined_count} unconfined, {unsafe_count} unsafe, {extern_count} extern, {foreign_count} foreign files"
    );

    if let Some(fns) = cobj["unconfined_fn_names"].as_array() {
        if !fns.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  #[unconfined] functions:");
            for fname in fns.iter().take(20) {
                if let Some(s) = fname.as_str() {
                    let _ = writeln!(out, "    - {s}");
                }
            }
            if fns.len() > 20 {
                let _ = writeln!(out, "    ... and {} more", fns.len() - 20);
            }
        }
    }

    if let Some(files) = foreign_files {
        if !files.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  foreign files:");
            for fpath in files.iter().take(20) {
                if let Some(s) = fpath.as_str() {
                    let _ = writeln!(out, "    - {s}");
                }
            }
            if files.len() > 20 {
                let _ = writeln!(out, "    ... and {} more", files.len() - 20);
            }
        }
    }

    let trans_pure = caps["transitive_pure_confined"].as_bool().unwrap_or(pure_confined);
    let _ = writeln!(out);
    let _ = writeln!(out, "  transitive_pure_confined: {trans_pure}");
    if let Some(deps) = caps["transitive_dependencies"].as_array() {
        if !deps.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  transitive dependencies ({}):", deps.len());
            for dep in deps.iter().take(20) {
                let dep_name = dep["seed"].as_str().unwrap_or("?");
                let dep_ver = dep["version"].as_str().unwrap_or("?");
                let dep_pure = dep["is_pure_confined"].as_bool().unwrap_or(false);
                let dep_status = dep["status"].as_str().unwrap_or(if dep_pure { "clean" } else { "has_capabilities" });
                let icon = if dep_pure { "✓" } else { "⚠" };
                let _ = writeln!(out, "    {icon} {dep_name} v{dep_ver} — {dep_status}");
            }
            if deps.len() > 20 {
                let _ = writeln!(out, "    ... and {} more", deps.len() - 20);
            }
        }
    }

    let _ = writeln!(out, "----------------------------------------");
    out
}

pub(crate) fn format_remote_contracts(fallback_name: &str, doc: &serde_json::Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let sname = doc["seed"].as_str().unwrap_or(fallback_name);
    let ver = doc["version"].as_str().unwrap_or("?");
    let status = doc["status"].as_str().unwrap_or("?");
    let _ = writeln!(out, "contracts of `{sname}` v{ver}");
    let _ = writeln!(out, "----------------------------------------");
    let _ = writeln!(out, "  status: {status}");

    let sum = &doc["summary"];
    let pub_fn_count = sum["pub_fn_count"].as_u64().unwrap_or(0);
    let full_spec_count = sum["full_spec_fn_count"].as_u64().unwrap_or(0);
    let bounds_only_count = sum["bounds_only_fn_count"].as_u64().unwrap_or(0);
    let vacuous_count = sum["vacuous_fn_count"].as_u64().unwrap_or(0);
    let contracted_count = sum["contracted_fn_count"].as_u64().unwrap_or(0);
    let unannotated_count = pub_fn_count.saturating_sub(contracted_count);

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  summary: {pub_fn_count} pub fns ({full_spec_count} full_spec, {bounds_only_count} bounds_only, {vacuous_count} vacuous, {unannotated_count} unannotated)"
    );

    if let Some(fns) = doc["functions"].as_array() {
        if !fns.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  public functions ({}):", fns.len());
            for fobj in fns.iter().take(30) {
                let fname = fobj["name"].as_str().unwrap_or("?");
                let strength = fobj["strength"].as_str().unwrap_or("?");
                let total = fobj["total"].as_bool().unwrap_or(false);
                let unconfined = fobj["unconfined"].as_bool().unwrap_or(false);

                let mut flags = Vec::new();
                if total {
                    flags.push("total");
                }
                if unconfined {
                    flags.push("unconfined");
                }
                let flag_str = if flags.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", flags.join(", "))
                };

                let _ = writeln!(out, "    {fname} — {strength}{flag_str}");

                if let Some(reqs) = fobj["requires"].as_array() {
                    if !reqs.is_empty() {
                        let _ = writeln!(out, "      requires:");
                        for r in reqs.iter().take(5) {
                            if let Some(s) = r.as_str() {
                                let _ = writeln!(out, "        {s}");
                            }
                        }
                        if reqs.len() > 5 {
                            let _ = writeln!(out, "        ... and {} more", reqs.len() - 5);
                        }
                    }
                }
                if let Some(ens) = fobj["ensures"].as_array() {
                    if !ens.is_empty() {
                        let _ = writeln!(out, "      ensures:");
                        for e in ens.iter().take(5) {
                            if let Some(s) = e.as_str() {
                                let _ = writeln!(out, "        {s}");
                            }
                        }
                        if ens.len() > 5 {
                            let _ = writeln!(out, "        ... and {} more", ens.len() - 5);
                        }
                    }
                }
            }
            if fns.len() > 30 {
                let _ = writeln!(out, "    ... and {} more", fns.len() - 30);
            }
        }
    }

    let _ = writeln!(out, "----------------------------------------");
    out
}

fn cmd_capabilities(
    path: Option<&Path>,
    remote: Option<&str>,
    registry_flag: Option<&str>,
    json: bool,
) -> Result<()> {
    // Check for conflict: both path and remote specified
    if let (Some(_), Some(_)) = (path, remote) {
        bail!("`--remote` and local path conflict: specify one or the other");
    }

    // Remote mode
    if let Some(remote_spec) = remote {
        let config = registry::Config::load();
        let url = registry::resolve_registry(registry_flag, Some(&config));
        let reg = registry::Registry::new(&url, registry::resolve_token(None, Some(&config)));

        let (name, version) = parse_seed_version_spec(remote_spec)?;
        let caps = reg.seed_capabilities(&name, version.as_deref())?;

        if json {
            println!("{}", serde_json::to_string_pretty(&caps)?);
            return Ok(());
        }

        print!("{}", format_remote_capabilities(&name, &caps));
        return Ok(());
    }

    // Local mode
    let start = match path {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().context("reading cwd")?,
    };
    let start = start
        .canonicalize()
        .with_context(|| format!("{} does not exist", start.display()))?;
    let root = manifest::find_manifest_dir(&start).with_context(|| {
        format!(
            "no maraca.toml (or Seed.toml) found at {} or any parent directory",
            start.display()
        )
    })?;
    let m = Manifest::load(&root)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&audit::capabilities_report(&root, &m))?);
        return Ok(());
    }

    let (root_caps, dep_caps) = audit::scan_capabilities_for_project(&root, &m);

    // Root summary: which dependencies introduce any capability.
    let mut inherited: Vec<String> = dep_caps
        .iter()
        .filter(|d| d.inspected && d.has_capabilities())
        .map(|d| d.name.clone())
        .collect();
    inherited.sort();
    let mut root_caps_full = root_caps;
    root_caps_full.inherited_from_deps = inherited;

    let all: Vec<audit::PackageCapabilities> =
        std::iter::once(root_caps_full.clone()).chain(dep_caps.iter().cloned()).collect();
    let totals = audit::compute_capability_totals(&all);

    println!("capabilities of `{}`", root_caps_full.name);
    println!("----------------------------------------");
    print_capability_line("root", &root_caps_full);
    if !root_caps_full.inherited_from_deps.is_empty() {
        println!(
            "  inherited from deps: {}",
            root_caps_full.inherited_from_deps.join(", ")
        );
    }
    if !dep_caps.is_empty() {
        println!();
        println!("dependencies:");
        for dep in &dep_caps {
            print_capability_line("dep", dep);
        }
    } else {
        println!();
        println!("dependencies: (none)");
    }
    println!("----------------------------------------");
    if totals.is_zero() && root_caps_full.inspected {
        println!("summary: pure Rattle (no IO/unsafe/FFI)");
    } else {
        let mut parts = Vec::new();
        if totals.unconfined > 0 {
            parts.push(format!("{} unconfined fn(s)", totals.unconfined));
        }
        if totals.unsafe_hits > 0 {
            parts.push(format!("{} unsafe hit(s)", totals.unsafe_hits));
        }
        if totals.extern_hits > 0 {
            parts.push(format!("{} extern hit(s)", totals.extern_hits));
        }
        if totals.foreign_files > 0 {
            parts.push(format!("{} foreign file(s)", totals.foreign_files));
        }
        if totals.uninspected_deps > 0 {
            parts.push(format!(
                "{} dep(s) unknown (not fetched)",
                totals.uninspected_deps
            ));
        }
        println!("summary: {}", parts.join(", "));
        if !root_caps_full.inherited_from_deps.is_empty() {
            println!("  inherited from deps: {}", root_caps_full.inherited_from_deps.join(", "));
        }
    }
    Ok(())
}

fn print_capability_line(label: &str, caps: &audit::PackageCapabilities) {
    let version = caps.version.as_deref().unwrap_or("?");
    let head = format!("{} {} v{}", label, caps.name, version);
    if !caps.inspected {
        println!("  {} — unknown (not fetched)", head);
        return;
    }
    if !caps.has_capabilities() {
        println!("  {} — pure Rattle (none)", head);
        return;
    }
    println!("  {} — {}", head, audit::capability_summary_short(caps));
    for hit in caps.unconfined_fns.iter().chain(&caps.unsafe_hits).chain(&caps.extern_hits) {
        println!("      - {} :: {}", hit.file, hit.symbol);
    }
    for file in &caps.foreign_files {
        println!("      - {} :: foreign file", file);
    }
}

fn cmd_lemmas(
    query: &str,
    for_goal: Option<&str>,
    scope_str: &str,
    limit: usize,
    json: bool,
) -> Result<()> {
    let scope = lemmas::LemmaScope::parse(scope_str).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid --scope `{}` (expected one of: all, toolchain, local, deps)",
            scope_str
        )
    })?;
    let cwd = std::env::current_dir()?;
    let report = if let Some(goal) = for_goal {
        lemmas::search_lemmas_for_goal(&cwd, goal, scope, limit)
    } else {
        lemmas::search_lemmas(&cwd, query, scope, limit)
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let mode_tag = if for_goal.is_some() { " · MePo goal ranking" } else { "" };
    println!(
        "maraca lemmas: {} match(es) across {} indexed declarations (scope: {}{})",
        report.total_matched, report.total_indexed, report.scope, mode_tag
    );
    if report.results.is_empty() {
        println!("  (no matching exported AnTT declarations)");
        return Ok(());
    }
    for (idx, item) in report.results.iter().enumerate() {
        let rel = item
            .relevance
            .map(|r| format!(" · score {:.3}", r))
            .unwrap_or_default();
        println!(
            "\n{}. [{} · {}{}] {}::{}",
            idx + 1,
            item.scope,
            item.kind,
            rel,
            item.module,
            item.name
        );
        println!("   {}", item.import_stmt);
        println!("   : {}", item.signature);
    }
    if report.total_matched > report.results.len() {
        println!(
            "\n… showing {} of {} matches (pass --limit {} to view more)",
            report.results.len(),
            report.total_matched,
            report.total_matched
        );
    }
    Ok(())
}

fn cmd_impact(members: &[String], json: bool) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let report = workspace::compute_impact(&root, members)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!(
        "maraca impact: {}/{} workspace member(s) require re-verification ({} skipped)",
        report.verify_order.len(),
        report.total_members,
        report.skipped.len()
    );
    println!("  changed : {}", report.changed.join(", "));
    if report.affected.is_empty() {
        println!("  affected: (none — leaf crate)");
    } else {
        println!("  affected: {}", report.affected.join(", "));
    }
    println!("\nTopological re-verification order:");
    for (idx, node) in report.verify_order.iter().enumerate() {
        let why = if node.direct_trigger {
            "changed".to_string()
        } else {
            format!("depends on {}", node.triggered_by.join(", "))
        };
        println!(
            "  {}. {} v{} [{}] ({})",
            idx + 1,
            node.name,
            node.version,
            node.kind,
            why
        );
    }
    Ok(())
}

fn cmd_doctor(json: bool) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let config = registry::Config::load();
    let reg_url = registry::resolve_registry(None, Some(&config));
    let tc = toolchain::active_toolchain_dir();
    let compiler_sha = tc
        .as_deref()
        .and_then(|d| verify::compiler_sha256(d).ok())
        .unwrap_or_default();
    let antt_core = verify::find_antt_core(tc.as_deref());
    let verified_planner = planner::active_planner_info();
    let manifest_dir = manifest::find_manifest_dir(&cwd);
    let manifest_file = manifest_dir
        .as_deref()
        .and_then(manifest::manifest_path)
        .map(|p| p.display().to_string());
    let lock_file = manifest_dir
        .as_deref()
        .and_then(manifest::lock_path);
    let locked_count = manifest_dir
        .as_deref()
        .and_then(|d| manifest::Lockfile::load(d).ok())
        .map(|l| l.seed.len())
        .unwrap_or(0);
    let policy_level = manifest_dir
        .as_deref()
        .and_then(|d| Manifest::load(d).ok())
        .map(|m| m.policy.level.as_str().to_string());

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "maraca_version": CLI_VERSION,
                "toolchain_active": tc.is_some(),
                "toolchain_dir": tc.as_ref().map(|p| p.display().to_string()),
                "compiler_sha256": compiler_sha,
                "antt_core_available": antt_core.is_some(),
                "antt_core_path": antt_core.as_ref().map(|p| p.display().to_string()),
                "verified_planner_active": verified_planner.is_some(),
                "verified_planner_path": verified_planner.as_ref().map(|(p, _)| p.display().to_string()),
                "verified_planner_version": verified_planner.as_ref().map(|(_, v)| v.clone()),
                "manifest_file": manifest_file,
                "lockfile": lock_file.as_ref().map(|p| p.display().to_string()),
                "locked_packages": locked_count,
                "policy_level": policy_level,
                "logged_in": config.token.is_some(),
                "registry": reg_url,
            }))?
        );
    } else {
        println!("maraca doctor (v{})", CLI_VERSION);
        match &tc {
            Some(d) => println!("  ✓ Rattle toolchain   : {} (sha256: {})", d.display(), &compiler_sha[..compiler_sha.len().min(12)]),
            None => println!("  ✗ Rattle toolchain   : not installed (run `maraca toolchain install 0.1.0`)"),
        }
        match &verified_planner {
            Some((p, v)) => println!("  ✓ Verified planner   : maraca_planner v{} ({}) [formally proved ELF]", v, p.display()),
            None => println!("  • Verified planner   : not installed (optional: run `maraca install maraca_planner`)"),
        }
        match &antt_core {
            Some(p) => println!("  ✓ Second kernel      : antt-core ({})", p.display()),
            None => println!("  • Second kernel      : antt-core not on PATH (optional for `--recheck-core`)"),
        }
        match (&manifest_file, &policy_level) {
            (Some(mf), Some(pl)) => println!("  ✓ Project manifest   : {} ([policy] level = \"{}\")", mf, pl),
            _ => println!("  • Project manifest   : none in current directory"),
        }
        match &lock_file {
            Some(lf) => println!("  ✓ Lockfile           : {} ({} locked package(s))", lf.display(), locked_count),
            None if manifest_file.is_some() => println!("  • Lockfile           : not generated yet (run `maraca lock`)"),
            None => {}
        }
        println!(
            "  {} Registry auth      : {} ({})",
            if config.token.is_some() { "✓" } else { "•" },
            if config.token.is_some() { "logged in" } else { "anonymous (read-only)" },
            reg_url
        );
    }
    Ok(())
}

fn cmd_lock(check: bool, json: bool) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let m = Manifest::load(&root)?;
    let mut opts = lockfile::global_resolve_options();
    if check {
        opts.locked = true;
    }
    let mut store = lockfile::LockStore::load(&root)?;
    let _res = store.resolve_all_with_options(&root, &m, opts)?;
    if !check && !opts.is_locked() {
        store.save(&root)?;
    }
    let lock_target = manifest::lock_path(&root).unwrap_or_else(|| manifest::lock_save_path(&root));
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "checked": check,
                "lockfile": lock_target.display().to_string(),
                "version": store.lock.version,
                "rattle_version": store.lock.rattle_version,
                "compiler_sha256": store.lock.compiler_sha256,
                "packages": store.lock.seed,
            }))?
        );
    } else if check {
        println!(
            "✓ {} is up-to-date ({} locked package(s), compiler sha256: {})",
            lock_target.display(),
            store.lock.seed.len(),
            store
                .lock
                .compiler_sha256
                .as_deref()
                .map(|s| &s[..s.len().min(12)])
                .unwrap_or("none")
        );
    } else {
        println!(
            "Locked {} package(s) into {} (compiler sha256: {})",
            store.lock.seed.len(),
            lock_target.display(),
            store
                .lock
                .compiler_sha256
                .as_deref()
                .map(|s| &s[..s.len().min(12)])
                .unwrap_or("none")
        );
    }
    Ok(())
}

fn cmd_update(
    registry_flag: &Option<String>,
    dry_run: bool,
    allow_weakening: bool,
    json: bool,
) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let mut m = Manifest::load(&root)?;
    let config = registry::Config::load();
    let reg_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&reg_url, config.token.clone());

    let mut lock = lockfile::LockStore::load(&root)?;
    let mut results = Vec::new();
    let mut blocked = Vec::new();
    let mut updated_count = 0usize;

    let dep_names: Vec<String> = m.dependencies.keys().cloned().collect();
    for dep_name in dep_names {
        let Some(dep) = m.dependencies.get(&dep_name).cloned() else {
            continue;
        };
        // Only check registry deps (skip path and git deps).
        if matches!(&dep, Dependency::Table(t) if t.path.is_some() || t.git.is_some()) {
            continue;
        }
        let current_ver = lock
            .lock
            .get(&dep_name)
            .map(|e| e.version.clone())
            .or_else(|| dep.version().map(|v| v.trim_start_matches(['^', '~', '=']).to_string()))
            .unwrap_or_default();
        let detail = match reg.seed_detail(&dep_name) {
            Ok(d) => d,
            Err(e) => {
                results.push(serde_json::json!({
                    "name": dep_name,
                    "status": "error",
                    "error": e.to_string()
                }));
                continue;
            }
        };
        let latest = detail.latest_version.clone();
        if current_ver == latest || current_ver.is_empty() {
            results.push(serde_json::json!({
                "name": dep_name,
                "current": current_ver,
                "latest": latest,
                "status": "up_to_date"
            }));
            continue;
        }

        // Post-update security-advisory warning (best-effort: never fails
        // `maraca update`; stderr only so `--json` stdout stays pure JSON).
        if let Ok(resp) = reg.seed_advisories(&dep_name) {
            let matching: Vec<String> = resp
                .advisories
                .iter()
                .filter(|a| audit::advisory_affects_version(a, &latest))
                .map(|a| a.id.clone())
                .collect();
            if !matching.is_empty() {
                eprintln!(
                    "warning: `{dep_name}@{latest}` is affected by {} security advisory(ies): {} (run `maraca audit --online --fix`)",
                    matching.len(),
                    matching.join(", ")
                );
            }
        }

        // Contract-aware upgrade check!
        let tmp = std::env::temp_dir().join(format!(
            "maraca-update-{}-{}",
            dep_name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let d_old = tmp.join("old");
        let d_new = tmp.join("new");
        fs::create_dir_all(&d_old)?;
        fs::create_dir_all(&d_new)?;
        let (b_old, _) = reg.download_seed(&dep_name, &current_ver)?;
        let (b_new, _) = reg.download_seed(&dep_name, &latest)?;
        archive::extract_tar_gz(&b_old, &d_old)?;
        archive::extract_tar_gz(&b_new, &d_new)?;
        let s_old = diff::snapshot_package_dir(&d_old)?;
        let s_new = diff::snapshot_package_dir(&d_new)?;
        // Capability-gain check (stderr only: never pollutes `--json` stdout).
        let caps_old = audit::scan_package_capabilities(&dep_name, Some(current_ver.clone()), &d_old, false);
        let caps_new = audit::scan_package_capabilities(&dep_name, Some(latest.clone()), &d_new, false);
        let old_totals = audit::capability_totals_for(&caps_old);
        let new_totals = audit::capability_totals_for(&caps_new);
        let gained = audit::CapabilityTotals::gains(&old_totals, &new_totals);
        if !gained.is_zero() {
            eprintln!(
                "warning: capability gain in `{}` ({} -> {}): {} (run `maraca capabilities` to inspect)",
                dep_name, current_ver, latest, gained.describe()
            );
        }
        let _ = fs::remove_dir_all(&tmp);

        let diff_rep = diff::diff_snapshots(&dep_name, &current_ver, &latest, &s_old, &s_new);
        if diff_rep.has_weakening && !allow_weakening {
            blocked.push(format!("{} ({} -> {})", dep_name, current_ver, latest));
            if !json {
                diff::print_diff_report(&diff_rep);
            }
            results.push(serde_json::json!({
                "name": dep_name,
                "current": current_ver,
                "latest": latest,
                "status": "blocked_contract_weakening",
                "diff": diff_rep
            }));
            continue;
        }

        if !dry_run {
            let new_dep = match dep {
                Dependency::Simple(_) => Dependency::Simple(latest.clone()),
                Dependency::Table(mut t) => {
                    t.version = Some(latest.clone());
                    Dependency::Table(t)
                }
            };
            m.add_dependency(&dep_name, new_dep);
            updated_count += 1;
        }
        results.push(serde_json::json!({
            "name": dep_name,
            "current": current_ver,
            "latest": latest,
            "status": if dry_run { "would_update" } else { "updated" },
            "has_weakening": diff_rep.has_weakening
        }));
    }

    if !dry_run && updated_count > 0 {
        m.save(&root)?;
        let res = lock.resolve_all(&root, &m)?;
        enforce_workspace_policy(&root, &m, &res)?;
        lock.save(&root)?;
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": dry_run,
                "updated": updated_count,
                "blocked": blocked,
                "dependencies": results
            }))?
        );
    } else {
        for r in &results {
            println!(
                "  {} ({} -> {}): {}",
                r["name"].as_str().unwrap_or(""),
                r["current"].as_str().unwrap_or("-"),
                r["latest"].as_str().unwrap_or("-"),
                r["status"].as_str().unwrap_or("")
            );
        }
        if !blocked.is_empty() {
            bail!(
                "contract weakening blocked {} upgrade(s): {}",
                blocked.len(),
                blocked.join(", ")
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn cmd_verify(
    json: bool,
    brief: bool,
    skip_bazel: bool,
    no_gen: bool,
    regen: bool,
    recheck_std: bool,
    recheck_core: bool,
    run_mutate: bool,
    max_mutants: usize,
    require_couplet: bool,
    no_couplet: bool,
) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no Seed.toml found in this directory or any parent")?;
    let m = Manifest::load(&root)?;

    let use_native = !skip_bazel
        && !recheck_std
        && toolchain::active_toolchain_dir()
            .map(|d| native::can_use_native(&d, &root, &m))
            .unwrap_or(false);

    let resolution = if (skip_bazel && no_gen) || use_native {
        let mut lock = lockfile::LockStore::load(&root)?;
        let res = lock.resolve_all(&root, &m)?;
        if m.policy.is_default() && m.toolchain.require_proved {
            lockfile::check_proved(&res, &root)?;
        }
        enforce_workspace_policy(&root, &m, &res)?;
        lock.save(&root)?;
        res
    } else {
        ensure_workspace_inner(&root, &m, no_gen, regen, !json && !brief)?
    };

    // Static audit.
    let audit = verify::audit_project(&root)?;

    // Build + prove + test (native zero-Bazel engine on Linux x86-64, or Bazel fallback).
    let mut build_ok = true;
    let mut test_ok = true;
    let mut tests_passed = 0u32;
    let mut failures = Vec::new();
    if !skip_bazel && use_native {
        let rattle_dir = toolchain::active_toolchain_dir().context("no active toolchain")?;
        let res = native::run_native(
            &root,
            &m,
            &resolution,
            &rattle_dir,
            true,
            true,
            !json && !brief,
        )?;
        tests_passed = res.tests_passed;
        if !res.ok {
            build_ok = res.tests_failed > 0;
            test_ok = false;
            if brief && !json {
                let diag = verify::extract_brief_diagnostics(&res.output);
                let lemma_hints = verify::format_mepo_goal_hints(&root, &res.output, 3, 5);
                if !diag.is_empty() {
                    eprintln!("{}{}", diag, lemma_hints);
                } else {
                    eprint!("{}", res.output);
                }
            } else if !json {
                eprint!("{}", res.output);
            }
            if !build_ok {
                failures.push("rattle build/proof check failed".to_string());
            } else {
                failures.push(format!("{} test(s) failed", res.tests_failed));
            }
        }
    } else if !skip_bazel {
        let bazel_bin = bazel::find_bazel()?;
        let bazel_str = bazel_bin.to_string_lossy().to_string();
        let extra_env = bazel::bazel_extra_env();
        if !json && !brief {
            if let Some(home) = registry::user_home_dir() {
                let cache = home.join(".cache/maraca-bazel");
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
                let lemma_hints = verify::format_mepo_goal_hints(&root, &out, 3, 5);
                if !diag.is_empty() {
                    eprintln!("{diag}{lemma_hints}");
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

    if recheck_core && build_ok {
        let tc = toolchain::active_toolchain_dir();
        match verify::recheck_with_antt_core(&root, tc.as_deref()) {
            Ok((n, summary)) => {
                if !json && !brief {
                    println!(
                        "antt-core second-kernel recheck PASSED ✓ ({} cache dir(s))",
                        n
                    );
                    for line in summary.lines().filter(|l| l.starts_with("note:")) {
                        println!("  {}", line);
                    }
                }
            }
            Err(e) => {
                build_ok = false;
                failures.push(format!("antt-core recheck failed: {}", e));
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

    let spec_rep = spec_strength::analyze_crate_spec_strength(&root);
    if m.policy.level == manifest::TrustLevel::FullSpec
        && m.seed.kind != manifest::SeedKind::Root
        && !spec_rep.is_fully_spec_verified()
    {
        failures.push(format!(
            "policy `full_spec` requires 100% value-level mathematical contracts ({}/{} full_spec)",
            spec_rep.full_spec_count, spec_rep.pub_fn_count
        ));
    }
    let mutation_rep = if run_mutate && build_ok && proved {
        if let Some(ref tc_dir) = rattle_dir {
            if !json {
                eprintln!("Running AnTT proof-level mutation testing (up to {} mutants)...", max_mutants);
            }
            let mr = mutate::run_proof_mutation(&root, &m, &resolution, tc_dir, max_mutants, json)?;
            if mr.survived > 0 {
                failures.push(format!(
                    "proof mutation testing: {}/{} sabotaged mutant(s) survived AnTT (contracts too weak)",
                    mr.survived, mr.total_mutants
                ));
            }
            Some(mr)
        } else {
            None
        }
    } else {
        None
    };

    // Run Couplet (github.com/notrabbits/rattle-couplet) by default whenever installed
    // alongside the active toolchain (and not skipped via --no-couplet or --skip-bazel).
    // Explicit --couplet requires Couplet to be installed and fails if unavailable.
    let mut couplet_skip_note: Option<String> = None;
    let couplet_rep = if !no_couplet && !skip_bazel && build_ok && proved && m.seed.kind != SeedKind::Root {
        if let Some(ref tc_dir) = rattle_dir {
            let has_couplet = couplet::find_couplet_dir(tc_dir).is_some();
            if has_couplet || require_couplet {
                if !json && !brief {
                    eprintln!("Running Couplet formal contract-uniqueness check (github.com/notrabbits/rattle-couplet)...");
                }
                match couplet::run_couplet(&root, &m, &resolution, tc_dir) {
                    Ok(cr) => {
                        if !cr.passes_highest_tier() {
                            failures.push(format!(
                                "Couplet uniqueness check failed: {} COUPLET (loose), {} WRITER'S BLOCK (impossible), {} DRAFT(no_input/no_answer){}",
                                cr.couplets + cr.revised,
                                cr.impossible,
                                cr.draft_no_input + cr.draft_no_answer,
                                if cr.note.is_empty() { String::new() } else { format!(" ({})", cr.note) }
                            ));
                        } else if require_couplet && !cr.is_strict_pass() {
                            failures.push(format!(
                                "Couplet strict check (--couplet) did not pass: {}/{} ONE-LINER, {} DRAFT, {} unread_public (DRAFT/unread_public is not a pass)",
                                cr.one_liners,
                                cr.checked_fns,
                                cr.draft_undecided + cr.draft_unsupported,
                                cr.unread_public
                            ));
                        }
                        Some(cr)
                    }
                    Err(e) if require_couplet => return Err(e),
                    Err(e) => {
                        let first_line = e.to_string().lines().next().unwrap_or("error").to_string();
                        failures.push(format!(
                            "Couplet errored (not a pass): {first_line} (pass --no-couplet to bypass locally)"
                        ));
                        couplet_skip_note = Some(format!("error — NOT checked ({first_line})"));
                        None
                    }
                }
            } else {
                couplet_skip_note = Some(
                    "not installed locally (clone https://github.com/notrabbits/rattle-couplet into <toolchain>/playground/couplet; checked automatically server-side on `maraca publish`)"
                        .to_string(),
                );
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let rg_rep = rattle_guard::run_rattle_guard(&root);
    if let Some(ref rg) = rg_rep {
        for f in &rg.trojan_findings {
            failures.push(format!(
                "rattle-guard Trojan Source [{}]: {}:{} — {}",
                f.rule_id, f.file, f.line, f.message
            ));
        }
    }

    let (cert_tier, cert_tier_label) = if !proved {
        ("unproved_bin".to_string(), "Compiled (Unproved)".to_string())
    } else if m.seed.kind == SeedKind::Root {
        ("proof_root".to_string(), "AnTT Proof Library".to_string())
    } else if m.seed.kind == SeedKind::Bin && spec_rep.pub_fn_count == 0 {
        ("verified_bin".to_string(), "Verified Binary".to_string())
    } else if couplet_rep.as_ref().map(|cr| cr.impossible > 0).unwrap_or(false) {
        (
            "partial_spec".to_string(),
            "Partial (Couplet: Impossible Contract)".to_string(),
        )
    } else if couplet_rep.as_ref().map(|cr| !cr.passes_highest_tier()).unwrap_or(false) {
        (
            "partial_spec".to_string(),
            "Partial (Couplet: Non-Unique Spec)".to_string(),
        )
    } else if rg_rep.as_ref().map(|rg| rg.has_blocking()).unwrap_or(false) {
        (
            "partial_spec".to_string(),
            "Partial (rattle-guard)".to_string(),
        )
    } else if mutation_rep.as_ref().map(|mr| mr.survived > 0).unwrap_or(false) {
        (
            "partial_spec".to_string(),
            "Partial (Mutant Survived)".to_string(),
        )
    } else {
        (spec_rep.proof_tier.clone(), spec_rep.proof_tier_label.clone())
    };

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
        verified_at: Timestamp::now().to_string(),
        build_ok,
        test_ok,
        proof_tier: cert_tier,
        proof_tier_label: cert_tier_label,
        failures: failures.clone(),
    };

    if json {
        let mut val = serde_json::to_value(&cert)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("spec_strength".to_string(), serde_json::to_value(&spec_rep)?);
            if let Some(ref mr) = mutation_rep {
                obj.insert("mutation".to_string(), serde_json::to_value(mr)?);
            }
            if let Some(ref cr) = couplet_rep {
                obj.insert("couplet".to_string(), serde_json::to_value(cr)?);
            }
            if let Some(ref rg) = rg_rep {
                obj.insert("rattle_guard".to_string(), serde_json::to_value(rg)?);
            }
        }
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        print!("{}", verify::render_certificate(&cert));
        print_spec_strength_summary(&spec_rep);
        if let Some(ref mr) = mutation_rep {
            print_mutation_summary(mr);
        }
        if let Some(ref cr) = couplet_rep {
            couplet::print_couplet_summary(cr);
        } else if let Some(ref note) = couplet_skip_note {
            println!("  couplet          : {}", note);
        }
        if let Some(ref rg) = rg_rep {
            rattle_guard::print_rattle_guard_summary(rg);
        }
    }

    if !cert.is_valid() {
        bail!("verification failed");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// search / info
// ---------------------------------------------------------------------------

fn cmd_advisories(
    seed: Option<&str>,
    severity: Option<&str>,
    registry_flag: &Option<String>,
    json: bool,
) -> Result<()> {
    // Validate severity locally so bad input fails fast, without an HTTP round-trip.
    const VALID_SEVERITIES: &[&str] = &[
        "critical",
        "high",
        "medium",
        "low",
        "informational",
    ];
    if let Some(s) = severity {
        let norm = s.trim().to_ascii_lowercase();
        if !VALID_SEVERITIES.contains(&norm.as_str()) {
            bail!(
                "invalid severity `{}`; expected one of: {}",
                s,
                VALID_SEVERITIES.join(", ")
            );
        }
    }

    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, registry::resolve_token(None, Some(&config)));
    let report = reg.list_advisories(seed, severity)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    // Human-readable output.
    let scope = report.get("scope").and_then(|v| v.as_str()).unwrap_or("registry-wide");
    let total = report.get("total_active").and_then(|v| v.as_u64()).unwrap_or(0);
    let severity_filter = report
        .get("severity_filter")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let seed_name = report.get("seed").and_then(|v| v.as_str()).map(|s| s.to_string());

    match &seed_name {
        Some(name) => println!("maraca advisories {}", name),
        None => println!("maraca advisories"),
    }
    if let Some(filter) = &severity_filter {
        println!("  (filtered to severity: {})", filter);
    }
    println!();

    if total == 0 {
        println!("  ✓ 0 active security advisories");
        return Ok(());
    }

    // Summary counts line (from the JSON payload's `active_severities.counts`).
    let counts = report
        .get("active_severities")
        .and_then(|v| v.get("counts"))
        .and_then(|v| v.as_array());
    if let Some(list) = counts {
        let parts: Vec<String> = list
            .iter()
            .filter_map(|c| {
                let sev = c.get("severity").and_then(|v| v.as_str())?;
                let n = c.get("count").and_then(|v| v.as_u64())?;
                Some(format!("{n} {sev}"))
            })
            .collect();
        if !parts.is_empty() {
            println!("  active: {}", parts.join(", "));
            println!();
        }
    }

    println!(
        "  {:<15} {:<20} {:<20} {:<15} {:<20} {:<20}  {}",
        "SEVERITY", "ID", "SEED", "AFFECTED", "PATCHED", "CVE", "SUMMARY"
    );
    println!(
        "  {:<15} {:<20} {:<20} {:<15} {:<20} {:<20}  {}",
        "---------", "--------------------", "--------------------", "---------------", "--------------------", "--------------------", "-------"
    );
    if let Some(list) = report.get("advisories").and_then(|v| v.as_array()) {
        for a in list {
            let sev = a.get("severity").and_then(|v| v.as_str()).unwrap_or("?");
            let id = a.get("id").and_then(|v| v.as_str()).unwrap_or("?");
            let seed_label = a
                .get("seed")
                .and_then(|v| v.as_str())
                .unwrap_or("(registry)");
            let affected = a
                .get("affected_versions")
                .and_then(|v| v.as_str())
                .unwrap_or("*");
            let patched = a
                .get("patched_versions")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let cve = a
                .get("cve_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let summary = a
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            println!(
                "  [{:<13}] {:<20} {:<20} {:<15} -> {:<18} ({:<18}) — {}",
                sev,
                id,
                seed_label,
                affected,
                patched,
                cve,
                truncate(summary, 60)
            );
        }
    }

    // Trailing footer with total + registry URL, so scripts and humans get the same numbers.
    println!();
    let scope_label = match scope {
        "seed" => format!("seed `{}`", seed_name.as_deref().unwrap_or("?")),
        _ => "registry-wide".to_string(),
    };
    println!("  {} advisory(ies) [{}] at {}", total, scope_label, url);
    Ok(())
}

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
        if !resp.suggestions.is_empty() {
            println!("did you mean: {}?", resp.suggestions.join(", "));
        }
        return Ok(());
    }
    println!("{:<24} {:<10} {:<18} {:>9}  {}", "NAME", "VERSION", "PROOF TIER", "DOWNLOADS", "DESCRIPTION");
    for s in &resp.seeds {
        let tier = registry::format_proof_tier_compact(
            s.verified,
            &s.proof_tier,
            &s.proof_tier_label,
        );
        println!(
            "{:<24} {:<10} {:<18} {:>9}  {}",
            s.name,
            s.latest_version,
            tier,
            s.downloads,
            truncate(&s.description, 38)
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

fn render_score_bar(score: u64, max: u64, width: usize) -> String {
    let filled = if max == 0 {
        0
    } else {
        ((score.min(max) * width as u64) + max / 2) / max
    } as usize;
    let filled = filled.min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}

fn cmd_score(name: &str, registry_flag: &Option<String>, json: bool) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, registry::resolve_token(None, Some(&config)));
    let sc = reg.seed_score(name)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&sc)?);
        return Ok(());
    }
    let sname = sc["seed"].as_str().unwrap_or(name);
    let ver = sc["version"].as_str().unwrap_or("?");
    let score = sc["score"].as_u64().unwrap_or(0);
    let max_score = sc["max_score"].as_u64().unwrap_or(100);
    let grade = sc["grade"].as_str().unwrap_or("-");
    let tier = sc["proof_tier"].as_str().unwrap_or("-");
    println!(
        "{} v{} — Quality Score: {}/{} (Grade {}) [tier: {}]",
        sname, ver, score, max_score, grade, tier
    );
    let dims = [
        ("Verification", "verification"),
        ("Audit & Closure", "audit"),
        ("Rigor & Benches", "rigor"),
        ("Ecosystem", "ecosystem"),
    ];
    for (label, key) in dims {
        let d = &sc["dimensions"][key];
        let ds = d["score"].as_u64().unwrap_or(0);
        let dm = d["max"].as_u64().unwrap_or(1);
        let summary = d["summary"].as_str().unwrap_or("");
        println!(
            "  {:<16} {:>2}/{:<2}  [{}]  {}",
            label,
            ds,
            dm,
            render_score_bar(ds, dm, 16),
            summary
        );
    }
    println!(
        "  Badge: {}/badge/{}.svg?metric=score",
        url.trim_end_matches('/'),
        sname
    );
    Ok(())
}

fn cmd_rankings(
    sort: &str,
    tier: Option<&str>,
    kind: Option<&str>,
    query: Option<&str>,
    limit: usize,
    registry_flag: &Option<String>,
    json: bool,
) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, registry::resolve_token(None, Some(&config)));
    let resp = reg.rankings(sort, tier, kind, query, limit)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }
    let total = resp["total"].as_u64().unwrap_or(0);
    let items = resp["rankings"]
        .as_array()
        .or_else(|| resp["seeds"].as_array());
    println!(
        "maraca.dev rankings (sort={}, total={})",
        sort, total
    );
    let Some(list) = items else {
        println!("  (no results)");
        return Ok(());
    };
    if list.is_empty() {
        println!("  (no matching seeds)");
        return Ok(());
    }
    println!(
        "  {:>3}  {:<32} {:<8} {:<8} {:<18} {:>9}",
        "#", "SEED", "VERSION", "SCORE", "TIER", "DOWNLOADS"
    );
    for (i, item) in list.iter().enumerate() {
        let rank = item["rank"].as_u64().unwrap_or((i + 1) as u64);
        let name = item["name"].as_str().unwrap_or("?");
        let ver = item["latest_version"]
            .as_str()
            .or_else(|| item["version"].as_str())
            .unwrap_or("?");
        let score = item["score"].as_u64().unwrap_or(0);
        let grade = item["grade"].as_str().unwrap_or("-");
        let t = item["proof_tier"].as_str().unwrap_or("-");
        let dl = item["downloads"].as_u64().unwrap_or(0);
        let name_trunc = if name.len() > 32 {
            format!("{}…", &name[..31])
        } else {
            name.to_string()
        };
        println!(
            "  {:>3}  {:<32} {:<8} {:>2} ({:<2})  {:<18} {:>9}",
            rank, name_trunc, ver, score, grade, t, dl
        );
    }
    Ok(())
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
                Some(vf) => {
                    let tier = registry::format_proof_tier_compact(
                        vf.proved,
                        &vf.proof_tier,
                        &vf.proof_tier_label,
                    );
                    format!("{} [{}]", v.version, tier)
                }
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

fn cmd_inspect(name: &str, registry_flag: &Option<String>, json: bool, contracts: bool) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, registry::resolve_token(None, Some(&config)));

    // If --contracts, fetch and display the contracts document
    if contracts {
        let (name_base, version) = parse_seed_version_spec(name)?;
        let doc = reg.seed_contracts(&name_base, version.as_deref())?;

        if json {
            println!("{}", serde_json::to_string_pretty(&doc)?);
            return Ok(());
        }

        print!("{}", format_remote_contracts(&name_base, &doc));
        return Ok(());
    }

    // Default mode: inspect interface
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
    let tier_str = iface["proof_summary"]["proof_tier"].as_str().unwrap_or("");
    let tier_lbl = iface["proof_summary"]["proof_tier_label"].as_str().unwrap_or("");
    let proved = iface["verification"]["proved"].as_bool().unwrap_or(vt);
    let tier_compact = registry::format_proof_tier_compact(proved, tier_str, tier_lbl);
    println!(
        "{} v{} ({})  [{}{}]",
        sname,
        ver,
        kind,
        tier_compact,
        if vt { " · closure verified" } else { "" }
    );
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

fn detect_hardware() -> (String, String, u32, String) {
    let arch = std::env::consts::ARCH.to_string();
    let os = std::env::consts::OS.to_string();
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let cpu = if cfg!(target_os = "linux") {
        fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|txt| {
                txt.lines()
                    .find(|l| l.starts_with("model name"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_string())
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{} CPU", arch))
    } else if cfg!(target_os = "macos") {
        ProcCommand::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Apple Silicon ({})", arch))
    } else {
        format!("{} CPU", arch)
    };
    (cpu, arch, cores, os)
}

#[allow(clippy::too_many_arguments)]
fn cmd_bench(
    seed_flag: Option<&str>,
    version_flag: Option<&str>,
    function_flag: Option<&str>,
    ns_flag: Option<f64>,
    label_flag: Option<&str>,
    throughput_flag: Option<f64>,
    baseline_flag: Option<&str>,
    baseline_ns_flag: Option<f64>,
    from_json_flag: Option<&Path>,
    notes_flag: Option<&str>,
    publish: bool,
    registry_flag: &Option<String>,
    token_flag: &Option<String>,
    json: bool,
) -> Result<()> {
    let local_manifest = manifest::find_manifest_dir(&std::env::current_dir()?)
        .and_then(|d| Manifest::load(&d).ok().map(|m| (d, m)));

    let seed_name = match seed_flag {
        Some(s) => s.to_string(),
        None => local_manifest
            .as_ref()
            .map(|(_, m)| m.seed.name.clone())
            .context("pass `--seed <name>` or run inside a seed directory with Seed.toml")?,
    };
    let seed_version = match version_flag {
        Some(v) => v.to_string(),
        None => local_manifest
            .as_ref()
            .filter(|(_, m)| m.seed.name == seed_name)
            .map(|(_, m)| m.seed.version.clone())
            .unwrap_or_default(),
    };

    let mut entries: Vec<registry::BenchmarkEntry> = Vec::new();
    if let Some(path) = from_json_flag {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading benchmark JSON {}", path.display()))?;
        entries = serde_json::from_str(&raw)
            .with_context(|| format!("parsing benchmark entries array from {}", path.display()))?;
    } else if let (Some(fn_name), Some(ns_val)) = (function_flag, ns_flag) {
        let speedup_x = baseline_ns_flag.map(|b| (b / ns_val * 100.0).round() / 100.0);
        entries.push(registry::BenchmarkEntry {
            function: fn_name.to_string(),
            label: label_flag.unwrap_or("").to_string(),
            ns_per_op: ns_val,
            throughput_mb_s: throughput_flag,
            baseline_name: baseline_flag.unwrap_or("").to_string(),
            baseline_ns_per_op: baseline_ns_flag,
            speedup_x,
        });
    } else if let Some((root, m)) = &local_manifest {
        let bench_rt = root.join("benches/bench.rt");
        if !bench_rt.is_file() {
            bail!(
                "no benches/bench.rt found in {}. Either create benches/bench.rt emitting `BENCH <fn> <ns_per_op> [mb_s]`, or pass `--fn <name> --ns <ns>` / `--from-json <file>`.",
                root.display()
            );
        }
        // Stage a temporary O3 binary workspace depending on the local seed and run benches/bench.rt.
        let tmp = registry::maraca_home()
            .join("bench-build")
            .join(&m.seed.name);
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src"))?;
        fs::copy(&bench_rt, tmp.join("src/main.rt"))?;
        let mut bm = Manifest::new(&format!("{}_bench", m.seed.name), SeedKind::Bin);
        bm.seed.o3 = true;
        bm.seed.proved = Some(false);
        bm.toolchain.require_proved = false;
        bm.add_dependency(
            &m.seed.name,
            Dependency::Table(manifest::DepTable {
                version: None,
                registry: None,
                path: Some(root.display().to_string()),
                ..Default::default()
            }),
        );
        bm.save(&tmp)?;
        let bin = if let Some(rattle_dir) = toolchain::active_toolchain_dir()
            .filter(|d| native::can_use_native(d, &tmp, &bm))
        {
            let resolution = ensure_workspace_inner(&tmp, &bm, true, false, false)?;
            let res = native::run_native(&tmp, &bm, &resolution, &rattle_dir, false, false, false)?;
            if !res.ok {
                eprint!("{}", res.output);
                bail!("building benchmark harness failed");
            }
            res.binary_path
                .context("benchmark build produced no executable")?
        } else {
            ensure_workspace_inner(&tmp, &bm, false, true, false)?;
            let bazel_bin = bazel::find_bazel()?;
            let extra_env = bazel::bazel_extra_env();
            let target = format!("//:{}", bm.seed.name);
            let (ok, out) = verify::run_stream_capture_env(
                &tmp,
                &bazel_bin.to_string_lossy(),
                &["build", &target],
                &extra_env,
                false,
            )?;
            if !ok {
                eprint!("{}", out);
                bail!("building benchmark harness failed");
            }
            tmp.join("bazel-bin").join(&bm.seed.name)
        };
        let run_out = ProcCommand::new(&bin)
            .output()
            .with_context(|| format!("running {}", bin.display()))?;
        if !run_out.status.success() {
            bail!(
                "benchmark harness failed: {}",
                String::from_utf8_lossy(&run_out.stderr)
            );
        }
        for line in String::from_utf8_lossy(&run_out.stdout).lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[0] == "BENCH" {
                if let Ok(ns_val) = parts[2].parse::<f64>() {
                    let mb = parts.get(3).and_then(|s| s.parse::<f64>().ok());
                    let base_name = parts.get(4).copied().unwrap_or("").to_string();
                    let base_ns = parts.get(5).and_then(|s| s.parse::<f64>().ok());
                    let speedup = base_ns.map(|b| (b / ns_val * 100.0).round() / 100.0);
                    entries.push(registry::BenchmarkEntry {
                        function: parts[1].to_string(),
                        label: String::new(),
                        ns_per_op: ns_val,
                        throughput_mb_s: mb,
                        baseline_name: base_name,
                        baseline_ns_per_op: base_ns,
                        speedup_x: speedup,
                    });
                }
            }
        }
    } else {
        bail!("pass `--fn <name> --ns <ns>`, `--from-json <file>`, or run in a seed directory containing `benches/bench.rt`");
    }

    if entries.is_empty() {
        bail!("no benchmark entries collected");
    }

    let (hardware_cpu, hardware_arch, hardware_cores, hardware_os) = detect_hardware();
    let compiler_sha256 = toolchain::active_toolchain_dir()
        .and_then(|d| {
            let p1 = d.join("build/rattle");
            let p2 = d.join("rattle/build/native/rattle");
            if p1.is_file() {
                archive::hash_file(&p1).ok()
            } else if p2.is_file() {
                archive::hash_file(&p2).ok()
            } else {
                None
            }
        })
        .unwrap_or_default();

    let payload = registry::SubmitBenchmarkRequest {
        seed_version: seed_version.clone(),
        hardware_cpu: hardware_cpu.clone(),
        hardware_arch: hardware_arch.clone(),
        hardware_cores,
        hardware_os: hardware_os.clone(),
        compiler_sha256: compiler_sha256.clone(),
        notes: notes_flag.unwrap_or("").to_string(),
        entries: entries.clone(),
    };

    if !json {
        println!(
            "Benchmark: {} {} ({} · {} · {} cores · {})",
            seed_name,
            if seed_version.is_empty() { "latest" } else { &seed_version },
            hardware_cpu,
            hardware_arch,
            hardware_cores,
            hardware_os
        );
        for e in &entries {
            let sp = match (e.speedup_x, e.baseline_name.is_empty()) {
                (Some(x), false) => format!("  ({:.2}x vs {})", x, e.baseline_name),
                (Some(x), true) => format!("  ({:.2}x)", x),
                _ => String::new(),
            };
            let tp = e
                .throughput_mb_s
                .map(|m| format!("  [{:.1} MB/s]", m))
                .unwrap_or_default();
            println!("  {:28} {:12.2} ns/op{}{}", e.function, e.ns_per_op, tp, sp);
        }
    }

    if publish {
        let config = registry::Config::load();
        let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
        let token = registry::resolve_token(token_flag.as_deref(), Some(&config));
        if token.is_none() {
            bail!(
                "publishing benchmarks requires an API token. Run `maraca login` (get a token at {}/#/tokens) or pass `--token` / `MARACA_TOKEN`.",
                url
            );
        }
        let reg = registry::Registry::new(&url, token);
        let resp = reg.submit_benchmark(&seed_name, &payload)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
        } else {
            println!(
                "\nPublished {} benchmark entry(s) for `{}` -> {}/#/seeds/{}",
                entries.len(),
                seed_name,
                url,
                seed_name
            );
        }
    } else if json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("\n(dry run — pass `--publish` with an API token to submit to maraca.dev)");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// publish (seed)
// ---------------------------------------------------------------------------

fn cmd_publish(
    registry_flag: &Option<String>,
    token_flag: &Option<String>,
    oidc: bool,
    dir: Option<&Path>,
    skip_verify: bool,
    _rattle_dir_flag: Option<&Path>,
    json: bool,
) -> Result<()> {
    let root = match dir {
        Some(d) => {
            let d = manifest::find_manifest_dir(d)
                .or_else(|| if manifest::manifest_path(d).is_some() { Some(d.to_path_buf()) } else { None })
                .with_context(|| format!("no maraca.toml (or Seed.toml) found at {}", d.display()))?;
            d
        }
        None => manifest::find_manifest_dir(&std::env::current_dir()?)
            .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?,
    };
    let m = Manifest::load(&root)?;
    manifest::validate_publish_name(&m.seed.name)?;
    let desc = m.seed.description.trim();
    let default_placeholder = format!("A verified Rattle {} seed: {}", m.seed.kind.as_str(), m.seed.name);
    if desc.len() < 10 || desc.eq_ignore_ascii_case(&default_placeholder) {
        bail!(
            "please set a real `description` (>= 10 characters) in maraca.toml before publishing."
        );
    }
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let token = if oidc {
        let audience = std::env::var("MARACA_OIDC_AUDIENCE").unwrap_or_else(|_| url.clone());
        let jwt = registry::request_github_actions_oidc_jwt(&audience)?;
        let anon_reg = registry::Registry::new(&url, None);
        let ex = anon_reg
            .exchange_github_oidc(&jwt, &m.seed.name)
            .with_context(|| format!("exchanging GitHub Actions OIDC JWT at {url}"))?;
        if !json {
            println!(
                "authenticated via GitHub Actions OIDC ({}, expires {})",
                ex.repository, ex.expires_at
            );
        }
        Some(ex.token)
    } else {
        registry::resolve_token(token_flag.as_deref(), Some(&config))
    };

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
            proof_tier: cert.proof_tier,
            proof_tier_label: cert.proof_tier_label,
        }
    };
    if verification.rattle_version.is_empty() {
        verification.rattle_version = m.toolchain.rattle.clone();
    }

    // 2. Build the tarball.
    fn dir_contains_rattle_source(dir: &Path) -> bool {
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if dir_contains_rattle_source(&p) {
                    return true;
                }
            } else if matches!(p.extension().and_then(|e| e.to_str()), Some("rt" | "rs")) {
                return true;
            }
        }
        false
    }
    let mut extra_includes: Vec<PathBuf> = Vec::new();
    let effective_root = m.seed.effective_root_file(&root);
    let non_src_root = effective_root
        .as_deref()
        .map(|r| !r.starts_with("src/"))
        .unwrap_or(false);
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            if p.is_file() && matches!(p.extension().and_then(|e| e.to_str()), Some("rt" | "rs")) {
                extra_includes.push(PathBuf::from(name));
            } else if non_src_root
                && p.is_dir()
                && !name.starts_with('.')
                && !name.starts_with("bazel-")
                && !matches!(
                    name.as_str(),
                    "src" | "specs" | "lemmas" | "proofs" | "benches" | "tests" | "target" | "deps" | "docs" | "node_modules"
                )
                && !p.join("maraca.toml").is_file()
                && !p.join("BUILD.bazel").is_file()
                && dir_contains_rattle_source(&p)
            {
                extra_includes.push(PathBuf::from(name));
            }
        }
    }
    if !m.seed.root.is_empty() {
        let rp = PathBuf::from(&m.seed.root);
        if let Some(first) = rp.components().next() {
            let top = PathBuf::from(first.as_os_str());
            if root.join(&top).exists() {
                extra_includes.push(top);
            }
        }
        extra_includes.push(rp);
    }
    let mut include: Vec<&Path> = vec![
        Path::new("maraca.toml"),
        Path::new("maraca.lock"),
        Path::new("Seed.toml"),
        Path::new("Seed.lock"),
        Path::new("Rattle.json"),
        Path::new("antt-project.json"),
        Path::new("src"),
        Path::new("specs"),
        Path::new("lemmas"),
        Path::new("proofs"),
        Path::new("README.md"),
        Path::new("LICENSE"),
    ];
    for p in &extra_includes {
        include.push(p.as_path());
    }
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
    let reg_base = url.trim_end_matches('/');
    let badge_md = format!(
        "[![maraca]({}/badge/{}.svg)]({}/#/seeds/{})",
        reg_base, resp.name, reg_base, resp.name
    );
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "name": resp.name,
                "version": resp.version,
                "bytes": tarball.len(),
                "sha256": resp.sha256,
                "registry": url,
                "seed_url": format!("{}/#/seeds/{}", reg_base, resp.name),
                "badge_markdown": badge_md,
                "server_verified": resp.server_verified,
                "verification_report": resp.verification_report,
            }))?
        );
    } else {
        println!(
            "published {} v{} ({} bytes, sha256 {})",
            resp.name, resp.version, tarball.len(), resp.sha256
        );
        if let Some(ref rep) = resp.verification_report {
            let icon = match rep.proof_tier.as_str() {
                "full_spec" => "★",
                "proof_root" | "verified_bin" => "✔",
                "unproved_bin" => "!",
                _ => "◐",
            };
            let sandbox_tag = if resp.server_verified {
                "sandbox-verified"
            } else {
                "graded"
            };
            println!(
                "\nVerification verdict ({}): {} {} ({})",
                sandbox_tag, icon, rep.proof_tier_label, rep.proof_tier
            );
            if !rep.summary.is_empty() {
                println!("  {}", rep.summary);
            }
            if rep.pub_fn_count > 0 {
                println!(
                    "  Specs: {}/{} full_spec · {} bounds-only · {} unannotated · {} axioms · {} proof holes",
                    rep.full_spec_fn_count,
                    rep.pub_fn_count,
                    rep.bounds_only_fn_count,
                    rep.unannotated_fn_count,
                    rep.axioms,
                    rep.proof_holes
                );
            }
            if !rep.weak_functions.is_empty() {
                println!("\n  Functions needing stronger specs to reach `full_spec`:");
                for f in rep.weak_functions.iter().take(8) {
                    println!(
                        "    - {} ({}) [{}]: {}",
                        f.name, f.file, f.strength, f.reason
                    );
                }
                let total_weak =
                    rep.bounds_only_fn_count + rep.vacuous_fn_count + rep.unannotated_fn_count;
                if total_weak > 8 {
                    println!(
                        "    ... and {} more (run `maraca audit --level full_spec` for full list)",
                        total_weak - 8
                    );
                }
            }
            if !rep.upgrade_hints.is_empty() {
                println!("\n  How to reach ★ Fully Spec-Verified (`full_spec`):");
                for h in &rep.upgrade_hints {
                    println!("    -> {}", h);
                }
            } else if !rep.seed_url.is_empty() {
                println!("  Live package & proof certificate: {}", rep.seed_url);
            }
        }
        println!("\nREADME badge:\n  {}", badge_md);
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
        verified_at: Timestamp::now().to_string(),
        proof_tier: String::new(),
        proof_tier_label: String::new(),
    })
}

/// Recompute certificate fields from the project (for publish).
#[allow(dead_code)]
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
        verified_at: Timestamp::now().to_string(),
        proof_tier: String::new(),
        proof_tier_label: String::new(),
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

fn resolve_toolchain_target_arg(raw: Option<&str>) -> String {
    match raw {
        None => toolchain::default_target(),
        Some(t) => match t.trim().to_ascii_lowercase().as_str() {
            "linux" => "x86_64-linux".to_string(),
            "mac" | "macos" | "darwin" => "aarch64-darwin".to_string(),
            "windows" | "win" | "win64" => "x86_64-windows".to_string(),
            "wasm" | "wasm32" => "wasm32-ygg".to_string(),
            "by77er" => "wasm32-proved".to_string(),
            _ => t.trim().to_string(),
        },
    }
}

fn cmd_toolchain_install(version: Option<&str>, target: Option<&str>, registry_flag: &Option<String>) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, config.token);
    let target = resolve_toolchain_target_arg(target);

    let resolve_latest_for_target = |reg: &registry::Registry, tgt: &str| -> Option<String> {
        reg.toolchains().ok().and_then(|resp| {
            resp.toolchains
                .into_iter()
                .find(|t| t.target == tgt)
                .map(|t| t.version)
        })
    };

    // Resolve the version:
    // - explicit `"latest"` -> newest toolchain for `target` from registry
    // - explicit `<ver>` -> exact `<ver>`
    // - omitted inside a project with `maraca.toml` (for host target) -> `toolchain.rattle`
    // - omitted outside a project or for a non-host `--target` -> newest for `target` from registry (fallback `"0.1.0"`)
    let version = match version {
        Some(v) if v.eq_ignore_ascii_case("latest") => resolve_latest_for_target(&reg, &target)
            .ok_or_else(|| anyhow::anyhow!("no published toolchain found for target `{target}` at {url}"))?,
        Some(v) => v.to_string(),
        None => {
            let from_manifest = if target == toolchain::default_target() {
                manifest::find_manifest_dir(&std::env::current_dir()?)
                    .and_then(|dir| Manifest::load(&dir).ok())
                    .map(|m| m.toolchain.rattle)
            } else {
                None
            };
            match from_manifest {
                Some(v) => v,
                None => resolve_latest_for_target(&reg, &target)
                    .unwrap_or_else(|| "0.1.0".to_string()),
            }
        }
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

fn cmd_toolchain_build_from_source(
    repo: &str,
    rev: Option<&str>,
    version: &str,
    target: Option<&str>,
    dir: Option<&Path>,
) -> Result<()> {
    let target = target
        .map(|t| t.to_string())
        .unwrap_or_else(toolchain::default_target);
    let rep = toolchain::build_from_source(repo, rev, version, &target, dir)?;
    println!("✓ Built Rattle from upstream source (zero third-party binaries)");
    println!("  toolchain:     {}", rep.name);
    println!("  directory:     {}", rep.dir.display());
    println!("  repo:          {} @ {}", rep.repo, rep.rev);
    println!("  rattle_sha256: {}", rep.rattle_sha256);
    if !rep.antt_sha256.is_empty() {
        println!("  antt_sha256:   {}", rep.antt_sha256);
    }
    Ok(())
}

fn cmd_import_bazel(dir: Option<&Path>, dry_run: bool, force: bool, json: bool) -> Result<()> {
    let target_dir = match dir {
        Some(d) => d.to_path_buf(),
        None => std::env::current_dir().context("reading cwd")?,
    };
    let rep = bazel_interop::import_bazel(&target_dir, dry_run, force)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else if dry_run {
        println!("# Preview of maraca.toml for `{}` ({}):\n{}", rep.name, rep.kind, rep.toml_preview);
    } else {
        println!(
            "✓ Imported Bazel workspace into {} (`{}` v{}, kind={}, {} dep(s))",
            rep.manifest_path,
            rep.name,
            rep.version,
            rep.kind,
            rep.deps.len()
        );
        println!("  Your existing BUILD.bazel / MODULE.bazel were left untouched.");
        println!("  Next: run `maraca shake --brief` or `maraca audit`.");
    }
    Ok(())
}

fn cmd_export_bazel(out: Option<&Path>, registry_flag: &Option<String>, json: bool) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let config = registry::Config::load();
    let reg_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let rep = bazel_interop::export_bazel(&root, out, &reg_url)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else if !rep.written_files.is_empty() {
        println!(
            "✓ Exported pinned Bazel files for `{}` v{} ({} pinned dep(s)):",
            rep.seed_name, rep.version, rep.pinned_deps
        );
        for f in &rep.written_files {
            println!("  {}", f);
        }
    } else {
        println!("=== MODULE.bazel ===\n{}", rep.module_bazel);
        println!("=== BUILD.bazel ===\n{}", rep.build_bazel);
    }
    Ok(())
}

fn cmd_witness(
    registry_flag: &Option<String>,
    state_flag: Option<&Path>,
    init_key: Option<&Path>,
    cosign_key: Option<&Path>,
    json: bool,
) -> Result<()> {
    if let Some(key_path) = init_key {
        let (kid, pk_hex) = tlog::init_witness_key(key_path)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "key_path": key_path.display().to_string(),
                    "witness_key_id": kid,
                    "witness_public_key_hex": pk_hex,
                }))?
            );
        } else {
            println!("✓ Generated Ed25519 witness key at {}", key_path.display());
            println!("  witness_key_id:     {}", kid);
            println!("  witness_public_key: {}", pk_hex);
        }
        return Ok(());
    }

    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, config.token.clone());
    let state_path = state_flag
        .map(|p| p.to_path_buf())
        .unwrap_or_else(tlog::default_witness_state_path);

    let prev: Option<tlog::WitnessState> = if state_path.is_file() {
        let raw = fs::read_to_string(&state_path)
            .with_context(|| format!("reading witness state {}", state_path.display()))?;
        Some(serde_json::from_str(&raw).context("parsing witness state JSON")?)
    } else {
        None
    };

    let cp = reg
        .log_checkpoint()
        .with_context(|| format!("fetching signed checkpoint from {url}"))?;
    let now = Timestamp::now();
    let next = tlog::verify_checkpoint_transition(&cp, prev.as_ref(), &now.to_string())?;

    if let Some(parent) = state_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&state_path, serde_json::to_string_pretty(&next)?)
        .with_context(|| format!("writing witness state {}", state_path.display()))?;

    let cosig = match cosign_key {
        Some(kp) => Some(tlog::cosign_checkpoint(&cp, kp, now.as_second())?),
        None => None,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "registry": url,
                "state_path": state_path.display().to_string(),
                "previous_tree_size": prev.as_ref().map(|p| p.tree_size),
                "checkpoint": cp,
                "cosignature": cosig,
            }))?
        );
    } else {
        let growth = match prev {
            Some(ref p) if next.tree_size > p.tree_size => {
                format!("+{} entries since last check", next.tree_size - p.tree_size)
            }
            Some(_) => "unchanged (root matches pinned state)".to_string(),
            None => "initial key & root pinned".to_string(),
        };
        println!(
            "✓ Witness verified {} — tree_size={} ({}), key_id={}, root={}...",
            next.origin,
            next.tree_size,
            growth,
            next.key_id,
            &next.root_hash[..16.min(next.root_hash.len())]
        );
        println!("  state saved: {}", state_path.display());
        if let Some(c) = cosig {
            println!(
                "  cosignature: witness_key_id={} sig={}...",
                c.witness_key_id,
                &c.signature_hex[..24.min(c.signature_hex.len())]
            );
        }
    }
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
            if let Some(layout) = native::detect_layout(&dir) {
                let kind = match layout.platform {
                    native::PlatformKind::LinuxX86_64 => "x86_64-linux (zero-Bazel native)",
                    native::PlatformKind::MacosArm64 => "aarch64-darwin (zero-Bazel native)",
                };
                println!("rattle binary:    {} (present)", layout.rattle_bin.display());
                println!("driver mode:      {}", kind);
            } else {
                let bin = dir.join("build/rattle");
                println!(
                    "build/rattle:     {}",
                    if bin.is_file() { "present" } else { "MISSING" }
                );
            }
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

fn cmd_export_header(out: Option<&Path>) -> Result<()> {
    let root = manifest::find_manifest_dir(&std::env::current_dir()?)
        .context("no maraca.toml (or Seed.toml) found in this directory or any parent")?;
    let m = Manifest::load(&root)?;
    let (header, count) = cabi::export_project_header(&root, &m)?;
    if let Some(p) = out {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(p, &header).with_context(|| format!("writing {}", p.display()))?;
        eprintln!(
            "Wrote C99/C++ header {} ({} exported `extern \"C\"` function(s)).",
            p.display(),
            count
        );
    } else {
        print!("{}", header);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// verify-log (Ed25519 signed checkpoints + RFC 6962 Merkle inclusion proofs)
// ---------------------------------------------------------------------------

fn cmd_verify_log(spec: Option<&str>, registry_flag: &Option<String>, json: bool) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, config.token.clone());

    let cp = reg
        .log_checkpoint()
        .with_context(|| format!("fetching signed checkpoint from {url}"))?;
    tlog::verify_checkpoint(&cp)?;

    let targets: Vec<(String, String, Option<String>)> = if let Some(s) = spec {
        let (name, ver_opt) = split_spec(s);
        let ver = match ver_opt {
            Some(v) => v,
            None => reg.seed_detail(name)?.latest_version,
        };
        vec![(name.to_string(), ver, None)]
    } else {
        let root = manifest::find_manifest_dir(&std::env::current_dir()?)
            .context("pass `name@version` or run inside a project with `maraca.lock`")?;
        let lock = manifest::Lockfile::load(&root)?;
        lock.seed
            .iter()
            .filter(|e| e.source.as_str().starts_with("registry+"))
            .map(|e| (e.name.clone(), e.version.clone(), Some(e.checksum.clone())))
            .collect()
    };

    let mut verified_rows: Vec<serde_json::Value> = Vec::new();
    for (name, version, expected_sha) in &targets {
        let proof_resp = reg
            .log_proof_for_seed(name, version)
            .with_context(|| format!("fetching Merkle inclusion proof for {name}@{version}"))?;
        tlog::verify_log_proof_response(&proof_resp, expected_sha.as_deref())
            .with_context(|| format!("verifying transparency log inclusion for {name}@{version}"))?;
        verified_rows.push(serde_json::json!({
            "seed": name,
            "version": version,
            "log_seq": proof_resp.entry.seq,
            "published_at": proof_resp.entry.ts,
            "actor": proof_resp.entry.actor,
            "sha256": proof_resp.entry.sha256,
            "proof_steps": proof_resp.proof.steps.len(),
            "tree_size": proof_resp.checkpoint.tree_size,
            "root_hash": proof_resp.checkpoint.root_hash,
            "verified": true,
        }));
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "registry": url,
                "checkpoint": cp,
                "verified_packages": verified_rows,
            }))?
        );
    } else {
        println!(
            "✓ Ed25519 checkpoint verified ({}, tree_size={}, key_id={}, root={}...)",
            cp.origin,
            cp.tree_size,
            cp.key_id,
            &cp.root_hash[..16.min(cp.root_hash.len())]
        );
        for row in &verified_rows {
            println!(
                "  ✓ {}@{} included at log #{} ({} Merkle steps, sha256={}..., actor={})",
                row["seed"].as_str().unwrap_or(""),
                row["version"].as_str().unwrap_or(""),
                row["log_seq"],
                row["proof_steps"],
                &row["sha256"].as_str().unwrap_or("")[..12.min(row["sha256"].as_str().unwrap_or("").len())],
                row["actor"].as_str().unwrap_or(""),
            );
        }
        if verified_rows.is_empty() {
            println!("  (no registry packages in maraca.lock to check; checkpoint signature is valid)");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// trust (GitHub Actions OIDC trusted publishers)
// ---------------------------------------------------------------------------

fn cmd_trust_add(
    seed: &str,
    repo: &str,
    workflow: &str,
    environment: &str,
    registry_flag: &Option<String>,
    token_flag: &Option<String>,
) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let token = registry::resolve_token(token_flag.as_deref(), Some(&config))
        .context("authentication required — run `maraca login` or pass --token")?;
    let reg = registry::Registry::new(&url, Some(token));
    let rule = reg.add_trusted_publisher(seed, repo, workflow, environment)?;
    println!(
        "✓ Trusted publisher #{} added for `{}`: github:{} (workflow: {}, env: {})",
        rule.id,
        rule.seed_name,
        rule.repository,
        if rule.workflow.is_empty() { "*" } else { &rule.workflow },
        if rule.environment.is_empty() { "*" } else { &rule.environment }
    );
    Ok(())
}

fn cmd_trust_list(seed: &str, registry_flag: &Option<String>, json: bool) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&url, config.token.clone());
    let resp = reg.list_trusted_publishers(seed)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else if resp.trusted_publishers.is_empty() {
        println!("No trusted publishers configured for `{}`.", seed);
    } else {
        println!("Trusted publishers for `{}`:", seed);
        for r in resp.trusted_publishers {
            println!(
                "  #{}  {}:{}  workflow={}  env={}  (added {})",
                r.id,
                r.provider,
                r.repository,
                if r.workflow.is_empty() { "*" } else { &r.workflow },
                if r.environment.is_empty() { "*" } else { &r.environment },
                r.created_at
            );
        }
    }
    Ok(())
}

fn cmd_trust_remove(
    seed: &str,
    id: i64,
    registry_flag: &Option<String>,
    token_flag: &Option<String>,
) -> Result<()> {
    let config = registry::Config::load();
    let url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let token = registry::resolve_token(token_flag.as_deref(), Some(&config))
        .context("authentication required — run `maraca login` or pass --token")?;
    let reg = registry::Registry::new(&url, Some(token));
    reg.delete_trusted_publisher(seed, id)?;
    println!("✓ Removed trusted publisher #{} from `{}`.", id, seed);
    Ok(())
}

/// Handle `maraca diff --remote` (zero-download server-side version diff).
fn cmd_diff_remote(
    name: Option<&str>,
    old_version: Option<&str>,
    new_version: Option<&str>,
    old_dir: Option<&Path>,
    new_dir: Option<&Path>,
    registry_flag: &Option<String>,
    fail_on_weakening: bool,
    prove: bool,
    fail_on_escalation: bool,
    json: bool,
) -> Result<()> {
    // Reject --remote combined with --old-dir, --new-dir, or --prove
    if let Some(od) = old_dir {
        bail!("`--remote` cannot be combined with `--old-dir` (got `{}`)", od.display());
    }
    if let Some(nd) = new_dir {
        bail!("`--remote` cannot be combined with `--new-dir` (got `{}`)", nd.display());
    }
    if prove {
        bail!("`--remote` cannot be combined with `--prove` (refinement proofs require local snapshots)");
    }

    // Require name
    let pkg = name.context("`maraca diff --remote <name> [<from_ver>] [<to_ver>]`")?;

    // If only one positional version is given (`old_version = Some(v), new_version = None`),
    // it is sent as `from=v` with `to` omitted so the registry compares `v` against latest.
    let (from, to) = (old_version, new_version);

    let config = registry::Config::load();
    let reg_url = registry::resolve_registry(registry_flag.as_deref(), Some(&config));
    let reg = registry::Registry::new(&reg_url, config.token);

    let doc = reg.get_version_diff(pkg, from, to)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        println!("{}", format_remote_version_diff(&doc));
    }

    // Enforce exit codes
    if fail_on_weakening {
        if doc["contract_diff"]["contracts_weakened"].as_bool() == Some(true) {
            std::process::exit(1);
        }
    }
    if fail_on_escalation {
        let escalated = doc["capability_diff"]["capability_escalated"].as_bool() == Some(true)
            || doc["capability_diff"]["transitive_capability_escalated"].as_bool() == Some(true);
        if escalated {
            std::process::exit(1);
        }
    }

    Ok(())
}

fn cmd_bisect(
    good: &str,
    dep: Option<&str>,
    timeout_secs: u64,
    registry_flag: Option<&str>,
    json: bool,
) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let project_root = manifest::find_manifest_dir(&cwd)
        .with_context(|| format!("no `maraca.toml` or `Seed.toml` found in {} or any parent directory", cwd.display()))?;
    let lock_path = manifest::lock_path(&project_root).with_context(|| {
        format!(
            "no `{}` or `{}` found in {} (run `maraca lock` first)",
            manifest::LOCK_FILE,
            manifest::LEGACY_LOCK_FILE,
            project_root.display()
        )
    })?;
    let current_lock = manifest::Lockfile::load(&project_root)
        .with_context(|| format!("loading current lockfile {}", lock_path.display()))?;
    let (good_source, good_lock) = bisect::load_good_lockfile(&project_root, good)?;
    let changed = bisect::diff_lockfiles(&good_lock, &current_lock, dep)?;

    let cfg = registry::Config::load();
    let reg_url = registry::resolve_registry(registry_flag, Some(&cfg));
    // Zero-token-leak policy: read-only bisection lookups never send auth tokens.
    let reg = registry::Registry::new(&reg_url, None);

    let report = bisect::run_bisect(
        &good_source,
        &changed,
        |_label, overrides| {
            bisect::probe_project_isolated(&project_root, overrides, timeout_secs, &reg_url)
        },
        |pkg| {
            reg.seed_detail(pkg)
                .map(|detail| detail.versions.into_iter().map(|v| v.version).collect())
                .unwrap_or_default()
        },
        |pkg, from, to| reg.get_version_diff(pkg, Some(from), Some(to)).ok(),
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!(
            "{}",
            bisect::format_bisect_report(&report, format_remote_version_diff)
        );
    }

    let code = report.exit_code();
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

/// Format a `maraca-version-diff-v1` JSON document as a concise human report.
fn format_remote_version_diff(doc: &serde_json::Value) -> String {
    let seed = doc["seed"].as_str().unwrap_or("?");
    let from_version = doc["from_version"].as_str().unwrap_or("?");
    let to_version = doc["to_version"].as_str().unwrap_or("?");
    let upgrade_safe = doc["upgrade_safe"].as_bool().unwrap_or(false);
    let risk_reasons = doc["risk_reasons"].as_array();

    let mut out = String::new();

    // Header
    out.push_str(&format!("Diff {} {} -> {}\n", seed, from_version, to_version));
    if upgrade_safe {
        out.push_str("✓ upgrade safe\n");
    } else {
        let reasons = risk_reasons
            .map(|r| {
                r.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        if reasons.is_empty() {
            out.push_str("⚠ upgrade has risks\n");
        } else {
            out.push_str(&format!("⚠ upgrade has risks: {}\n", reasons));
        }
    }

    // Capability diff
    let cap = &doc["capability_diff"];
    let added_unconfined = cap["added_unconfined_fns"].as_array();
    let removed_unconfined = cap["removed_unconfined_fns"].as_array();
    let unconfined_delta = cap["unconfined_delta"].as_i64().unwrap_or(0);
    let unsafe_delta = cap["unsafe_delta"].as_i64().unwrap_or(0);
    let extern_delta = cap["extern_delta"].as_i64().unwrap_or(0);
    let foreign_files_delta = cap["foreign_files_delta"].as_i64().unwrap_or(0);
    let from_pure = cap["from_pure_confined"].as_bool().unwrap_or(false);
    let to_pure = cap["to_pure_confined"].as_bool().unwrap_or(false);
    let from_trans_pure = cap["from_transitive_pure_confined"].as_bool().unwrap_or(false);
    let to_trans_pure = cap["to_transitive_pure_confined"].as_bool().unwrap_or(false);
    let cap_escalated = cap["capability_escalated"].as_bool().unwrap_or(false);
    let trans_escalated = cap["transitive_capability_escalated"].as_bool().unwrap_or(false);

    out.push_str("\nCapabilities:\n");
    out.push_str(&format!(
        "  pure/confined: {} -> {}\n",
        if from_pure { "yes" } else { "no" },
        if to_pure { "yes" } else { "no" }
    ));
    out.push_str(&format!(
        "  transitive pure/confined: {} -> {}\n",
        if from_trans_pure { "yes" } else { "no" },
        if to_trans_pure { "yes" } else { "no" }
    ));
    if let Some(arr) = added_unconfined {
        if !arr.is_empty() {
            let fns = arr
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("  added #[unconfined] fns: {}\n", fns));
        }
    }
    if let Some(arr) = removed_unconfined {
        if !arr.is_empty() {
            let fns = arr
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("  removed #[unconfined] fns: {}\n", fns));
        }
    }
    if unconfined_delta != 0 {
        out.push_str(&format!("  unconfined delta: {:+}\n", unconfined_delta));
    }
    if unsafe_delta != 0 {
        out.push_str(&format!("  unsafe delta: {:+}\n", unsafe_delta));
    }
    if extern_delta != 0 {
        out.push_str(&format!("  extern delta: {:+}\n", extern_delta));
    }
    if foreign_files_delta != 0 {
        out.push_str(&format!("  foreign files delta: {:+}\n", foreign_files_delta));
    }
    if cap_escalated {
        out.push_str("  ⚠ capability escalated\n");
    }
    if trans_escalated {
        out.push_str("  ⚠ transitive capability escalated\n");
    }

    // Contract diff
    let contracts = &doc["contract_diff"];
    let contracts_weakened = contracts["contracts_weakened"].as_bool().unwrap_or(false);
    let added_functions = contracts["added_functions"].as_array();
    let removed_functions = contracts["removed_functions"].as_array();
    let weakened_functions = contracts["weakened_functions"].as_array();
    let strengthened_functions = contracts["strengthened_functions"].as_array();
    let unchanged_functions = contracts["unchanged_functions"].as_u64().unwrap_or(0);

    out.push_str("\nContracts:\n");
    out.push_str(&format!(
        "  weakened: {}\n",
        if contracts_weakened { "yes" } else { "no" }
    ));
    if let Some(arr) = added_functions {
        if !arr.is_empty() {
            let fns = arr
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("  added functions: {}\n", fns));
        }
    }
    if let Some(arr) = removed_functions {
        if !arr.is_empty() {
            let fns = arr
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("  removed functions: {}\n", fns));
        }
    }
    if let Some(arr) = weakened_functions {
        if !arr.is_empty() {
            out.push_str("  weakened functions:\n");
            for item in arr {
                let name = item["name"].as_str().unwrap_or("?");
                let reasons = item["reasons"]
                    .as_array()
                    .map(|r| {
                        r.iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                out.push_str(&format!("    {} ({})\n", name, reasons));
            }
        }
    }
    if let Some(arr) = strengthened_functions {
        if !arr.is_empty() {
            out.push_str("  strengthened functions:\n");
            for item in arr {
                let name = item["name"].as_str().unwrap_or("?");
                let reasons = item["reasons"]
                    .as_array()
                    .map(|r| {
                        r.iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                out.push_str(&format!("    {} ({})\n", name, reasons));
            }
        }
    }
    if unchanged_functions > 0 {
        out.push_str(&format!("  unchanged functions: {}\n", unchanged_functions));
    }

    // Dependency diff
    let deps = &doc["dependency_diff"];
    let added_deps = deps["added"].as_array();
    let removed_deps = deps["removed"].as_array();
    let changed_deps = deps["changed"].as_array();

    if !added_deps.unwrap_or(&Vec::new()).is_empty()
        || !removed_deps.unwrap_or(&Vec::new()).is_empty()
        || !changed_deps.unwrap_or(&Vec::new()).is_empty()
    {
        out.push_str("\nDependencies:\n");
        if let Some(arr) = added_deps {
            if !arr.is_empty() {
                for item in arr {
                    let name = item["name"].as_str().unwrap_or("?");
                    let version_req = item["version_req"].as_str().unwrap_or("?");
                    out.push_str(&format!("  + {} {}\n", name, version_req));
                }
            }
        }
        if let Some(arr) = removed_deps {
            if !arr.is_empty() {
                for item in arr {
                    let name = item["name"].as_str().unwrap_or("?");
                    let version_req = item["version_req"].as_str().unwrap_or("?");
                    out.push_str(&format!("  - {} {}\n", name, version_req));
                }
            }
        }
        if let Some(arr) = changed_deps {
            if !arr.is_empty() {
                for item in arr {
                    let name = item["name"].as_str().unwrap_or("?");
                    let from_req = item["from_req"].as_str().unwrap_or("?");
                    let to_req = item["to_req"].as_str().unwrap_or("?");
                    out.push_str(&format!("  ~ {} {} -> {}\n", name, from_req, to_req));
                }
            }
        }
    }

    // Metadata diff
    let meta = &doc["metadata_diff"];
    let from_verif = meta["from_verification_status"].as_str().unwrap_or("?");
    let to_verif = meta["to_verification_status"].as_str().unwrap_or("?");
    let verif_regressed = meta["verification_regressed"].as_bool().unwrap_or(false);
    let from_couplet = meta["from_couplet_status"].as_str().unwrap_or("?");
    let to_couplet = meta["to_couplet_status"].as_str().unwrap_or("?");
    let from_rattle = meta["from_rattle_guard_status"].as_str().unwrap_or("?");
    let to_rattle = meta["to_rattle_guard_status"].as_str().unwrap_or("?");
    let from_license = meta["from_license"].as_str().unwrap_or("?");
    let to_license = meta["to_license"].as_str().unwrap_or("?");
    let license_changed = meta["license_changed"].as_bool().unwrap_or(false);
    let size_delta = meta["size_bytes_delta"].as_i64().unwrap_or(0);

    out.push_str("\nMetadata:\n");
    out.push_str(&format!("  verification: {} -> {}\n", from_verif, to_verif));
    if verif_regressed {
        out.push_str("  ⚠ verification regressed\n");
    }
    out.push_str(&format!("  couplet: {} -> {}\n", from_couplet, to_couplet));
    out.push_str(&format!("  rattle guard: {} -> {}\n", from_rattle, to_rattle));
    out.push_str(&format!("  license: {} -> {}\n", from_license, to_license));
    if license_changed {
        out.push_str("  ⚠ license changed\n");
    }
    if size_delta != 0 {
        out.push_str(&format!("  size delta: {:+} bytes\n", size_delta));
    }

    out
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a seed version spec with no version.
    #[test]
    fn parse_seed_spec_name_only() {
        let (name, version) = parse_seed_version_spec("rattle_pg").unwrap();
        assert_eq!(name, "rattle_pg");
        assert!(version.is_none());
    }

    /// Parse a seed version spec with name@version.
    #[test]
    fn parse_seed_spec_name_with_version() {
        let (name, version) = parse_seed_version_spec("rattle_pg@0.1.0").unwrap();
        assert_eq!(name, "rattle_pg");
        assert_eq!(version.unwrap(), "0.1.0");
    }

    /// Parse a seed version spec with empty name should fail.
    #[test]
    fn parse_seed_spec_empty_name_fails() {
        let result = parse_seed_version_spec("@1.0.0");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("cannot be empty"));
    }

    /// Parse a seed version spec with empty version should fail.
    #[test]
    fn parse_seed_spec_empty_version_fails() {
        let result = parse_seed_version_spec("rattle_pg@");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("cannot be empty"));
    }

    #[test]
    fn format_remote_capabilities_renders_live_schema() {
        let doc = serde_json::json!({
            "schema": "maraca-capabilities-v1",
            "seed": "rattle_async",
            "version": "0.8.0",
            "status": "has_capabilities",
            "is_pure_confined": false,
            "capabilities": {
                "unconfined_fns": 2,
                "unsafe_blocks": 0,
                "extern_fns": 0,
                "foreign_files": [],
                "unconfined_fn_names": ["tcp_bind", "tcp_connect"]
            },
            "transitive_dependencies": [
                { "seed": "sha256", "version": "0.4.0", "is_pure_confined": true, "status": "clean" }
            ],
            "transitive_pure_confined": false
        });
        let rendered = format_remote_capabilities("rattle_async", &doc);
        assert!(rendered.contains("capabilities of `rattle_async` v0.8.0"), "{rendered}");
        assert!(rendered.contains("2 unconfined, 0 unsafe, 0 extern, 0 foreign files"), "{rendered}");
        assert!(rendered.contains("tcp_bind"), "{rendered}");
        assert!(rendered.contains("sha256 v0.4.0 — clean"), "{rendered}");
    }

    #[test]
    fn format_remote_contracts_renders_live_schema() {
        let doc = serde_json::json!({
            "schema": "maraca-contracts-v1",
            "seed": "sha256",
            "version": "0.4.0",
            "status": "verified",
            "summary": {
                "pub_fn_count": 23,
                "full_spec_fn_count": 23,
                "bounds_only_fn_count": 0,
                "vacuous_fn_count": 0,
                "contracted_fn_count": 23
            },
            "functions": [
                {
                    "name": "ch",
                    "strength": "full_spec",
                    "total": true,
                    "unconfined": false,
                    "requires": [],
                    "ensures": ["result ≡ ch x y z"]
                }
            ]
        });
        let rendered = format_remote_contracts("sha256", &doc);
        assert!(rendered.contains("contracts of `sha256` v0.4.0"), "{rendered}");
        assert!(rendered.contains("23 pub fns (23 full_spec, 0 bounds_only, 0 vacuous, 0 unannotated)"), "{rendered}");
        assert!(rendered.contains("ch — full_spec (total)"), "{rendered}");
        assert!(rendered.contains("result ≡ ch x y z"), "{rendered}");
    }

    /// Test format_remote_version_diff with safe upgrade.
    #[test]
    fn format_version_diff_safe_upgrade() {
        let doc = serde_json::json!({
            "schema": "maraca-version-diff-v1",
            "seed": "sha256",
            "from_version": "0.1.0",
            "to_version": "0.2.0",
            "upgrade_safe": true,
            "risk_reasons": [],
            "capability_diff": {
                "capability_escalated": false,
                "transitive_capability_escalated": false,
                "from_pure_confined": true,
                "to_pure_confined": true,
                "from_transitive_pure_confined": true,
                "to_transitive_pure_confined": true,
                "added_unconfined_fns": [],
                "removed_unconfined_fns": [],
                "unconfined_delta": 0,
                "unsafe_delta": 0,
                "extern_delta": 0,
                "foreign_files_delta": 0
            },
            "contract_diff": {
                "contracts_weakened": false,
                "added_functions": [],
                "removed_functions": [],
                "weakened_functions": [],
                "strengthened_functions": [],
                "unchanged_functions": 5
            },
            "dependency_diff": {
                "added": [],
                "removed": [],
                "changed": []
            },
            "metadata_diff": {
                "from_verification_status": "verified",
                "to_verification_status": "verified",
                "verification_regressed": false,
                "from_couplet_status": "unique",
                "to_couplet_status": "unique",
                "from_rattle_guard_status": "clean",
                "to_rattle_guard_status": "clean",
                "from_license": "MIT",
                "to_license": "MIT",
                "license_changed": false,
                "size_bytes_delta": 128
            }
        });
        let rendered = format_remote_version_diff(&doc);
        assert!(rendered.contains("Diff sha256 0.1.0 -> 0.2.0"), "{rendered}");
        assert!(rendered.contains("✓ upgrade safe"), "{rendered}");
        assert!(rendered.contains("unchanged functions: 5"), "{rendered}");
    }

    /// Test format_remote_version_diff with escalated capabilities.
    #[test]
    fn format_version_diff_escalated() {
        let doc = serde_json::json!({
            "schema": "maraca-version-diff-v1",
            "seed": "io_lib",
            "from_version": "0.1.0",
            "to_version": "0.2.0",
            "upgrade_safe": false,
            "risk_reasons": ["capability escalated"],
            "capability_diff": {
                "capability_escalated": true,
                "transitive_capability_escalated": false,
                "from_pure_confined": true,
                "to_pure_confined": false,
                "from_transitive_pure_confined": true,
                "to_transitive_pure_confined": true,
                "added_unconfined_fns": ["read_file", "write_socket"],
                "removed_unconfined_fns": [],
                "unconfined_delta": 2,
                "unsafe_delta": 0,
                "extern_delta": 0,
                "foreign_files_delta": 0
            },
            "contract_diff": {
                "contracts_weakened": false,
                "added_functions": [],
                "removed_functions": [],
                "weakened_functions": [],
                "strengthened_functions": [],
                "unchanged_functions": 0
            },
            "dependency_diff": {
                "added": [],
                "removed": [],
                "changed": []
            },
            "metadata_diff": {
                "from_verification_status": "verified",
                "to_verification_status": "verified",
                "verification_regressed": false,
                "from_couplet_status": "unique",
                "to_couplet_status": "unique",
                "from_rattle_guard_status": "clean",
                "to_rattle_guard_status": "clean",
                "from_license": "MIT",
                "to_license": "MIT",
                "license_changed": false,
                "size_bytes_delta": 0
            }
        });
        let rendered = format_remote_version_diff(&doc);
        assert!(rendered.contains("⚠ upgrade has risks"), "{rendered}");
        assert!(rendered.contains("capability escalated"), "{rendered}");
        assert!(rendered.contains("read_file, write_socket"), "{rendered}");
    }

    /// Test format_remote_version_diff with weakened contracts.
    #[test]
    fn format_version_diff_weakened() {
        let doc = serde_json::json!({
            "schema": "maraca-version-diff-v1",
            "seed": "my_lib",
            "from_version": "0.1.0",
            "to_version": "0.2.0",
            "upgrade_safe": false,
            "risk_reasons": ["contracts weakened"],
            "capability_diff": {
                "capability_escalated": false,
                "transitive_capability_escalated": false,
                "from_pure_confined": true,
                "to_pure_confined": true,
                "from_transitive_pure_confined": true,
                "to_transitive_pure_confined": true,
                "added_unconfined_fns": [],
                "removed_unconfined_fns": [],
                "unconfined_delta": 0,
                "unsafe_delta": 0,
                "extern_delta": 0,
                "foreign_files_delta": 0
            },
            "contract_diff": {
                "contracts_weakened": true,
                "added_functions": [],
                "removed_functions": ["old_fn"],
                "weakened_functions": [
                    { "name": "foo", "reasons": ["removed ensures"] }
                ],
                "strengthened_functions": [],
                "unchanged_functions": 3
            },
            "dependency_diff": {
                "added": [],
                "removed": [],
                "changed": []
            },
            "metadata_diff": {
                "from_verification_status": "verified",
                "to_verification_status": "verified",
                "verification_regressed": false,
                "from_couplet_status": "unique",
                "to_couplet_status": "unique",
                "from_rattle_guard_status": "clean",
                "to_rattle_guard_status": "clean",
                "from_license": "MIT",
                "to_license": "MIT",
                "license_changed": false,
                "size_bytes_delta": 0
            }
        });
        let rendered = format_remote_version_diff(&doc);
        assert!(rendered.contains("weakened: yes"), "{rendered}");
        assert!(rendered.contains("removed functions: old_fn"), "{rendered}");
        assert!(rendered.contains("foo (removed ensures)"), "{rendered}");
    }
}
