<div align="center">

<a href="https://maraca.dev">
  <img src="docs/banner.svg" alt="maraca — Package manager, zero-Bazel native driver, and verified registry for Rattle and AnTT" width="100%" />
</a>

<br />
<br />

[![CI](https://github.com/apenugon/maraca/actions/workflows/ci.yml/badge.svg)](https://github.com/apenugon/maraca/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/apenugon/maraca?color=f7ca48&label=release)](https://github.com/apenugon/maraca/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-2f6f44)](LICENSE)
[![Registry](https://img.shields.io/badge/registry-maraca.dev-1d3c27)](https://maraca.dev)
[![Rewrite Everything](https://img.shields.io/badge/bounties-rewriteeverything.org-10b981)](https://rewriteeverything.org)
[![Discord](https://img.shields.io/badge/Discord-Join%20Community-5865F2?logo=discord&logoColor=white)](https://discord.gg/ZqFTvpWVJ)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20x86__64%20%7C%20macOS%20ARM64%20%7C%20Windows%20x86__64-334155)](#platform-support)
[![Runtime Deps](https://img.shields.io/badge/runtime%20deps-zero%20(no%20Bazel)-4ade80)](#architecture)

<p>
  <strong>The Cargo + rustup toolchain and package manager for the formally verified <a href="https://github.com/rattle-foundation/rattle">Rattle</a> language and AnTT proof assistant.</strong>
</p>

<p>
  <a href="https://maraca.dev">Website</a> &nbsp;&middot;&nbsp;
  <a href="https://rewriteeverything.org">Rewrite Everything</a> &nbsp;&middot;&nbsp;
  <a href="https://discord.gg/ZqFTvpWVJ">Discord</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/#/seeds">Browse Seeds</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/crater">Crater</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/gold">Gold Top 50</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/rankings">Rankings</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/#/programs">Programs</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/#/roots">AnTT Roots</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/#/advisories">Advisories</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/toolchains">Toolchains</a> &nbsp;&middot;&nbsp;
  <a href="https://maraca.dev/#/docs">Docs</a> &nbsp;&middot;&nbsp;
  <a href="https://github.com/apenugon/maraca/releases">Releases</a>
</p>

</div>

> [!NOTE]
> **Unofficial & Research Preview.** `maraca` and [maraca.dev](https://maraca.dev) are independent community projects and are not affiliated with, sponsored by, or endorsed by Anthropic. Upstream Rattle and AnTT are unaudited research previews with known holes — do not use them in production or to verify untrusted code. See [Trust Model & Using Your Own Compiler](#trust-model--using-your-own-compiler).

---

## Why maraca?

Building with Rattle shouldn't require a 4-hour Bazel bootstrap or blind trust in unverified third-party code. **maraca** is designed from the ground up around Rattle's formal-verification model for both human engineers and AI agent swarms:

| Capability | What maraca gives you |
|---|---|
| **Zero-Bazel native speed & zero runtime deps** | Drives `rattle` and `antt` directly on Linux x86-64 (static musl), Apple Silicon macOS, and native Windows x86-64 (`irm https://maraca.dev/install.ps1 \| iex`) — no Bazel, Homebrew, Rust, Python, or external `zstd` required (~2s incremental builds), with Bazel-compatible `TEST_TMPDIR` provisioning and lazy `with_io_tests` (status 52) harness fallback matching upstream `rattle/bazel/run_tests.sh`. |
| **Only formally verified build system (Bazel is not verified)** | Bazel is millions of lines of unverified Java/Starlark. **maraca** replaces Bazel completely and formally verifies its build-system & package-manager core in Rattle + AnTT: [`maraca_core`](https://maraca.dev/#/seeds/maraca_core) (18/18 `#[total]` public functions, 0 axioms, 0 holes) and whole-program-verified x86-64 ELF [`maraca_planner`](https://maraca.dev/#/seeds/maraca_planner) (`maraca install maraca_planner`) prove subcommand routing, zero-Bazel step ordering, stale-cache purging, workspace DAG waves, `[policy]` evaluation, lockfile drift gates, and contract-weakening diffs (leaving only OS child-process spawning outside Rattle 0.1.0's single-process syscall theorem). |
| **Zero-trust server-side verification & honest spec grading** | Unlike tarball-only registries, `maraca.dev` never trusts client-asserted badges. Every publish is recompiled, proved, and tested from source inside an offline sandbox with its full transitive dependency closure (`✓ Verified Together`), audited for 0 axioms / 0 holes, and graded per-`pub fn` for **value-level spec compliance** (`★ Fully Spec-Verified`) vs. bounds-only contracts (`◐ Partial (Bounds & Safety)`), backed locally by AnTT proof-level mutation testing (`maraca shake --mutate`). |
| **Zero-trust `[policy]` (`used_functional` default)** | Call-site contract auditing lets you adopt partially verified crates (such as async runtimes) safely as long as every function *your crate calls* has machine-checked AnTT contracts — or tighten to `full_functional` / `strict` / `full_spec` with per-crate allowlists, vacuous-contract rejection, and value-level spec-compliance gating. |
| **Proof-pinned reproducible lockfile (`maraca.lock`)** | Pins exact versions, tarball/Git commit SHA-256 digests, proof status (`proved`, `axioms`, `proof_holes`), and Stage-5 compiler SHA-256. Enforce zero drift in CI with `maraca lock --check`, `--locked`, and offline `--frozen`. |
| **Proof-Checked SemVer, live AnTT refinement proving & second-kernel recheck** | `maraca diff <pkg> <v1> <v2> --fail-on-weakening` blocks upgrades that drop `ensures`, add `requires`, introduce vacuous specs, or expand `unsafe`/`extern`. Add `--prove` to discharge contravariant precondition & covariant postcondition refinement obligations directly in the local AnTT kernel (`omega`, with concrete counterexamples on unsound weakenings). `maraca shake --recheck-core` re-verifies theorems with the independent elaborator-free `antt-core` kernel. |
| **First-class workspaces, AI agents & swarms** | `[workspace]` monorepos, `maraca plan --json` parallel swarm waves, native **Claude Code Plugin** (`.claude-plugin/` + `skills/maraca/SKILL.md`), built-in 15-tool MCP stdio server (`maraca mcp`, incl. `maraca_capabilities`, plus `maraca mcp install`), hosted HTTP MCP at `https://maraca.dev/mcp` (11 read-only tools incl. `check_advisories` & `get_contracts`), `maraca capabilities`, `maraca doctor`, `maraca inspect`, `maraca shake --brief`, `/llms.txt`, `/skill.md`, and GitHub Actions (`apenugon/setup-maraca@v1`). |
| **Signed transparency log, OSV 1.6.0 Security Advisories & secretless OIDC** | Every publish, yank, mirror claim, and toolchain upload is appended to an Ed25519-signed RFC 6962 Merkle tree (`maraca verify-log` / [maraca.dev/#/log](https://maraca.dev/#/log)). Public **OSV 1.6.0-compatible Security Advisories** ([maraca.dev/#/advisories](https://maraca.dev/#/advisories), `/api/v1/advisories`, `/api/v1/seeds/:name/advisories`) integrate directly into `maraca advisories` and `maraca audit --online`. Publish from CI with zero stored secrets via GitHub Actions OIDC (`maraca init --ci`, `maraca trust`, `maraca publish --oidc`) and guard installs with supply-chain cooldowns (`[policy] cooldown_hours`). |
| **Largest verified Rattle registry + Compiler-Neutral Crater + Live BCR & Built-In `cargo rattle` Index** | 3,520+ verified Seeds (3,970+ versions, 13,670+ downloads, 512+ hardware benchmarks, incl. 18 verified MIT `rattle_framework_*`, 20 verified MIT `verne_*`, 10 verified MIT/Apache-2.0 `cascabel_*`, 13 verified Apache-2.0 `rattlery` seeds, 8 verified Apache-2.0 `rattlebell_*`, 7 verified Apache-2.0 `rattlelearn_*`, 6 verified Apache-2.0 `discord.rt`, and 6 verified Apache-2.0 `rill_*` crates, plus active organic authors shipping `rattle_tls`, `rattle_async`, `rattle_pg`, `rattle_jobs`, and `rattle_migrate`), installable Programs, AnTT Roots, and **18 prebuilt toolchains** (including day-zero **Rattle Foundation `0.1.0-preview.4`** across Linux, Windows, and Apple Silicon — independently rebuilt from source byte-for-byte with matching SHA-256 recorded in upstream [`rattle/docs/bootstrap-linux.md`](https://github.com/rattle-foundation/rattle/pull/835) — `maraca toolchain install latest` or `--target windows/wasm/mac/linux`, plus WebAssembly compilers!), **Compiler-Neutral Ecosystem Crater** ([maraca.dev/crater](https://maraca.dev/crater): **552/600 (92.0%) proved** head-to-head across Anthropic `0.1.0` and Rattle Foundation `0.1.0-preview.4`, 5,050 AnTT steps, 0 compile errors), **Gold Standard Top 50** curated post-stdlib stack ([maraca.dev/gold](https://maraca.dev/gold): 3,150+ Couplet-checked, 141+ Grade `A+`, 1,000+ Grade `A`), sandboxed server-side `Verified Together ✓` provenance, automatic enclosing-repo `LICENSE*`/`NOTICE*` archive bundling (`v0.1.20+`), **deterministic 0–100 verification-first quality scores** ([maraca.dev/rankings](https://maraca.dev/rankings), `maraca score <seed>`, `maraca rankings`, `/api/v1/rankings`, `?metric=score` SVG badges, machine-readable per-version Contracts Documents (`/api/v1/seeds/:name/versions/:version/contracts`), and 11 hosted MCP tools at `https://maraca.dev/mcp`), **Couplet `0.8.0`** contract-uniqueness checks (`notrabbits/rattle-couplet`), **`rattle-guard 0.15.0`** static TCB, Trojan Source, contract-coverage, anti-gaming & `NOT_PARSED` fail-closed audits (`Krshs90/rattle-guard`), Cargo-style `[dev-dependencies]` → Bazel `test_deps`, decoupled `[seed] crate_name`, `[seed] root` (plus automatic root-level `lib.rt`/`main.rt` detection), `[seed] crate_features` / `crate_edition`, and `[seed] unproved_tests` for zero-modification multi-crate publishing, a live Bazel Central Registry (`https://maraca.dev/bcr`), and a **built-in RFC 0000 `cargo rattle` package index** (`https://maraca.dev/rattle-index/` — `3,499+` packages; set `registry.default = "maraca"` in `.rattle/config.toml` or pass `--index maraca` with upstream `cargo rattle search`, `add`, `update`, and `audit` across **31 merged upstream PRs** [`#729`](https://github.com/rattle-foundation/rattle/pull/729), [`#829`](https://github.com/rattle-foundation/rattle/pull/829)–[`#1019`](https://github.com/rattle-foundation/rattle/pull/1019) incl. contract semver rules, trusted-base `crates.bzl` [`#867`](https://github.com/rattle-foundation/rattle/pull/867)/[`#893`](https://github.com/rattle-foundation/rattle/pull/893)/[`#976`](https://github.com/rattle-foundation/rattle/pull/976), `crate_index.py` & `publish` [`#980`](https://github.com/rattle-foundation/rattle/pull/980), `prove` contract-lint warnings [`#957`](https://github.com/rattle-foundation/rattle/pull/957), `status` `cfg(...)` predicate parsing [`#994`](https://github.com/rattle-foundation/rattle/pull/994), and second-reader theorem audit of `WHAT-IS-PROVED.md` [`#1019`](https://github.com/rattle-foundation/rattle/pull/1019)), live SVG badges (`/badge/<name>.svg`), and head-to-head benchmarks (`https://maraca.dev/benchmarks`) — plus day-zero Preview 3/4 `rattle contract-list` JSON v1 support, `Rattle.json` fallback reading, one-command `maraca init --from` migration (`Rattle.json`, `rattlebell.json`, `rtly.toml`, `Seed.toml`, `BUILD.bazel`, with `--json` report), and `rattle-foundation/rattle` preview toolchain layout support (`.tar.xz`/`.tar.gz`/`.zip`), or point `MARACA_RATTLE_DIR` at your own locally bootstrapped `rattle-foundation/rattle` checkout. |

---

## Zero-Dependency Verified CLI Tools (Built with `maraca`)

Install any of these standalone verified Rattle programs directly from [maraca.dev/#/programs](https://maraca.dev/#/programs) (or grab the <500 KB prebuilt static Linux ELF binaries from their GitHub Releases):

| Tool | Replaces | Binary Size | Measured Speed | What AnTT Proves (0 axioms / 0 holes) | Install |
|---|---|---:|---|---|---|
| **[`markitdown-rattle`](https://github.com/apenugon/markitdown-rattle)** | Python `markitdown` + `markitdown-mcp` | **399 KB** | **~0.1 ms** (zero Python) | Pure-Rattle ZIP + DEFLATE, native `--mcp` stdio server, zip-bomb & XXE guards | `maraca install markitdown_rattle` |
| **[`merm`](https://github.com/apenugon/merm)** | `mermaid-cli` (Node+Chromium) | **481 KB** | **7,200× faster** (`0.1 ms` vs `~900 ms`) | Native `--mcp` stdio server, layout bounds & XSS-free XML escaping | `maraca install merm` |
| **[`vhs-rattle`](https://github.com/apenugon/vhs-rattle)** | Charm `vhs` (Chromium+FFmpeg) | **309 KB** | **315 ms** vs `15–45 s` GIF render | Native `--mcp` stdio server, frame buffer bounds & LZW GIF89a core | `maraca install vhs_rattle` |
| **[`pbr-rattle`](https://github.com/apenugon/pbr-rattle)** | Blender / Substance / Pillow | **232 KB** | **22–76 ms** 5-map 512² PBR pack | Native `--mcp` stdio server, deterministic tileable PBR math & pixel bounds | `maraca install pbr_rattle` |
| **[`moviepy-rattle`](https://github.com/apenugon/moviepy-rattle)** | Python MoviePy + FFmpeg | **281 KB** | **69 FPS** 720p PNG / GIF89a / Y4M | Native `--mcp` stdio server, timeline/SDF compositor bounds & memory safety | `maraca install moviepy_rattle` |

---

## Zero-Trust Verification Pipeline (What `maraca.dev` Checks on Every Publish)

Most package registries just host tarballs and trust whatever badges a publisher claims. Every single publish to [maraca.dev](https://maraca.dev) passes a **6-stage zero-trust verification pipeline**:

1. **Offline Sandbox Re-Build** — Unpacked into a network-disabled, memory- and time-capped sandbox, recompiled from source, proved by Rattle + AnTT, and unit-tested server-side.
2. **Transitive Closure Pinning (`✓ Verified Together`)** — Every package and all transitive dependencies are staged together and verified under the identical Stage-5 compiler SHA-256, ruling out interface skew.
3. **Zero Axioms & Zero Proof Holes Gate** — Every `.antt` file across `specs/`, `proofs/`, and `lemmas/` is statically audited for admitted axioms, `?` proof holes, and unproved modules — any hole rejects the upload.
4. **Value-Level Spec Grading (No Inflated Badges)** — Every `pub fn` is graded against `specs/*.antt` to separate **★ Fully Spec-Verified** (true value-level mathematical specs) from **◐ Partial (Bounds & Safety)** (shapes, lengths, ranges, or empty-input guards), listing every weak function publicly.
5. **Proof-Level Mutation Testing & Precondition Ablation (`maraca audit --mutate` / `maraca shake --mutate`)** — Sabotages each `pub fn` body (`{ false }`, `{ None }`, `{ Some(0) }`, `{ 0 }`, `{ [0; N] }`, `{ panic!() }` to catch partial-correctness silent-panic gaps, no-op `{}`, or flipped operators) inside a temp sandbox (scrubbing stale `proofs/*.antt` goal imports so manual proof files never cause false kills), ablates each `requires` clause one-by-one ("Is it needed?"), consumes Preview 3 `rattle contract-list` JSON v1 automatically when available, and exports SARIF 2.1.0 (`--format sarif`) for GitHub Code Scanning. Any surviving mutant proves the contract is under-specified and fails verification.
6. **Transparent Scope Disclosure** — Every package page separates what AnTT mathematically proved from what remains outside the kernel (`#[unconfined]` syscalls, bounds-only functions, or unit tests).

---

## Proof-Pinned Lockfile (`maraca.lock`)

`maraca.lock` (legacy `Seed.lock` still readable) pins the entire transitive dependency graph **and its formal verification provenance**:

```toml
# This file is automatically @generated by maraca.
# It pins exact dependency versions, SHA-256 content digests, and proof provenance.
# Commit maraca.lock for Programs/applications; optional for libraries.

version = 1
rattle_version = "0.1.0"
compiler_sha256 = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"

[[package]]
name = "maraca_core"
version = "0.1.0"
source = "registry+https://maraca.dev"
checksum = "4ccd35f8e5b9fb547c82a8f24059a486bf1ad381492d82b9e7923fa639d8eb70"
proved = true
axioms = 0
proof_holes = 0
dependencies = []
```

- `maraca lock` — resolves transitive deps, verifies SHA-256 digests, prunes unreachable entries, and writes canonical `maraca.lock`.
- `maraca lock --check` — exits `0` iff `maraca.lock` is present and matches `maraca.toml` with zero version, checksum, or proof drift.
- `--locked` (global flag on `build`, `test`, `run`, `shake`, `audit`, `publish`) — refuses to modify `maraca.lock` and fails loudly on any drift.
- `--frozen` (global flag) — implies `--locked` and forbids all network access (100% cache-only reproducible builds).

---

## Highlights

- **Zero runtime dependencies** — [`src/native.rs`](src/native.rs) drives `rattle` and `antt` directly for `build`, `run`, `test`, `shake`, `install`, `bench`, `publish`, and standalone AnTT roots. No Bazel, Homebrew, Rust, Python, or external `zstd` required.
- **Proof-carrying package management** — `maraca.toml` manifests (with `[package]` or `[seed]` sections; legacy `Seed.toml` and `cargo rattle` `Rattle.json` fallback also supported) and deterministic `maraca.lock` lockfiles backed by [maraca.dev](https://maraca.dev) (or any self-hosted [`maraca-registry`](https://github.com/apenugon/maraca-registry)).
- **Three first-class package kinds**:
  - **Seeds** (`kind = "lib"`) — Formally verified Rattle libraries (`.rt` + `specs/*.antt` + `proofs/*.antt`).
  - **Programs** (`kind = "bin"`) — Installable Rattle CLI applications (`maraca install <name>` compiles and proves from source into `~/.local/bin`).
  - **Roots** (`kind = "root"`) — Standalone AnTT proof and mathematics libraries (`antt-project.json` + `src/*.antt`) that seeds grow from.
- **Verification certificates & contract auditing** — `maraca shake` proves all obligations, checks for 0 axioms / 0 proof holes, runs tests, and prints a reproducible Verification Certificate pinned to compiler SHA-256.
- **Bring your own compiler** — Point `MARACA_RATTLE_DIR` at your own locally bootstrapped checkout of `anthropics/rattle`, or optionally install SHA-256-verified prebuilt Stage-5 toolchains for quick experimentation.
- **Only formally verified Rattle build system (Bazel is not verified)** — [`maraca_core`](https://maraca.dev/#/seeds/maraca_core) (15/15 `#[total]` public functions functionally verified in AnTT) and [`maraca_planner`](https://maraca.dev/#/seeds/maraca_planner) (whole-program-verified x86-64 ELF binary, installable via `maraca install maraca_planner`) formally prove subcommand routing, zero-Bazel step ordering, stale-cache purging, topological workspace DAG waves, zero-trust `[policy]` verdicts, and contract-weakening diffs (`0 axioms`, `0 holes`).
- **Zero-trust `[policy]` & Proof-Checked SemVer** — `maraca audit [--online] [--workspace]` enforces `used_functional` by default (per-call-site contract checking) up to `strict`, `maraca diff --fail-on-weakening` catches weakened `ensures` / strengthened `requires` / vacuous contracts, `maraca update` blocks regressions, and `maraca shake --recheck-core` re-verifies theorems with the independent `antt-core` second kernel.
- **Built for humans, workspaces, and AI agent swarms** — `[workspace]` support (`--workspace` + `maraca plan --json` parallel swarm waves), SHA-pinned Git deps (`--git --rev`), `maraca fmt`, contract-first `maraca doc`, `maraca doctor`, built-in stdio MCP server (`maraca mcp`, 15 tools), `maraca advisories` (OSV 1.6.0), `maraca verify-log` (Ed25519 RFC 6962 Merkle proofs), `maraca publish --oidc`, GitHub Action (`apenugon/setup-maraca@v1`), and agent endpoints at [`maraca.dev/llms.txt`](https://maraca.dev/llms.txt) and [`maraca.dev/skill.md`](https://maraca.dev/skill.md).

---

## Quick Start

### Option 1: Homebrew (macOS Apple Silicon & Linux x86-64)

```sh
brew install apenugon/tap/maraca
```

### Option 2: One-line install (Linux x86-64, macOS Apple Silicon & Windows x86-64)

```sh
# Linux x86-64 & macOS Apple Silicon
curl -fsSL https://maraca.dev/install.sh | sh
```

```powershell
# Windows x86-64 (PowerShell 5.1+ / 7+)
irm https://maraca.dev/install.ps1 | iex
```

This downloads the native `maraca` binary (SHA-256 verified) into `~/.local/bin/maraca` (or `%LOCALAPPDATA%\maraca\bin\maraca.exe` on Windows) and installs the matching prebuilt Rattle + AnTT toolchain bundle.

### Option 3: Bring your own locally bootstrapped compiler (recommended for maximum trust)

```sh
# Build maraca from source
cargo install --git https://github.com/apenugon/maraca

# Point maraca at your own locally bootstrapped anthropics/rattle checkout
export MARACA_RATTLE_DIR=/path/to/rattle/rattle
maraca toolchain active
```

---

## 60-Second Tour

```sh
# 1. Create a new verified Rattle project (--lib for a library, --root for an AnTT library)
maraca new hello_rattle && cd hello_rattle

# 2. Add verified dependencies from maraca.dev
maraca add fin_money
maraca add sha256

# 3. Build, prove all contracts (0 axioms, 0 holes), and run tests
maraca shake

# 4. Run your compiled binary
maraca run

# 5. Install a published Rattle program directly from source
maraca install rattle_frost

# 6. Measure and optionally publish hardware-tagged benchmarks
maraca bench

# 7. Publish your verified package to maraca.dev
maraca login --token <TOKEN>    # mint a token at https://maraca.dev/#/tokens
maraca publish
```

### Example `maraca shake` Verification Certificate

```text
==============================================================
          MARACA VERIFICATION CERTIFICATE
==============================================================
  Seed:            hello_rattle v0.1.0
  Status:          VERIFIED ✓
==============================================================
  proved           : true
  axioms           : 0
  unproved modules : 0
  proof holes      : 0
  spec files       : 1
  proof files      : 1
  tests passed     : 2
  rattle version   : 0.1.0
  compiler sha256  : f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
  verified at      : 2026-12-20T01:32:15Z
==============================================================
```

<div align="center">
  <a href="https://maraca.dev">
    <img src="docs/maraca-dev-preview.png" alt="maraca.dev live registry preview" width="96%" />
  </a>
  <br />
  <sub>Live package registry at <a href="https://maraca.dev">maraca.dev</a> — Seeds, Programs, AnTT Roots, proof coverage, and hardware benchmarks.</sub>
</div>

---

## Architecture

Every command runs through [`src/native.rs`](src/native.rs) directly against the `rattle` compiler and `antt` proof checker, with in-process pure-Rust `.tar.zst` extraction (`ruzstd`) and cached standard-library contracts so incremental `maraca shake` runs take ~2 seconds.

```mermaid
flowchart LR
    A["maraca.toml + maraca.lock<br/>src/*.rt · specs/*.antt · proofs/*.antt"] --> B["maraca CLI<br/>(src/native.rs)"]
    B --> C["Local Toolchain<br/>rattle + antt<br/>(MARACA_RATTLE_DIR or installed)"]
    C --> D["Verification Certificate<br/>0 axioms · 0 holes · compiler SHA-256"]
    D -->|"maraca publish"| E["maraca.dev Server<br/>Sandboxed x86-64 Verifier"]
    E -->|"Re-checks proofs + deps"| F["Verified Together<br/>Public Source Registry"]
    F -->|"maraca add / install"| B
```

---

## Platform Support

All three primary targets are tested end-to-end in clean-room CI environments with **no external build tools** (`PATH=/usr/bin:/bin` on macOS, isolated PATH on Linux, native `windows-latest` runner on Windows):

| Platform | `maraca` CLI | Rattle Proofs | Native Execution | Toolchain Source |
|---|---|---|---|---|
| **Linux `x86_64`** | Static musl binary | End-to-end (down to x86-64 ELF) | Static ELF, zero libc | Upstream `rattle-foundation/rattle` / `anthropics/rattle` Stage-5 |
| **macOS `aarch64` (Apple Silicon)** | Native Mach-O | Program & contract proofs via AnTT | Native arm64 Mach-O | Upstream `rattle-foundation/rattle` Preview 4 / [`jiayaoqijia/rattle-arm`](https://github.com/jiayaoqijia/rattle-arm) |
| **Windows `x86_64`** | Native PE (`maraca-x86_64-windows.exe`) | Program & contract proofs via AnTT | Native x86-64 PE | Upstream `rattle-foundation/rattle` Preview 4 (`maraca toolchain install --target windows`) |
| **Linux `aarch64`** | Build from source (`cargo`) | Planned | Planned | Tracking community arm64 Linux host ports |

---

## Command Reference

| Command | Alias | Description |
|---|---|---|
| `maraca new <name> [--lib \| --bin \| --root]` | — | Scaffold a new verified Rattle Seed, Program, or standalone AnTT Root |
| `maraca init [--from <FILE>] [--json] [--agents] [--ci]` | — | Initialize a `maraca.toml` manifest in the current directory (or convert an existing `Rattle.json`, `rattlebell.json`, `rtly.toml`, `Seed.toml`, or `BUILD.bazel` without touching source files, with optional `--json` report) |
| `maraca add <name>[@version] [--git <URL>]` | — | Add a verified registry, path, or SHA-pinned Git dependency |
| `maraca remove <name>` | — | Remove a dependency from `maraca.toml` and update `maraca.lock` |
| `maraca build [--workspace]` | — | Compile the current project (or workspace in topological order) natively |
| `maraca test [--workspace]` | — | Compile and execute the test suite (or entire workspace) |
| `maraca run [-- <args>]` | — | Build and run the binary program (prints program output only unless `-v`) |
| `maraca verify [--workspace] [--brief] [--recheck-core] [--mutate] [--no-couplet]` | `shake` | Check proofs (with smart AnTT diagnostics in `--brief`), audit axioms/holes, run [Couplet](https://github.com/notrabbits/rattle-couplet) contract-uniqueness + [rattle-guard](https://github.com/Krshs90/rattle-guard) Trojan/threat-model checks automatically when installed, optional `antt-core` recheck & mutation testing, run tests, print Certificate |
| `maraca audit [--online] [--reprove] [--couplet] [--workspace] [--level <LVL>] [--mutate] [--json]` | — | Zero-trust dependency audit + contract-strength, `rattle-guard`, Couplet uniqueness & mutation guard + optional local dependency re-proving (`--reprove`) + online OSV advisory/yank/SHA provenance check |
| `maraca advisories [seed] [--severity <LVL>] [--json]` | — | Query public OSV 1.6.0-compatible Security Advisories from `maraca.dev` for all seeds or a specific seed |
| `maraca witness [--state <FILE>] [--init-key <KEY>] [--cosign-key <KEY>] [--json]` | — | Independent transparency-log witness: verify monotonic checkpoint growth, reject rollback/equivocation/key-swap, and optionally sign portable Ed25519 cosignatures |
| `maraca import-bazel [--dir <DIR>] [--dry-run] [--force]` | — | Generate `maraca.toml` from an existing Bazel `BUILD.bazel`/`MODULE.bazel` Rattle workspace without touching Bazel files |
| `maraca export-bazel [--out <DIR>] [--registry <URL>]` | — | Export pinned Bazel consumer files (`MODULE.bazel` + `BUILD.bazel` with SHA-256 `http_archive` digests from `maraca.lock`) |
| `maraca tree [--depth <N>] [--io] [--json]` | — | Display the resolved transitive dependency tree with verification tier badges (`★ full_spec`, `✔ proved`), axiom/hole counts, compiler SHA pins, and optional I/O surface (`--io`) |
| `maraca capabilities [path] [--json]` | — | Inspect per-crate and inherited IO (`#[unconfined]`), `unsafe`, `extern`/FFI, and foreign non-Rattle file capabilities (marks unfetched deps `unknown`, never `none`; also warns on capability gains during `add`/`update`) |
| `maraca lemmas [query] [--scope <S>] [--limit <N>] [--json]` | — | Search exported AnTT lemmas, theorems, and specs across the Rattle toolchain (`std.*`, `native.*`, `Rattle.core.*`), deps, and local crate with copy-pasteable `from … use …` imports |
| `maraca impact <member...> [--json]` | — | Reverse-DAG workspace impact analysis: compute all downstream workspace crates affected by changes in topological re-verification order |
| `maraca plan [--json]` | — | Compute deterministic parallel `[workspace]` build waves for CI and AI agent swarms |
| `maraca update [--dry-run]` | — | Proof-Checked SemVer dependency upgrade with automatic contract-weakening rejection |
| `maraca diff <pkg> <v1> <v2> [--fail-on-weakening]` | — | Semantic contract diff across versions (detects weakened `ensures` / tightened `requires`) |
| `maraca fmt [--check]` | — | Format `.antt` spec and proof files with the active toolchain |
| `maraca doc [--html] [--out <DIR>]` | — | Generate contract-first Markdown or self-contained HTML API docs |
| `maraca doctor [--json]` | — | Diagnose active toolchain, `antt-core`, verified planner, lockfile, and registry connectivity |
| `maraca mcp` | — | Run built-in Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for AI coding agents |
| `maraca install <program>` | — | Download, prove/compile from source, and install a binary program to `~/.local/bin` |
| `maraca bench [--publish]` | — | Run `benches/bench.rt` and optionally publish hardware-tagged results |
| `maraca search <query>` | — | Search Seeds, Programs, and Roots on `maraca.dev` |
| `maraca info <name>` | — | Display version history, proof metadata, and dependencies |
| `maraca inspect <name>` | — | Print public API signatures, `requires`/`ensures` contracts, and `specs/*.antt` |
| `maraca publish [--workspace]` | — | Verify and upload a bit-for-bit reproducible `.tar.gz` package (sorted paths, zeroed mtime/uid/gid) to the registry |
| `maraca yank <name>[@version]` | — | Remove a package or version you own from the registry |
| `maraca toolchain <install\|build-from-source\|list\|active\|package>` | — | Manage prebuilt or source-bootstrapped (`build-from-source` from `anthropics/rattle`) Rattle + AnTT toolchains |
| `maraca login` / `maraca whoami` | — | Authenticate with `maraca.dev` via scoped API token (`~/.maraca/config.toml`) |

---

## `maraca.toml` Manifest Format

*(Legacy `Seed.toml` / `Seed.lock` and `[seed]` sections remain fully supported for backwards compatibility.)*

<details>
<summary><strong>Click to expand examples for Seeds (<code>lib</code>), Programs (<code>bin</code>), and AnTT Roots (<code>root</code>)</strong></summary>

### Verified Library (`kind = "lib"`)

```toml
[package]
name = "my_crypto"
version = "0.1.0"
edition = "2026"
kind = "lib"
description = "Formally verified cryptographic primitive with AnTT functional contracts."
license = "Apache-2.0"
repository = "https://github.com/you/my_crypto"
keywords = ["crypto", "verified"]

[toolchain]
rattle = "0.1.0"
require_proved = true

[dependencies]
sha256 = "^0.1.0"
```

### Installable Program (`kind = "bin"`)

```toml
[package]
name = "my_cli"
version = "0.1.0"
edition = "2026"
kind = "bin"
description = "Formally verified CLI utility installable via maraca install."
license = "Apache-2.0"

[toolchain]
rattle = "0.1.0"
```

### Standalone AnTT Proof Library (`kind = "root"`)

```toml
[package]
name = "my_theorems"
version = "0.1.0"
edition = "2026"
kind = "root"
description = "Reusable AnTT lemmas and algebraic structures."
license = "Apache-2.0"

[toolchain]
rattle = "0.1.0"
```

</details>

---

## Zero-Trust Dependency Policies (`[policy]` / `[audit]`)

Projects can enforce granular verification policies on every direct and transitive dependency in `maraca.toml` (a dependency's own `[policy]` is always ignored). Policies are enforced automatically on `maraca add`, `build`, `test`, `run`, `shake`, and standalone via `maraca audit [--json]`:

```toml
[policy]
# Trust levels:
#   "full_spec"       — everything in `strict` + 100% value-level mathematical contracts (0 bounds/shape-only stubs)
#   "strict"          — 0 axioms/holes/unproved/foreign/unsafe/unconfined + 100% pub fns functionally proved
#   "full_functional" — 0 axioms/holes/unproved/foreign + 100% pub fns functionally proved
#   "used_functional" — (default) 0 axioms/holes/unproved/foreign + every dep function *called* by your crate is functionally proved
#   "proved"          — 0 axioms/holes/unproved/foreign (Rattle-proved memory safe)
#   "permissive"      — allows unproved deps while still reporting all trust assumptions
level = "used_functional"

allow_axioms = []          # axiom names or package names (kebab-case `allow-axioms` also accepted)
allow_foreign = []         # packages allowed to use `extern` FFI
allow_unproved = []        # packages allowed to skip proofs
allow_unsafe = []          # packages allowed to contain `unsafe` blocks
allow_unconfined = []      # packages allowed to declare `#[unconfined]` IO functions
require_same_compiler = true
```

Under `level = "used_functional"`, `maraca` scans your `src/**/*.rt` call sites so you can safely depend on a partially verified library (e.g. an async runtime) while guaranteeing that every specific function your crate calls carries machine-checked AnTT `requires`/`ensures` contracts.

---

## Trust Model & Using Your Own Compiler

Rattle's compiler and proof checker are part of the trusted computing base (see upstream [`THREAT_MODEL.md`](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md)):

1. **You never have to trust a prebuilt compiler.** Set `MARACA_RATTLE_DIR` to your own locally bootstrapped checkout of [`anthropics/rattle`](https://github.com/anthropics/rattle) — `MARACA_RATTLE_DIR` always takes precedence over any installed toolchain.
2. **Server-side independent verification on publish.** When a package is published to `maraca.dev`, the registry re-unpacks the source tarball and all transitive dependencies into a clean sandbox and independently re-runs Rattle/AnTT proof verification with a pinned Stage-5 compiler before marking it **✓ Verified**.
3. **Transparent proof claims.** `maraca.dev` distinguishes between:
   - **Verified Together** — proved end-to-end with 0 axioms, 0 holes, and verified transitive dependencies under the same compiler hash.
   - **Compiled · Unproved** — compiles cleanly as a Rattle program without full formal proofs (clearly badged so users are never misled).

---

## Live Bazel Central Registry (`https://maraca.dev/bcr`) & SVG Badges

Teams already building with Bazel (`bzlmod`) can consume every verified package on `maraca.dev` directly without leaving Bazel — no hand-maintained module forks needed.

Add the registry to `.bazelrc`:

```text
common --registry=https://maraca.dev/bcr
common --registry=https://bcr.bazel.build
```

Then depend on any verified seed in `MODULE.bazel`:

```starlark
bazel_dep(name = "sha256", version = "0.1.0")
```

Every `source.json` served by `https://maraca.dev/bcr` carries an exact SRI `sha256-...` integrity digest, and every generated `MODULE.bazel` includes live sandbox verification provenance.

### Live Verification & Couplet Badges

Embed live server-verified SVG status badges in any README:

```markdown
[![maraca verified](https://maraca.dev/badge/<name>.svg)](https://maraca.dev/#/seeds/<name>)
[![couplet](https://maraca.dev/badge/<name>.svg?metric=couplet)](https://maraca.dev/#/seeds/<name>)
[![downloads](https://maraca.dev/badge/<name>.svg?metric=downloads)](https://maraca.dev/#/seeds/<name>)
```

---

## Building from Source & Testing

```sh
git clone https://github.com/apenugon/maraca.git
cd maraca
cargo test
cargo build --release
```

---

## Related Repositories

| Repository | Description |
|---|---|
| [`apenugon/maraca-registry`](https://github.com/apenugon/maraca-registry) | Rust (`axum` + SQLite) registry backend, sandboxed verifier, and Elm 0.19.1 frontend powering [maraca.dev](https://maraca.dev) |
| [`rattle-foundation/rattle`](https://github.com/rattle-foundation/rattle) | Community-maintained Rattle compiler, AnTT proof assistant, `cargo-rattle`, and Preview 4+ releases (with independent byte-for-byte rebuild verification by `maraca.dev`) |
| [`anthropics/rattle`](https://github.com/anthropics/rattle) | Original upstream Rattle 0.1.0 research preview, AnTT proof assistant, and formal x86-64/Linux model |
| [`jiayaoqijia/rattle-arm`](https://github.com/jiayaoqijia/rattle-arm) | Apple Silicon (`aarch64-darwin`) port powering the macOS toolchain bundle |

---

## Contributing & License

Contributions, bug reports, and verified Rattle packages are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

Licensed under the [Apache License, Version 2.0](LICENSE).
