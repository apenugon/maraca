# maraca

> **Unofficial.** This project and [maraca.dev](https://maraca.dev) are community-built and not affiliated with, sponsored by, or endorsed by Anthropic. Rattle is a research preview that is not security audited and not intended for production use.

Cargo-like package manager, zero-Bazel native build/prove/test/bench driver, and source registry ([maraca.dev](https://maraca.dev)) for Anthropic's **Rattle** language and **AnTT** proof assistant.

## What It Does

- **Package & dependency management (`Seed.toml` / `Seed.lock`)**: Resolves and pins versioned dependencies from [maraca.dev](https://maraca.dev) (or a local/self-hosted registry) for three package kinds:
  - **Seeds** (`kind = "lib"`): Proof-carrying Rattle libraries (`.rt` + `specs/*.antt` + `proofs/*.antt`).
  - **Programs** (`kind = "bin"`): Installable Rattle applications (`maraca install <name>` compiles and proves from source and installs the executable to `~/.local/bin`).
  - **Roots** (`kind = "root"`): Standalone AnTT proof and mathematics libraries (`antt-project.json` + `src/*.antt`).
- **Zero-Bazel native driver ([`src/native.rs`](src/native.rs))**: Drives `rattle` and `antt` directly for `build`, `run`, `test`, `shake` (verify), `install`, `bench`, and `publish` — no Bazel, Homebrew, Python, Rust, or external `zstd` required at runtime.
- **Verification certificates & public-function coverage**: `maraca shake` checks every proof obligation, counts axioms and holes, tracks per-function contract coverage, runs tests, and records compiler SHA-256 metadata.
- **Cross-platform**: Static release binaries for **Linux x86-64** (full end-to-end proofs down to the x86-64 ELF binary) and **Apple Silicon macOS** (built on [jiayaoqijia/rattle-arm](https://github.com/jiayaoqijia/rattle-arm) — see its README for ARM64/Darwin backend verification scope). Both targets are tested in CI in clean environments (`PATH=/usr/bin:/bin` on macOS, isolated PATH on Linux).

## Trust Model & Using Your Own Compiler

Rattle's compiler is part of what you trust. You do **not** need to use a prebuilt toolchain:

```bash
# Point maraca at your own locally bootstrapped checkout of anthropics/rattle
export MARACA_RATTLE_DIR=/path/to/rattle/rattle
maraca toolchain active
```

For quick experimentation, `maraca toolchain install` can also download SHA-256-verified prebuilt Stage-5 toolchains (x86-64 Linux and Apple Silicon macOS) from `maraca.dev` / GitHub Releases.

## Quick Start

```bash
# Option A: Use your own locally bootstrapped Rattle checkout
export MARACA_RATTLE_DIR=/path/to/rattle/rattle

# Option B: Or download an optional prebuilt toolchain (research preview)
maraca toolchain install 0.1.0

# Create a new verified Rattle seed (or --bin for a program, --root for an AnTT library)
maraca new my_wallet --lib
cd my_wallet

# Add verified dependencies from https://maraca.dev
maraca add fin_money
maraca add fin_allocate

# Build, prove (0 axioms, 0 holes), run tests, and print a Verification Certificate
maraca shake

# Install a verified Rattle program from source
maraca install rattle_frost

# Run benchmarks locally (or publish with a token)
maraca bench

# Publish a verified package to maraca.dev
maraca login --registry https://maraca.dev --token <TOKEN>
maraca publish
```

## Build & Test

```bash
cargo test
cargo build --release
```

## Related Repositories

- Registry server & web frontend: [apenugon/maraca-registry](https://github.com/apenugon/maraca-registry)
- Upstream Rattle language & AnTT prover: [anthropics/rattle](https://github.com/anthropics/rattle)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
