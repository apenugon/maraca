# Contributing to maraca

Thank you for your interest in contributing to **maraca**!

## Development Setup

Requirements:
- Rust (stable toolchain via `rustup` or your package manager)
- Optional: a locally bootstrapped checkout of [`anthropics/rattle`](https://github.com/anthropics/rattle) pointed to via `MARACA_RATTLE_DIR` for end-to-end Rattle/AnTT verification tests

```sh
git clone https://github.com/apenugon/maraca.git
cd maraca
cargo test
cargo build --release
```

## Code Layout

- `src/main.rs` — CLI entrypoint (`clap`) and subcommand dispatch
- `src/native.rs` — Zero-Bazel direct driver for `rattle` and `antt` (Linux x86-64 and Apple Silicon macOS)
- `src/manifest.rs` — `Seed.toml` parsing, validation, and scaffolding templates
- `src/lockfile.rs` — `Seed.lock` dependency resolution and content-hash pinning
- `src/registry.rs` — HTTP client for `maraca.dev` / compatible registries
- `src/toolchain.rs` — Toolchain discovery (`MARACA_RATTLE_DIR`), packaging, and SHA-256-verified installation
- `src/verify.rs` — Static proof auditing (axioms, proof holes, specs/proofs) and Verification Certificate formatting
- `src/archive.rs` — Pure-Rust `.tar.gz` and `.tar.zst` (`ruzstd`) packaging and extraction

## Pull Requests

1. Keep changes focused and well-tested (`cargo test` must pass).
2. Avoid introducing external runtime dependencies (e.g., shelling out to `bazel`, `zstd`, `python`, or `brew`).
3. Keep proof/verification claims accurate and transparent.
4. All contributions are licensed under the [Apache License, Version 2.0](LICENSE).
