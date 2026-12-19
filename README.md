# maraca

Package, proof-root, and toolchain manager for Anthropic's **Rattle** language and **AnTT** prover — the Cargo + rustup equivalent backed by [https://maraca.dev](https://maraca.dev).

## Concepts
- **Seeds** (`kind = "lib"` or `"bin"`): Executable, proof-carrying Rattle packages (`.rt` + `specs/*.antt` + `proofs/*.antt`).
- **Roots** (`kind = "root"`): Pure AnTT proof and mathlib libraries (`antt-project.json` + `src/*.antt`) that seeds grow from.
- **Toolchains**: Self-contained prebuilt deterministic Stage-5 `rattle` compiler + `antt` prover + `x86-model` + stdlib bundles (`.tar.zst`), SHA-256 verified on install.

## Quick Start

```bash
# Install the prebuilt Stage-5 Rattle + AnTT toolchain from maraca.dev
maraca toolchain install 0.1.0

# Create a new verified Rattle seed (or pass --root for a pure AnTT proof library)
maraca new my_wallet --lib
cd my_wallet

# Add verified dependencies from https://maraca.dev
maraca add fin_money
maraca add fin_allocate

# Build, verify proofs (0 axioms, 0 holes), run tests, and print a Verification Certificate
maraca shake

# Publish to maraca.dev
maraca login --registry https://maraca.dev --token <TOKEN>
maraca publish
```

## Build & Test

```bash
cargo test
cargo build --release
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
