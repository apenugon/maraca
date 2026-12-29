# Windows & WSL2 Setup Guide

`maraca` runs natively on Windows x86-64 and works perfectly under Ubuntu WSL2. Choose the path that fits your workflow:

- **Native Windows** — zero WSL, PowerShell installer, native PE binary, no Bazel/MSVC/Rust/zstd required.
- **Ubuntu WSL2** — full Linux ELF toolchain, `curl | sh` installer, ideal if you already live in WSL.

---

## Native Windows x86-64 (Recommended — zero WSL required)

### One-line PowerShell installer

Open **PowerShell 5.1+** (or PowerShell 7+) as a regular user and run:

```powershell
irm https://maraca.dev/install.ps1 | iex
```

The installer:

- Downloads the SHA-256-verified `maraca-x86_64-windows.exe` from the GitHub release into `%LOCALAPPDATA%\maraca\bin\maraca.exe`.
- Installs the matching **Rattle Preview 4** (`x86_64-windows`) toolchain via `maraca toolchain install --target windows`.
- Requires **no Bazel, no MSVC, no Rust, no zstd** — everything ships as a single native PE binary plus a prebuilt toolchain bundle.

### Environment variables

The installer honors the following variables; set them in PowerShell (`$env:NAME = "..."`) or via *System → Advanced → Environment Variables*:

| Variable | Purpose | Default |
|---|---|---|
| `MARACA_INSTALL_DIR` | Where `maraca.exe` and `maraca install` drop binaries | `%LOCALAPPDATA%\maraca\bin` |
| `MARACA_HOME` | Root of maraca state (`toolchains/`, `cache/`, `config.toml`) | `%USERPROFILE%\.maraca` |
| `MARACA_RATTLE_DIR` | Override the active Rattle toolchain directory (priority over `~/.maraca/config.toml`) | auto-detected from `MARACA_HOME\toolchains\` |
| `MARACA_VERSION` / `RATTLE_VERSION` | Pin the maraca CLI and Rattle toolchain versions | latest release / registry default (Preview 4) |

### PATH troubleshooting

1. **Restart PowerShell** so the new `%LOCALAPPDATA%\maraca\bin` entry on `PATH` takes effect.
2. Confirm maraca resolves to the right binary with `Get-Command maraca`. If another `maraca` (older install, shim) appears earlier on `PATH`, remove it or move `%LOCALAPPDATA%\maraca\bin` ahead of it in *System → Environment Variables → Path*.

### Building from source on Windows MSVC

If you want to compile `maraca` yourself:

```powershell
winget install Rustup.Rustup        # or download rustup-init.exe
rustup default stable-msvc
cargo build --release --locked
```

> [!NOTE]
> [`build.rs`](../build.rs) sets `/STACK:8388608` on MSVC targets so `maraca lock` and other deep-recursion CLI paths never hit Windows's 1 MiB default stack limit. The resulting `target\release\maraca.exe` is byte-for-byte equivalent to the release binary.

---

## Ubuntu under WSL2 (Full Linux ELF / AnTT workflow)

If you prefer a native Linux ELF toolchain (e.g. for `maraca_planner`, the formally verified x86-64 ELF planner), use Ubuntu inside WSL2.

### One-command Ubuntu install

From an elevated PowerShell prompt:

```powershell
wsl --install -d Ubuntu
```

Then inside the new Ubuntu shell:

```sh
curl -fsSL https://maraca.dev/install.sh | sh
```

The `install.sh` script drops `~/.local/bin/maraca` and installs the `x86_64-linux` Rattle toolchain (Preview 4) — same SHA-256 verification as the Windows path.

### Store projects inside the Linux filesystem, not `/mnt/c/...`

WSL2 can read Windows drives at `/mnt/c/...`, but cross-filesystem I/O is **10–50× slower** and breaks file-mode semantics. For `maraca shake`'s incremental build graph (hashing, proof re-checking, `target/` writes) this is the difference between ~2 s and ~30 s on a small seed.

**Do this:**

```sh
mkdir -p ~/projects
cd ~/projects
maraca new hello_rattle && cd hello_rattle
maraca shake
```

**Not this:**

```sh
cd /mnt/c/Users/you/projects   # works, but every file op crosses 9P
```

### LF line endings (`.gitattributes`)

Windows editors love CRLF; Git on Windows loves to check it out. Mixed line endings cause spurious `maraca shake` cache misses and unreadable diffs across Windows and WSL2 checkouts.

`maraca` fixes this automatically. The commands `maraca new`, `maraca init`, and `maraca init --from` each seed a non-clobbering `.gitattributes` at the project root:

```gitattributes
*.rt text eol=lf
*.antt text eol=lf
*.toml text eol=lf
*.sh text eol=lf
```

The file is **only written if it does not already exist** — your existing `.gitattributes` is never appended to or overwritten. With these rules in place, Windows and WSL2 checkouts of the same repo always produce identical LF bytes on disk.

### Clock skew under WSL2

WSL2's virtual clock can drift after Windows sleep or hibernation, which breaks TLS handshakes, OIDC tokens, and transparency-log timestamp verification. Quick fix from inside WSL2:

```sh
sudo hwclock -s
```

If that fails, sync from the network: `sudo ntpdate pool.ntp.org`.

---

## Quick verification checklist

After installing on either platform, run:

```sh
maraca --version       # prints e.g. "maraca 0.1.25"
maraca doctor          # toolchain, planner, manifest, lockfile, registry auth
maraca capabilities    # per-crate IO/FFI inspection (run inside a project)
maraca advisories      # OSV 1.6.0 security advisories from the registry
```

All four should exit cleanly with no `✗` markers before you start a real build.
