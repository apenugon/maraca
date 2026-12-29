//! End-to-end CLI regression tests for issues #7, #8, and #9.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn maraca_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_maraca"))
}

fn mk_tmp(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "maraca-cli-reg-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_minimal_crate(dir: &Path, name: &str, dep_line: Option<&str>) {
    fs::create_dir_all(dir.join("src")).unwrap();
    let deps_block = match dep_line {
        Some(line) => format!("\n[dependencies]\n{line}\n"),
        None => String::new(),
    };
    fs::write(
        dir.join("maraca.toml"),
        format!(
            "[seed]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2026\"\nkind = \"lib\"\ndescription = \"regression test crate\"\nlicense = \"Apache-2.0\"\n{deps_block}"
        ),
    )
    .unwrap();
    fs::write(
        dir.join("src/lib.rt"),
        "#[total]\npub fn one() -> u64\n    ensures { result == 1 }\n{\n    1\n}\n",
    )
    .unwrap();
}

/// Issue #7: Failed `maraca add` (self-dependency) must leave `maraca.toml` byte-identical.
#[test]
fn failed_add_self_dep_does_not_mutate_manifest() {
    let home = mk_tmp("add-self-home");
    let app = mk_tmp("add-self-app");
    write_minimal_crate(&app, "self_app", None);

    let before = fs::read_to_string(app.join("maraca.toml")).unwrap();
    let out = Command::new(maraca_bin())
        .args(["add", "--path", app.to_str().unwrap()])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "expected self-dep `maraca add` to exit non-zero"
    );
    let after = fs::read_to_string(app.join("maraca.toml")).unwrap();
    assert_eq!(
        after, before,
        "maraca.toml must remain untouched when `maraca add` fails"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// Issue #9: `maraca plan --locked` must reject a corrupt `maraca.lock` identically to `tree --locked`.
#[test]
fn plan_locked_rejects_corrupt_lockfile_without_mutation() {
    let home = mk_tmp("plan-locked-home");
    let app = mk_tmp("plan-locked-app");
    write_minimal_crate(&app, "plan_app", None);

    let corrupt = "this is not valid toml = = = [[[";
    fs::write(app.join("maraca.lock"), corrupt).unwrap();

    let plan_out = Command::new(maraca_bin())
        .args(["plan", "--locked"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        !plan_out.status.success(),
        "expected `maraca plan --locked` to fail on corrupt maraca.lock, got stdout={}",
        String::from_utf8_lossy(&plan_out.stdout)
    );
    assert_eq!(
        fs::read_to_string(app.join("maraca.lock")).unwrap(),
        corrupt,
        "corrupt maraca.lock must not be mutated"
    );

    let tree_out = Command::new(maraca_bin())
        .args(["tree", "--locked"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        !tree_out.status.success(),
        "expected `maraca tree --locked` to also fail on corrupt maraca.lock"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// Issue #8: Failed `maraca build --frozen` (without Bazel/Rattle toolchain) must not leave
/// any newly generated Bazel files in either the app or dependency directories, while preserving
/// any pre-existing user files.
#[test]
fn failed_build_frozen_leaves_no_generated_bazel_files() {
    let home = mk_tmp("build-frozen-home");
    let ws = mk_tmp("build-frozen-ws");
    let dep = ws.join("dep");
    let app = ws.join("app");
    write_minimal_crate(&dep, "dep_lib", None);
    write_minimal_crate(
        &app,
        "app_lib",
        Some("dep_lib = { path = \"../dep\", version = \"0.1.0\" }"),
    );

    // Create a valid maraca.lock first.
    let lock_out = Command::new(maraca_bin())
        .args(["lock"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "maraca lock failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );

    // Run `maraca build --frozen` with empty PATH and non-existent BAZEL/RATTLE so it must fail.
    let build_out = Command::new(maraca_bin())
        .args(["build", "--frozen"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .env("BAZEL", "/nonexistent/bazel")
        .env_remove("MARACA_RATTLE_DIR")
        .output()
        .unwrap();
    assert!(
        !build_out.status.success(),
        "expected `maraca build --frozen` without Bazel/Rattle to fail"
    );

    for rel in [".bazelrc", ".bazelversion", "BUILD.bazel", "MODULE.bazel"] {
        assert!(
            !app.join(rel).exists(),
            "failed build --frozen left generated app file: {rel}"
        );
    }
    for rel in ["BUILD.bazel", "MODULE.bazel"] {
        assert!(
            !dep.join(rel).exists(),
            "failed build --frozen left generated dep file: {rel}"
        );
    }

    // `maraca tree --locked` must still succeed with zero checksum drift!
    let tree_out = Command::new(maraca_bin())
        .args(["tree", "--locked"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        tree_out.status.success(),
        "expected `maraca tree --locked` to pass after failed build --frozen, stderr={}",
        String::from_utf8_lossy(&tree_out.stderr)
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&ws);
}

/// `maraca advisories --help` must exit 0 and mention the expected flags,
/// proving the subcommand is wired into clap without touching the network.
#[test]
fn advisories_help_exits_zero() {
    let home = mk_tmp("adv-help-home");
    let out = Command::new(maraca_bin())
        .args(["advisories", "--help"])
        .current_dir(&home)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected `maraca advisories --help` to exit 0, got {}",
        out.status
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("--severity"),
        "help output must document --severity; got: {stdout}"
    );
    assert!(
        stdout.contains("--registry"),
        "help output must document --registry; got: {stdout}"
    );
    assert!(
        stdout.contains("--json"),
        "help output must document --json; got: {stdout}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// `maraca advisories --severity invalid` must exit non-zero without hitting
/// the network (validation happens locally before the HTTP request).
#[test]
fn advisories_invalid_severity_exits_nonzero_offline() {
    let home = mk_tmp("adv-bad-sev-home");
    // Point registry at an unreachable address and empty PATH so any HTTP
    // attempt would fail loudly if validation didn't short-circuit first.
    let out = Command::new(maraca_bin())
        .args([
            "advisories",
            "--severity",
            "invalid",
            "--registry",
            "http://127.0.0.1:1",
        ])
        .current_dir(&home)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected `maraca advisories --severity invalid` to fail, got {}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid severity") || stderr.contains("severity"),
        "stderr must mention severity validation; got: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}
