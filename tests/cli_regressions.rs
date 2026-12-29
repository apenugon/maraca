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

/// `maraca init --from rattlebell.json` must convert a Rattlebell manifest into
/// a clean `maraca.toml` that loads with `maraca lock` (fully offline: no deps,
/// empty PATH so any network attempt would fail loudly).
#[test]
fn init_from_rattlebell_json_writes_loadable_manifest() {
    let home = mk_tmp("init-rattlebell-home");
    let app = mk_tmp("init-rattlebell-app");
    // Local path dependency stand-in so the lock step stays fully offline.
    let dep_dep = mk_tmp("init-rattlebell-dep");
    fs::create_dir_all(dep_dep.join("src")).unwrap();
    fs::write(
        dep_dep.join("maraca.toml"),
        "[seed]\nname = \"ignore\"\nversion = \"0.4.0\"\nedition = \"2026\"\nkind = \"lib\"\n",
    )
    .unwrap();
    fs::write(dep_dep.join("src/lib.rt"), "pub fn ok() -> bool { true }\n").unwrap();
    fs::write(
        app.join("rattlebell.json"),
        r#"{
  "name": "sift-tool",
  "version": "1.0.0",
  "description": "fast file finder",
  "license": "Apache-2.0",
  "dependencies": {
    "ignore": "0.4.0"
  },
  "kind": "bin",
  "entry": "src/main.rt"
}"#,
    )
    .unwrap();

    let out = Command::new(maraca_bin())
        .args(["init", "--from", "rattlebell.json"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "`maraca init --from rattlebell.json` failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let manifest_path = app.join("maraca.toml");
    assert!(manifest_path.is_file(), "maraca.toml must be created");
    let text = fs::read_to_string(&manifest_path).unwrap();
    assert!(text.contains("sift_tool"), "manifest must carry the imported name; got:\n{text}");
    assert!(text.contains("ignore"), "manifest must carry the imported dependency; got:\n{text}");
    assert!(app.join("rattlebell.json").is_file(), "source manifest must be left in place");

    // The generated maraca.toml must load cleanly: prove it by locking with a
    // local path dependency (offline: empty PATH, no registry needed).
    let rewritten = text.replace(
        "ignore = \"0.4.0\"",
        &format!(
            "ignore = {{ version = \"0.4.0\", path = \"{}\" }}",
            dep_dep.display().to_string().replace('\\', "/")
        ),
    );
    fs::write(&manifest_path, &rewritten).unwrap();
    let lock_out = Command::new(maraca_bin())
        .args(["lock"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "`maraca lock` must load the imported maraca.toml cleanly:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&lock_out.stdout),
        String::from_utf8_lossy(&lock_out.stderr)
    );
    assert!(app.join("maraca.lock").is_file(), "maraca.lock must be generated");

    // A second init --from must fail cleanly without clobbering the manifest.
    let again = Command::new(maraca_bin())
        .args(["init", "--from", "rattlebell.json"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        !again.status.success(),
        "second `maraca init --from` must fail when maraca.toml already exists"
    );
    assert_eq!(
        fs::read_to_string(&manifest_path).unwrap(),
        rewritten,
        "existing maraca.toml must not be touched"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
    let _ = fs::remove_dir_all(&dep_dep);
}

/// `maraca init --from Rattle.json` must convert an RFC 0000 Rattle manifest
/// (with `requires`) into a loadable `maraca.toml`.
#[test]
fn init_from_rattle_json_writes_loadable_manifest() {
    let home = mk_tmp("init-rattle-home");
    let app = mk_tmp("init-rattle-app");
    // Local path dependency stand-in so the lock step stays fully offline.
    let dep_dep = mk_tmp("init-rattle-dep");
    fs::create_dir_all(dep_dep.join("src")).unwrap();
    fs::write(
        dep_dep.join("maraca.toml"),
        "[seed]\nname = \"sha_256\"\nversion = \"0.4.0\"\nedition = \"2026\"\nkind = \"lib\"\n",
    )
    .unwrap();
    fs::write(dep_dep.join("src/lib.rt"), "pub fn ok() -> bool { true }\n").unwrap();
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(app.join("src/lib.rt"), "pub fn ok() -> bool { true }\n").unwrap();
    fs::write(
        app.join("Rattle.json"),
        r#"{
  "name": "my-hmac",
  "version": "0.4.0",
  "description": "HMAC toolkit",
  "license": "MIT",
  "crates": {
    "my-hmac": { "path": "src/lib.rt", "deps": ["std"] }
  },
  "requires": {
    "sha-256": "0.4.0"
  }
}"#,
    )
    .unwrap();
    let src_before = fs::read_to_string(app.join("src/lib.rt")).unwrap();

    let out = Command::new(maraca_bin())
        .args(["init", "--from", "Rattle.json"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "`maraca init --from Rattle.json` failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let manifest_path = app.join("maraca.toml");
    assert!(manifest_path.is_file(), "maraca.toml must be created");
    let text = fs::read_to_string(&manifest_path).unwrap();
    assert!(text.contains("my_hmac"), "manifest must carry the imported name; got:\n{text}");
    assert!(text.contains("sha_256"), "manifest must carry the normalized dep; got:\n{text}");
    // Existing src/ files must not be clobbered.
    assert_eq!(
        fs::read_to_string(app.join("src/lib.rt")).unwrap(),
        src_before,
        "existing src/lib.rt must be left untouched"
    );

    // Point the imported dep at a local path so locking stays fully offline.
    fs::write(
        app.join("maraca.toml"),
        text.replace(
            "sha_256 = \"0.4.0\"",
            &format!(
                "sha_256 = {{ version = \"0.4.0\", path = \"{}\" }}",
                dep_dep.display().to_string().replace('\\', "/")
            ),
        ),
    )
    .unwrap();

    let lock_out = Command::new(maraca_bin())
        .args(["lock"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "`maraca lock` must load the imported maraca.toml cleanly:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&lock_out.stdout),
        String::from_utf8_lossy(&lock_out.stderr)
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
    let _ = fs::remove_dir_all(&dep_dep);
}
/// `maraca capabilities --json` on a temp crate (pure + with capabilities and
/// a path dependency) must exit 0 and emit the `maraca-capabilities-v1` schema.
#[test]
fn capabilities_json_reports_schema_and_capabilities() {
    let home = mk_tmp("caps-home");
    let ws = mk_tmp("caps-ws");
    let dep = ws.join("dep");
    let app = ws.join("app");

    // Dependency with capabilities: #[unconfined] + a native .c file.
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        dep.join("maraca.toml"),
        "[seed]\nname = \"dep_lib\"\nversion = \"0.1.0\"\nedition = \"2026\"\nkind = \"lib\"\n",
    )
    .unwrap();
    fs::write(
        dep.join("src/lib.rt"),
        "#[total]\npub fn one() -> u64\n    ensures { result == 1 }\n{\n    1\n}\n\n#[unconfined]\npub fn boom() {\n    println!(\"io\");\n}\n",
    )
    .unwrap();
    fs::create_dir_all(dep.join("native")).unwrap();
    fs::write(dep.join("native/helper.c"), "int helper(void) { return 1; }\n").unwrap();

    // App: pure Rattle with one path dependency.
    write_minimal_crate(
        &app,
        "caps_app",
        Some("dep_lib = { path = \"../dep\", version = \"0.1.0\" }"),
    );

    let out = Command::new(maraca_bin())
        .args(["capabilities", "--json"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "`maraca capabilities --json` failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("capabilities JSON must parse: {e}\n{stdout}"));
    assert_eq!(v["schema"], "maraca-capabilities-v1");
    assert_eq!(v["root"]["name"], "caps_app");
    assert_eq!(v["root"]["is_root"], true);
    assert_eq!(v["root"]["inspected"], true);
    assert_eq!(v["root"]["unconfined_fns"].as_array().unwrap().len(), 0);
    let deps = v["dependencies"].as_array().unwrap();
    assert_eq!(deps.len(), 1);
    assert_eq!(deps[0]["name"], "dep_lib");
    assert_eq!(deps[0]["inspected"], true);
    assert_eq!(deps[0]["unconfined_fns"].as_array().unwrap().len(), 1);
    assert_eq!(deps[0]["foreign_files"].as_array().unwrap().len(), 1);
    assert_eq!(v["totals"]["unconfined"], 1);
    assert_eq!(v["totals"]["foreign_files"], 1);
    assert_eq!(v["totals"]["uninspected_deps"], 0);

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&ws);
}

/// `maraca capabilities --json` on a pure crate with an unfetched registry
/// dependency must exit 0 and mark that dep `inspected: false` (never "none").
#[test]
fn capabilities_json_marks_unfetched_deps_unknown() {
    let home = mk_tmp("caps-unknown-home");
    let app = mk_tmp("caps-unknown-app");
    write_minimal_crate(&app, "caps_pure", Some("missing_dep = \"9.9.9\""));

    let out = Command::new(maraca_bin())
        .args(["capabilities", "--json"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "`maraca capabilities --json` failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("capabilities JSON must parse: {e}\n{stdout}"));
    assert_eq!(v["schema"], "maraca-capabilities-v1");
    assert_eq!(v["root"]["name"], "caps_pure");
    let deps = v["dependencies"].as_array().unwrap();
    assert_eq!(deps.len(), 1);
    assert_eq!(deps[0]["name"], "missing_dep");
    assert_eq!(
        deps[0]["inspected"], false,
        "unfetched dep must be reported unknown (inspected=false), never none"
    );
    assert_eq!(v["totals"]["uninspected_deps"], 1);
    assert_eq!(v["totals"]["unconfined"], 0);
    assert_eq!(v["totals"]["unsafe_hits"], 0);
    assert_eq!(v["totals"]["extern_hits"], 0);
    assert_eq!(v["totals"]["foreign_files"], 0);

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// `maraca init --from BUILD.bazel --json` parses a Bazel Rattle crate cleanly
/// without executing Bazel, emits the `maraca-init-report-v1` JSON report, and
/// writes both a loadable `maraca.toml` and an LF `.gitattributes`.
#[test]
fn init_from_build_bazel_json_writes_loadable_manifest_and_gitattributes() {
    let home = mk_tmp("init-bazel-home");
    let app = mk_tmp("init-bazel-app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("MODULE.bazel"),
        "module(name = \"bazel_demo\", version = \"0.3.0\")\nbazel_dep(name = \"sha256\", version = \"0.4.0\")\n",
    )
    .unwrap();
    fs::write(
        app.join("BUILD.bazel"),
        "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n\nrattle_library(\n    name = \"bazel_demo\",\n    srcs = [\"src/lib.rt\"],\n    crate_name = \"demo\",\n    crate_edition = \"2024\",\n    deps = [\"@rattle//library/std\", \"@sha256//:sha256\"],\n)\n",
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rt"),
        "#[total]\npub fn one() -> u64 { 1 }\n",
    )
    .unwrap();

    let out = Command::new(maraca_bin())
        .args(["init", "--from", "BUILD.bazel", "--json"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "`maraca init --from BUILD.bazel --json` failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("init --json must parse: {e}\n{stdout}"));
    assert_eq!(v["format"], "build_bazel");
    assert_eq!(v["manifest"], "maraca.toml");
    assert_eq!(v["imported"]["name"], "bazel_demo");
    assert_eq!(v["imported"]["version"], "0.3.0");
    assert_eq!(v["imported"]["dependencies_count"], 1);
    assert!(v["left_to_decide"].is_array());
    assert!(app.join("maraca.toml").is_file());
    assert!(app.join(".gitattributes").is_file());
    let gitattr = fs::read_to_string(app.join(".gitattributes")).unwrap();
    assert!(gitattr.contains("*.rt text eol=lf"));
    assert!(!gitattr.contains('\r'));

    // Verify the generated maraca.toml is loadable by `maraca capabilities --json`.
    let cap_out = Command::new(maraca_bin())
        .args(["capabilities", "--json"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(
        cap_out.status.success(),
        "generated maraca.toml not loadable:\n{}",
        String::from_utf8_lossy(&cap_out.stderr)
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

#[test]
fn audit_invalid_severity_exits_nonzero_offline() {
    let home = mk_tmp("audit-sev-home");
    let app = mk_tmp("audit-sev-app");
    write_minimal_crate(&app, "audit_sev", None);

    let out = Command::new(maraca_bin())
        .args(["audit", "--severity", "bogus"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!out.status.success(), "invalid --severity must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid --severity"),
        "expected invalid --severity error, got:\n{stderr}"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

#[test]
fn audit_fix_without_online_exits_nonzero_offline() {
    let home = mk_tmp("audit-fix-home");
    let app = mk_tmp("audit-fix-app");
    write_minimal_crate(&app, "audit_fix", None);

    let out = Command::new(maraca_bin())
        .args(["audit", "--fix"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!out.status.success(), "--fix without --online must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--online"),
        "expected --online requirement error, got:\n{stderr}"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}


/// Test that `capabilities` with `--remote` fails when both path and remote are given.
#[test]
fn capabilities_remote_conflict_with_path() {
    let home = mk_tmp("caps-conflict-home");
    let app = mk_tmp("caps-conflict-app");
    write_minimal_crate(&app, "test_seed", None);

    let out = Command::new(maraca_bin())
        .args(["capabilities", app.to_str().unwrap(), "--remote", "sha256"])
        .current_dir(&app)
        .env("HOME", &home)
        .env("PATH", "")  // Force offline: no network
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "expected capabilities with both path and --remote to fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("conflict") || stderr.contains("both refer to"),
        "expected conflict error, got:\n{stderr}"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

// ---------------------------------------------------------------------------
// maraca diff --remote tests with mock HTTP server
// ---------------------------------------------------------------------------

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::thread;

/// Spawn a tiny mock HTTP server that serves a version diff JSON document.
/// Returns the address it's listening on and a thread handle to join it.
fn spawn_mock_diff_server(response: &str) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let response = response.to_string();

    let handle = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(&stream);
            // Read request line
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            // Read headers
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            // Send response
            let mut writer = &stream;
            let _ = writeln!(writer, "HTTP/1.1 200 OK");
            let _ = writeln!(writer, "Content-Type: application/json");
            let _ = writeln!(writer, "Content-Length: {}", response.len());
            let _ = writeln!(writer);
            let _ = writer.write_all(response.as_bytes());
            let _ = writer.flush();
        }
    });

    (addr, handle)
}

/// Test `maraca diff --remote <name> --json` against mock server.
#[test]
fn diff_remote_json_basic() {
    let home = mk_tmp("diff-remote-json-home");
    let app = mk_tmp("diff-remote-json-app");
    write_minimal_crate(&app, "test_seed", None);

    let response = serde_json::json!({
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

    let (addr, server_handle) = spawn_mock_diff_server(&serde_json::to_string(&response).unwrap());

    let out = Command::new(maraca_bin())
        .args(["diff", "--remote", "sha256", "--json", "--registry", &addr])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    server_handle.join().unwrap();

    assert!(
        out.status.success(),
        "expected diff --remote to succeed, got stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("maraca-version-diff-v1"), "expected schema in output");
    // When --json is set, output is JSON, not human-readable, so check for JSON fields
    assert!(stdout.contains("\"upgrade_safe\": true"), "expected upgrade_safe in JSON");

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// Test `maraca diff --remote <name> 0.1.0 0.2.0` against mock server.
#[test]
fn diff_remote_with_versions() {
    let home = mk_tmp("diff-remote-versions-home");
    let app = mk_tmp("diff-remote-versions-app");
    write_minimal_crate(&app, "test_seed", None);

    let response = serde_json::json!({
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

    let (addr, server_handle) = spawn_mock_diff_server(&serde_json::to_string(&response).unwrap());

    let out = Command::new(maraca_bin())
        .args(["diff", "--remote", "sha256", "0.1.0", "0.2.0", "--registry", &addr])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    server_handle.join().unwrap();

    assert!(
        out.status.success(),
        "expected diff --remote with versions to succeed, got stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Diff sha256 0.1.0 -> 0.2.0"), "expected header in output");

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// Test `--fail-on-weakening` returns non-zero when `contracts_weakened == true`.
#[test]
fn diff_remote_fail_on_weakening() {
    let home = mk_tmp("diff-remote-weaken-home");
    let app = mk_tmp("diff-remote-weaken-app");
    write_minimal_crate(&app, "test_seed", None);

    let response = serde_json::json!({
        "schema": "maraca-version-diff-v1",
        "seed": "sha256",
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
            "removed_functions": [],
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

    let (addr, server_handle) = spawn_mock_diff_server(&serde_json::to_string(&response).unwrap());

    let out = Command::new(maraca_bin())
        .args(["diff", "--remote", "sha256", "--fail-on-weakening", "--registry", &addr])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    server_handle.join().unwrap();

    assert!(
        !out.status.success(),
        "expected --fail-on-weakening to exit non-zero when contracts weakened"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// Test `--fail-on-escalation` returns non-zero when `capability_escalated == true`.
#[test]
fn diff_remote_fail_on_escalation() {
    let home = mk_tmp("diff-remote-escalation-home");
    let app = mk_tmp("diff-remote-escalation-app");
    write_minimal_crate(&app, "test_seed", None);

    let response = serde_json::json!({
        "schema": "maraca-version-diff-v1",
        "seed": "sha256",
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
            "added_unconfined_fns": ["read_file"],
            "removed_unconfined_fns": [],
            "unconfined_delta": 1,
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
            "size_bytes_delta": 0
        }
    });

    let (addr, server_handle) = spawn_mock_diff_server(&serde_json::to_string(&response).unwrap());

    let out = Command::new(maraca_bin())
        .args(["diff", "--remote", "sha256", "--fail-on-escalation", "--registry", &addr])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    server_handle.join().unwrap();

    assert!(
        !out.status.success(),
        "expected --fail-on-escalation to exit non-zero when capability escalated"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// Test `--remote` with `--old-dir` returns a clear error.
#[test]
fn diff_remote_conflicts_with_old_dir() {
    let home = mk_tmp("diff-remote-old-dir-home");
    let app = mk_tmp("diff-remote-old-dir-app");
    write_minimal_crate(&app, "test_seed", None);

    let out = Command::new(maraca_bin())
        .args(["diff", "--remote", "sha256", "--old-dir", "/some/path"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "expected --remote with --old-dir to fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote") && stderr.contains("old-dir"),
        "expected clear error about remote + old-dir conflict, got:\n{stderr}"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// Test `--remote` with `--prove` returns a clear error.
#[test]
fn diff_remote_conflicts_with_prove() {
    let home = mk_tmp("diff-remote-prove-home");
    let app = mk_tmp("diff-remote-prove-app");
    write_minimal_crate(&app, "test_seed", None);

    let out = Command::new(maraca_bin())
        .args(["diff", "--remote", "sha256", "--prove"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "expected --remote with --prove to fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote") && stderr.contains("prove"),
        "expected clear error about remote + prove conflict, got:\n{stderr}"
    );

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

#[test]
fn bisect_help_exits_zero() {
    let out = Command::new(maraca_bin())
        .args(["bisect", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success(), "bisect --help should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--good"), "{stdout}");
    assert!(stdout.contains("--timeout"), "{stdout}");
    assert!(stdout.contains("--json"), "{stdout}");
}

#[test]
fn bisect_missing_good_exits_nonzero_without_mutating_workspace() {
    let home = mk_tmp("bisect-missing-home");
    let app = mk_tmp("bisect-missing-app");
    write_minimal_crate(&app, "bisect_demo", None);
    let lock_body = "version = 1\n\n[[package]]\nname = \"sha256\"\nversion = \"0.2.0\"\nsource = \"registry+https://maraca.dev\"\nchecksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
    fs::write(app.join("maraca.lock"), lock_body).unwrap();
    let manifest_before = fs::read_to_string(app.join("maraca.toml")).unwrap();

    let out = Command::new(maraca_bin())
        .args(["bisect", "--good", "nonexistent-ref-or-file"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    assert!(!out.status.success(), "missing --good should exit non-zero");
    assert_eq!(fs::read_to_string(app.join("maraca.toml")).unwrap(), manifest_before);
    assert_eq!(fs::read_to_string(app.join("maraca.lock")).unwrap(), lock_body);

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

#[test]
fn init_from_rack_toml_writes_loadable_manifest() {
    let home = mk_tmp("init-rack-home");
    let app = mk_tmp("init-rack-app");
    fs::create_dir_all(&app).unwrap();
    fs::write(
        app.join("rack.toml"),
        "name = \"my_can\"\nversion = \"0.3.1\"\ndescription = \"A verified can\"\nlicense = \"MIT\"\n\n[dependencies]\nsha256 = \"0.4.0\"\n",
    )
    .unwrap();

    let out = Command::new(maraca_bin())
        .args(["init", "--from", "rack.toml", "--json"])
        .current_dir(&app)
        .env("HOME", &home)
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "init --from rack.toml failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["format"], "rack_toml");
    let written = fs::read_to_string(app.join("maraca.toml")).unwrap();
    assert!(written.contains("name = \"my_can\""), "{written}");
    assert!(written.contains("sha256 = \"0.4.0\""), "{written}");

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&app);
}

/// CLI regression: `maraca mcp --help` shows the `--read-only` flag.
#[test]
fn mcp_help_shows_read_only_flag() {
    let out = Command::new(maraca_bin())
        .args(["mcp", "--help"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "maraca mcp --help failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        help.contains("--read-only"),
        "mcp --help should mention --read-only, got:\n{help}"
    );
}

/// CLI regression: `maraca install --list --json` returns valid schema on empty home.
#[test]
fn install_list_json_empty_returns_valid_schema() {
    let home = mk_tmp("install-list-json-home");

    let out = Command::new(maraca_bin())
        .args(["install", "--list", "--json"])
        .env("HOME", &home)
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "expected `maraca install --list --json` to succeed, got:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout_str)
        .unwrap();

    assert_eq!(
        parsed["schema"], "maraca-installed-v1",
        "expected schema to be maraca-installed-v1, got: {}",
        parsed["schema"]
    );
    assert_eq!(
        parsed["programs"].as_object().unwrap().len(),
        0,
        "expected empty programs map for fresh HOME"
    );

    let _ = fs::remove_dir_all(&home);
}

/// CLI regression: `maraca install --check --json` previews updates and risks with mock registry.
#[test]
fn install_check_json_against_mock_registry_previews_update_and_risk() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    let home = mk_tmp("install-check-mock-home");

    // Create installed.json with a test program
    let maraca_home = home.join(".maraca");
    fs::create_dir_all(&maraca_home).unwrap();

    // Start a mock HTTP server on a dynamic port
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    // Create the manifest with the actual port
    let manifest_json = format!(
        r#"{{
        "schema": "maraca-installed-v1",
        "programs": {{
            "merm": {{
                "name": "merm",
                "version": "1.0.0",
                "bin_name": "merm",
                "bin_path": "/usr/local/bin/merm",
                "registry": "http://127.0.0.1:{}",
                "sha256": "abc123",
                "proof_tier": "verified",
                "installed_at": "2026-01-01T00:00:00Z"
            }}
        }}
    }}"#,
        port
    );
    fs::write(maraca_home.join("installed.json"), manifest_json).unwrap();

    // Spawn server to handle 2 requests (seed detail + version diff) with explicit Content-Length
    // and assert zero Authorization header is ever forwarded.
    let server_handle = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut saw_auth = false;
            loop {
                let mut hdr = String::new();
                let n = reader.read_line(&mut hdr).unwrap_or(0);
                if n == 0 || hdr == "\r\n" || hdr == "\n" {
                    break;
                }
                if hdr.to_ascii_lowercase().starts_with("authorization:") {
                    saw_auth = true;
                }
            }
            assert!(!saw_auth, "maraca install --check must never send Authorization header");

            let body = if req_line.contains("/api/v1/seeds/merm/diff") {
                serde_json::json!({
                    "schema": "maraca-version-diff-v1",
                    "seed": "merm",
                    "from_version": "1.0.0",
                    "to_version": "1.1.0",
                    "upgrade_safe": false,
                    "capability_diff": {
                        "capability_escalated": true,
                        "transitive_capability_escalated": false
                    },
                    "contract_diff": {
                        "contracts_weakened": false
                    },
                    "risk_reasons": ["capability escalated: new unconfined IO"]
                })
                .to_string()
            } else if req_line.contains("/api/v1/seeds/merm") {
                serde_json::json!({
                    "name": "merm",
                    "kind": "bin",
                    "latest_version": "1.1.0",
                    "versions": []
                })
                .to_string()
            } else {
                let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                stream.write_all(resp.as_bytes()).unwrap();
                continue;
            };

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    // Give server time to start
    std::thread::sleep(std::time::Duration::from_millis(100));

    // Run the install check command
    let out = Command::new(maraca_bin())
        .args(["install", "--check", "--json"])
        .env("HOME", &home)
        .output()
        .unwrap();

    let _ = server_handle.join();

    assert!(
        out.status.success(),
        "expected `maraca install --check --json` to succeed, got:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout_str)
        .unwrap();

    assert_eq!(
        parsed["schema"], "maraca-install-check-v1",
        "expected schema to be maraca-install-check-v1"
    );

    let items = parsed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "expected 1 item in check results");

    let item = &items[0];
    assert_eq!(item["name"], "merm");
    assert!(
        item["update_available"].as_bool().unwrap(),
        "expected update_available == true"
    );
    assert!(
        item["capability_escalated"].as_bool().unwrap(),
        "expected capability_escalated == true from mock registry"
    );

    let _ = fs::remove_dir_all(&home);
}

#[test]
fn init_infers_lib_for_existing_library_crate_without_creating_main() {
    let dir = std::env::temp_dir().join(format!(
        "maraca-init-existing-lib-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rt"), "pub fn id(x: u8) -> u8 { x }\n").unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_maraca"))
        .args(["init", "--name", "clauses"])
        .current_dir(&dir)
        .output()
        .expect("run maraca init");

    assert!(
        out.status.success(),
        "expected `maraca init` to succeed on existing lib crate:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !dir.join("src/main.rt").exists(),
        "maraca init must NOT drop a stray src/main.rt into an existing library crate"
    );
    let toml_text = fs::read_to_string(dir.join("maraca.toml")).unwrap();
    assert!(
        toml_text.contains("kind = \"lib\""),
        "expected maraca.toml to infer kind = \"lib\", got:\n{}",
        toml_text
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_rejects_multi_crate_parent_root_without_explicit_flag() {
    let dir = std::env::temp_dir().join(format!(
        "maraca-init-multicrate-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("lemmas/src")).unwrap();
    fs::write(dir.join("lemmas/BUILD.bazel"), "# subcrate\n").unwrap();
    fs::write(dir.join("lemmas/src/lib.rt"), "pub fn f() -> u8 { 0 }\n").unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_maraca"))
        .args(["init", "--name", "zlib"])
        .current_dir(&dir)
        .output()
        .expect("run maraca init");

    assert!(
        !out.status.success(),
        "expected bare `maraca init` to refuse scaffolding at a multi-crate parent root"
    );
    assert!(
        !dir.join("src/main.rt").exists() && !dir.join("maraca.toml").exists(),
        "must not write stray files when refusing multi-crate root"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("multi-crate directory") && stderr.contains("lemmas"),
        "expected helpful subcrate hint, got:\n{}",
        stderr
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn install_export_and_restore_dry_run_roundtrip() {
    let home_a = std::env::temp_dir().join(format!("maraca-exp-a-{}", std::process::id()));
    let home_b = std::env::temp_dir().join(format!("maraca-exp-b-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home_a);
    let _ = fs::remove_dir_all(&home_b);
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();

    fs::write(
        home_a.join("installed.json"),
        r#"{
  "schema": "maraca-installed-v1",
  "programs": {
    "merm": {
      "name": "merm",
      "version": "0.2.1",
      "bin_name": "merm",
      "bin_path": "/machine-a/bin/merm",
      "registry": "https://maraca.dev",
      "sha256": "deadbeef",
      "proof_tier": "full_spec",
      "installed_at": "2026-12-29T00:00:00Z"
    }
  }
}"#,
    )
    .unwrap();

    let bundle_path = home_a.join("tools-bundle.json");
    let exp = Command::new(env!("CARGO_BIN_EXE_maraca"))
        .args(["install", "--export", bundle_path.to_str().unwrap()])
        .env("MARACA_HOME", &home_a)
        .output()
        .expect("run maraca install --export");
    assert!(
        exp.status.success(),
        "export failed:\n{}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let bundle_text = fs::read_to_string(&bundle_path).unwrap();
    assert!(bundle_text.contains("maraca-installed-bundle-v1"));
    assert!(!bundle_text.contains("/machine-a/bin/merm"));

    let res = Command::new(env!("CARGO_BIN_EXE_maraca"))
        .args([
            "install",
            "--restore",
            bundle_path.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .env("MARACA_HOME", &home_b)
        .output()
        .expect("run maraca install --restore --dry-run --json");
    assert!(
        res.status.success(),
        "restore --dry-run failed:\n{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
    assert_eq!(parsed["schema"], "maraca-install-restore-v1");
    assert_eq!(parsed["dry_run"], true);
    let items = parsed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "merm");
    assert_eq!(items[0]["target_version"], "0.2.1");
    assert_eq!(items[0]["action"], "install");

    let _ = fs::remove_dir_all(&home_a);
    let _ = fs::remove_dir_all(&home_b);
}

#[test]
fn completions_generate_for_major_shells() {
    for (shell, expected_marker) in [
        ("bash", "_maraca()"),
        ("zsh", "#compdef maraca"),
        ("fish", "complete -c maraca"),
        ("powershell", "Register-ArgumentCompleter"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_maraca"))
            .args(["completions", shell])
            .output()
            .expect("run maraca completions");
        assert!(
            out.status.success(),
            "maraca completions {shell} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected_marker),
            "expected `{expected_marker}` in `{shell}` completions, got:\n{}",
            &stdout[..stdout.len().min(300)]
        );
    }
}

#[test]
fn new_lib_template_uses_exact_some_if_contract() {
    let dir = std::env::temp_dir().join(format!("maraca-new-tpl-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_maraca"))
        .args(["new", "sample_lib", "--lib"])
        .current_dir(&dir)
        .output()
        .expect("run maraca new");
    assert!(
        out.status.success(),
        "maraca new failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lib_rt = fs::read_to_string(dir.join("sample_lib/src/lib.rt")).unwrap();
    let spec_antt = fs::read_to_string(dir.join("sample_lib/specs/Lib.antt")).unwrap();
    assert!(lib_rt.contains("specs.SomeIf result (specs.Fits 64 (a +ℤ b)) (a +ℤ b)"));
    assert!(lib_rt.contains("#[test]\nfn test_checked_add()"));
    assert!(spec_antt.contains("pub from Rattle.core.specs.int use SomeIf, Fits"));

    let _ = fs::remove_dir_all(&dir);
}
