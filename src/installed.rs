//! Global installed-program tracking and safe upgrade preview.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use semver::Version;
use serde::{Deserialize, Serialize};

/// Record of an installed binary program.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledProgram {
    pub name: String,
    pub version: String,
    pub bin_name: String,
    pub bin_path: String,
    pub registry: String,
    pub sha256: String,
    pub proof_tier: Option<String>,
    pub installed_at: String,
}

/// Manifest tracking all globally installed programs.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstalledManifest {
    pub schema: String,
    pub programs: BTreeMap<String, InstalledProgram>,
}

impl InstalledManifest {
    /// Default schema version string.
    pub const SCHEMA: &'static str = "maraca-installed-v1";

    /// Path to the installed manifest in maraca home directory.
    pub fn path() -> PathBuf {
        crate::registry::maraca_home().join("installed.json")
    }

    /// Load installed manifest from a given path, or return empty default if missing.
    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(InstalledManifest {
                schema: Self::SCHEMA.to_string(),
                programs: BTreeMap::new(),
            });
        }

        let content = fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let manifest: InstalledManifest = serde_json::from_str(&content)
            .with_context(|| format!("parsing installed manifest at {}", path.display()))?;
        Ok(manifest)
    }

    /// Save installed manifest to a given path (creating parent dirs).
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }

        let json = serde_json::to_string_pretty(self)
            .context("serializing installed manifest")?;
        fs::write(path, json)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// Result of checking a single program for updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramUpdateItem {
    pub name: String,
    pub bin_name: String,
    pub bin_path: String,
    pub installed_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub upgrade_safe: Option<bool>,
    pub capability_escalated: bool,
    pub contracts_weakened: bool,
    pub risk_reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Pure testable planner: check for updates across installed programs.
///
/// `fetch_latest` returns `Result<String>` (latest non-yanked version).
/// `fetch_diff` returns `Option<serde_json::Value>` (version diff object with schema `maraca-version-diff-v1`).
pub fn check_program_updates<D, F>(
    manifest: &InstalledManifest,
    filter: Option<&str>,
    mut fetch_latest: D,
    mut fetch_diff: F,
) -> Vec<ProgramUpdateItem>
where
    D: FnMut(&str, &str) -> Result<String>,
    F: FnMut(&str, &str, &str, &str) -> Option<serde_json::Value>,
{
    let mut items = Vec::new();

    for (name, program) in &manifest.programs {
        // Apply filter if provided
        if let Some(f) = filter {
            if !name.contains(f) {
                continue;
            }
        }

        let mut item = ProgramUpdateItem {
            name: name.clone(),
            bin_name: program.bin_name.clone(),
            bin_path: program.bin_path.clone(),
            installed_version: program.version.clone(),
            latest_version: None,
            update_available: false,
            upgrade_safe: None,
            capability_escalated: false,
            contracts_weakened: false,
            risk_reasons: Vec::new(),
            error: None,
        };

        // Try to fetch latest version
        let latest = fetch_latest(name, &program.registry);
        let latest_str = match latest {
            Ok(v) => v,
            Err(e) => {
                item.error = Some(format!("fetch failed: {}", e));
                items.push(item);
                continue;
            }
        };

        // Compare versions using semver if possible, fall back to string comparison
        let update_available = match (
            Version::parse(&program.version),
            Version::parse(&latest_str),
        ) {
            (Ok(installed), Ok(latest_ver)) => latest_ver > installed,
            _ => latest_str != program.version,
        };

        item.latest_version = Some(latest_str.clone());
        item.update_available = update_available;

        if !update_available {
            items.push(item);
            continue;
        }

        // Fetch version diff to check for safety (supports live `maraca-version-diff-v1`
        // nested `capability_diff` / `contract_diff` objects as well as flat fields).
        if let Some(diff) = fetch_diff(name, &program.registry, &program.version, &latest_str) {
            let cap_esc = diff
                .pointer("/capability_diff/capability_escalated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || diff
                    .pointer("/capability_diff/transitive_capability_escalated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                || diff
                    .get("capability_escalated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
            let contracts_weak = diff
                .pointer("/contract_diff/contracts_weakened")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || diff
                    .get("contracts_weakened")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

            item.capability_escalated = cap_esc;
            item.contracts_weakened = contracts_weak;

            if let Some(reasons) = diff.get("risk_reasons").and_then(|v| v.as_array()) {
                item.risk_reasons = reasons
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
            }

            item.upgrade_safe = diff
                .get("upgrade_safe")
                .and_then(|v| v.as_bool())
                .or(Some(!item.capability_escalated && !item.contracts_weakened));
        } else {
            item.upgrade_safe = None;
            item.risk_reasons.push(
                "Version diff unavailable; unable to assess risk".to_string()
            );
        }

        items.push(item);
    }

    items
}

/// Format installed list as human-readable table.
pub fn format_installed_list(manifest: &InstalledManifest) -> String {
    if manifest.programs.is_empty() {
        return "No programs installed.".to_string();
    }

    let mut output = String::from("NAME                  VERSION    BIN_PATH\n");
    output.push_str(&"─".repeat(60));
    output.push('\n');

    for (_name, program) in &manifest.programs {
        let name = if program.name.len() > 20 {
            format!("{}...", &program.name.chars().take(17).collect::<String>())
        } else {
            format!("{:<20}", program.name)
        };
        let version = format!("{:<10}", program.version);
        output.push_str(&format!("{}{}{}\n", name, version, program.bin_path));
    }

    output
}

/// Format update preview as human-readable table.
pub fn format_update_preview(items: &[ProgramUpdateItem]) -> String {
    if items.is_empty() {
        return "No update checks performed.".to_string();
    }

    let mut output = String::from(
        "NAME                  INSTALLED  LATEST     SAFE  RISKS\n"
    );
    output.push_str(&"─".repeat(70));
    output.push('\n');

    for item in items {
        if let Some(ref err) = item.error {
            let name = if item.name.len() > 20 {
                format!("{}...", &item.name.chars().take(17).collect::<String>())
            } else {
                format!("{:<20}", item.name)
            };
            output.push_str(&format!("{} ERROR: {}\n", name, err));
            continue;
        }

        let name = if item.name.len() > 20 {
            format!("{}...", &item.name.chars().take(17).collect::<String>())
        } else {
            format!("{:<20}", item.name)
        };
        let installed = format!("{:<10}", item.installed_version);
        let latest = match item.latest_version {
            Some(ref v) => format!("{:<10}", v),
            None => "unknown  ".to_string(),
        };

        if !item.update_available {
            output.push_str(&format!("{}{}{}  up-to-date\n", name, installed, latest));
        } else {
            let safe_str = match item.upgrade_safe {
                Some(true) => "✓",
                Some(false) => "✗",
                None => "?",
            };

            let risks_str = if item.risk_reasons.is_empty() {
                String::from("—")
            } else {
                item.risk_reasons
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<&str>>()
                    .join(", ")
            };

            output.push_str(&format!(
                "{}{}{} {} {}\n",
                name, installed, latest, safe_str, risks_str
            ));
        }
    }

    output
}

/// Portable record of a globally installed verified program (omits local `bin_path`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledBundleEntry {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub bin_name: String,
    pub registry: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_tier: Option<String>,
}

/// Portable snapshot of globally installed verified programs (`maraca install --export`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledBundle {
    pub schema: String,
    #[serde(default)]
    pub exported_at: String,
    pub programs: Vec<InstalledBundleEntry>,
}

impl InstalledBundle {
    /// Portable bundle schema version.
    pub const SCHEMA: &'static str = "maraca-installed-bundle-v1";

    /// Build a deterministic portable bundle from the local installed manifest.
    pub fn from_manifest(manifest: &InstalledManifest) -> Self {
        let mut programs: Vec<InstalledBundleEntry> = manifest
            .programs
            .values()
            .map(|p| InstalledBundleEntry {
                name: p.name.clone(),
                version: p.version.clone(),
                bin_name: p.bin_name.clone(),
                registry: p.registry.clone(),
                sha256: p.sha256.clone(),
                proof_tier: p.proof_tier.clone(),
            })
            .collect();
        programs.sort_by(|a, b| a.name.cmp(&b.name));
        InstalledBundle {
            schema: Self::SCHEMA.to_string(),
            exported_at: jiff::Timestamp::now().to_string(),
            programs,
        }
    }

    /// Parse either `maraca-installed-bundle-v1` or a raw `maraca-installed-v1`
    /// (`~/.maraca/installed.json`) document, validating all entries.
    pub fn parse_str(raw: &str) -> Result<Self> {
        let val: serde_json::Value =
            serde_json::from_str(raw).context("parsing installed-programs bundle JSON")?;
        let schema = val
            .get("schema")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let bundle = if schema == InstalledManifest::SCHEMA
            || val.get("programs").map(|p| p.is_object()).unwrap_or(false)
        {
            let manifest: InstalledManifest = serde_json::from_value(val)
                .context("parsing maraca-installed-v1 manifest as restore bundle")?;
            Self::from_manifest(&manifest)
        } else if schema == Self::SCHEMA
            || val.get("programs").map(|p| p.is_array()).unwrap_or(false)
        {
            serde_json::from_value::<InstalledBundle>(val)
                .context("parsing maraca-installed-bundle-v1 bundle")?
        } else {
            anyhow::bail!(
                "unrecognized installed bundle schema `{}` (expected `{}` or `{}`)",
                schema,
                Self::SCHEMA,
                InstalledManifest::SCHEMA
            );
        };

        for entry in &bundle.programs {
            if entry.name.is_empty()
                || !entry
                    .name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                anyhow::bail!(
                    "invalid seed name `{}` in restore bundle",
                    entry.name
                );
            }
            if entry.version.trim().is_empty() {
                anyhow::bail!(
                    "missing version for `{}` in restore bundle",
                    entry.name
                );
            }
            if !entry.registry.is_empty()
                && !entry.registry.starts_with("https://")
                && !entry.registry.starts_with("http://")
            {
                anyhow::bail!(
                    "invalid registry URL `{}` for `{}` in restore bundle",
                    entry.registry,
                    entry.name
                );
            }
        }
        Ok(bundle)
    }
}

/// Planned action for restoring a single program from a bundle.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RestoreAction {
    Install,
    Reinstall,
    VersionChange,
    UpToDate,
}

/// One row in a `maraca install --restore` plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePlanItem {
    pub name: String,
    pub target_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    pub registry: String,
    pub expected_sha256: String,
    pub action: RestoreAction,
    pub reason: String,
}

/// Pure testable planner comparing a portable bundle against current machine state.
pub fn plan_restore(
    bundle: &InstalledBundle,
    current: &InstalledManifest,
    filter: Option<&str>,
    force: bool,
) -> Vec<RestorePlanItem> {
    let mut plan = Vec::new();
    for entry in &bundle.programs {
        if let Some(f) = filter {
            if !entry.name.contains(f) {
                continue;
            }
        }
        let (action, installed_version, reason) = match current.programs.get(&entry.name) {
            None => (
                RestoreAction::Install,
                None,
                "not installed on this machine".to_string(),
            ),
            Some(existing) => {
                let bin_exists = !existing.bin_path.is_empty()
                    && Path::new(&existing.bin_path).is_file();
                if existing.version != entry.version {
                    (
                        RestoreAction::VersionChange,
                        Some(existing.version.clone()),
                        format!("pinned {} -> {}", existing.version, entry.version),
                    )
                } else if force {
                    (
                        RestoreAction::Reinstall,
                        Some(existing.version.clone()),
                        "forced reinstall".to_string(),
                    )
                } else if !bin_exists {
                    (
                        RestoreAction::Reinstall,
                        Some(existing.version.clone()),
                        "binary missing on disk".to_string(),
                    )
                } else if !entry.sha256.is_empty()
                    && !existing.sha256.is_empty()
                    && existing.sha256 != entry.sha256
                {
                    (
                        RestoreAction::Reinstall,
                        Some(existing.version.clone()),
                        "SHA-256 differs from bundle pin".to_string(),
                    )
                } else {
                    (
                        RestoreAction::UpToDate,
                        Some(existing.version.clone()),
                        "already installed at pinned version".to_string(),
                    )
                }
            }
        };
        plan.push(RestorePlanItem {
            name: entry.name.clone(),
            target_version: entry.version.clone(),
            installed_version,
            registry: entry.registry.clone(),
            expected_sha256: entry.sha256.clone(),
            action,
            reason,
        });
    }
    plan
}

/// Format a restore plan as a human-readable table.
pub fn format_restore_plan(items: &[RestorePlanItem]) -> String {
    if items.is_empty() {
        return "Restore bundle contains no matching programs.".to_string();
    }
    let mut output = String::from("NAME                  VERSION    ACTION          REASON\n");
    output.push_str(&"─".repeat(74));
    output.push('\n');
    for item in items {
        let name = if item.name.len() > 20 {
            format!("{}...", &item.name.chars().take(17).collect::<String>())
        } else {
            format!("{:<20}", item.name)
        };
        let ver = format!("{:<10}", item.target_version);
        let act = match item.action {
            RestoreAction::Install => "install        ",
            RestoreAction::Reinstall => "reinstall      ",
            RestoreAction::VersionChange => "version_change ",
            RestoreAction::UpToDate => "up_to_date     ",
        };
        output.push_str(&format!("{}{}{} {}\n", name, ver, act, item.reason));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_manifest_roundtrip_and_missing_default() {
        let tmp_dir = std::env::temp_dir().join(format!("maraca-installed-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let manifest_path = tmp_dir.join("installed.json");

        // Test 1: Load from missing file returns default
        let default_manifest = InstalledManifest::load_from(&manifest_path).unwrap();
        assert_eq!(default_manifest.schema, InstalledManifest::SCHEMA);
        assert_eq!(default_manifest.programs.len(), 0);

        // Test 2: Save and reload manifest
        let mut manifest = InstalledManifest {
            schema: InstalledManifest::SCHEMA.to_string(),
            programs: BTreeMap::new(),
        };

        manifest.programs.insert(
            "test-app".to_string(),
            InstalledProgram {
                name: "test-app".to_string(),
                version: "1.0.0".to_string(),
                bin_name: "test".to_string(),
                bin_path: "/usr/local/bin/test".to_string(),
                registry: "https://registry.example.com".to_string(),
                sha256: "abc123".to_string(),
                proof_tier: Some("verified".to_string()),
                installed_at: "2026-01-01T00:00:00Z".to_string(),
            },
        );

        manifest.save_to(&manifest_path).unwrap();

        let loaded = InstalledManifest::load_from(&manifest_path).unwrap();
        assert_eq!(loaded.programs.len(), 1);
        assert!(loaded.programs.contains_key("test-app"));
        let program = &loaded.programs["test-app"];
        assert_eq!(program.name, "test-app");
        assert_eq!(program.version, "1.0.0");
        assert_eq!(program.bin_name, "test");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn check_program_updates_detects_safe_and_escalated_upgrades_and_up_to_date() {
        let mut manifest = InstalledManifest {
            schema: InstalledManifest::SCHEMA.to_string(),
            programs: BTreeMap::new(),
        };

        // App with safe upgrade
        manifest.programs.insert(
            "safe-app".to_string(),
            InstalledProgram {
                name: "safe-app".to_string(),
                version: "1.0.0".to_string(),
                bin_name: "safe".to_string(),
                bin_path: "/bin/safe".to_string(),
                registry: "https://reg.example.com".to_string(),
                sha256: "sha1".to_string(),
                proof_tier: None,
                installed_at: "2026-01-01T00:00:00Z".to_string(),
            },
        );

        // App with escalated capabilities
        manifest.programs.insert(
            "escalated-app".to_string(),
            InstalledProgram {
                name: "escalated-app".to_string(),
                version: "1.0.0".to_string(),
                bin_name: "esc".to_string(),
                bin_path: "/bin/esc".to_string(),
                registry: "https://reg.example.com".to_string(),
                sha256: "sha2".to_string(),
                proof_tier: None,
                installed_at: "2026-01-01T00:00:00Z".to_string(),
            },
        );

        // App that's already up-to-date
        manifest.programs.insert(
            "current-app".to_string(),
            InstalledProgram {
                name: "current-app".to_string(),
                version: "2.0.0".to_string(),
                bin_name: "cur".to_string(),
                bin_path: "/bin/cur".to_string(),
                registry: "https://reg.example.com".to_string(),
                sha256: "sha3".to_string(),
                proof_tier: None,
                installed_at: "2026-01-01T00:00:00Z".to_string(),
            },
        );

        // Mock fetch_latest
        let fetch_latest = |name: &str, _registry: &str| -> Result<String> {
            match name {
                "safe-app" => Ok("1.1.0".to_string()),
                "escalated-app" => Ok("1.1.0".to_string()),
                "current-app" => Ok("2.0.0".to_string()),
                _ => Err(anyhow::anyhow!("not found")),
            }
        };

        // Mock fetch_diff using the live `maraca-version-diff-v1` nested schema.
        let fetch_diff = |name: &str, _registry: &str, _from: &str, _to: &str| -> Option<serde_json::Value> {
            match name {
                "safe-app" => Some(serde_json::json!({
                    "schema": "maraca-version-diff-v1",
                    "upgrade_safe": true,
                    "capability_diff": {
                        "capability_escalated": false,
                        "transitive_capability_escalated": false
                    },
                    "contract_diff": {
                        "contracts_weakened": false
                    },
                    "risk_reasons": []
                })),
                "escalated-app" => Some(serde_json::json!({
                    "schema": "maraca-version-diff-v1",
                    "upgrade_safe": false,
                    "capability_diff": {
                        "capability_escalated": true,
                        "transitive_capability_escalated": false
                    },
                    "contract_diff": {
                        "contracts_weakened": false
                    },
                    "risk_reasons": ["New file system access capability"]
                })),
                _ => None,
            }
        };

        let results = check_program_updates(&manifest, None, fetch_latest, fetch_diff);

        assert_eq!(results.len(), 3);

        // Find safe-app result
        let safe_app = results.iter().find(|r| r.name == "safe-app").unwrap();
        assert!(safe_app.update_available);
        assert_eq!(safe_app.latest_version, Some("1.1.0".to_string()));
        assert_eq!(safe_app.upgrade_safe, Some(true));
        assert!(!safe_app.capability_escalated);
        assert!(!safe_app.contracts_weakened);

        // Find escalated-app result
        let esc_app = results.iter().find(|r| r.name == "escalated-app").unwrap();
        assert!(esc_app.update_available);
        assert_eq!(esc_app.upgrade_safe, Some(false));
        assert!(esc_app.capability_escalated);
        assert!(!esc_app.contracts_weakened);
        assert_eq!(esc_app.risk_reasons.len(), 1);

        // Find current-app result
        let cur_app = results.iter().find(|r| r.name == "current-app").unwrap();
        assert!(!cur_app.update_available);
    }

    #[test]
    fn format_installed_list_and_update_preview_render_cleanly() {
        // Test format_installed_list
        let mut manifest = InstalledManifest {
            schema: InstalledManifest::SCHEMA.to_string(),
            programs: BTreeMap::new(),
        };

        manifest.programs.insert(
            "test-prog".to_string(),
            InstalledProgram {
                name: "test-prog".to_string(),
                version: "1.0.0".to_string(),
                bin_name: "tp".to_string(),
                bin_path: "/bin/tp".to_string(),
                registry: "https://reg.example.com".to_string(),
                sha256: "sha".to_string(),
                proof_tier: None,
                installed_at: "2026-01-01T00:00:00Z".to_string(),
            },
        );

        let list_output = format_installed_list(&manifest);
        assert!(list_output.contains("test-prog"));
        assert!(list_output.contains("1.0.0"));
        assert!(list_output.contains("/bin/tp"));

        // Test format_update_preview
        let items = vec![
            ProgramUpdateItem {
                name: "test-prog".to_string(),
                bin_name: "tp".to_string(),
                bin_path: "/bin/tp".to_string(),
                installed_version: "1.0.0".to_string(),
                latest_version: Some("1.1.0".to_string()),
                update_available: true,
                upgrade_safe: Some(true),
                capability_escalated: false,
                contracts_weakened: false,
                risk_reasons: vec![],
                error: None,
            },
        ];

        let preview_output = format_update_preview(&items);
        assert!(preview_output.contains("test-prog"));
        assert!(preview_output.contains("1.0.0"));
        assert!(preview_output.contains("1.1.0"));
        assert!(preview_output.contains("✓"));
    }

    #[test]
    fn installed_bundle_export_parse_and_restore_plan() {
        let tmp_bin = std::env::temp_dir().join(format!(
            "maraca-restore-bin-{}",
            std::process::id()
        ));
        fs::write(&tmp_bin, b"fake-bin").unwrap();

        let mut src = InstalledManifest {
            schema: InstalledManifest::SCHEMA.to_string(),
            programs: BTreeMap::new(),
        };
        src.programs.insert(
            "merm".to_string(),
            InstalledProgram {
                name: "merm".to_string(),
                version: "0.2.1".to_string(),
                bin_name: "merm".to_string(),
                bin_path: "/nonexistent/merm".to_string(),
                registry: "https://maraca.dev".to_string(),
                sha256: "aaaa".to_string(),
                proof_tier: Some("full_spec".to_string()),
                installed_at: "2026-12-29T00:00:00Z".to_string(),
            },
        );
        src.programs.insert(
            "vhs_rattle".to_string(),
            InstalledProgram {
                name: "vhs_rattle".to_string(),
                version: "0.2.0".to_string(),
                bin_name: "vhs_rattle".to_string(),
                bin_path: tmp_bin.to_string_lossy().to_string(),
                registry: "https://maraca.dev".to_string(),
                sha256: "bbbb".to_string(),
                proof_tier: Some("full_spec".to_string()),
                installed_at: "2026-12-29T00:00:00Z".to_string(),
            },
        );

        let bundle = InstalledBundle::from_manifest(&src);
        assert_eq!(bundle.schema, InstalledBundle::SCHEMA);
        assert_eq!(bundle.programs.len(), 2);

        // Roundtrip portable bundle JSON
        let json = serde_json::to_string_pretty(&bundle).unwrap();
        assert!(!json.contains("bin_path"), "portable bundle must omit local bin_path");
        let parsed = InstalledBundle::parse_str(&json).unwrap();
        assert_eq!(parsed.programs, bundle.programs);

        // Also accepts raw ~/.maraca/installed.json directly
        let raw_manifest_json = serde_json::to_string_pretty(&src).unwrap();
        let parsed_raw = InstalledBundle::parse_str(&raw_manifest_json).unwrap();
        assert_eq!(parsed_raw.programs.len(), 2);

        // Rejects invalid seed name
        let bad = r#"{"schema":"maraca-installed-bundle-v1","programs":[{"name":"../evil","version":"0.1.0","registry":"https://maraca.dev"}]}"#;
        assert!(InstalledBundle::parse_str(bad).is_err());

        // Plan restore against a machine that already has vhs_rattle@0.2.0 on disk
        let mut dst = InstalledManifest {
            schema: InstalledManifest::SCHEMA.to_string(),
            programs: BTreeMap::new(),
        };
        dst.programs.insert(
            "vhs_rattle".to_string(),
            src.programs["vhs_rattle"].clone(),
        );
        let plan = plan_restore(&parsed, &dst, None, false);
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].name, "merm");
        assert_eq!(plan[0].action, RestoreAction::Install);
        assert_eq!(plan[1].name, "vhs_rattle");
        assert_eq!(plan[1].action, RestoreAction::UpToDate);

        let table = format_restore_plan(&plan);
        assert!(table.contains("merm") && table.contains("install") && table.contains("up_to_date"));

        let _ = fs::remove_file(&tmp_bin);
    }
}
