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
}
