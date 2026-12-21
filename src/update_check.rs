//! Non-blocking CLI update check with local TTL cache (`~/.maraca/update_check.json`).
//!
//! Queries `<registry>/api/v1/cli/latest` at most once every 6 hours with a short
//! 1.5s timeout so offline or slow networks never stall CLI commands. Prints a
//! concise upgrade prompt to stderr whenever a newer semver release exists.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const CACHE_TTL_SECS: u64 = 6 * 60 * 60; // 6 hours
const OFFLINE_BACKOFF_SECS: u64 = 30 * 60; // 30 minutes on network failure
const HTTP_TIMEOUT_MS: u64 = 1500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatestCliInfo {
    pub version: String,
    #[serde(default)]
    pub release_tag: String,
    #[serde(default)]
    pub release_url: String,
    #[serde(default)]
    pub brew_cmd: String,
    #[serde(default)]
    pub install_cmd: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UpdateCache {
    checked_at_unix: u64,
    #[serde(default)]
    backoff_until_unix: u64,
    #[serde(default)]
    latest: Option<LatestCliInfo>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn cache_path() -> Option<PathBuf> {
    let home = std::env::var("HOME").ok()?;
    Some(PathBuf::from(home).join(".maraca/update_check.json"))
}

pub fn is_disabled_by_env() -> bool {
    match std::env::var("MARACA_NO_UPDATE_CHECK") {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

/// Returns `true` iff `latest` is strictly newer than `current` by SemVer.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let cur = current.trim().trim_start_matches('v');
    let lat = latest.trim().trim_start_matches('v');
    match (semver::Version::parse(cur), semver::Version::parse(lat)) {
        (Ok(c), Ok(l)) => l > c,
        _ => false,
    }
}

/// Format a crisp multi-line stderr notice if `latest` is newer than `current`.
pub fn format_update_notice(current: &str, info: &LatestCliInfo) -> Option<String> {
    if !is_newer_version(current, &info.version) {
        return None;
    }
    let cur = current.trim().trim_start_matches('v');
    let lat = info.version.trim().trim_start_matches('v');
    let brew = if info.brew_cmd.trim().is_empty() {
        "brew upgrade apenugon/tap/maraca"
    } else {
        info.brew_cmd.trim()
    };
    let install = if info.install_cmd.trim().is_empty() {
        "curl -fsSL https://maraca.dev/install.sh | sh"
    } else {
        info.install_cmd.trim()
    };
    let mut msg = format!(
        "\nnote: a newer version of maraca is available (v{cur} -> v{lat})\n\
         \x20     Homebrew:  {brew}\n\
         \x20     Script:    {install}\n"
    );
    if !info.notes.trim().is_empty() {
        msg.push_str(&format!("      What's new: {}\n", info.notes.trim()));
    }
    msg.push_str("      (suppress with MARACA_NO_UPDATE_CHECK=1)\n");
    Some(msg)
}

fn load_cache(path: &Path) -> Option<UpdateCache> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn save_cache(path: &Path, cache: &UpdateCache) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(cache) {
        let _ = fs::write(path, json);
    }
}

fn fetch_latest(registry_url: &str) -> Option<LatestCliInfo> {
    let url = format!("{}/api/v1/cli/latest", registry_url.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(HTTP_TIMEOUT_MS))
        .build();
    let resp = agent
        .get(&url)
        .set("User-Agent", &format!("maraca/{}", env!("CARGO_PKG_VERSION")))
        .call()
        .ok()?;
    resp.into_json::<LatestCliInfo>().ok()
}

/// Check cache (or query registry if stale) and print a stderr update prompt when
/// a newer release exists. Never fails or blocks for more than `HTTP_TIMEOUT_MS`.
pub fn maybe_notify_update(current_version: &str, registry_url: &str) {
    if is_disabled_by_env() {
        return;
    }
    let Some(path) = cache_path() else {
        return;
    };
    if let Some(notice) = check_with_cache(&path, current_version, now_unix(), || {
        fetch_latest(registry_url)
    }) {
        eprint!("{notice}");
    }
}

fn check_with_cache<F>(
    path: &Path,
    current_version: &str,
    now: u64,
    fetcher: F,
) -> Option<String>
where
    F: FnOnce() -> Option<LatestCliInfo>,
{
    if let Some(cached) = load_cache(path) {
        if now < cached.backoff_until_unix {
            return cached
                .latest
                .as_ref()
                .and_then(|info| format_update_notice(current_version, info));
        }
        if now.saturating_sub(cached.checked_at_unix) < CACHE_TTL_SECS {
            return cached
                .latest
                .as_ref()
                .and_then(|info| format_update_notice(current_version, info));
        }
    }

    match fetcher() {
        Some(info) => {
            save_cache(
                path,
                &UpdateCache {
                    checked_at_unix: now,
                    backoff_until_unix: 0,
                    latest: Some(info.clone()),
                },
            );
            format_update_notice(current_version, &info)
        }
        None => {
            let prev = load_cache(path).and_then(|c| c.latest);
            save_cache(
                path,
                &UpdateCache {
                    checked_at_unix: now.saturating_sub(CACHE_TTL_SECS),
                    backoff_until_unix: now + OFFLINE_BACKOFF_SECS,
                    latest: prev.clone(),
                },
            );
            prev.as_ref()
                .and_then(|info| format_update_notice(current_version, info))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn semver_comparison_handles_v_prefix_and_ordering() {
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("v0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.1.9", "0.1.10"));
        assert!(!is_newer_version("0.1.1", "0.1.1"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.1.0", "not-a-semver"));
    }

    #[test]
    fn cache_fresh_hit_avoids_network_and_formats_notice() {
        let dir = std::env::temp_dir().join(format!(
            "maraca-update-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let cache = dir.join("update_check.json");

        let calls = AtomicUsize::new(0);
        let first = check_with_cache(&cache, "0.1.0", 1_000_000, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Some(LatestCliInfo {
                version: "0.1.1".to_string(),
                release_tag: "v0.1.1".to_string(),
                release_url: "https://github.com/apenugon/maraca/releases/tag/v0.1.1".to_string(),
                brew_cmd: "brew upgrade apenugon/tap/maraca".to_string(),
                install_cmd: "curl -fsSL https://maraca.dev/install.sh | sh".to_string(),
                notes: "Exact proof tiers".to_string(),
            })
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let msg = first.expect("expected update notice");
        assert!(msg.contains("v0.1.0 -> v0.1.1"));
        assert!(msg.contains("brew upgrade apenugon/tap/maraca"));

        // Second call within TTL must NOT hit the fetcher.
        let second = check_with_cache(&cache, "0.1.0", 1_000_500, || {
            calls.fetch_add(1, Ordering::SeqCst);
            None
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(second.is_some());

        // Once upgraded to 0.1.1, notice disappears.
        let third = check_with_cache(&cache, "0.1.1", 1_000_600, || {
            calls.fetch_add(1, Ordering::SeqCst);
            None
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(third.is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
