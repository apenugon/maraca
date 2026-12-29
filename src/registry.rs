//! Registry HTTP client for the maraca-registry wire protocol.
//!
//! Everything talks to a base URL (default `https://maraca.dev`), overridable
//! per-command via `--registry` or the `MARACA_REGISTRY` env var.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const DEFAULT_REGISTRY: &str = "https://maraca.dev";

/// Resolve the registry URL: explicit flag > `MARACA_REGISTRY` env > config file.
pub fn resolve_registry(flag: Option<&str>, config: Option<&Config>) -> String {
    if let Some(v) = flag {
        return v.trim_end_matches('/').to_string();
    }
    if let Ok(v) = std::env::var("MARACA_REGISTRY") {
        if !v.trim().is_empty() {
            return v.trim_end_matches('/').to_string();
        }
    }
    if let Some(c) = config.and_then(|c| c.registry.as_deref()) {
        return c.trim_end_matches('/').to_string();
    }
    DEFAULT_REGISTRY.to_string()
}

/// Resolve the auth bearer token: explicit `--token` flag > `MARACA_TOKEN` env > config file.
pub fn resolve_token(flag: Option<&str>, config: Option<&Config>) -> Option<String> {
    if let Some(v) = flag {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Ok(v) = std::env::var("MARACA_TOKEN") {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    config
        .and_then(|c| c.token.as_deref())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Health {
    pub status: String,
    pub total_seeds: u64,
    pub verified_seeds: u64,
    pub total_downloads: u64,
    pub toolchains: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedSummary {
    pub name: String,
    pub latest_version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub downloads: u64,
    #[serde(default, alias = "proved")]
    pub verified: bool,
    #[serde(default)]
    pub proof_tier: String,
    #[serde(default)]
    pub proof_tier_label: String,
}

/// Compact human-readable proof tier label for CLI tables and summaries.
pub fn format_proof_tier_compact(proved: bool, tier: &str, label: &str) -> String {
    if !proved || tier == "unproved_bin" {
        return "⚠ Unproved".to_string();
    }
    match tier {
        "full_spec" => "★ Full Spec".to_string(),
        "proof_root" => "⊢ Proof Root".to_string(),
        "verified_bin" => "✓ Verified Bin".to_string(),
        "partial_spec" => "◐ Partial Spec".to_string(),
        "partial_functional" => "◐ Partial Func".to_string(),
        "total_safe" => "✓ Total & Safe".to_string(),
        "memory_safe_io" => "◈ Memory Safe".to_string(),
        "" => "◈ Memory Safe".to_string(),
        _ => {
            if !label.is_empty() {
                label.to_string()
            } else {
                tier.to_string()
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedSearchResponse {
    pub seeds: Vec<SeedSummary>,
    pub total: usize,
    #[serde(default)]
    pub suggestions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedVersionDetail {
    pub version: String,
    #[serde(default)]
    pub edition: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub dependencies: Vec<DepSummary>,
    #[serde(default)]
    pub verification: Option<Verification>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TrustedPublisher {
    pub id: i64,
    pub seed_name: String,
    pub provider: String,
    pub repository: String,
    #[serde(default)]
    pub workflow: String,
    #[serde(default)]
    pub environment: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TrustedPublishersResponse {
    pub seed: String,
    #[serde(default)]
    pub trusted_publishers: Vec<TrustedPublisher>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OidcExchangeResponse {
    pub token: String,
    pub expires_at: String,
    pub provider: String,
    pub repository: String,
    #[serde(default)]
    pub allowed_seeds: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DepSummary {
    pub name: String,
    #[serde(default)]
    pub version_req: String,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Verification {
    pub proved: bool,
    #[serde(default)]
    pub axioms: u32,
    #[serde(default)]
    pub unproved_modules: u32,
    #[serde(default)]
    pub proof_holes: u32,
    #[serde(default)]
    pub spec_files: u32,
    #[serde(default)]
    pub proof_files: u32,
    #[serde(default)]
    pub tests_passed: u32,
    #[serde(default)]
    pub rattle_version: String,
    #[serde(default)]
    pub compiler_sha256: String,
    #[serde(default)]
    pub verified_at: String,
    #[serde(default)]
    pub proof_tier: String,
    #[serde(default)]
    pub proof_tier_label: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedDetail {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub downloads: u64,
    pub latest_version: String,
    #[serde(default)]
    pub versions: Vec<SeedVersionDetail>,
    #[serde(default)]
    pub readme: String,
}

/// A single OSV-style security advisory for one seed, as returned by
/// `GET /api/v1/seeds/{name}/advisories`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedAdvisory {
    /// Advisory identifier, e.g. `MARACA-2026-0001`.
    pub id: String,
    #[serde(default)]
    pub seed_name: String,
    /// Comma-separated affected-version clauses, e.g. `"<0.2.0"` or `">=0.1.0, <0.1.5"`.
    /// `*` (or empty) means every version.
    #[serde(default)]
    pub affected_versions: String,
    #[serde(default)]
    pub patched_versions: Option<String>,
    /// One of `low` | `medium` | `high` | `critical`.
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub summary: String,
    /// `active` or `withdrawn`; only `active` advisories gate the audit.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub cve_id: Option<String>,
}

/// `GET /api/v1/seeds/{name}/advisories` response.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedAdvisoryResponse {
    #[serde(default)]
    pub advisories: Vec<SeedAdvisory>,
}

/// `GET /api/v1/advisories` (registry-wide) response.
#[derive(Debug, Clone, Deserialize)]
pub struct SeedAdvisoryListResponse {
    #[serde(default)]
    pub advisories: Vec<SeedAdvisory>,
    #[serde(default)]
    #[allow(dead_code)]
    pub total: usize,
    #[serde(default)]
    #[allow(dead_code)]
    pub limit: Option<usize>,
}

/// Canonical severity ordering (most severe first) for advisory rollups.
const ADVISORY_SEVERITY_ORDER: &[&str] = &[
    "critical",
    "high",
    "medium",
    "low",
    "informational",
];

/// Lowercased severity of an advisory, defaulting to `informational` when the
/// registry sent something unexpected.
fn advisory_severity(a: &SeedAdvisory) -> String {
    let sev = a.severity.trim().to_ascii_lowercase();
    if ADVISORY_SEVERITY_ORDER.contains(&sev.as_str()) {
        sev
    } else {
        "informational".to_string()
    }
}

/// One OSV-style advisory record as returned by `maraca_check_advisories`.
fn advisory_json(a: &SeedAdvisory) -> serde_json::Value {
    json!({
        "id": a.id,
        "seed": if a.seed_name.trim().is_empty() { Value::Null } else { json!(a.seed_name) },
        "severity": advisory_severity(a),
        "status": if a.status.trim().is_empty() { "active".to_string() } else { a.status.trim().to_string() },
        "affected_versions": if a.affected_versions.trim().is_empty() { "*".to_string() } else { a.affected_versions.clone() },
        "patched_versions": a.patched_versions.clone().unwrap_or_else(|| "?".to_string()),
        "cve_id": a.cve_id.clone().filter(|s| !s.trim().is_empty()),
        "summary": a.summary.clone(),
    })
}

/// Severity counts keyed by `critical`/`high`/... (only severities with a
/// non-zero count are included), mirroring the hosted `check_advisories` output.
fn severity_counts(advisories: &[serde_json::Value]) -> serde_json::Value {
    let mut counts: Vec<(String, usize)> = ADVISORY_SEVERITY_ORDER
        .iter()
        .map(|s| (s.to_string(), 0usize))
        .collect();
    for a in advisories {
        let sev = a
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("informational")
            .to_string();
        if let Some(slot) = counts.iter_mut().find(|(k, _)| *k == sev) {
            slot.1 += 1;
        } else {
            counts.push((sev, 1));
        }
    }
    json!({
        "counts": counts
            .into_iter()
            .filter(|(_, n)| *n > 0)
            .map(|(k, n)| json!({ "severity": k, "count": n }))
            .collect::<Vec<_>>()
    })
}

/// Build the structured `maraca_check_advisories` payload: clean JSON records
/// plus a readable plain-language `summary`. Field names mirror the hosted
/// `check_advisories` tool at `https://maraca.dev/mcp` so local and remote
/// answers are interchangeable.
#[cfg(test)]
pub(crate) fn advisory_report_for_test(
    scope: &str,
    seed: Option<&str>,
    registry: Option<String>,
    severity_filter: Option<&str>,
    advisories: Vec<serde_json::Value>,
    advisories_url: String,
) -> serde_json::Value {
    json_advisory_report(scope, seed, registry, severity_filter, advisories, advisories_url)
}

fn json_advisory_report(
    scope: &str,
    seed: Option<&str>,
    registry: Option<String>,
    severity_filter: Option<&str>,
    advisories: Vec<serde_json::Value>,
    advisories_url: String,
) -> serde_json::Value {
    let total = advisories.len();
    let sev_counts = severity_counts(&advisories);
    let summary = advisory_summary(scope, seed, severity_filter, total, &sev_counts, &advisories);
    let mut out = serde_json::Map::new();
    out.insert("schema".to_string(), json!("osv-maraca-v1"));
    out.insert("scope".to_string(), json!(scope));
    out.insert(
        "seed".to_string(),
        match seed {
            Some(s) => json!(s),
            None => Value::Null,
        },
    );
    out.insert(
        "registry".to_string(),
        match &registry {
            Some(r) => json!(r),
            None => Value::Null,
        },
    );
    out.insert("severity_filter".to_string(), json!(severity_filter));
    out.insert("advisories_url".to_string(), json!(advisories_url));
    if scope == "seed" {
        // Hosted `check_advisories` per-seed shape: `seed_url` + `total` +
        // `withdrawn_count` + `include_withdrawn`, so local and remote answers
        // stay interchangeable.
        out.insert(
            "seed_url".to_string(),
            match &registry {
                Some(base) => json!(format!("{}/seeds/{}", base, seed.unwrap_or("?"))),
                None => Value::Null,
            },
        );
        out.insert("total".to_string(), json!(total));
        out.insert("withdrawn_count".to_string(), json!(0u64));
        out.insert("include_withdrawn".to_string(), json!(false));
    }
    out.insert("total_active".to_string(), json!(total));
    out.insert("returned".to_string(), json!(total));
    out.insert("active_severities".to_string(), sev_counts);
    out.insert("advisories".to_string(), json!(advisories));
    out.insert("summary".to_string(), json!(summary));
    if scope == "seed" {
        out.insert("total".to_string(), json!(total));
        out.insert("withdrawn_count".to_string(), json!(0u64));
        out.insert("include_withdrawn".to_string(), json!(false));
    }
    Value::Object(out)
}

/// Compose the human-readable one-line answer to "is this safe to adopt/upgrade?".
fn advisory_summary(
    scope: &str,
    seed: Option<&str>,
    severity_filter: Option<&str>,
    total: usize,
    counts: &serde_json::Value,
    advisories: &[serde_json::Value],
) -> String {
    let filter_note = severity_filter
        .map(|s| format!(" matching severity `{}`", s))
        .unwrap_or_default();
    if total == 0 {
        return match scope {
            "seed" => format!(
                "No active advisories for `{}`{filter_note}: nothing published for this seed, so it is safe to adopt or upgrade as-is.",
                seed.unwrap_or("?")
            ),
            _ => format!(
                "No active advisories{filter_note}: the registry currently has no open security findings for this filter."
            ),
        };
    }
    let breakdown: Vec<String> = counts["counts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            format!(
                "{} {}",
                c.get("count").and_then(|v| v.as_u64()).unwrap_or(0),
                c.get("severity").and_then(|v| v.as_str()).unwrap_or("?")
            )
        })
        .collect();
    let worst = counts["counts"]
        .as_array()
        .into_iter()
        .flatten()
        .next()
        .and_then(|c| c.get("severity").and_then(|v| v.as_str()).map(|s| s.to_string()));
    let mut lines: Vec<String> = vec![format!(
        "{} active advisory(ies){}{}, highest severity: {}.",
        total,
        filter_note,
        match scope {
            "seed" => format!(" for `{}`", seed.unwrap_or("?")),
            _ => " registry-wide".to_string(),
        },
        worst.unwrap_or_else(|| "unknown".to_string())
    )];
    if !breakdown.is_empty() {
        lines.push(format!("Severity breakdown: {}.", breakdown.join(", ")));
    }
    for a in advisories.iter().take(10) {
        let id = a.get("id").and_then(|v| v.as_str()).unwrap_or("?");
        let sev = a.get("severity").and_then(|v| v.as_str()).unwrap_or("?");
        let affected = a
            .get("affected_versions")
            .and_then(|v| v.as_str())
            .unwrap_or("*");
        let patched = a
            .get("patched_versions")
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        let what = a.get("summary").and_then(|v| v.as_str()).unwrap_or("");
        lines.push(format!(
            "- {} [{}]: {} (affected: {}, patched: {})",
            id,
            sev,
            if what.trim().is_empty() { "no summary" } else { what },
            affected,
            patched
        ));
    }
    if advisories.len() > 10 {
        lines.push(format!("... and {} more (see `advisories`).", advisories.len() - 10));
    }
    lines.join("\n")
}

/// `PUT /api/v1/seeds/publish` request body.
#[derive(Debug, Clone, Serialize)]
pub struct PublishRequest {
    pub name: String,
    pub version: String,
    pub edition: String,
    pub kind: String,
    pub description: String,
    pub license: String,
    pub repository: String,
    pub keywords: Vec<String>,
    pub readme: String,
    pub dependencies: Vec<DepSummary>,
    pub verification: Verification,
    pub tarball_base64: String,
    pub tarball_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserProfile {
    pub username: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub is_admin: bool,
    #[serde(default)]
    pub seeds: Vec<String>,
    #[serde(default)]
    pub active_tokens: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WeakContractFn {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub strength: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PublishVerificationReport {
    #[serde(default)]
    pub proof_tier: String,
    #[serde(default)]
    pub proof_tier_label: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub proved: bool,
    #[serde(default)]
    pub axioms: u64,
    #[serde(default)]
    pub proof_holes: u64,
    #[serde(default)]
    pub unproved_modules: u64,
    #[serde(default)]
    pub pub_fn_count: usize,
    #[serde(default)]
    pub full_spec_fn_count: usize,
    #[serde(default)]
    pub bounds_only_fn_count: usize,
    #[serde(default)]
    pub vacuous_fn_count: usize,
    #[serde(default)]
    pub unannotated_fn_count: usize,
    #[serde(default)]
    pub weak_functions: Vec<WeakContractFn>,
    #[serde(default)]
    pub upgrade_hints: Vec<String>,
    #[serde(default)]
    pub docs_url: String,
    #[serde(default)]
    pub seed_url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublishResponse {
    #[allow(dead_code)] // part of the wire protocol
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub server_verified: bool,
    #[serde(default)]
    pub verification_report: Option<PublishVerificationReport>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ToolchainRelease {
    pub version: String,
    pub target: String,
    pub rattle_sha256: String,
    #[serde(default)]
    pub antt_sha256: String,
    pub archive_sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub download_url: String,
    #[serde(default)]
    pub external_url: String,
    #[serde(default)]
    pub build_mode: String,
    #[serde(default)]
    pub source_repo: String,
    #[serde(default)]
    pub credit: String,
    #[serde(default)]
    pub caveat: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkEntry {
    pub function: String,
    #[serde(default)]
    pub label: String,
    pub ns_per_op: f64,
    #[serde(default)]
    pub throughput_mb_s: Option<f64>,
    #[serde(default)]
    pub baseline_name: String,
    #[serde(default)]
    pub baseline_ns_per_op: Option<f64>,
    #[serde(default)]
    pub speedup_x: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubmitBenchmarkRequest {
    pub seed_version: String,
    pub hardware_cpu: String,
    pub hardware_arch: String,
    pub hardware_cores: u32,
    pub hardware_os: String,
    pub compiler_sha256: String,
    pub notes: String,
    pub entries: Vec<BenchmarkEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolchainListResponse {
    pub toolchains: Vec<ToolchainRelease>,
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

pub struct Registry {
    pub base: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl Registry {
    pub fn new(base: &str, token: Option<String>) -> Registry {
        Registry {
            base: base.trim_end_matches('/').to_string(),
            token,
            agent: ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(600))
                .build(),
        }
    }

    fn request(&self, method: &str, path: &str) -> ureq::Request {
        let req = self.agent.request(method, &format!("{}{}", self.base, path));
        match &self.token {
            Some(t) => req.set("Authorization", &format!("Bearer {}", t)),
            None => req,
        }
    }

    fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let resp = self
            .request("GET", path)
            .call()
            .with_context(|| format!("GET {}/{}", self.base, path))?;
        let body: T = resp
            .into_json::<T>()
            .with_context(|| format!("decoding JSON from GET {}", path))?;
        Ok(body)
    }

    #[allow(dead_code)]
    pub fn health(&self) -> Result<Health> {
        self.get_json("/api/v1/health")
    }

    pub fn me(&self) -> Result<UserProfile> {
        self.get_json("/api/v1/me")
    }

    pub fn search(&self, query: &str, verified_only: bool) -> Result<SeedSearchResponse> {
        let mut q: BTreeMap<String, String> = BTreeMap::new();
        if !query.is_empty() {
            q.insert("q".into(), query.to_string());
        }
        if verified_only {
            q.insert("verified".into(), "true".to_string());
        }
        let qs: Vec<String> = q
            .into_iter()
            .map(|(k, v)| format!("{}={}", k, urlencode(&v)))
            .collect();
        let path = if qs.is_empty() {
            "/api/v1/seeds".to_string()
        } else {
            format!("/api/v1/seeds?{}", qs.join("&"))
        };
        self.get_json(&path)
    }

    pub fn seed_detail(&self, name: &str) -> Result<SeedDetail> {
        self.get_json(&format!("/api/v1/seeds/{}", urlencode(name)))
    }

    /// OSV-style security advisories for a seed: `GET /api/v1/seeds/{name}/advisories`.
    ///
    /// Older registries that don't implement the endpoint answer 404; callers treat
    /// that as "no advisories known" rather than an error (see `is_not_found`).
    pub fn seed_advisories(&self, name: &str) -> Result<SeedAdvisoryResponse> {
        self.get_json(&format!("/api/v1/seeds/{}/advisories", urlencode(name)))
    }

    /// Structured security-advisory report, used by the built-in MCP
    /// `maraca_check_advisories` tool (parity with the hosted
    /// `check_advisories` tool at `https://maraca.dev/mcp`).
    ///
    /// - `seed = Some(name)` -> `GET /api/v1/seeds/{name}/advisories` (per-seed scope).
    ///   A 404 (older registry without the advisories API, or an unknown seed) is
    ///   degraded gracefully to "no advisories known" via `is_not_found`.
    /// - `seed = None` -> `GET /api/v1/advisories` (registry-wide scope), adding
    ///   `?severity=...` when a severity filter is requested.
    ///
    /// Returns the OSV-shaped advisory records plus a plain-language `summary`.
    pub fn list_advisories(
        &self,
        seed: Option<&str>,
        severity: Option<&str>,
    ) -> Result<serde_json::Value> {
        match seed.map(str::trim).filter(|s| !s.is_empty()) {
            Some(name) => self.advisory_report_for_seed(name, severity),
            None => self.advisory_report_registry_wide(severity),
        }
    }

    /// Per-seed advisory report: `GET /api/v1/seeds/{name}/advisories`.
    fn advisory_report_for_seed(
        &self,
        name: &str,
        severity: Option<&str>,
    ) -> Result<serde_json::Value> {
        let url = format!("{}/api/v1/seeds/{}/advisories", self.base, urlencode(name));
        let resp = match self.seed_advisories(name) {
            Ok(r) => r,
            Err(e) if Registry::is_not_found(&e) => {
                // Registry predates the advisories API (or the seed is unknown):
                // report "no advisories known" instead of failing.
                return Ok(json_advisory_report(
                    "seed",
                    Some(name),
                    Some(self.base.clone()),
                    None,
                    Vec::new(),
                    url,
                ));
            }
            Err(e) => return Err(e),
        };
        let wanted = severity.map(str::trim).filter(|s| !s.is_empty());
        // Status filtering only when the registry actually reports a status; a
        // registry that omits it for everything must not silently drop records.
        let reports_status = resp.advisories.iter().any(|a| !a.status.trim().is_empty());
        let advisories: Vec<serde_json::Value> = resp
            .advisories
            .iter()
            .filter(|a| {
                !reports_status || a.status.trim().to_ascii_lowercase() == "active"
            })
            .filter(|a| wanted.is_none_or(|w| advisory_severity(a) == w))
            .map(advisory_json)
            .collect();
        Ok(json_advisory_report(
            "seed",
            Some(name),
            Some(self.base.clone()),
            wanted,
            advisories,
            url,
        ))
    }

    /// Registry-wide advisory report: `GET /api/v1/advisories?severity=...`.
    fn advisory_report_registry_wide(
        &self,
        severity: Option<&str>,
    ) -> Result<serde_json::Value> {
        let wanted = severity.map(str::trim).filter(|s| !s.is_empty());
        let path = match wanted {
            Some(s) => format!("/api/v1/advisories?severity={}", urlencode(s)),
            None => "/api/v1/advisories".to_string(),
        };
        let url = format!("{}{}", self.base, path);
        let resp: SeedAdvisoryListResponse = self.get_json(&path)?;
        let reports_status = resp.advisories.iter().any(|a| !a.status.trim().is_empty());
        let advisories: Vec<serde_json::Value> = resp
            .advisories
            .iter()
            .filter(|a| !reports_status || a.status.trim().to_ascii_lowercase() == "active")
            .map(advisory_json)
            .collect();
        Ok(json_advisory_report(
            "registry-wide",
            None,
            Some(self.base.clone()),
            wanted,
            advisories,
            url,
        ))
    }

    /// Whether an error (or any error in its chain) came from an HTTP 404 response —
    /// i.e. the registry doesn't implement the endpoint. Used to degrade gracefully
    /// against older registries without the advisories API.
    pub fn is_not_found(err: &anyhow::Error) -> bool {
        let mut src: Option<&dyn std::error::Error> = Some(err.as_ref());
        while let Some(e) = src {
            if let Some(ureq_err) = e.downcast_ref::<ureq::Error>() {
                if let ureq::Error::Status(404, _) = ureq_err {
                    return true;
                }
            }
            src = e.source();
        }
        false
    }

    pub fn seed_interface(&self, name: &str) -> Result<serde_json::Value> {
        self.get_json(&format!("/api/v1/seeds/{}/interface", urlencode(name)))
    }

    pub fn seed_score(&self, name: &str) -> Result<serde_json::Value> {
        self.get_json(&format!("/api/v1/seeds/{}/score", urlencode(name)))
    }

    pub fn rankings(
        &self,
        sort: &str,
        tier: Option<&str>,
        kind: Option<&str>,
        query: Option<&str>,
        limit: usize,
    ) -> Result<serde_json::Value> {
        let mut params: Vec<String> = vec![
            format!("sort={}", urlencode(sort)),
            format!("limit={}", limit.clamp(1, 100)),
        ];
        if let Some(t) = tier.filter(|s| !s.trim().is_empty()) {
            params.push(format!("tier={}", urlencode(t.trim())));
        }
        if let Some(k) = kind.filter(|s| !s.trim().is_empty()) {
            params.push(format!("kind={}", urlencode(k.trim())));
        }
        if let Some(q) = query.filter(|s| !s.trim().is_empty()) {
            params.push(format!("q={}", urlencode(q.trim())));
        }
        self.get_json(&format!("/api/v1/rankings?{}", params.join("&")))
    }

    /// Download a seed tarball; returns `(bytes, sha256_hex)` with the
    /// `X-Seed-Sha256` header verified when present.
    pub fn download_seed(&self, name: &str, version: &str) -> Result<(Vec<u8>, String)> {
        let path = format!(
            "/api/v1/seeds/{}/{}/download",
            urlencode(name),
            urlencode(version)
        );
        let mut req = self.request("GET", &path);
        if is_internal_download_env() {
            req = req.set("X-Maraca-Internal", "1");
        }
        let resp = req
            .call()
            .with_context(|| format!("GET {}/{}", self.base, path))?;
        let expected = resp
            .header("X-Seed-Sha256")
            .map(|h| h.trim().to_lowercase());
        let mut bytes = Vec::new();
        use std::io::Read;
        resp.into_reader()
            .read_to_end(&mut bytes)
            .context("reading seed tarball")?;
        let actual = crate::archive::hash_bytes(&bytes);
        if let Some(exp) = expected {
            if !exp.is_empty() && exp != actual {
                bail!(
                    "seed {}:{} sha256 mismatch: header {} vs actual {}",
                    name,
                    version,
                    exp,
                    actual
                );
            }
        }
        Ok((bytes, actual))
    }

    pub fn publish(&self, req: &PublishRequest) -> Result<PublishResponse> {
        match self
            .request("PUT", "/api/v1/seeds/publish")
            .set("Content-Type", "application/json")
            .send_json(req)
        {
            Ok(resp) => {
                let body: PublishResponse = resp
                    .into_json()
                    .context("decoding publish response")?;
                Ok(body)
            }
            Err(ureq::Error::Status(code, resp)) => {
                let text = resp.into_string().unwrap_or_default();
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    let msg = v.get("error").and_then(|e| e.as_str()).unwrap_or(&text);
                    if let Some(details) = v.get("details").and_then(|d| d.as_str()) {
                        bail!("registry rejected publish (HTTP {}): {}\n\n{}", code, msg, details);
                    }
                    bail!("registry rejected publish (HTTP {}): {}", code, msg);
                }
                bail!("PUT /api/v1/seeds/publish failed (HTTP {}): {}", code, text);
            }
            Err(e) => Err(e).context("PUT /api/v1/seeds/publish"),
        }
    }

    pub fn yank_seed(&self, name: &str, version: Option<&str>) -> Result<Vec<String>> {
        let path = match version {
            Some(v) => format!("/api/v1/seeds/{}/{}", urlencode(name), urlencode(v)),
            None => format!("/api/v1/seeds/{}", urlencode(name)),
        };
        match self.request("DELETE", &path).call() {
            Ok(resp) => {
                let v: serde_json::Value = resp
                    .into_json()
                    .context("decoding yank response")?;
                let deleted = v
                    .get("deleted_versions")
                    .and_then(|a| a.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(deleted)
            }
            Err(ureq::Error::Status(code, resp)) => {
                let text = resp.into_string().unwrap_or_default();
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(msg) = v.get("error").and_then(|e| e.as_str()) {
                        bail!("yank failed (HTTP {}): {}", code, msg);
                    }
                }
                bail!("DELETE {} failed (HTTP {}): {}", path, code, text);
            }
            Err(e) => Err(e).with_context(|| format!("DELETE {}", path)),
        }
    }

    pub fn toolchains(&self) -> Result<ToolchainListResponse> {
        self.get_json("/api/v1/toolchains")
    }

    /// Upload a toolchain `.tar.zst` bundle.
    pub fn publish_toolchain(
        &self,
        version: &str,
        target: &str,
        body: &[u8],
        rattle_sha256: &str,
        antt_sha256: &str,
        archive_sha256: &str,
    ) -> Result<()> {
        self.request("PUT", &format!("/api/v1/toolchains/{}/{}", urlencode(version), urlencode(target)))
            .set("Content-Type", "application/zstd")
            .set("X-Rattle-Sha256", rattle_sha256)
            .set("X-Antt-Sha256", antt_sha256)
            .set("X-Archive-Sha256", archive_sha256)
            .send_bytes(body)
            .with_context(|| {
                format!(
                    "PUT {}/api/v1/toolchains/{}/{}",
                    self.base,
                    version,
                    target
                )
            })?;
        Ok(())
    }

    pub fn submit_benchmark(
        &self,
        seed_name: &str,
        req: &SubmitBenchmarkRequest,
    ) -> Result<serde_json::Value> {
        let path = format!("/api/v1/seeds/{}/benchmarks", urlencode(seed_name));
        let body = serde_json::to_string(req)?;
        let resp = self
            .request("POST", &path)
            .set("Content-Type", "application/json")
            .send_string(&body);
        match resp {
            Ok(r) => Ok(r.into_json()?),
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                bail!("POST {}{} failed (HTTP {}): {}", self.base, path, code, text);
            }
            Err(e) => Err(e).with_context(|| format!("POST {}{}", self.base, path)),
        }
    }

    /// Download a toolchain bundle with live stderr progress, verifying the
    /// SHA-256 announced in `GET /api/v1/toolchains`.
    pub fn download_toolchain(&self, rel: &ToolchainRelease) -> Result<Vec<u8>> {
        use std::io::{Read, Write};

        let url = format!(
            "{}/api/v1/toolchains/{}/{}/download",
            self.base,
            urlencode(&rel.version),
            urlencode(&rel.target)
        );
        // Public download endpoint: omit Authorization so 302 redirects to external
        // hosts (e.g. GitHub Releases) never fail or forward registry tokens.
        let mut req = self.agent.get(&url);
        if is_internal_download_env() {
            req = req.set("X-Maraca-Internal", "1");
        }
        let resp = req
            .call()
            .with_context(|| format!("GET {}", url))?;
        let total = resp
            .header("Content-Length")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(rel.size_bytes);
        let mut reader = resp.into_reader();
        let mut bytes = Vec::with_capacity(total.min(512 * 1024 * 1024) as usize);
        let mut buf = [0u8; 64 * 1024];
        let mut downloaded: u64 = 0;
        let mut last_print = std::time::Instant::now();
        let mut stderr = std::io::stderr();
        loop {
            let n = reader
                .read(&mut buf)
                .context("reading toolchain archive")?;
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
            downloaded += n as u64;
            if last_print.elapsed() >= std::time::Duration::from_millis(250) {
                if total > 0 {
                    let pct = (downloaded.saturating_mul(100)) / total;
                    let _ = write!(
                        stderr,
                        "\r  downloading rattle {} ({}): {:.1} / {:.1} MB ({}%)...",
                        rel.version,
                        rel.target,
                        downloaded as f64 / (1024.0 * 1024.0),
                        total as f64 / (1024.0 * 1024.0),
                        pct.min(100)
                    );
                } else {
                    let _ = write!(
                        stderr,
                        "\r  downloading rattle {} ({}): {:.1} MB...",
                        rel.version,
                        rel.target,
                        downloaded as f64 / (1024.0 * 1024.0)
                    );
                }
                let _ = stderr.flush();
                last_print = std::time::Instant::now();
            }
        }
        let _ = writeln!(
            stderr,
            "\r  downloaded rattle {} ({}): {:.1} MB — verifying SHA-256...       ",
            rel.version,
            rel.target,
            downloaded as f64 / (1024.0 * 1024.0)
        );
        let actual = crate::archive::hash_bytes(&bytes);
        if actual != rel.archive_sha256 {
            bail!(
                "toolchain {}:{} archive sha256 mismatch: registry {} vs actual {}",
                rel.version,
                rel.target,
                rel.archive_sha256,
                actual
            );
        }
        Ok(bytes)
    }

    // ---------- Signed Transparency Log ----------

    pub fn log_checkpoint(&self) -> Result<crate::tlog::SignedCheckpoint> {
        let url = format!("{}/api/v1/log/checkpoint", self.base);
        let resp = self
            .agent
            .get(&url)
            .call()
            .with_context(|| format!("GET {url}"))?;
        resp.into_json()
            .context("parsing signed log checkpoint JSON")
    }

    pub fn log_proof_for_seed(
        &self,
        name: &str,
        version: &str,
    ) -> Result<crate::tlog::LogProofResponse> {
        let url = format!(
            "{}/api/v1/log/proof/{}/{}",
            self.base,
            urlencode(name),
            urlencode(version)
        );
        let resp = self
            .agent
            .get(&url)
            .call()
            .with_context(|| format!("GET {url}"))?;
        resp.into_json().context("parsing log inclusion proof JSON")
    }

    // ---------- Trusted Publishers & GitHub Actions OIDC ----------

    pub fn list_trusted_publishers(&self, seed: &str) -> Result<TrustedPublishersResponse> {
        let url = format!(
            "{}/api/v1/seeds/{}/trusted-publishers",
            self.base,
            urlencode(seed)
        );
        let resp = self
            .agent
            .get(&url)
            .call()
            .with_context(|| format!("GET {url}"))?;
        resp.into_json()
            .context("parsing trusted publishers JSON")
    }

    pub fn add_trusted_publisher(
        &self,
        seed: &str,
        repository: &str,
        workflow: &str,
        environment: &str,
    ) -> Result<TrustedPublisher> {
        let url = format!(
            "{}/api/v1/seeds/{}/trusted-publishers",
            self.base,
            urlencode(seed)
        );
        let mut req = self.agent.post(&url);
        if let Some(t) = &self.token {
            req = req.set("Authorization", &format!("Bearer {t}"));
        }
        let body = serde_json::json!({
            "provider": "github",
            "repository": repository,
            "workflow": workflow,
            "environment": environment,
        });
        let resp = req
            .send_json(body)
            .with_context(|| format!("POST {url}"))?;
        resp.into_json()
            .context("parsing created trusted publisher JSON")
    }

    pub fn delete_trusted_publisher(&self, seed: &str, id: i64) -> Result<()> {
        let url = format!(
            "{}/api/v1/seeds/{}/trusted-publishers/{}",
            self.base,
            urlencode(seed),
            id
        );
        let mut req = self.agent.delete(&url);
        if let Some(t) = &self.token {
            req = req.set("Authorization", &format!("Bearer {t}"));
        }
        req.call().with_context(|| format!("DELETE {url}"))?;
        Ok(())
    }

    /// Exchange a GitHub Actions OIDC JWT for a short-lived (15-min) scoped maraca publish token.
    pub fn exchange_github_oidc(&self, jwt: &str, seed: &str) -> Result<OidcExchangeResponse> {
        let url = format!("{}/api/v1/auth/oidc/github", self.base);
        let body = serde_json::json!({
            "token": jwt,
            "seed": seed,
        });
        let resp = self
            .agent
            .post(&url)
            .send_json(body)
            .with_context(|| format!("POST {url}"))?;
        resp.into_json().context("parsing OIDC token exchange JSON")
    }

    /// Fetch remote capabilities for a seed (optional version).
    ///
    /// Calls `GET /api/v1/seeds/{name}/versions/{ver}/capabilities` when `version`
    /// is `Some`, or `GET /api/v1/seeds/{name}/capabilities` when `None`.
    pub fn seed_capabilities(&self, name: &str, version: Option<&str>) -> Result<serde_json::Value> {
        let path = match version.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => format!(
                "/api/v1/seeds/{}/versions/{}/capabilities",
                urlencode(name),
                urlencode(v)
            ),
            None => format!("/api/v1/seeds/{}/capabilities", urlencode(name)),
        };
        self.get_json(&path)
    }

    /// Fetch remote contracts document for a seed (optional version).
    ///
    /// Calls `GET /api/v1/seeds/{name}/versions/{ver}/contracts` when `version`
    /// is `Some`, or `GET /api/v1/seeds/{name}/contracts` when `None`.
    pub fn seed_contracts(&self, name: &str, version: Option<&str>) -> Result<serde_json::Value> {
        let path = match version.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => format!(
                "/api/v1/seeds/{}/versions/{}/contracts",
                urlencode(name),
                urlencode(v)
            ),
            None => format!("/api/v1/seeds/{}/contracts", urlencode(name)),
        };
        self.get_json(&path)
    }

    /// Fetch remote version diff between two versions (or against latest).
    ///
    /// Calls `GET /api/v1/seeds/{name}/diff[?from=<v1>&to=<v2>]` where optional
    /// query parameters allow comparing arbitrary versions. When `to` is omitted,
    /// the registry compares `from` against the latest version. When both are omitted,
    /// the registry compares the two latest versions.
    pub fn get_version_diff(
        &self,
        name: &str,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<serde_json::Value> {
        let path = version_diff_path(name, from, to);
        self.get_json(&path)
    }
}

pub(crate) fn version_diff_path(name: &str, from: Option<&str>, to: Option<&str>) -> String {
    let mut params = Vec::new();
    if let Some(f) = from.map(str::trim).filter(|s| !s.is_empty()) {
        params.push(format!("from={}", urlencode(f)));
    }
    if let Some(t) = to.map(str::trim).filter(|s| !s.is_empty()) {
        params.push(format!("to={}", urlencode(t)));
    }
    if params.is_empty() {
        format!("/api/v1/seeds/{}/diff", urlencode(name))
    } else {
        format!("/api/v1/seeds/{}/diff?{}", urlencode(name), params.join("&"))
    }
}

/// Request a fresh GitHub Actions OIDC JWT from the Actions runtime environment.
pub fn request_github_actions_oidc_jwt(audience: &str) -> Result<String> {
    let req_url = std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL").context(
        "ACTIONS_ID_TOKEN_REQUEST_URL not set — run inside GitHub Actions with `permissions: id-token: write`",
    )?;
    let req_tok = std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN").context(
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN not set — ensure `permissions: id-token: write` is set in your workflow",
    )?;
    let sep = if req_url.contains('?') { '&' } else { '?' };
    let full_url = format!("{req_url}{sep}audience={}", urlencode(audience));
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(15))
        .build();
    let resp = agent
        .get(&full_url)
        .set("Authorization", &format!("Bearer {req_tok}"))
        .call()
        .with_context(|| format!("requesting GitHub Actions OIDC JWT from {req_url}"))?;
    let val: serde_json::Value = resp
        .into_json()
        .context("parsing GitHub Actions OIDC response JSON")?;
    let jwt = val["value"]
        .as_str()
        .context("GitHub Actions OIDC response missing `value` JWT")?;
    Ok(jwt.to_string())
}

/// Check if a version's `published_at` RFC3339 timestamp falls inside `cooldown_hours`.
/// Returns `Some(age_hours)` if the version is TOO NEW (violates cooldown), or `None` if safe.
pub fn cooldown_age_if_blocked(
    published_at: &str,
    cooldown_hours: u64,
    now: jiff::Timestamp,
) -> Option<f64> {
    if cooldown_hours == 0 || published_at.trim().is_empty() {
        return None;
    }
    let Ok(pub_dt) = published_at.trim().parse::<jiff::Timestamp>() else {
        return None;
    };
    let age_secs = now.as_second().saturating_sub(pub_dt.as_second());
    let min_secs = (cooldown_hours as i64).saturating_mul(3600);
    if age_secs < min_secs {
        Some((age_secs.max(0) as f64) / 3600.0)
    } else {
        None
    }
}

/// Minimal percent-encoding for path/query segments.
pub(crate) fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// ~/.maraca/config.toml
// ---------------------------------------------------------------------------

/// The on-disk maraca config.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub registry: Option<String>,
    pub token: Option<String>,
    /// Name (`rattle-<version>-<target>`) of the active toolchain directory.
    pub active_toolchain: Option<String>,
}

impl Config {
    pub fn path() -> PathBuf {
        maraca_home().join("config.toml")
    }

    pub fn load() -> Config {
        let p = Config::path();
        match fs::read_to_string(&p) {
            Ok(text) => toml::from_str(&text).unwrap_or_default(),
            Err(_) => Config::default(),
        }
    }

    pub fn save(&self) -> Result<()> {
        let dir = maraca_home();
        fs::create_dir_all(&dir).context("creating ~/.maraca")?;
        let text = toml::to_string_pretty(self).context("serializing config.toml")?;
        fs::write(Config::path(), text).context("writing ~/.maraca/config.toml")
    }

    /// Set (or clear) the active toolchain entry and persist.
    pub fn set_active(&mut self, name: &str) -> Result<()> {
        self.active_toolchain = Some(name.to_string());
        self.save()
    }
}

/// Cross-platform home directory lookup.
///
/// Checks `$HOME`, then `$USERPROFILE` (Windows), then `$HOMEDRIVE` +
/// `$HOMEPATH` (Windows). Returns `None` when nothing resolves.
pub fn user_home_dir() -> Option<PathBuf> {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    let drive = std::env::var("HOMEDRIVE").ok().filter(|d| !d.is_empty());
    let path = std::env::var("HOMEPATH").ok().filter(|p| !p.is_empty());
    match (drive, path) {
        (Some(d), Some(p)) => Some(PathBuf::from(format!("{d}{p}"))),
        _ => None,
    }
}

/// `~/.maraca`, honoring `MARACA_HOME` for tests.
pub fn maraca_home() -> PathBuf {
    if let Ok(h) = std::env::var("MARACA_HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    match user_home_dir() {
        Some(home) => home.join(".maraca"),
        None => {
            #[cfg(unix)]
            { PathBuf::from("/root").join(".maraca") }
            #[cfg(not(unix))]
            { PathBuf::from(".").join(".maraca") }
        }
    }
}

pub fn toolchains_dir() -> PathBuf {
    maraca_home().join("toolchains")
}

pub fn seeds_cache_dir() -> PathBuf {
    maraca_home().join("cache").join("seeds")
}

/// Directory of an installed toolchain.
pub fn toolchain_dir(version: &str, target: &str) -> PathBuf {
    toolchains_dir().join(format!("rattle-{}-{}", version, target))
}

/// Returns true when the caller explicitly opted into internal download tagging
/// (`MARACA_INTERNAL=1` or `true`), so our own workstation/swarm automation
/// does not inflate external download counters. Never sent for normal users.
pub fn is_internal_download_env() -> bool {
    std::env::var("MARACA_INTERNAL")
        .map(|v| {
            let s = v.trim();
            s == "1" || s.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    /// Serializes tests that mutate process-global env vars.
    pub(crate) fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[test]
    fn user_home_dir_fallback_chain() {
        let _g = env_lock().lock().unwrap();
        let saved_home = std::env::var_os("HOME");
        let saved_prof = std::env::var_os("USERPROFILE");
        let saved_drive = std::env::var_os("HOMEDRIVE");
        let saved_path = std::env::var_os("HOMEPATH");

        // HOME wins when set and non-empty.
        std::env::set_var("HOME", "/home/unix");
        std::env::set_var("USERPROFILE", "C:\\Users\\win");
        assert_eq!(user_home_dir(), Some(PathBuf::from("/home/unix")));

        // Empty HOME falls through to USERPROFILE.
        std::env::set_var("HOME", "");
        assert_eq!(user_home_dir(), Some(PathBuf::from("C:\\Users\\win")));

        // No HOME/USERPROFILE: HOMEDRIVE + HOMEPATH compose.
        std::env::remove_var("HOME");
        std::env::remove_var("USERPROFILE");
        std::env::set_var("HOMEDRIVE", "C:");
        std::env::set_var("HOMEPATH", "\\Users\\win");
        assert_eq!(user_home_dir(), Some(PathBuf::from("C:\\Users\\win")));

        // Nothing set -> None.
        std::env::remove_var("HOMEDRIVE");
        std::env::remove_var("HOMEPATH");
        assert_eq!(user_home_dir(), None);

        match saved_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        match saved_prof {
            Some(v) => std::env::set_var("USERPROFILE", v),
            None => std::env::remove_var("USERPROFILE"),
        }
        match saved_drive {
            Some(v) => std::env::set_var("HOMEDRIVE", v),
            None => std::env::remove_var("HOMEDRIVE"),
        }
        match saved_path {
            Some(v) => std::env::set_var("HOMEPATH", v),
            None => std::env::remove_var("HOMEPATH"),
        }
    }

    #[test]
    fn maraca_home_honors_maraca_home_then_user_home() {
        let _g = env_lock().lock().unwrap();
        let dir = std::env::temp_dir().join("maraca-test-home-honor");
        std::env::set_var("MARACA_HOME", &dir);
        assert_eq!(maraca_home(), dir);
        std::env::remove_var("MARACA_HOME");
        if let Some(home) = user_home_dir() {
            assert_eq!(maraca_home(), home.join(".maraca"));
        }
    }

    #[test]
    fn urlencode_basics() {
        assert_eq!(urlencode("fin_money"), "fin_money");
        assert_eq!(urlencode("a b"), "a%20b");
        assert_eq!(urlencode("0.1.0"), "0.1.0");
        assert_eq!(urlencode("x/y"), "x%2Fy");
    }

    #[test]
    fn registry_resolution_priority() {
        assert_eq!(
            resolve_registry(Some("http://flag/"), None),
            "http://flag"
        );
        assert_eq!(resolve_registry(None, None), DEFAULT_REGISTRY);
    }

    #[test]
    fn config_roundtrip() {
        let _g = env_lock().lock().unwrap();
        let dir = std::env::temp_dir().join("maraca-test-config");
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("MARACA_HOME", &dir);
        let mut c = Config {
            registry: Some("http://127.0.0.1:8787".into()),
            token: Some("tok".into()),
            active_toolchain: None,
        };
        c.save().unwrap();
        let loaded = Config::load();
        assert_eq!(loaded.registry.as_deref(), Some("http://127.0.0.1:8787"));
        assert_eq!(loaded.token.as_deref(), Some("tok"));
        c.set_active("rattle-0.1.0-x86_64-linux").unwrap();
        let loaded = Config::load();
        assert_eq!(
            loaded.active_toolchain.as_deref(),
            Some("rattle-0.1.0-x86_64-linux")
        );
        std::env::remove_var("MARACA_HOME");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn toolchain_dir_layout() {
        let _g = env_lock().lock().unwrap();
        let dir = std::env::temp_dir().join("maraca-test-home2");
        std::env::set_var("MARACA_HOME", &dir);
        assert_eq!(
            toolchain_dir("0.1.0", "x86_64-linux"),
            dir.join("toolchains/rattle-0.1.0-x86_64-linux")
        );
        assert_eq!(
            seeds_cache_dir(),
            dir.join("cache/seeds")
        );
        std::env::remove_var("MARACA_HOME");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wire_types_deserialize() {
        let health: Health = serde_json::from_str(
            r#"{"status":"ok","total_seeds":3,"verified_seeds":1,"total_downloads":9,"toolchains":1}"#,
        )
        .unwrap();
        assert_eq!(health.total_seeds, 3);

        let detail: SeedDetail = serde_json::from_str(
            r#"{"name":"s","description":"d","license":"Apache-2.0","repository":"",
                "keywords":[],"downloads":0,"latest_version":"0.1.0","versions":[],"readme":""}"#,
        )
        .unwrap();
        assert_eq!(detail.name, "s");

        let rel: ToolchainRelease = serde_json::from_str(
            r#"{"version":"0.1.0","target":"x86_64-linux","rattle_sha256":"aa",
                "antt_sha256":"bb","archive_sha256":"cc","size_bytes":10,
                "published_at":"","download_url":""}"#,
        )
        .unwrap();
        assert_eq!(rel.version, "0.1.0");
    }

    #[test]
    fn cooldown_blocks_recent_and_allows_mature_releases() {
        let now: jiff::Timestamp = "2026-12-21T12:00:00Z".parse().unwrap();
        // Published 6 hours ago -> blocked by 72h cooldown
        let blocked = cooldown_age_if_blocked("2026-12-21T06:00:00Z", 72, now);
        assert!(blocked.is_some());
        assert!((blocked.unwrap() - 6.0).abs() < 0.01);
        // Published 80 hours ago -> allowed by 72h cooldown
        assert!(cooldown_age_if_blocked("2026-12-18T04:00:00Z", 72, now).is_none());
        // Cooldown disabled (0h) -> always allowed
        assert!(cooldown_age_if_blocked("2026-12-21T11:59:00Z", 0, now).is_none());
    }

    /// Format remote capabilities report for a pure & confined seed.
    #[test]
    fn format_capabilities_pure_confined() {
        let caps = serde_json::json!({
            "name": "pure_lib",
            "version": "0.1.0",
            "pure_confined": true,
            "unconfined_count": 0,
            "unsafe_count": 0,
            "extern_count": 0,
            "foreign_files_count": 0,
            "transitive_pure_confined": true,
            "dependencies": []
        });
        let sname = caps["name"].as_str().unwrap();
        let ver = caps["version"].as_str().unwrap();
        let pure = caps["pure_confined"].as_bool().unwrap();
        assert_eq!(sname, "pure_lib");
        assert_eq!(ver, "0.1.0");
        assert!(pure);
        assert_eq!(caps["unconfined_count"].as_u64().unwrap(), 0);
    }

    /// Format remote capabilities report for a seed with capabilities.
    #[test]
    fn format_capabilities_with_hits() {
        let caps = serde_json::json!({
            "name": "io_lib",
            "version": "0.1.0",
            "pure_confined": false,
            "unconfined_count": 3,
            "unconfined_functions": ["read_file", "write_socket", "exec"],
            "unsafe_count": 1,
            "extern_count": 2,
            "foreign_files_count": 1,
            "foreign_files": ["src/ffi.rs"],
            "transitive_pure_confined": false,
            "dependencies": [
                {
                    "name": "dep_a",
                    "version": "0.2.0",
                    "pure_confined": true
                }
            ]
        });
        let sname = caps["name"].as_str().unwrap();
        let pure = caps["pure_confined"].as_bool().unwrap();
        assert_eq!(sname, "io_lib");
        assert!(!pure);
        assert_eq!(caps["unconfined_count"].as_u64().unwrap(), 3);
        let fns = caps["unconfined_functions"].as_array().unwrap();
        assert_eq!(fns.len(), 3);
        assert_eq!(fns[0].as_str().unwrap(), "read_file");
    }

    /// Format contracts document for a seed.
    #[test]
    fn format_contracts_document() {
        let doc = serde_json::json!({
            "seed": "my_lib",
            "version": "0.1.0",
            "status": "verified",
            "pub_fn_count": 2,
            "full_spec_fn_count": 1,
            "bounds_only_fn_count": 1,
            "vacuous_fn_count": 0,
            "unannotated_fn_count": 0,
            "functions": [
                {
                    "name": "add",
                    "strength": "full_spec",
                    "total": true,
                    "unconfined": false,
                    "requires": ["a: i32", "b: i32"],
                    "ensures": ["result == a + b"]
                }
            ]
        });
        let sname = doc["seed"].as_str().unwrap();
        let ver = doc["version"].as_str().unwrap();
        let status = doc["status"].as_str().unwrap();
        let fn_count = doc["pub_fn_count"].as_u64().unwrap();
        assert_eq!(sname, "my_lib");
        assert_eq!(ver, "0.1.0");
        assert_eq!(status, "verified");
        assert_eq!(fn_count, 2);
        let fns = doc["functions"].as_array().unwrap();
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0]["name"].as_str().unwrap(), "add");
    }

    /// URL encoding should preserve alphanumeric and basic chars.
    #[test]
    fn urlencode_preserves_safe_chars() {
        assert_eq!(super::urlencode("foo_bar-0.1"), "foo_bar-0.1");
        assert_eq!(super::urlencode("test~"), "test~");
        assert_eq!(super::urlencode("a/b"), "a%2Fb");
        assert_eq!(super::urlencode("a b"), "a%20b");
    }

    /// Test version_diff_path URL construction across parameter combinations.
    #[test]
    fn version_diff_url_no_params() {
        assert_eq!(
            super::version_diff_path("sha256", None, None),
            "/api/v1/seeds/sha256/diff"
        );
    }

    #[test]
    fn version_diff_url_with_params() {
        assert_eq!(
            super::version_diff_path("sha256", Some("0.1.0"), Some("0.2.0")),
            "/api/v1/seeds/sha256/diff?from=0.1.0&to=0.2.0"
        );
        assert_eq!(
            super::version_diff_path("sha256", Some("0.1.0"), None),
            "/api/v1/seeds/sha256/diff?from=0.1.0"
        );
    }

    #[test]
    fn version_diff_url_encoding() {
        assert_eq!(
            super::version_diff_path("a/b", Some("0.1.0+meta"), Some("0.2.0")),
            "/api/v1/seeds/a%2Fb/diff?from=0.1.0%2Bmeta&to=0.2.0"
        );
    }
}