//! One-command MCP setup & removal for popular AI coding agents, plus
//! non-clobbering `AGENTS.md` generation for Rattle projects.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTarget {
    Claude,
    Cursor,
    Windsurf,
    Gemini,
    Codex,
    Copilot,
}

impl AgentTarget {
    pub const ALL: &'static [AgentTarget] = &[
        AgentTarget::Claude,
        AgentTarget::Cursor,
        AgentTarget::Windsurf,
        AgentTarget::Gemini,
        AgentTarget::Codex,
        AgentTarget::Copilot,
    ];

    pub fn id(self) -> &'static str {
        match self {
            AgentTarget::Claude => "claude",
            AgentTarget::Cursor => "cursor",
            AgentTarget::Windsurf => "windsurf",
            AgentTarget::Gemini => "gemini",
            AgentTarget::Codex => "codex",
            AgentTarget::Copilot => "copilot",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            AgentTarget::Claude => "Claude Code",
            AgentTarget::Cursor => "Cursor",
            AgentTarget::Windsurf => "Windsurf",
            AgentTarget::Gemini => "Gemini CLI",
            AgentTarget::Codex => "OpenAI Codex",
            AgentTarget::Copilot => "GitHub Copilot CLI",
        }
    }

    pub fn parse(s: &str) -> Result<Vec<AgentTarget>> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::ALL.to_vec()),
            "claude" | "claude-code" => Ok(vec![AgentTarget::Claude]),
            "cursor" => Ok(vec![AgentTarget::Cursor]),
            "windsurf" => Ok(vec![AgentTarget::Windsurf]),
            "gemini" | "gemini-cli" => Ok(vec![AgentTarget::Gemini]),
            "codex" | "openai-codex" => Ok(vec![AgentTarget::Codex]),
            "copilot" | "github-copilot" => Ok(vec![AgentTarget::Copilot]),
            other => bail!(
                "unknown agent `{}` (expected one of: claude, cursor, windsurf, gemini, codex, copilot, all)",
                other
            ),
        }
    }

    pub fn config_path(self, home: &Path) -> PathBuf {
        match self {
            AgentTarget::Claude => home.join(".claude.json"),
            AgentTarget::Cursor => home.join(".cursor").join("mcp.json"),
            AgentTarget::Windsurf => home.join(".codeium").join("windsurf").join("mcp_config.json"),
            AgentTarget::Gemini => home.join(".gemini").join("settings.json"),
            AgentTarget::Codex => home.join(".codex").join("config.toml"),
            AgentTarget::Copilot => home.join(".copilot").join("mcp-config.json"),
        }
    }

    pub fn is_detected(self, home: &Path) -> bool {
        let cfg = self.config_path(home);
        if cfg.exists() {
            return true;
        }
        match self {
            AgentTarget::Claude => home.join(".claude").exists(),
            AgentTarget::Cursor => home.join(".cursor").exists(),
            AgentTarget::Windsurf => home.join(".codeium").join("windsurf").exists(),
            AgentTarget::Gemini => home.join(".gemini").exists(),
            AgentTarget::Codex => home.join(".codex").exists(),
            AgentTarget::Copilot => home.join(".copilot").exists(),
        }
    }

    fn is_toml(self) -> bool {
        matches!(self, AgentTarget::Codex)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentActionResult {
    pub agent: String,
    pub display_name: String,
    pub config_path: String,
    pub status: String,
}

pub fn resolve_targets(home: &Path, agents: &[String]) -> Result<Vec<AgentTarget>> {
    if !agents.is_empty() {
        let mut out = Vec::new();
        for a in agents {
            for t in AgentTarget::parse(a)? {
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
        return Ok(out);
    }
    let detected: Vec<AgentTarget> = AgentTarget::ALL
        .iter()
        .copied()
        .filter(|t| t.is_detected(home))
        .collect();
    if detected.is_empty() {
        // Default to Claude Code + Gemini CLI + Cursor when none detected yet.
        Ok(vec![
            AgentTarget::Claude,
            AgentTarget::Cursor,
            AgentTarget::Gemini,
        ])
    } else {
        Ok(detected)
    }
}

fn maraca_bin_path() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "maraca".to_string())
}

fn install_json_config(path: &Path, remote: bool, bin: &str, dry_run: bool) -> Result<&'static str> {
    let mut root: serde_json::Value = if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        if raw.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&raw)
                .with_context(|| format!("parsing JSON in {}", path.display()))?
        }
    } else {
        serde_json::json!({})
    };

    let obj = root
        .as_object_mut()
        .with_context(|| format!("{} must contain a JSON object", path.display()))?;
    let servers = obj
        .entry("mcpServers")
        .or_insert_with(|| serde_json::json!({}));
    let servers_obj = servers
        .as_object_mut()
        .with_context(|| format!("`mcpServers` in {} must be an object", path.display()))?;

    let entry = if remote {
        serde_json::json!({
            "type": "http",
            "url": "https://maraca.dev/mcp"
        })
    } else {
        serde_json::json!({
            "command": bin,
            "args": ["mcp"]
        })
    };

    let unchanged = servers_obj.get("maraca") == Some(&entry);
    if unchanged {
        return Ok("already_installed");
    }
    servers_obj.insert("maraca".to_string(), entry);

    if dry_run {
        return Ok("would_install");
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let formatted = serde_json::to_string_pretty(&root)? + "\n";
    fs::write(path, formatted).with_context(|| format!("writing {}", path.display()))?;
    Ok("installed")
}

fn remove_json_config(path: &Path, dry_run: bool) -> Result<&'static str> {
    if !path.exists() {
        return Ok("not_found");
    }
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok("not_installed");
    }
    let mut root: serde_json::Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing JSON in {}", path.display()))?;
    let removed = root
        .as_object_mut()
        .and_then(|o| o.get_mut("mcpServers"))
        .and_then(|s| s.as_object_mut())
        .and_then(|m| m.remove("maraca"))
        .is_some();
    if !removed {
        return Ok("not_installed");
    }
    if dry_run {
        return Ok("would_remove");
    }
    let formatted = serde_json::to_string_pretty(&root)? + "\n";
    fs::write(path, formatted).with_context(|| format!("writing {}", path.display()))?;
    Ok("removed")
}

fn install_codex_toml(path: &Path, remote: bool, bin: &str, dry_run: bool) -> Result<&'static str> {
    let mut doc: toml::Table = if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        if raw.trim().is_empty() {
            toml::Table::new()
        } else {
            toml::from_str(&raw)
                .with_context(|| format!("parsing TOML in {}", path.display()))?
        }
    } else {
        toml::Table::new()
    };

    let servers = doc
        .entry("mcp_servers")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let servers_tbl = servers
        .as_table_mut()
        .with_context(|| format!("`mcp_servers` in {} must be a table", path.display()))?;

    let mut entry = toml::Table::new();
    if remote {
        entry.insert(
            "url".to_string(),
            toml::Value::String("https://maraca.dev/mcp".to_string()),
        );
    } else {
        entry.insert("command".to_string(), toml::Value::String(bin.to_string()));
        entry.insert(
            "args".to_string(),
            toml::Value::Array(vec![toml::Value::String("mcp".to_string())]),
        );
    }
    let new_val = toml::Value::Table(entry);
    if servers_tbl.get("maraca") == Some(&new_val) {
        return Ok("already_installed");
    }
    servers_tbl.insert("maraca".to_string(), new_val);
    if dry_run {
        return Ok("would_install");
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let formatted = toml::to_string_pretty(&doc)?;
    fs::write(path, formatted).with_context(|| format!("writing {}", path.display()))?;
    Ok("installed")
}

fn remove_codex_toml(path: &Path, dry_run: bool) -> Result<&'static str> {
    if !path.exists() {
        return Ok("not_found");
    }
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok("not_installed");
    }
    let mut doc: toml::Table =
        toml::from_str(&raw).with_context(|| format!("parsing TOML in {}", path.display()))?;
    let removed = doc
        .get_mut("mcp_servers")
        .and_then(|v| v.as_table_mut())
        .and_then(|m| m.remove("maraca"))
        .is_some();
    if !removed {
        return Ok("not_installed");
    }
    if dry_run {
        return Ok("would_remove");
    }
    let formatted = toml::to_string_pretty(&doc)?;
    fs::write(path, formatted).with_context(|| format!("writing {}", path.display()))?;
    Ok("removed")
}

pub fn install_for_home(
    home: &Path,
    agents: &[String],
    remote: bool,
    bin: &str,
    dry_run: bool,
) -> Result<Vec<AgentActionResult>> {
    let targets = resolve_targets(home, agents)?;
    let mut results = Vec::with_capacity(targets.len());
    for target in targets {
        let cfg = target.config_path(home);
        let status = if target.is_toml() {
            install_codex_toml(&cfg, remote, bin, dry_run)?
        } else {
            install_json_config(&cfg, remote, bin, dry_run)?
        };
        results.push(AgentActionResult {
            agent: target.id().to_string(),
            display_name: target.display_name().to_string(),
            config_path: cfg.display().to_string(),
            status: status.to_string(),
        });
    }
    Ok(results)
}

pub fn remove_for_home(
    home: &Path,
    agents: &[String],
    dry_run: bool,
) -> Result<Vec<AgentActionResult>> {
    let targets = if agents.is_empty() {
        AgentTarget::ALL.to_vec()
    } else {
        resolve_targets(home, agents)?
    };
    let mut results = Vec::with_capacity(targets.len());
    for target in targets {
        let cfg = target.config_path(home);
        let status = if target.is_toml() {
            remove_codex_toml(&cfg, dry_run)?
        } else {
            remove_json_config(&cfg, dry_run)?
        };
        results.push(AgentActionResult {
            agent: target.id().to_string(),
            display_name: target.display_name().to_string(),
            config_path: cfg.display().to_string(),
            status: status.to_string(),
        });
    }
    Ok(results)
}

fn user_home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .context("could not determine home directory ($HOME)")
}

pub fn cmd_mcp_install(
    agents: &[String],
    remote: bool,
    dry_run: bool,
    json: bool,
) -> Result<()> {
    let home = user_home_dir()?;
    let bin = maraca_bin_path();
    let results = install_for_home(&home, agents, remote, &bin, dry_run)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "mode": if remote { "remote" } else { "stdio" },
                "dry_run": dry_run,
                "results": results,
            }))?
        );
        return Ok(());
    }
    let mode_label = if remote {
        "hosted HTTP MCP (https://maraca.dev/mcp)"
    } else {
        "local stdio MCP (`maraca mcp`)"
    };
    println!(
        "{} maraca {}:",
        if dry_run { "Dry-run configuring" } else { "Configured" },
        mode_label
    );
    for r in &results {
        println!("  [{}] {} -> {}", r.status, r.display_name, r.config_path);
    }
    println!("\nTip: Agents can also read https://maraca.dev/skill.md or generate a project guide with `maraca init --agents`.");
    Ok(())
}

pub fn cmd_mcp_remove(agents: &[String], dry_run: bool, json: bool) -> Result<()> {
    let home = user_home_dir()?;
    let results = remove_for_home(&home, agents, dry_run)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": dry_run,
                "results": results,
            }))?
        );
        return Ok(());
    }
    println!(
        "{} maraca MCP entries:",
        if dry_run { "Dry-run removing" } else { "Removed" }
    );
    for r in &results {
        if r.status != "not_found" || !agents.is_empty() {
            println!("  [{}] {} ({})", r.status, r.display_name, r.config_path);
        }
    }
    Ok(())
}

/// Write a concise, non-clobbering `AGENTS.md` tailored for coding agents
/// working on a Rattle + AnTT project managed with `maraca`.
pub fn write_agents_md(root: &Path, seed_name: &str) -> Result<bool> {
    let path = root.join("AGENTS.md");
    if path.exists() {
        return Ok(false);
    }
    let content = format!(
        r#"# Agent Instructions ({seed_name})

This is a formally verified Rattle + AnTT project managed by **maraca** (zero-Bazel native toolchain & package manager).

## Fast Loop

- **Verify proofs + run tests + check Couplet & contracts:** `maraca shake`
- **Compact AI-friendly proof diagnostics:** `maraca shake --brief`
- **Build binary / library (native, ~2s incremental):** `maraca build`
- **Cross-compile (e.g. WebAssembly / Linux / macOS / Windows):** `maraca build --target wasm`
- **Search 3,000+ verified Rattle packages:** `maraca search <query>`
- **Add a verified dependency:** `maraca add <seed_name>`
- **Audit contracts, axioms, proof holes & mutation strength:** `maraca audit --couplet --mutate`
- **Verify against independent kernel:** `maraca shake --recheck-core`
- **Publish to maraca.dev:** `maraca publish`

## Proof & Contract Standards

- Keep **0 axioms** and **0 `?` proof holes** across `specs/` and `proofs/`.
- Prefer **value-level** postconditions (`ensures`) that relate the return value to the inputs rather than bounds-only checks, so `maraca audit --mutate` kills every mutant and `maraca.dev` grades the seed `★ Fully Spec-Verified (full_spec)`.
- Full agent reference: <https://maraca.dev/skill.md> · MCP server: `maraca mcp` (or `maraca mcp install`)
"#
    );
    fs::write(&path, content).with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "maraca_mcp_install_test_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn install_and_remove_json_preserves_existing_servers() {
        let home = temp_home("json_merge");
        let claude_cfg = AgentTarget::Claude.config_path(&home);
        fs::write(
            &claude_cfg,
            r#"{
  "theme": "dark",
  "mcpServers": {
    "other": { "command": "other-mcp", "args": [] }
  }
}
"#,
        )
        .unwrap();

        let r1 = install_for_home(&home, &["claude".to_string()], false, "/usr/local/bin/maraca", false).unwrap();
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].status, "installed");

        let parsed: serde_json::Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert_eq!(parsed["mcpServers"]["other"]["command"], "other-mcp");
        assert_eq!(parsed["mcpServers"]["maraca"]["command"], "/usr/local/bin/maraca");
        assert_eq!(parsed["mcpServers"]["maraca"]["args"], serde_json::json!(["mcp"]));

        // Idempotent second install
        let r2 = install_for_home(&home, &["claude".to_string()], false, "/usr/local/bin/maraca", false).unwrap();
        assert_eq!(r2[0].status, "already_installed");

        // Remove leaves `other` intact
        let r3 = remove_for_home(&home, &["claude".to_string()], false).unwrap();
        assert_eq!(r3[0].status, "removed");
        let parsed2: serde_json::Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert!(parsed2["mcpServers"].get("maraca").is_none());
        assert_eq!(parsed2["mcpServers"]["other"]["command"], "other-mcp");

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn install_and_remove_codex_toml_remote_and_local() {
        let home = temp_home("codex_toml");
        let cfg = AgentTarget::Codex.config_path(&home);
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(&cfg, "model = \"o3\"\n\n[mcp_servers.existing]\ncommand = \"foo\"\n").unwrap();

        let r1 = install_for_home(&home, &["codex".to_string()], true, "maraca", false).unwrap();
        assert_eq!(r1[0].status, "installed");
        let txt = fs::read_to_string(&cfg).unwrap();
        assert!(txt.contains("https://maraca.dev/mcp"));
        assert!(txt.contains("existing"));

        let r2 = remove_for_home(&home, &["codex".to_string()], false).unwrap();
        assert_eq!(r2[0].status, "removed");
        let txt2 = fs::read_to_string(&cfg).unwrap();
        assert!(!txt2.contains("https://maraca.dev/mcp"));
        assert!(txt2.contains("existing"));

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn write_agents_md_never_clobbers_existing() {
        let dir = temp_home("agents_md");
        assert!(write_agents_md(&dir, "demo_seed").unwrap());
        let first = fs::read_to_string(dir.join("AGENTS.md")).unwrap();
        assert!(first.contains("demo_seed"));
        assert!(first.contains("maraca shake"));

        fs::write(dir.join("AGENTS.md"), "custom user instructions").unwrap();
        assert!(!write_agents_md(&dir, "demo_seed").unwrap());
        assert_eq!(
            fs::read_to_string(dir.join("AGENTS.md")).unwrap(),
            "custom user instructions"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
