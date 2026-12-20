//! Contract-first documentation generator (`maraca doc`) and formatter wrapper (`maraca fmt`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::diff;
use crate::manifest::Manifest;

/// Generate contract-first documentation (Markdown or self-contained HTML) for a project.
pub fn generate_docs(root: &Path, manifest: &Manifest, out_dir: &Path, html: bool) -> Result<PathBuf> {
    let snap = diff::snapshot_package_dir(root)?;
    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating doc output dir {}", out_dir.display()))?;

    let mut md = String::new();
    md.push_str(&format!("# {} v{}\n\n", manifest.seed.name, manifest.seed.version));
    if !manifest.seed.description.is_empty() {
        md.push_str(&format!("{}\n\n", manifest.seed.description));
    }
    md.push_str(&format!(
        "- **Kind:** `{}`\n- **License:** `{}`\n- **Policy Level:** `{}`\n- **Public Functions:** {} ({} with functional `ensures` contracts)\n\n",
        manifest.seed.kind.as_str(),
        manifest.seed.license,
        manifest.policy.level.as_str(),
        snap.functions.len(),
        snap.functions.values().filter(|f| !f.ensures.is_empty()).count()
    ));

    if !snap.functions.is_empty() {
        md.push_str("## Public Functions & Formal Contracts\n\n");
        for f in snap.functions.values() {
            let mut badges = Vec::new();
            if f.is_total {
                badges.push("`#[total]`");
            }
            if f.is_unconfined {
                badges.push("`#[unconfined]`");
            }
            if f.is_unsafe {
                badges.push("`unsafe`");
            }
            if !f.ensures.is_empty() {
                badges.push("**functionally proved**");
            }
            md.push_str(&format!("### `{}`\n\n", f.name));
            if !badges.is_empty() {
                md.push_str(&format!("{} — `{}:{}`\n\n", badges.join(" · "), f.file, f.line));
            }
            md.push_str(&format!("```rust\n{}\n```\n\n", f.signature));
            if !f.requires.is_empty() {
                md.push_str("**Preconditions (`requires`):**\n");
                for r in &f.requires {
                    md.push_str(&format!("- `{}`\n", r));
                }
                md.push('\n');
            }
            if !f.ensures.is_empty() {
                md.push_str("**Postconditions (`ensures`):**\n");
                for e in &f.ensures {
                    md.push_str(&format!("- `{}`\n", e));
                }
                md.push('\n');
            }
        }
    }

    if !snap.specs.is_empty() {
        md.push_str("## AnTT Specification Modules\n\n");
        for spec_file in snap.specs.keys() {
            let full = root.join(spec_file);
            if let Ok(raw) = fs::read_to_string(&full) {
                md.push_str(&format!("### `{}`\n\n```antt\n{}\n```\n\n", spec_file, raw.trim()));
            }
        }
    }

    if html {
        let html_path = out_dir.join("index.html");
        let rendered = render_html_page(&manifest.seed.name, &manifest.seed.version, &manifest.seed.description, &snap);
        fs::write(&html_path, rendered)
            .with_context(|| format!("writing {}", html_path.display()))?;
        Ok(html_path)
    } else {
        let md_path = out_dir.join("API.md");
        fs::write(&md_path, md)
            .with_context(|| format!("writing {}", md_path.display()))?;
        Ok(md_path)
    }
}

fn render_html_page(
    name: &str,
    version: &str,
    description: &str,
    snap: &diff::PackageContractSnapshot,
) -> String {
    let contracted = snap.functions.values().filter(|f| !f.ensures.is_empty()).count();
    let mut body = String::new();
    for f in snap.functions.values() {
        body.push_str("<section class=\"fn-card\">");
        body.push_str(&format!(
            "<h3><code>{}</code> <span class=\"loc\">{}:{}</span></h3>",
            esc(&f.name),
            esc(&f.file),
            f.line
        ));
        body.push_str("<div class=\"badges\">");
        if !f.ensures.is_empty() {
            body.push_str("<span class=\"badge ok\">✓ Functionally Verified</span>");
        }
        if f.is_total {
            body.push_str("<span class=\"badge\">#[total]</span>");
        }
        if f.is_unconfined {
            body.push_str("<span class=\"badge warn\">#[unconfined]</span>");
        }
        body.push_str("</div>");
        body.push_str(&format!("<pre class=\"sig\">{}</pre>", esc(&f.signature)));
        if !f.requires.is_empty() {
            body.push_str("<div class=\"clause-group\"><strong>requires</strong><ul>");
            for r in &f.requires {
                body.push_str(&format!("<li><code>{}</code></li>", esc(r)));
            }
            body.push_str("</ul></div>");
        }
        if !f.ensures.is_empty() {
            body.push_str("<div class=\"clause-group\"><strong>ensures</strong><ul>");
            for e in &f.ensures {
                body.push_str(&format!("<li><code>{}</code></li>", esc(e)));
            }
            body.push_str("</ul></div>");
        }
        body.push_str("</section>\n");
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{name} v{ver} — maraca contract docs</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1.2rem; background: #f8faf8; color: #16241b; line-height: 1.55; }}
header {{ background: #1d3c27; color: #f8fafc; padding: 1.5rem 1.8rem; border-radius: 12px; margin-bottom: 1.5rem; }}
header h1 {{ margin: 0 0 .35rem; font-size: 1.8rem; }}
header p {{ margin: 0; color: #d6e7da; }}
.fn-card {{ background: #fff; border: 1px solid #d7e3da; border-radius: 10px; padding: 1rem 1.2rem; margin-bottom: 1rem; }}
.fn-card h3 {{ margin: 0 0 .4rem; display: flex; justify-content: space-between; align-items: baseline; }}
.loc {{ font-size: .8rem; color: #5b6d61; font-weight: 400; }}
.badges {{ margin-bottom: .6rem; display: flex; gap: .4rem; flex-wrap: wrap; }}
.badge {{ font-size: .75rem; padding: .15rem .5rem; border-radius: 999px; background: #eef3ef; border: 1px solid #cbd9ce; }}
.badge.ok {{ background: #e6f6ec; color: #14532d; border-color: #86efac; font-weight: 600; }}
.badge.warn {{ background: #fef9c3; color: #854d0e; border-color: #fde047; }}
pre.sig {{ background: #102317; color: #f1f5f9; padding: .75rem 1rem; border-radius: 8px; overflow-x: auto; font-size: .88rem; }}
.clause-group ul {{ margin: .25rem 0 .4rem; padding-left: 1.2rem; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
</style>
</head>
<body>
<header>
  <h1>{name} <small>v{ver}</small></h1>
  <p>{desc}</p>
  <p style="margin-top:.5rem;font-size:.85rem;">{contracted}/{total} public functions with formal AnTT contracts</p>
</header>
{body}
</body>
</html>"#,
        name = esc(name),
        ver = esc(version),
        desc = esc(description),
        contracted = contracted,
        total = snap.functions.len(),
        body = body,
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Format `.antt` files in the project via toolchain `antt fmt`.
pub fn run_fmt(root: &Path, rattle_dir: Option<&Path>, check_only: bool) -> Result<usize> {
    let antt_bin = rattle_dir.and_then(|d| {
        for cand in [
            d.join("build/cargo/release/antt"),
            d.join("rattle/build/cargo/release/antt"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    });

    let mut antt_files = Vec::new();
    for sub in ["specs", "proofs", "src"] {
        collect_ext(&root.join(sub), "antt", &mut antt_files);
    }
    antt_files.sort();

    if antt_files.is_empty() {
        println!("maraca fmt: no .antt files found to format");
        return Ok(0);
    }

    let Some(antt) = antt_bin else {
        bail!("no `antt` binary found in active toolchain; install a toolchain or set MARACA_RATTLE_DIR");
    };

    let mut changed = 0usize;
    for file in &antt_files {
        let mut cmd = Command::new(&antt);
        cmd.arg("fmt");
        if check_only {
            cmd.arg("--check");
        }
        cmd.arg(file);
        let out = cmd
            .output()
            .with_context(|| format!("running {} fmt {}", antt.display(), file.display()))?;
        if !out.status.success() {
            if check_only {
                eprintln!("needs formatting: {}", file.display());
                changed += 1;
            } else {
                let err = String::from_utf8_lossy(&out.stderr);
                bail!("antt fmt failed on {}: {}", file.display(), err.trim());
            }
        }
    }

    if check_only && changed > 0 {
        bail!("{} file(s) need formatting (run `maraca fmt`)", changed);
    }
    println!(
        "maraca fmt: {} {} .antt file(s)",
        if check_only { "checked" } else { "formatted" },
        antt_files.len()
    );
    Ok(antt_files.len())
}

fn collect_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_ext(&p, ext, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::SeedKind;

    #[test]
    fn generates_markdown_and_html_contract_docs() {
        let dir = std::env::temp_dir().join("maraca-test-docgen");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/lib.rt"),
            "#[total]\npub fn add1(x: u64) -> u64\n  requires { x < 100 }\n  ensures { result ≡ x + 1 }\n{ x + 1 }\n",
        )
        .unwrap();
        let m = Manifest::new("doc_demo", SeedKind::Lib);
        let out = dir.join("target/doc");
        let md_path = generate_docs(&dir, &m, &out, false).unwrap();
        let md = fs::read_to_string(&md_path).unwrap();
        assert!(md.contains("add1"));
        assert!(md.contains("result ≡ x + 1"));

        let html_path = generate_docs(&dir, &m, &out, true).unwrap();
        let html = fs::read_to_string(&html_path).unwrap();
        assert!(html.contains("Functionally Verified"));
        assert!(html.contains("add1"));

        let _ = fs::remove_dir_all(&dir);
    }
}
