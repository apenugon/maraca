//! Tarball creation/extraction and hashing helpers.
//!
//! Seeds travel as `.tar.gz`; toolchain bundles as `.tar.zst` (produced with
//! the system `tar --zstd`, which keeps compression fast without a C crate).

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use sha2::{Digest, Sha256};

/// SHA-256 (lowercase hex) of raw bytes.
pub fn hash_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// SHA-256 (lowercase hex) of a file.
pub fn hash_file(path: &Path) -> Result<String> {
    let data = fs::read(path)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(hash_bytes(&data))
}

/// Entries excluded from published seed tarballs.
fn excluded(rel: &Path) -> bool {
    let mut cur = rel.to_path_buf();
    // Check the file itself and every ancestor directory component.
    loop {
        let name = match cur.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => return false,
        };
        if name == ".git" || name == "target" || name == "MODULE.bazel.lock" {
            return true;
        }
        if name.starts_with("bazel-") {
            return true;
        }
        if !cur.pop() {
            return false;
        }
    }
}

/// Returns `true` if `file_name` is a standard license file (`LICENSE*`, `LICENCE*`, `COPYING*`).
fn is_license_file_name(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.starts_with("license") || lower.starts_with("licence") || lower.starts_with("copying")
}

/// Returns `true` if `file_name` is a license or legal notice file (`LICENSE*`, `LICENCE*`,
/// `COPYING*`, or `NOTICE*`).
fn is_license_or_notice_file_name(file_name: &str) -> bool {
    is_license_file_name(file_name) || file_name.to_ascii_lowercase().starts_with("notice")
}

/// Collect regular (non-symlink) top-level license/notice files in `dir`, sorted by file name.
fn collect_dir_license_files(dir: &Path) -> Vec<(String, PathBuf)> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Vec::new(),
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = match entry.file_name().into_string() {
            Ok(s) => s,
            Err(_) => continue,
        };
        if !is_license_or_notice_file_name(&name) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_file() {
                found.push((name, path));
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

/// Discover license/notice files to bundle at the archive root:
/// 1. Include any regular `LICENSE*`/`LICENCE*`/`COPYING*`/`NOTICE*` files in `root` itself.
/// 2. If `root` contains no local license file (`LICENSE*`/`LICENCE*`/`COPYING*`), walk up
///    ancestor directories up to and including the enclosing `.git` root (if any) and return
///    license/notice files from the nearest ancestor that has a license file. Stops without
///    picking up external files when `root` is not inside a git repository.
fn discover_license_files(root: &Path) -> Vec<(String, PathBuf)> {
    let abs_root = fs::canonicalize(root).unwrap_or_else(|_| {
        if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(root))
                .unwrap_or_else(|_| root.to_path_buf())
        }
    });
    let local = collect_dir_license_files(&abs_root);
    if local.iter().any(|(name, _)| is_license_file_name(name)) {
        return local;
    }

    // Collect ancestors up to the enclosing `.git` directory (inclusive).
    let mut ancestors = Vec::new();
    let mut found_git = false;
    let mut cur = abs_root.parent();
    while let Some(dir) = cur {
        ancestors.push(dir.to_path_buf());
        if dir.join(".git").exists() {
            found_git = true;
            break;
        }
        cur = dir.parent();
    }
    if !found_git {
        return local;
    }

    let mut merged: std::collections::BTreeMap<String, PathBuf> = local.into_iter().collect();
    for anc in ancestors {
        let files = collect_dir_license_files(&anc);
        if files.iter().any(|(name, _)| is_license_file_name(name)) {
            for (name, path) in files {
                merged.entry(name).or_insert(path);
            }
            break;
        }
    }
    merged.into_iter().collect()
}

/// `files`: repository-relative paths to include (files or directories).
/// Directories are walked recursively with [`excluded`] applied. Top-level
/// `LICENSE*`/`LICENCE*`/`COPYING*`/`NOTICE*` files in `root` (or, for
/// sub-crates inside a git monorepo, from the nearest ancestor up to the
/// `.git` root when `root` has no local license file) are bundled at the
/// archive root automatically. The archive stores entries relative to `root`
/// (i.e. top-level names like `maraca.toml`) in canonical sorted order with
/// zeroed `mtime`/`uid`/`gid`/owner metadata and a zeroed gzip header timestamp
/// so identical source trees produce bit-for-bit identical `.tar.gz` archives
/// across machines and runs.
pub fn create_seed_tarball(root: &Path, files: &[&Path]) -> Result<Vec<u8>> {
    let encoder = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(encoder);

    let mut entries: std::collections::BTreeMap<PathBuf, PathBuf> =
        std::collections::BTreeMap::new();
    for &rel in files {
        let abs = root.join(rel);
        if abs.exists() {
            entries.insert(rel.to_path_buf(), abs);
        }
    }
    for (name, abs) in discover_license_files(root) {
        entries.entry(PathBuf::from(name)).or_insert(abs);
    }

    let mut seen: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    for (rel, abs) in entries {
        add_path(&mut tar, root, &abs, &rel, &mut seen)?;
    }
    let encoder = tar
        .into_inner()
        .context("finishing tar encoder")?;
    let bytes = encoder.finish().context("finishing gzip encoder")?;
    Ok(bytes)
}

fn canonical_mode(meta: &fs::Metadata, is_dir: bool) -> u32 {
    if is_dir {
        return 0o755;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 != 0 {
            return 0o755;
        }
    }
    0o644
}

fn append_deterministic_dir(
    tar: &mut tar::Builder<impl Write>,
    rel: &Path,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o755);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    let _ = header.set_username("");
    let _ = header.set_groupname("");
    header.set_cksum();
    tar.append_data(&mut header, rel, std::io::empty())
        .with_context(|| format!("adding dir {}", rel.display()))
}

fn append_deterministic_file(
    tar: &mut tar::Builder<impl Write>,
    abs: &Path,
    rel: &Path,
    meta: &fs::Metadata,
) -> Result<()> {
    let data = fs::read(abs).with_context(|| format!("reading {}", abs.display()))?;
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(data.len() as u64);
    header.set_mode(canonical_mode(meta, false));
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    let _ = header.set_username("");
    let _ = header.set_groupname("");
    header.set_cksum();
    tar.append_data(&mut header, rel, data.as_slice())
        .with_context(|| format!("adding file {}", rel.display()))
}

fn add_path(
    tar: &mut tar::Builder<impl Write>,
    root: &Path,
    abs: &Path,
    rel: &Path,
    seen: &mut std::collections::BTreeSet<PathBuf>,
) -> Result<()> {
    let meta = fs::symlink_metadata(abs)
        .with_context(|| format!("stat {}", abs.display()))?;
    if meta.is_dir() {
        for entry in walkdir::WalkDir::new(abs).sort_by_file_name() {
            let entry = entry.context("walking directory")?;
            let epath = entry.path();
            let erep = epath
                .strip_prefix(root)
                .with_context(|| format!("strip prefix for {}", epath.display()))?;
            if erep.as_os_str().is_empty() || excluded(erep) {
                continue;
            }
            if !seen.insert(erep.to_path_buf()) {
                continue;
            }
            let emeta = fs::symlink_metadata(epath)?;
            if emeta.is_dir() {
                append_deterministic_dir(tar, erep)?;
            } else if emeta.is_file() {
                append_deterministic_file(tar, epath, erep, &emeta)?;
            }
        }
        Ok(())
    } else if meta.is_file() {
        if seen.insert(rel.to_path_buf()) {
            append_deterministic_file(tar, abs, rel, &meta)?;
        }
        Ok(())
    } else {
        Ok(()) // skip symlinks & special files
    }
}

/// Extract a `.tar.gz` byte buffer into `dest`, creating the directory.
pub fn extract_tar_gz(bytes: &[u8], dest: &Path) -> Result<()> {
    fs::create_dir_all(dest).context("creating extraction dir")?;
    let decoder = GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    archive
        .unpack(dest)
        .context("unpacking .tar.gz")?;
    Ok(())
}

#[allow(dead_code)] // used by tests
/// Compress raw bytes with gzip.
pub fn gzip_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    enc.finish().context("gzipping")
}

#[allow(dead_code)] // used by tests
/// Decompress gzip bytes.
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    GzDecoder::new(data)
        .read_to_end(&mut out)
        .context("gunzipping")?;
    Ok(out)
}

/// Locate the system `tar` binary.
fn tar_bin() -> Result<Command> {
    let mut cmd = Command::new("tar");
    cmd.arg("--version").output().with_context(|| {
        "`tar` not found in PATH; needed to create/extract .tar.zst bundles"
    })?;
    Ok(Command::new("tar"))
}

/// Create a `.tar.zst` archive of `entries` (paths relative to `root`) plus optional
/// sibling `(base_dir, entry_rel)` extras (e.g. `x86-model`, `antt/crates`) using
/// `tar --zstd --dereference -cf -`.
pub fn create_tar_zst_with_extras(
    root: &Path,
    entries: &[&Path],
    extras: &[(PathBuf, String)],
) -> Result<Vec<u8>> {
    let mut cmd = tar_bin()?;
    cmd.arg("--zstd")
        .arg("--dereference")
        .arg("--exclude=.git")
        .arg("--exclude=.lake")
        .arg("--exclude=target")
        .arg("-cf")
        .arg("-")
        .arg("-C")
        .arg(root);
    for e in entries {
        cmd.arg(e);
    }
    for (base, rel) in extras {
        cmd.arg("-C").arg(base).arg(rel);
    }
    let out = cmd
        .output()
        .context("running tar --zstd -cf")?;
    if !out.status.success() {
        bail!(
            "tar --zstd failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(out.stdout)
}

/// Create a `.tar.zst` archive of `entries` (paths relative to `root`) using
/// `tar --zstd -cf`.
#[allow(dead_code)]
pub fn create_tar_zst(root: &Path, entries: &[&Path]) -> Result<Vec<u8>> {
    create_tar_zst_with_extras(root, entries, &[])
}

/// Extract a `.tar.zst` byte buffer into `dest` completely in-process using
/// pure-Rust `ruzstd` + `tar` (zero external `zstd` or `tar` binaries needed).
pub fn extract_tar_zst(bytes: &[u8], dest: &Path) -> Result<()> {
    fs::create_dir_all(dest).context("creating extraction dir")?;
    let decoder = ruzstd::decoding::StreamingDecoder::new(std::io::Cursor::new(bytes))
        .context("initializing pure-Rust zstd decoder")?;
    let mut archive = tar::Archive::new(decoder);
    archive
        .unpack(dest)
        .with_context(|| format!("unpacking .tar.zst into {}", dest.display()))?;
    Ok(())
}

/// Extract a `.tar.xz` byte buffer into `dest` completely in-process using
/// pure-Rust `lzma-rust2` + `tar` (handles single- and multi-block XZ streams
/// with CRC-64 and zero external `xz` / `tar` binaries, matching
/// `rattle-foundation/rattle` `docs/package-layout.md`).
pub fn extract_tar_xz(bytes: &[u8], dest: &Path) -> Result<()> {
    fs::create_dir_all(dest).context("creating extraction dir")?;
    let decoder = lzma_rust2::XzReader::new(std::io::Cursor::new(bytes), true);
    let mut archive = tar::Archive::new(decoder);
    archive
        .unpack(dest)
        .with_context(|| format!("unpacking .tar.xz into {}", dest.display()))?;
    Ok(())
}

/// Extract a `.zip` byte buffer into `dest` completely in-process using
/// pure-Rust `zip`, rejecting path traversal and preserving Unix mode bits.
pub fn extract_zip(bytes: &[u8], dest: &Path) -> Result<()> {
    fs::create_dir_all(dest).context("creating extraction dir")?;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .context("opening .zip archive")?;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .with_context(|| format!("reading zip entry #{}", i))?;
        let Some(rel) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            bail!("zip entry {:?} contains unsafe path traversal", entry.name());
        };
        let out_path = dest.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = fs::File::create(&out_path)
                .with_context(|| format!("creating {}", out_path.display()))?;
            std::io::copy(&mut entry, &mut out_file)
                .with_context(|| format!("extracting {}", out_path.display()))?;
            #[cfg(unix)]
            if let Some(mode) = entry.unix_mode() {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o777));
            }
        }
    }
    Ok(())
}

/// Auto-detect and extract a toolchain archive (`.tar.gz`, `.tar.xz`, `.zip`,
/// or `.tar.zst`) completely in-process by inspecting magic header bytes.
pub fn extract_toolchain_archive(bytes: &[u8], dest: &Path) -> Result<()> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        extract_tar_gz(bytes, dest).context("extracting .tar.gz toolchain archive")
    } else if bytes.len() >= 6 && bytes[..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        extract_tar_xz(bytes, dest).context("extracting .tar.xz toolchain archive")
    } else if bytes.len() >= 4 && bytes[..4] == [0x50, 0x4b, 0x03, 0x04] {
        extract_zip(bytes, dest).context("extracting .zip toolchain archive")
    } else {
        extract_tar_zst(bytes, dest).context("extracting .tar.zst toolchain archive")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("maraca-test-archive-{}", name));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sha_matches_reference() {
        // sha256("abc") known vector.
        assert_eq!(
            hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hash_file_matches_bytes() {
        let d = tmpdir("hashfile");
        let f = d.join("x.bin");
        fs::write(&f, b"hello").unwrap();
        assert_eq!(hash_file(&f).unwrap(), hash_bytes(b"hello"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tar_gz_roundtrip_with_exclusions() {
        let d = tmpdir("tar");
        fs::write(d.join("Seed.toml"), b"[seed]").unwrap();
        fs::create_dir_all(d.join("src")).unwrap();
        fs::write(d.join("src/lib.rt"), b"pub fn main() {}").unwrap();
        // Junk that must be excluded:
        fs::create_dir_all(d.join(".git")).unwrap();
        fs::write(d.join(".git/config"), b"junk").unwrap();
        fs::create_dir_all(d.join("target/debug")).unwrap();
        fs::write(d.join("target/debug/x"), b"junk").unwrap();
        fs::create_dir_all(d.join("bazel-out")).unwrap();
        fs::write(d.join("bazel-out/x"), b"junk").unwrap();
        fs::write(d.join("MODULE.bazel.lock"), b"junk").unwrap();

        let tarball = create_seed_tarball(
            &d,
            &[Path::new("Seed.toml"), Path::new("src")],
        )
        .unwrap();
        let dest = tmpdir("tar-out");
        extract_tar_gz(&tarball, &dest).unwrap();
        assert!(dest.join("Seed.toml").is_file());
        assert!(dest.join("src/lib.rt").is_file());
        assert!(!dest.join(".git").exists());
        assert!(!dest.join("target").exists());
        assert!(!dest.join("bazel-out").exists());
        assert!(!dest.join("MODULE.bazel.lock").exists());
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn tar_gz_deterministic_hash() {
        let d = tmpdir("det");
        fs::write(d.join("a.txt"), b"a").unwrap();
        fs::write(d.join("b.txt"), b"b").unwrap();
        let t1 = create_seed_tarball(&d, &[Path::new("a.txt"), Path::new("b.txt")]).unwrap();
        let t2 = create_seed_tarball(&d, &[Path::new("b.txt"), Path::new("a.txt")]).unwrap();
        assert_eq!(hash_bytes(&t1), hash_bytes(&t2));

        // Verify zeroed metadata & sorted directory walking across distinct trees.
        let d2 = tmpdir("det2");
        fs::create_dir_all(d.join("src")).unwrap();
        fs::write(d.join("src/z.rt"), b"z").unwrap();
        fs::write(d.join("src/a.rt"), b"a").unwrap();
        fs::create_dir_all(d2.join("src")).unwrap();
        fs::write(d2.join("src/a.rt"), b"a").unwrap();
        fs::write(d2.join("src/z.rt"), b"z").unwrap();
        let ta = create_seed_tarball(&d, &[Path::new("src")]).unwrap();
        let tb = create_seed_tarball(&d2, &[Path::new("src")]).unwrap();
        assert_eq!(hash_bytes(&ta), hash_bytes(&tb));

        let dec = GzDecoder::new(ta.as_slice());
        let mut ar = tar::Archive::new(dec);
        let mut paths = Vec::new();
        for entry in ar.entries().unwrap() {
            let e = entry.unwrap();
            assert_eq!(e.header().mtime().unwrap(), 0);
            assert_eq!(e.header().uid().unwrap(), 0);
            assert_eq!(e.header().gid().unwrap(), 0);
            paths.push(e.path().unwrap().to_string_lossy().to_string());
        }
        assert_eq!(paths, vec!["src", "src/a.rt", "src/z.rt"]);

        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn tar_zst_roundtrip() {
        let d = tmpdir("zst");
        fs::write(d.join("rattle"), b"binary").unwrap();
        fs::create_dir_all(d.join("library")).unwrap();
        fs::write(d.join("library/std.rt"), b"std").unwrap();
        let bundle =
            create_tar_zst(&d, &[Path::new("rattle"), Path::new("library")]).unwrap();
        let dest = tmpdir("zst-out");
        extract_tar_zst(&bundle, &dest).unwrap();
        assert_eq!(fs::read(dest.join("rattle")).unwrap(), b"binary");
        assert_eq!(
            fs::read(dest.join("library/std.rt")).unwrap(),
            b"std"
        );
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn gzip_roundtrip() {
        let data = b"compress me".repeat(100);
        let z = gzip_compress(&data).unwrap();
        assert!(z.len() < data.len());
        assert_eq!(gzip_decompress(&z).unwrap(), data);
    }

    #[test]
    fn missing_optional_files_are_skipped() {
        let d = tmpdir("optional");
        fs::write(d.join("Seed.toml"), b"[seed]").unwrap();
        let tarball = create_seed_tarball(
            &d,
            &[
                Path::new("Seed.toml"),
                Path::new("README.md"),
                Path::new("LICENSE"),
                Path::new("nope"),
            ],
        )
        .unwrap();
        let dest = tmpdir("optional-out");
        extract_tar_gz(&tarball, &dest).unwrap();
        assert!(dest.join("Seed.toml").is_file());
        assert!(!dest.join("README.md").exists());
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn tar_xz_and_zip_auto_extract() {
        // 1. Build an in-memory .tar.xz using pure-Rust lzma-rust2 + tar
        let mut tar_buf = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_buf);
            let payload = b"#!/bin/sh\necho rattle\n";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "rattle-x86_64-linux/rattle", &payload[..])
                .unwrap();
            tb.finish().unwrap();
        }
        let mut xz_bytes = Vec::new();
        {
            let mut enc = lzma_rust2::XzWriter::new(
                &mut xz_bytes,
                lzma_rust2::XzOptions::with_preset(1),
            )
            .unwrap();
            enc.write_all(&tar_buf).unwrap();
            enc.finish().unwrap();
        }
        let dest_xz = tmpdir("xz-out");
        extract_toolchain_archive(&xz_bytes, &dest_xz).unwrap();
        assert_eq!(
            fs::read(dest_xz.join("rattle-x86_64-linux/rattle")).unwrap(),
            b"#!/bin/sh\necho rattle\n"
        );
        let _ = fs::remove_dir_all(&dest_xz);

        // 2. Build an in-memory .zip archive and auto-extract
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("rattle-x86_64-windows/rattle.exe", opts)
                .unwrap();
            zw.write_all(b"MZ-rattle").unwrap();
            zw.finish().unwrap();
        }
        let dest_zip = tmpdir("zip-out");
        extract_toolchain_archive(zip_buf.get_ref(), &dest_zip).unwrap();
        assert_eq!(
            fs::read(dest_zip.join("rattle-x86_64-windows/rattle.exe")).unwrap(),
            b"MZ-rattle"
        );
        let _ = fs::remove_dir_all(&dest_zip);
    }

    #[test]
    fn subcrate_bundles_parent_git_repo_license_and_notice_files() {
        let repo = tmpdir("monorepo-lic");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(repo.join("LICENSE-MIT"), "MIT text\n").unwrap();
        fs::write(repo.join("LICENSE-APACHE"), "Apache text\n").unwrap();
        fs::write(repo.join("NOTICE"), "Notice text\n").unwrap();

        let sub = repo.join("crates/cascabel_core");
        fs::create_dir_all(sub.join("src")).unwrap();
        fs::write(sub.join("maraca.toml"), "[seed]\nname = \"cascabel_core\"\n").unwrap();
        fs::write(sub.join("src/lib.rt"), "pub fn id(x: i32) -> i32 { x }\n").unwrap();

        let tarball = create_seed_tarball(
            &sub,
            &[Path::new("maraca.toml"), Path::new("src"), Path::new("LICENSE")],
        )
        .unwrap();
        let dest = tmpdir("monorepo-lic-out");
        extract_tar_gz(&tarball, &dest).unwrap();

        assert_eq!(fs::read_to_string(dest.join("LICENSE-MIT")).unwrap(), "MIT text\n");
        assert_eq!(fs::read_to_string(dest.join("LICENSE-APACHE")).unwrap(), "Apache text\n");
        assert_eq!(fs::read_to_string(dest.join("NOTICE")).unwrap(), "Notice text\n");
        assert!(dest.join("src/lib.rt").is_file());

        // Deterministic bit-for-bit check.
        let tarball2 = create_seed_tarball(
            &sub,
            &[Path::new("maraca.toml"), Path::new("src"), Path::new("LICENSE")],
        )
        .unwrap();
        assert_eq!(tarball, tarball2);

        let _ = fs::remove_dir_all(&repo);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn crate_local_license_prevents_parent_override() {
        let repo = tmpdir("local-lic");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(repo.join("LICENSE-APACHE"), "Parent Apache\n").unwrap();

        let sub = repo.join("crates/sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("maraca.toml"), "[seed]\nname = \"sub\"\n").unwrap();
        fs::write(sub.join("LICENSE-MIT"), "Local MIT\n").unwrap();

        let tarball = create_seed_tarball(&sub, &[Path::new("maraca.toml")]).unwrap();
        let dest = tmpdir("local-lic-out");
        extract_tar_gz(&tarball, &dest).unwrap();

        assert_eq!(fs::read_to_string(dest.join("LICENSE-MIT")).unwrap(), "Local MIT\n");
        assert!(!dest.join("LICENSE-APACHE").exists());

        let _ = fs::remove_dir_all(&repo);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn non_git_ancestor_license_is_not_bundled() {
        let parent = tmpdir("non-git-lic");
        fs::write(parent.join("LICENSE"), "Unrelated parent license\n").unwrap();

        let sub = parent.join("standalone");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("maraca.toml"), "[seed]\nname = \"standalone\"\n").unwrap();

        let tarball = create_seed_tarball(&sub, &[Path::new("maraca.toml")]).unwrap();
        let dest = tmpdir("non-git-lic-out");
        extract_tar_gz(&tarball, &dest).unwrap();

        assert!(!dest.join("LICENSE").exists());

        let _ = fs::remove_dir_all(&parent);
        let _ = fs::remove_dir_all(&dest);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_license_is_skipped() {
        use std::os::unix::fs::symlink;
        let repo = tmpdir("symlink-lic");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let outside = tmpdir("outside-secret");
        fs::write(outside.join("secret.txt"), "do not include\n").unwrap();
        symlink(outside.join("secret.txt"), repo.join("LICENSE")).unwrap();

        let sub = repo.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("maraca.toml"), "[seed]\nname = \"sub\"\n").unwrap();

        let tarball = create_seed_tarball(&sub, &[Path::new("maraca.toml")]).unwrap();
        let dest = tmpdir("symlink-lic-out");
        extract_tar_gz(&tarball, &dest).unwrap();

        assert!(!dest.join("LICENSE").exists());

        let _ = fs::remove_dir_all(&repo);
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn relative_subcrate_path_bundles_enclosing_git_license() {
        // Regression test: `maraca publish` passes `Path::new(".")` or a relative path,
        // where `root.parent()` would otherwise stop at `""` before reaching `.git`.
        let cwd = std::env::current_dir().unwrap();
        let rel_dir = PathBuf::from("target")
            .join(format!("maraca-rel-lic-test-{}", std::process::id()));
        let abs_repo = cwd.join(&rel_dir);
        let _ = fs::remove_dir_all(&abs_repo);
        fs::create_dir_all(abs_repo.join(".git")).unwrap();
        fs::write(abs_repo.join("LICENSE"), "Apache-2.0 root\n").unwrap();

        let rel_sub = rel_dir.join("sub");
        fs::create_dir_all(cwd.join(&rel_sub)).unwrap();
        fs::write(cwd.join(&rel_sub).join("maraca.toml"), "[seed]\nname = \"sub\"\n").unwrap();

        let tarball = create_seed_tarball(&rel_sub, &[Path::new("maraca.toml")]).unwrap();
        let dest = tmpdir("rel-lic-out");
        extract_tar_gz(&tarball, &dest).unwrap();

        assert_eq!(fs::read_to_string(dest.join("LICENSE")).unwrap(), "Apache-2.0 root\n");

        let _ = fs::remove_dir_all(&abs_repo);
        let _ = fs::remove_dir_all(&dest);
    }
}