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
use flate2::Compression;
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

/// `files`: repository-relative paths to include (files or directories).
/// Directories are walked recursively with [`excluded`] applied. The archive
/// stores entries relative to `root` (i.e. top-level names like `Seed.toml`).
pub fn create_seed_tarball(root: &Path, files: &[&Path]) -> Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(encoder);
    let mut included: Vec<_> = files.to_vec();
    // De-duplicate & sort for deterministic archives.
    included.sort();
    included.dedup();
    for rel in included {
        let abs = root.join(rel);
        if !abs.exists() {
            continue; // optional file
        }
        add_path(&mut tar, root, &abs, rel)?;
    }
    let encoder = tar
        .into_inner()
        .context("finishing tar encoder")?;
    let bytes = encoder.finish().context("finishing gzip encoder")?;
    Ok(bytes)
}

fn add_path(
    tar: &mut tar::Builder<impl Write>,
    root: &Path,
    abs: &Path,
    rel: &Path,
) -> Result<()> {
    let meta = fs::symlink_metadata(abs)
        .with_context(|| format!("stat {}", abs.display()))?;
    if meta.is_dir() {
        for entry in walkdir::WalkDir::new(abs) {
            let entry = entry.context("walking directory")?;
            let epath = entry.path();
            let erep = epath
                .strip_prefix(root)
                .with_context(|| format!("strip prefix for {}", epath.display()))?;
            if erep.as_os_str().is_empty() {
                continue;
            }
            if excluded(erep) {
                continue;
            }
            let emeta = fs::symlink_metadata(epath)?;
            if emeta.is_dir() {
                tar.append_dir(erep, epath)
                    .with_context(|| format!("adding dir {}", erep.display()))?;
            } else if emeta.is_file() {
                tar.append_path_with_name(epath, erep)
                    .with_context(|| format!("adding file {}", erep.display()))?;
            }
        }
        Ok(())
    } else if meta.is_file() {
        tar.append_path_with_name(abs, rel)
            .with_context(|| format!("adding file {}", rel.display()))?;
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
pub fn create_tar_zst(root: &Path, entries: &[&Path]) -> Result<Vec<u8>> {
    create_tar_zst_with_extras(root, entries, &[])
}

/// Extract a `.tar.zst` byte buffer into `dest` using `tar --zstd -xf -`.
pub fn extract_tar_zst(bytes: &[u8], dest: &Path) -> Result<()> {
    fs::create_dir_all(dest).context("creating extraction dir")?;
    let mut cmd = tar_bin()?;
    cmd.arg("--zstd")
        .arg("-xf")
        .arg("-")
        .current_dir(dest)
        .stdin(std::process::Stdio::piped());
    let mut child = cmd.spawn().context("spawning tar --zstd -xf")?;
    {
        use std::io::Write;
        let mut stdin = child
            .stdin
            .take()
            .context("tar stdin unavailable")?;
        stdin
            .write_all(bytes)
            .context("writing archive to tar stdin")?;
    }
    let out = child.wait_with_output().context("waiting for tar")?;
    if !out.status.success() {
        bail!(
            "tar --zstd -xf failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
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
        let _ = fs::remove_dir_all(&d);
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
}