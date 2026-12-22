//! Client-side cryptographic verification of the `maraca.dev` Signed Append-Only
//! Transparency Log (Ed25519 checkpoints + RFC 6962 SHA-256 Merkle inclusion proofs).

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: i64,
    pub ts: String,
    pub kind: String,
    pub subject: String,
    pub version: String,
    pub sha256: String,
    pub actor: String,
    pub payload_json: String,
    pub leaf_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofStep {
    pub side: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InclusionProof {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub leaf_hash: String,
    pub root_hash: String,
    pub steps: Vec<ProofStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub origin: String,
    pub tree_size: usize,
    pub root_hash: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub signed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogProofResponse {
    pub entry: LogEntry,
    pub proof: InclusionProof,
    pub checkpoint: SignedCheckpoint,
}

fn hash_leaf(entry_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(entry_bytes);
    h.finalize().into()
}

fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Recompute the RFC 6962 leaf hash from the entry fields and verify it matches `entry.leaf_hash`.
pub fn verify_entry_leaf_hash(entry: &LogEntry) -> Result<()> {
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        entry.seq,
        entry.ts,
        entry.kind,
        entry.subject,
        entry.version,
        entry.sha256,
        entry.actor,
        entry.payload_json
    );
    let computed = hex::encode(hash_leaf(canonical.as_bytes()));
    if computed != entry.leaf_hash {
        return Err(anyhow!(
            "log entry #{} leaf_hash mismatch: computed {}, server claimed {}",
            entry.seq,
            computed,
            entry.leaf_hash
        ));
    }
    Ok(())
}

/// Verify an Ed25519 checkpoint signature over `(origin, tree_size, root_hash)`.
pub fn verify_checkpoint(cp: &SignedCheckpoint) -> Result<()> {
    let pk_bytes = hex::decode(&cp.public_key_hex).context("invalid checkpoint public_key_hex")?;
    if pk_bytes.len() != 32 {
        return Err(anyhow!("checkpoint public key must be 32 bytes"));
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_bytes);
    let vk = VerifyingKey::from_bytes(&pk_arr).context("invalid Ed25519 verifying key")?;

    let expected_kid = hex::encode(Sha256::digest(pk_bytes))[..8].to_string();
    if cp.key_id != expected_kid {
        return Err(anyhow!("checkpoint key_id mismatch"));
    }

    let sig_bytes = hex::decode(&cp.signature_hex).context("invalid checkpoint signature_hex")?;
    if sig_bytes.len() != 64 {
        return Err(anyhow!("checkpoint signature must be 64 bytes"));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);

    let msg = format!("{}\n{}\n{}\n", cp.origin, cp.tree_size, cp.root_hash);
    vk.verify(msg.as_bytes(), &sig)
        .map_err(|e| anyhow!("Ed25519 checkpoint signature invalid: {e}"))?;
    Ok(())
}

/// Verify an RFC 6962 Merkle inclusion proof against a signed checkpoint root hash.
pub fn verify_inclusion_proof(proof: &InclusionProof, expected_root_hex: &str) -> Result<()> {
    let leaf_bytes = hex::decode(&proof.leaf_hash).context("invalid leaf_hash hex")?;
    if leaf_bytes.len() != 32 {
        return Err(anyhow!("leaf_hash must be 32 bytes"));
    }
    let mut cur = [0u8; 32];
    cur.copy_from_slice(&leaf_bytes);

    for step in &proof.steps {
        let sib_bytes = hex::decode(&step.hash).context("invalid sibling hash hex")?;
        if sib_bytes.len() != 32 {
            return Err(anyhow!("sibling hash must be 32 bytes"));
        }
        let mut sib = [0u8; 32];
        sib.copy_from_slice(&sib_bytes);
        cur = match step.side.as_str() {
            "left" => hash_node(&sib, &cur),
            "right" => hash_node(&cur, &sib),
            other => return Err(anyhow!("unknown proof side `{other}`")),
        };
    }

    let computed = hex::encode(cur);
    if computed != expected_root_hex || computed != proof.root_hash {
        return Err(anyhow!(
            "Merkle inclusion root mismatch: computed {computed}, expected {expected_root_hex}"
        ));
    }
    Ok(())
}

/// Full end-to-end verification of a server `LogProofResponse` + optional expected tarball SHA-256.
pub fn verify_log_proof_response(
    resp: &LogProofResponse,
    expected_tarball_sha256: Option<&str>,
) -> Result<()> {
    verify_checkpoint(&resp.checkpoint)?;
    verify_entry_leaf_hash(&resp.entry)?;
    if resp.entry.leaf_hash != resp.proof.leaf_hash {
        return Err(anyhow!("entry leaf_hash does not match inclusion proof leaf_hash"));
    }
    verify_inclusion_proof(&resp.proof, &resp.checkpoint.root_hash)?;
    if let Some(sha) = expected_tarball_sha256 {
        if !sha.is_empty() && resp.entry.sha256 != sha {
            return Err(anyhow!(
                "tarball SHA-256 mismatch against transparency log: lockfile has {}, log entry #{} has {}",
                sha,
                resp.entry.seq,
                resp.entry.sha256
            ));
        }
    }
    Ok(())
}

/// Persistent state saved by an independent transparency-log witness to detect
/// rollback, split-view equivocation, or silent signing-key substitution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessState {
    pub origin: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub tree_size: usize,
    pub root_hash: String,
    pub last_verified_at: String,
}

/// Portable witness cosignature over a verified transparency-log checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessCosignature {
    pub witness_key_id: String,
    pub witness_public_key_hex: String,
    pub timestamp_unix: i64,
    pub origin: String,
    pub tree_size: usize,
    pub root_hash: String,
    pub signature_hex: String,
}

/// Default witness state path (`~/.maraca/witness_state.json`).
pub fn default_witness_state_path() -> PathBuf {
    crate::registry::maraca_home().join("witness_state.json")
}

/// Verify a newly observed checkpoint against an optional prior [`WitnessState`]:
/// 1. Validates the Ed25519 checkpoint signature.
/// 2. Rejects origin mismatch or silent public-key substitution.
/// 3. Rejects tree rollback (`cp.tree_size < prev.tree_size`).
/// 4. Rejects split-view equivocation (`cp.tree_size == prev.tree_size && cp.root_hash != prev.root_hash`).
pub fn verify_checkpoint_transition(
    cp: &SignedCheckpoint,
    prev: Option<&WitnessState>,
    now_rfc3339: &str,
) -> Result<WitnessState> {
    verify_checkpoint(cp)?;
    if let Some(p) = prev {
        if p.origin != cp.origin {
            return Err(anyhow!(
                "witness origin mismatch: pinned `{}`, server presented `{}`",
                p.origin,
                cp.origin
            ));
        }
        if p.public_key_hex != cp.public_key_hex {
            return Err(anyhow!(
                "witness key-pin violation: pinned key_id={} ({}...), server presented key_id={} ({}...)",
                p.key_id,
                &p.public_key_hex[..12.min(p.public_key_hex.len())],
                cp.key_id,
                &cp.public_key_hex[..12.min(cp.public_key_hex.len())]
            ));
        }
        if cp.tree_size < p.tree_size {
            return Err(anyhow!(
                "transparency log ROLLBACK detected: previous tree_size={}, current tree_size={}",
                p.tree_size,
                cp.tree_size
            ));
        }
        if cp.tree_size == p.tree_size && cp.root_hash != p.root_hash {
            return Err(anyhow!(
                "transparency log SPLIT-VIEW EQUIVOCATION detected at tree_size={}: previous root={}, current root={}",
                cp.tree_size,
                p.root_hash,
                cp.root_hash
            ));
        }
    }
    Ok(WitnessState {
        origin: cp.origin.clone(),
        key_id: cp.key_id.clone(),
        public_key_hex: cp.public_key_hex.clone(),
        tree_size: cp.tree_size,
        root_hash: cp.root_hash.clone(),
        last_verified_at: now_rfc3339.to_string(),
    })
}

/// Generate a fresh 32-byte Ed25519 witness seed key (hex-encoded) at `path`.
pub fn init_witness_key(path: &Path) -> Result<(String, String)> {
    if path.exists() {
        return Err(anyhow!(
            "witness key file {} already exists (refusing to overwrite)",
            path.display()
        ));
    }
    let mut seed = [0u8; 32];
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = fs::File::open("/dev/urandom").context("opening /dev/urandom")?;
        f.read_exact(&mut seed).context("reading entropy")?;
    }
    #[cfg(not(unix))]
    {
        let mut h = Sha256::new();
        h.update(chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        seed.copy_from_slice(&h.finalize());
    }
    let sk = SigningKey::from_bytes(&seed);
    let pk_bytes = sk.verifying_key().to_bytes();
    let key_id = hex::encode(Sha256::digest(pk_bytes))[..8].to_string();
    let pk_hex = hex::encode(pk_bytes);

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, format!("{}\n", hex::encode(seed)))
        .with_context(|| format!("writing witness key {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok((key_id, pk_hex))
}

/// Sign a portable witness cosignature over a verified checkpoint using a 32-byte hex Ed25519 key file.
pub fn cosign_checkpoint(
    cp: &SignedCheckpoint,
    key_path: &Path,
    timestamp_unix: i64,
) -> Result<WitnessCosignature> {
    let raw = fs::read_to_string(key_path)
        .with_context(|| format!("reading witness key {}", key_path.display()))?;
    let seed_bytes = hex::decode(raw.trim()).context("witness key file must contain 64 hex chars (32 bytes)")?;
    if seed_bytes.len() != 32 {
        return Err(anyhow!("witness key must be exactly 32 bytes (64 hex chars)"));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    let sk = SigningKey::from_bytes(&seed);
    let pk_bytes = sk.verifying_key().to_bytes();
    let witness_key_id = hex::encode(Sha256::digest(pk_bytes))[..8].to_string();

    let payload = format!(
        "cosignature/v1\ntime {}\n{}\n{}\n{}\n",
        timestamp_unix, cp.origin, cp.tree_size, cp.root_hash
    );
    let sig = sk.sign(payload.as_bytes());
    Ok(WitnessCosignature {
        witness_key_id,
        witness_public_key_hex: hex::encode(pk_bytes),
        timestamp_unix,
        origin: cp.origin.clone(),
        tree_size: cp.tree_size,
        root_hash: cp.root_hash.clone(),
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verify a [`WitnessCosignature`].
#[allow(dead_code)]
pub fn verify_cosignature(cosig: &WitnessCosignature) -> Result<()> {
    let pk_bytes = hex::decode(&cosig.witness_public_key_hex).context("invalid witness public key hex")?;
    if pk_bytes.len() != 32 {
        return Err(anyhow!("witness public key must be 32 bytes"));
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_bytes);
    let vk = VerifyingKey::from_bytes(&pk_arr).context("invalid witness Ed25519 key")?;
    let sig_bytes = hex::decode(&cosig.signature_hex).context("invalid witness signature hex")?;
    if sig_bytes.len() != 64 {
        return Err(anyhow!("witness signature must be 64 bytes"));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);
    let payload = format!(
        "cosignature/v1\ntime {}\n{}\n{}\n{}\n",
        cosig.timestamp_unix, cosig.origin, cosig.tree_size, cosig.root_hash
    );
    vk.verify(payload.as_bytes(), &sig)
        .map_err(|e| anyhow!("witness cosignature invalid: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_signed_cp(sk: &SigningKey, tree_size: usize, root_hash: &str) -> SignedCheckpoint {
        let pk_bytes = sk.verifying_key().to_bytes();
        let key_id = hex::encode(Sha256::digest(pk_bytes))[..8].to_string();
        let origin = "maraca.dev/transparency-log/v1".to_string();
        let msg = format!("{origin}\n{tree_size}\n{root_hash}\n");
        let sig = sk.sign(msg.as_bytes());
        SignedCheckpoint {
            origin,
            tree_size,
            root_hash: root_hash.to_string(),
            key_id,
            public_key_hex: hex::encode(pk_bytes),
            signature_hex: hex::encode(sig.to_bytes()),
            signed_at: "2026-12-22T00:00:00Z".into(),
        }
    }

    #[test]
    fn witness_detects_rollback_equivocation_and_key_swap_and_cosigns() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let cp1 = mk_signed_cp(&sk, 10, "aaaa");
        let st1 = verify_checkpoint_transition(&cp1, None, "2026-12-22T00:00:00Z").unwrap();
        assert_eq!(st1.tree_size, 10);

        let st_same = verify_checkpoint_transition(&cp1, Some(&st1), "2026-12-22T00:01:00Z").unwrap();
        assert_eq!(st_same.root_hash, "aaaa");

        let cp2 = mk_signed_cp(&sk, 12, "bbbb");
        let st2 = verify_checkpoint_transition(&cp2, Some(&st1), "2026-12-22T00:02:00Z").unwrap();
        assert_eq!(st2.tree_size, 12);

        assert!(verify_checkpoint_transition(&cp1, Some(&st2), "2026-12-22T00:03:00Z").is_err());

        let cp_equiv = mk_signed_cp(&sk, 12, "cccc");
        assert!(verify_checkpoint_transition(&cp_equiv, Some(&st2), "2026-12-22T00:04:00Z").is_err());

        let sk_other = SigningKey::from_bytes(&[11u8; 32]);
        let cp_swap = mk_signed_cp(&sk_other, 13, "dddd");
        assert!(verify_checkpoint_transition(&cp_swap, Some(&st2), "2026-12-22T00:05:00Z").is_err());

        let tmp = std::env::temp_dir().join("maraca-test-witness-key.hex");
        let _ = fs::remove_file(&tmp);
        let (kid, pk) = init_witness_key(&tmp).unwrap();
        assert_eq!(kid.len(), 8);
        assert_eq!(pk.len(), 64);
        let cosig = cosign_checkpoint(&cp2, &tmp, 1766361600).unwrap();
        verify_cosignature(&cosig).unwrap();
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn verifies_valid_checkpoint_and_merkle_proof_and_rejects_tamper() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let key_id = hex::encode(Sha256::digest(pk_bytes))[..8].to_string();

        let e0_bytes = b"1\n2026-12-21T00:00:00Z\npublish\na\n0.1.0\nsha_a\nalice\n{}";
        let e1_bytes = b"2\n2026-12-21T00:01:00Z\npublish\nb\n0.1.0\nsha_b\nbob\n{}";
        let h0 = hash_leaf(e0_bytes);
        let h1 = hash_leaf(e1_bytes);
        let root = hex::encode(hash_node(&h0, &h1));

        let msg = format!("maraca.dev/transparency-log/v1\n2\n{root}\n");
        let sig = sk.sign(msg.as_bytes());

        let resp = LogProofResponse {
            entry: LogEntry {
                seq: 2,
                ts: "2026-12-21T00:01:00Z".into(),
                kind: "publish".into(),
                subject: "b".into(),
                version: "0.1.0".into(),
                sha256: "sha_b".into(),
                actor: "bob".into(),
                payload_json: "{}".into(),
                leaf_hash: hex::encode(h1),
            },
            proof: InclusionProof {
                leaf_index: 1,
                tree_size: 2,
                leaf_hash: hex::encode(h1),
                root_hash: root.clone(),
                steps: vec![ProofStep {
                    side: "left".into(),
                    hash: hex::encode(h0),
                }],
            },
            checkpoint: SignedCheckpoint {
                origin: "maraca.dev/transparency-log/v1".into(),
                tree_size: 2,
                root_hash: root,
                key_id,
                public_key_hex: hex::encode(pk_bytes),
                signature_hex: hex::encode(sig.to_bytes()),
                signed_at: "2026-12-21T00:02:00Z".into(),
            },
        };

        verify_log_proof_response(&resp, Some("sha_b")).unwrap();
        assert!(verify_log_proof_response(&resp, Some("wrong_sha")).is_err());

        let mut tampered = resp.clone();
        tampered.entry.actor = "mallory".into();
        assert!(verify_log_proof_response(&tampered, Some("sha_b")).is_err());
    }
}
