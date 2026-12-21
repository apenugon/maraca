//! Client-side cryptographic verification of the `maraca.dev` Signed Append-Only
//! Transparency Log (Ed25519 checkpoints + RFC 6962 SHA-256 Merkle inclusion proofs).

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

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
