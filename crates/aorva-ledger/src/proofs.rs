//! Proof verification, signed tree checkpoints and the auditor-facing API.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::tree::{leaf_node, mth, node_hash};

#[derive(Debug)]
pub enum CheckpointError {
    UnsupportedVersion,
    BadSignature,
    MalformedEncoding,
}

/// Domain separator binding checkpoint bytes to ledger checkpoint version 1.
pub const CHECKPOINT_DOMAIN: &str = "AORVA-LEDGER-CHECKPOINT-v1";

/// A signed tree head: commits the root of the first `tree_size` leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCheckpoint {
    pub ledger_id: String,
    pub root: [u8; 32],
    pub tree_size: u64,
    pub signed_at: u64,
    pub version: u64,
    pub signature: Vec<u8>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The canonical checkpoint payload bytes (versioned domain prefix +
/// alphabetical-key JSON), exactly what the Ed25519 signature covers.
pub fn checkpoint_bytes(
    ledger_id: &str,
    root: &[u8; 32],
    tree_size: u64,
    signed_at: u64,
) -> Vec<u8> {
    let obj = json!({
        "ledger_id": ledger_id,
        "root": hex(root),
        "signed_at": signed_at.to_string(),
        "tree_size": tree_size.to_string(),
        "version": "1",
    });
    let mut bytes = CHECKPOINT_DOMAIN.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes.extend_from_slice(obj.to_string().as_bytes());
    bytes
}

impl LedgerCheckpoint {
    /// Sign a checkpoint with the ledger operator's key (trusted
    /// configuration delivered out-of-band; never read from the ledger).
    pub fn sign(
        ledger_id: &str,
        root: [u8; 32],
        tree_size: u64,
        signed_at: u64,
        operator: &SigningKey,
    ) -> Self {
        let bytes = checkpoint_bytes(ledger_id, &root, tree_size, signed_at);
        let signature = operator.sign(&bytes).to_bytes().to_vec();
        Self {
            ledger_id: ledger_id.to_string(),
            root,
            tree_size,
            signed_at,
            version: 1,
            signature,
        }
    }

    /// Verify this checkpoint's signature against the trusted operator key.
    pub fn verify(&self, operator_vk: &VerifyingKey) -> Result<(), CheckpointError> {
        if self.version != 1 {
            return Err(CheckpointError::UnsupportedVersion);
        }
        let bytes = checkpoint_bytes(&self.ledger_id, &self.root, self.tree_size, self.signed_at);
        let sig = Signature::from_bytes(
            self.signature
                .as_slice()
                .try_into()
                .map_err(|_| CheckpointError::MalformedEncoding)?,
        );
        operator_vk
            .verify(&bytes, &sig)
            .map_err(|_| CheckpointError::BadSignature)
    }
}

/// Verify an RFC 6962 inclusion proof: the event's leaf payload, its
/// position and the path must reconstruct exactly `root`. The proof is
/// consumed in LIFO order, mirroring exactly how `tree::path` pushes the
/// sibling nodes. The root must come from a signed checkpoint the auditor
/// already trusts.
pub fn verify_inclusion(
    leaf_payload: &[u8; 32],
    index: u64,
    tree_size: u64,
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    if index >= tree_size || tree_size == 0 {
        return false;
    }
    let mut proof: Vec<[u8; 32]> = proof.to_vec();
    fn mirror(
        proof: &mut Vec<[u8; 32]>,
        leaf_payload: &[u8; 32],
        count: usize,
        index: usize,
    ) -> Option<[u8; 32]> {
        if count == 1 {
            return Some(leaf_node(leaf_payload));
        }
        let split = count.next_power_of_two() / 2;
        if index < split {
            let left = mirror(proof, leaf_payload, split, index)?;
            // Leaf-order proof: the child's siblings sit at the front; this
            // level's sibling follows. Consume front-first for both.
            let right = proof.remove(0);
            Some(node_hash(&left, &right))
        } else {
            let right = mirror(proof, leaf_payload, count - split, index - split)?;
            let left = proof.remove(0);
            Some(node_hash(&left, &right))
        }
    }
    match mirror(&mut proof, leaf_payload, tree_size as usize, index as usize) {
        Some(candidate) if proof.is_empty() => candidate == *root,
        _ => false, // unconsumed siblings: a padded or foreign proof
    }
}

/// Verify an RFC 6962 consistency proof between a trusted old tree of m
/// leaves and a claimed current tree of n leaves.
///
/// The auditor recomputes `leaf_nodes_m` by re-hashing the m historical
/// ledger events the ledger presents for the old prefix; a mismatch against
/// the trusted old checkpoint catches tampering, omission or substitution of
/// OLD history before the proof is even applied. The proof then extends that
/// verified prefix to the claimed new root, mirroring the RFC 6962 SUBPROOF
/// recursion: the boolean `b` records whether a subtree IS the old tree
/// (b=true: an m==n base recomputes the root locally and consumes nothing)
/// or merely CONTAINS it (b=false: an m==n base consumes the subtree root
/// that generation emitted as a plain sibling). Emissions are consumed
/// front-first in the order the generator's recursion returns them.
pub fn verify_consistency(
    m: usize,
    n: usize,
    proof: &[[u8; 32]],
    leaf_nodes_m: &[[u8; 32]],
    old_root: &[u8; 32],
    new_root: &[u8; 32],
) -> bool {
    if n == 0 || m == 0 || m > n || leaf_nodes_m.len() < m {
        return false;
    }
    if mth(leaf_nodes_m) != *old_root {
        return false;
    }
    if m == n {
        return proof.is_empty() && old_root == new_root;
    }
    if proof.is_empty() {
        return false;
    }
    let mut proof: Vec<[u8; 32]> = proof.to_vec();

    fn verify_range(
        proof: &mut Vec<[u8; 32]>,
        leaf_nodes_m: &[[u8; 32]],
        len: usize,
        m_global: usize,
        b: bool,
    ) -> Option<[u8; 32]> {
        let m_local = m_global.min(len);
        if m_local == len {
            // m == n base.
            return if b {
                Some(mth(&leaf_nodes_m[leaf_nodes_m.len() - len..]))
            } else {
                Some(proof.remove(0))
            };
        }
        debug_assert!(m_local > 0, "consumer ranges always contain old leaves");
        let k = len.next_power_of_two() / 2;
        if m_local <= k {
            let left = verify_range(proof, leaf_nodes_m, k, m_global, b)?;
            let right = proof.remove(0);
            Some(node_hash(&left, &right))
        } else {
            let right = verify_range(proof, leaf_nodes_m, len - k, m_global - k, false)?;
            let left = proof.remove(0);
            Some(node_hash(&left, &right))
        }
    }

    match verify_range(&mut proof, leaf_nodes_m, n, m, true) {
        Some(candidate) if proof.is_empty() => candidate == *new_root,
        _ => false, // unconsumed elements: a padded or foreign proof
    }
}
