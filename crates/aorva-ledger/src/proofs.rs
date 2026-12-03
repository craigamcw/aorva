//! Proof verification, signed tree checkpoints and the auditor-facing API.
//!
//! Consistency verification follows RFC 9162 section 2.1.4.2 exactly: one
//! walk of the proof accumulates BOTH the old root (`fr`) and the new root
//! (`sr`) from the same consumed elements, so the same proof establishes
//! that the trusted old checkpoint and the claimed new checkpoint describe
//! one append-only history. Consumption is index-checked on both verifiers:
//! malformed, truncated, oversized or padded proofs return a clean failure
//! and can never panic an auditor process.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::json;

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
/// consumed in leaf order exactly as `tree::path` emits it; the element for
/// each level is read by checked index, so proofs shorter than the tree
/// structure demands fail instead of panicking, and proofs with unconsumed
/// trailing siblings are rejected as padded or foreign.
pub fn verify_inclusion(
    leaf_payload: &[u8; 32],
    index: u64,
    tree_size: u64,
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    // Architecture-independent narrowing: a size that cannot address a real
    // span on this target is refused, never truncated.
    let ts = match usize::try_from(tree_size) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if ts == 0 || index >= tree_size {
        return false;
    }
    // The walk consumes at most one sibling per tree level, so a proof
    // longer than ceil(log2(tree_size)) is oversized; reject by bound
    // before walking. Computed without next_power_of_two, which overflows
    // past usize::MAX/2.
    let depth = ceil_log2(ts) as usize;
    if proof.len() > depth {
        return false;
    }
    fn mirror(
        proof: &[[u8; 32]],
        consumed: usize,
        leaf_payload: &[u8; 32],
        count: usize,
        index: usize,
    ) -> Option<([u8; 32], usize)> {
        if count == 1 {
            return Some((leaf_node(leaf_payload), consumed));
        }
        let split = split_pow2(count);
        if index < split {
            let (left, next) = mirror(proof, consumed, leaf_payload, split, index)?;
            // Leaf-order proof: the child consumed the front; this level's
            // right sibling is the next element, read by checked index.
            let right = *proof.get(next)?;
            Some((node_hash(&left, &right), next + 1))
        } else {
            let (right, next) =
                mirror(proof, consumed, leaf_payload, count - split, index - split)?;
            let left = *proof.get(next)?;
            Some((node_hash(&left, &right), next + 1))
        }
    }
    match mirror(proof, 0, leaf_payload, ts, index as usize) {
        Some((candidate, consumed)) => consumed == proof.len() && candidate == *root,
        None => false,
    }
}

/// ceil(log2(count)) for count >= 1, without next_power_of_two overflow:
/// e.g. count = usize::MAX yields BITS, every count yields an exponent that
/// directly addresses its own subtree split.
fn ceil_log2(count: usize) -> u32 {
    if count <= 1 {
        0
    } else {
        usize::BITS - (count - 1).leading_zeros()
    }
}

/// The RFC subtree split for count >= 2: the largest power of two strictly
/// below count, and count/2 when count itself is a power of two. Identical
/// to count.next_power_of_two()/2 for every count, but overflow-safe up to
/// usize::MAX.
fn split_pow2(count: usize) -> usize {
    debug_assert!(count >= 2);
    1 << (ceil_log2(count) - 1)
}

/// Verify a consistency proof between the trusted old tree of `m` leaves
/// and the claimed current tree of `n` leaves, following RFC 9162 section
/// 2.1.4.2.
///
/// The iterative walk accumulates `fr` (the reconstructed old root) and
/// `sr` (the reconstructed new root) from the SAME consumed elements: the
/// old tree's structure is proven by the proof's own old-prefix elements,
/// never by an independent calculation, so the same proof establishes both
/// roots. Step numbers in comments refer to RFC 9162 section 2.1.4.2. Every
/// proof element is read by checked index: under-length, over-length and
/// mismatched proofs fail instead of panicking.
///
/// `presented_leaf_nodes` is the auditor's own re-hash of the history the
/// ledger presents for the first `m` events (see
/// `Ledger::leaf_nodes_from_payloads`). Aorva strengthens the RFC baseline:
/// before applying the proof, the presented history must itself reproduce
/// the trusted old root, so a ledger substituting old event bytes is caught
/// without any proof at all.
pub fn verify_consistency(
    m: u64,
    n: u64,
    proof: &[[u8; 32]],
    presented_leaf_nodes: &[[u8; 32]],
    old_root: &[u8; 32],
    new_root: &[u8; 32],
) -> bool {
    // Range guards (also the documented m == 0 answer: RFC 9162 defines the
    // proof for 0 < first < second, and an Aorva audit always witnesses a
    // non-empty checkpoint first). Narrowing is checked: sizes the target
    // cannot address fail closed, never truncate.
    let (mu, nu) = match (usize::try_from(m), usize::try_from(n)) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return false,
    };
    if nu == 0 || mu == 0 || mu > nu || presented_leaf_nodes.len() < mu {
        return false;
    }
    // Aorva strengthener: the presented history must hash to the trusted
    // old checkpoint root.
    if mth(&presented_leaf_nodes[..mu]) != *old_root {
        return false;
    }
    if m == n {
        return proof.is_empty() && old_root == new_root;
    }
    // Step 1: an empty proof never verifies for m < n.
    if proof.is_empty() {
        return false;
    }
    // Resource bound BEFORE allocation: an RFC-valid consistency proof
    // never exceeds ceil(log2(n)) elements beyond the possible power-of-two
    // prepend (verified across the exhaustive differential sweep). Anything
    // longer is a padded or foreign proof; allocating proportional to it
    // would let an untrusted peer drive memory exhaustion.
    if proof.len() > ceil_log2(nu) as usize + 2 {
        return false;
    }
    // Step 2: when the old tree is an exact power of two, the walk begins
    // from the trusted old root itself.
    let mut path: Vec<&[u8; 32]> = Vec::with_capacity(proof.len() + 1);
    if m.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof.iter());
    // Step 3: fn and sn hold leaf-count positions below first and second.
    let mut fn_pos = m - 1;
    let mut sn_pos = n - 1;
    // Step 4: right-shift both equally until LSB(fn) is unset.
    while fn_pos & 1 == 1 {
        fn_pos >>= 1;
        sn_pos >>= 1;
    }
    // Step 5: fr and sr start at the first path element (checked read).
    let mut next = 0usize;
    let first = *path[0];
    let mut fr = first;
    let mut sr = first;
    let path_len = path.len();
    // Step 6: fold the remaining elements.
    while next + 1 < path_len {
        next += 1;
        let c = path[next];
        // 6.1: an element consumed after the accumulation is complete is
        // surplus: a padded or foreign proof.
        if sn_pos == 0 {
            return false;
        }
        if fn_pos & 1 == 1 || fn_pos == sn_pos {
            // 6.2: c is a LEFT sibling for both accumulators.
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            // 6.2.c: when fn == sn (LSB unset), shift until set or zero.
            if fn_pos & 1 == 0 {
                while fn_pos & 1 == 0 && fn_pos != 0 {
                    fn_pos >>= 1;
                    sn_pos >>= 1;
                }
            }
        } else {
            // 6.2 otherwise: c is only a RIGHT sibling for the new side.
            sr = node_hash(&sr, c);
        }
        // 6.3.
        fn_pos >>= 1;
        sn_pos >>= 1;
    }
    // Step 7: both roots reconstructed from the same walk, positions spent.
    fr == *old_root && sr == *new_root && sn_pos == 0
}
