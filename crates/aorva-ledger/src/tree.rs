//! Append-only Merkle tree over ordered leaf hashes (RFC 6962 semantics).

use sha2::{Digest, Sha256};

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// RFC 6962 leaf node: H(0x00 || leaf payload). The caller supplies the
/// already-hashed event bytes as the payload.
pub fn leaf_node(leaf_payload: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + 32);
    buf.push(0x00);
    buf.extend_from_slice(leaf_payload);
    sha256(&buf)
}

pub(crate) fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + 64);
    buf.push(0x01);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    sha256(&buf)
}

/// The Merkle tree hash (RFC 6962, section 2.1) over a leaf span.
pub(crate) fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => sha256(b""),
        1 => leaves[0],
        k => {
            let split = k.next_power_of_two() / 2;
            node_hash(&mth(&leaves[..split]), &mth(&leaves[split..]))
        }
    }
}

/// RFC 6962 PATH for leaf `index` within `leaves[0..size]`: the ordered
/// sibling hashes from the leaf to the root.
pub(crate) fn path(leaves: &[[u8; 32]], index: usize, size: usize) -> Vec<[u8; 32]> {
    debug_assert!(index < size && size <= leaves.len());
    fn walk(
        leaves: &[[u8; 32]],
        start: usize,
        count: usize,
        index: usize,
        out: &mut Vec<[u8; 32]>,
    ) {
        if count == 1 {
            return;
        }
        let split = count.next_power_of_two() / 2;
        if index < split {
            walk(leaves, start, split, index, out);
            out.push(mth(&leaves[start + split..start + count]));
        } else {
            walk(leaves, start + split, count - split, index - split, out);
            out.push(mth(&leaves[start..start + split]));
        }
    }
    let mut out = Vec::new();
    walk(leaves, 0, size, index, &mut out);
    out
}

/// RFC 6962 SUBPROOF / consistency proof between sizes m < n over `leaves`,
/// where `leaves` are the first n leaf nodes. `b` is true when the subproof
/// is for a prefix that is itself a complete subtree (RFC: the "old" tree).
pub(crate) fn subproof(leaves: &[[u8; 32]], m: usize, b: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    debug_assert!(m <= n);
    // SUBPROOF(m, D[m], true) = []        (exactly the old tree)
    // SUBPROOF(m, D[m], false) = [MTH(D)] (the right sibling of the old tree)
    if m == n {
        return if b { Vec::new() } else { vec![mth(leaves)] };
    }
    let k = n.next_power_of_two() / 2;
    if m <= k {
        let mut sub = subproof(&leaves[..k], m, b);
        sub.push(mth(&leaves[k..n]));
        sub
    } else {
        let mut sub = subproof(&leaves[k..n], m - k, false);
        sub.push(mth(&leaves[0..k]));
        sub
    }
}

/// Append-only tree: leaves are event leaf nodes in event order.
#[derive(Debug, Clone, Default)]
pub struct MerkleTree {
    leaf_nodes: Vec<[u8; 32]>,
}

impl MerkleTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of committed leaves.
    pub fn size(&self) -> u64 {
        self.leaf_nodes.len() as u64
    }

    /// Append one leaf payload (an event's leaf payload); returns its index.
    pub fn push(&mut self, leaf_payload: [u8; 32]) -> u64 {
        let idx = self.leaf_nodes.len() as u64;
        self.leaf_nodes.push(leaf_node(&leaf_payload));
        idx
    }

    /// The tree root over the first `size` committed leaves (None when the
    /// tree does not hold that many).
    pub fn root(&self, size: u64) -> Option<[u8; 32]> {
        if size as usize > self.leaf_nodes.len() {
            return None;
        }
        Some(mth(&self.leaf_nodes[..size as usize]))
    }

    /// RFC 6962 inclusion path for leaf `index` within the first `size`
    /// leaves.
    pub fn inclusion_path(&self, index: usize, size: usize) -> Option<Vec<[u8; 32]>> {
        if size == 0 || index >= size || size > self.leaf_nodes.len() {
            return None;
        }
        Some(path(&self.leaf_nodes, index, size))
    }

    /// RFC 6962 consistency proof between sizes m < n (0 < m < n); the
    /// m == n case yields an empty proof.
    pub fn consistency_path(&self, m: usize, n: usize) -> Option<Vec<[u8; 32]>> {
        if m == 0 || m > n || n > self.leaf_nodes.len() {
            return None;
        }
        if m == n {
            return Some(Vec::new());
        }
        Some(subproof(&self.leaf_nodes[..n], m, true))
    }

    /// The Merkle tree hash (RFC 6962 section 2.1) over an explicit slice
    /// of leaf nodes. Public because auditors compose node hashes
    /// themselves (recomputing subtree roots from presented history, and
    /// checking RFC 9162 worked-example shapes).
    pub fn mth_nodes(nodes: &[[u8; 32]]) -> [u8; 32] {
        mth(nodes)
    }

    /// The first committed leaf node (required by the consistency verifier,
    /// which reconstructs the old root from it plus the proof).
    pub fn first_leaf_node(&self) -> Option<[u8; 32]> {
        self.leaf_nodes.first().copied()
    }
}
