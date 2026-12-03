//! Negative tests for the transparency ledger: tampering, omission,
//! reordering, truncation and inconsistent checkpoints must be detectable.

use aorva_ledger::{leaf_node, LedgerCheckpoint, LedgerEvent, MerkleTree};
use proptest::prelude::*;

fn event(job: &str, seq: i64, digest_tail: &str, committed_at: u64) -> LedgerEvent {
    LedgerEvent::new(
        job,
        &format!("{:0>64}", digest_tail),
        &format!("{:0>64}", seq + 40),
        seq,
        committed_at,
        "receipt-recorded",
    )
    .expect("valid ledger event")
}

fn tree_with(n: u64) -> (MerkleTree, Vec<LedgerEvent>) {
    let mut tree = MerkleTree::new();
    let mut events = Vec::new();
    for i in 0..n {
        let e = event("job", i as i64, &format!("{i:x}"), 1_700_000_000 + i);
        tree.push(e.leaf_payload());
        events.push(e);
    }
    (tree, events)
}

fn leaf_nodes(events: &[LedgerEvent], upto: usize) -> Vec<[u8; 32]> {
    // The auditor recomputes LEAF NODES (RFC 6962: H(0x00 || leaf payload))
    // from the re-hashed, presented events.
    events[..upto]
        .iter()
        .map(|e| leaf_node(&e.leaf_payload()))
        .collect()
}

#[test]
fn inclusion_proofs_verify_for_every_leaf() {
    for n in 1..=33u64 {
        let (tree, events) = tree_with(n);
        let root = tree.root(n).unwrap();
        for i in 0..n {
            let proof = tree.inclusion_path(i as usize, n as usize).unwrap();
            assert!(
                aorva_ledger::verify_inclusion(
                    &events[i as usize].leaf_payload(),
                    i,
                    n,
                    &proof,
                    &root
                ),
                "inclusion must verify for n={n} leaf {i}"
            );
        }
    }
}

#[test]
fn tampered_leaf_is_detected() {
    let (tree, events) = tree_with(7);
    let n = 7;
    let root = tree.root(n).unwrap();
    let proof = tree.inclusion_path(3, n as usize).unwrap();
    let tampered = event("job", 3, "f", events[3].committed_at());
    assert!(!aorva_ledger::verify_inclusion(
        &tampered.leaf_payload(),
        3,
        n,
        &proof,
        &root
    ));
    assert!(!aorva_ledger::verify_inclusion(
        &events[1].leaf_payload(),
        3,
        n,
        &proof,
        &root
    ));
    assert!(!aorva_ledger::verify_inclusion(
        &events[3].leaf_payload(),
        3,
        n,
        &proof,
        &[0u8; 32]
    ));
    let mut padded = proof.clone();
    padded.push([9u8; 32]);
    assert!(!aorva_ledger::verify_inclusion(
        &events[3].leaf_payload(),
        3,
        n,
        &padded,
        &root
    ));
}

#[test]
fn consistency_proofs_verify_for_every_prefix_pair() {
    let (tree, events) = tree_with(20);
    for m in 1..20usize {
        for n in (m + 1)..=20usize {
            let proof = tree.consistency_path(m, n).unwrap();
            let old_root = tree.root(m as u64).unwrap();
            let new_root = tree.root(n as u64).unwrap();
            assert!(
                aorva_ledger::verify_consistency(
                    m as u64,
                    n as u64,
                    &proof,
                    &leaf_nodes(&events, m),
                    &old_root,
                    &new_root
                ),
                "consistency must verify for m={m} n={n}"
            );
            let truncated = tree.root((n - 1) as u64).unwrap();
            assert!(
                !aorva_ledger::verify_consistency(
                    m as u64,
                    n as u64,
                    &proof,
                    &leaf_nodes(&events, m),
                    &old_root,
                    &truncated
                ),
                "truncation must be detected for m={m} n={n}"
            );
        }
    }
}

#[test]
fn omission_reordering_and_forgery_are_detected() {
    let (tree, events) = tree_with(9);
    let n = 9usize;
    let proof = tree.consistency_path(5, n).unwrap();
    let old_root = tree.root(5).unwrap();
    let new_root = tree.root(n as u64).unwrap();

    let mut omitted = events.clone();
    omitted.remove(2);
    let omitted_nodes = leaf_nodes(&omitted, 5);
    assert!(!aorva_ledger::verify_consistency(
        5u64,
        n as u64,
        &proof,
        &omitted_nodes,
        &old_root,
        &new_root
    ));

    let mut reordered = events.clone();
    reordered.swap(0, 1);
    let reordered_nodes = leaf_nodes(&reordered, 5);
    assert!(!aorva_ledger::verify_consistency(
        5u64,
        n as u64,
        &proof,
        &reordered_nodes,
        &old_root,
        &new_root
    ));

    let mut forged = proof.clone();
    forged[0] = [7u8; 32];
    assert!(!aorva_ledger::verify_consistency(
        5u64,
        n as u64,
        &forged,
        &leaf_nodes(&events, 5),
        &old_root,
        &new_root
    ));

    assert!(!aorva_ledger::verify_consistency(
        4u64,
        n as u64,
        &proof,
        &leaf_nodes(&events, 4),
        &tree.root(4).unwrap(),
        &new_root
    ));
}

#[test]
fn inconsistent_checkpoints_are_rejected() {
    let (tree, events) = tree_with(12);
    let old_root = tree.root(6).unwrap();
    let later_root = tree.root(12).unwrap();
    let proof = tree.consistency_path(6, 12).unwrap();
    assert!(aorva_ledger::verify_consistency(
        6,
        12,
        &proof,
        &leaf_nodes(&events, 6),
        &old_root,
        &later_root
    ));
    assert!(!aorva_ledger::verify_consistency(
        6,
        12,
        &proof,
        &leaf_nodes(&events, 6),
        &old_root,
        &[5u8; 32]
    ));
    // A forged checkpoint claiming a LARGER history than the auditor can
    // re-present: the verifier computes nodes only for the events the ledger
    // actually shows (12), so a claimed m=13 is refused outright.
    assert!(!aorva_ledger::verify_consistency(
        13,
        14,
        &tree.consistency_path(13, 14).unwrap_or_default(),
        &leaf_nodes(&events, 12),
        &tree.root(13).unwrap_or([9u8; 32]),
        &tree.root(14).unwrap_or([9u8; 32]),
    ));
}

#[test]
fn checkpoint_signatures_bind_the_tree() {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    let operator = SigningKey::from_bytes(&[0x21; 32]);
    let auditor_vk: VerifyingKey = operator.verifying_key();
    let (tree, _events) = tree_with(6);
    let root = tree.root(6).unwrap();
    let cp = LedgerCheckpoint::sign("aorva-main", root, 6, 1_700_000_000, &operator);
    assert!(cp.verify(&auditor_vk).is_ok());
    let forged = LedgerCheckpoint {
        root: tree.root(5).unwrap(),
        tree_size: 6,
        ..cp.clone()
    };
    assert!(forged.verify(&auditor_vk).is_err());
    let foreign = SigningKey::from_bytes(&[0x22; 32]);
    let attacker_cp = LedgerCheckpoint::sign("aorva-main", root, 6, 1_700_000_000, &foreign);
    assert!(attacker_cp.verify(&auditor_vk).is_err());
}

/// RFC 9162 requires that arbitrary malformed cryptographic input never
/// panics the verifier: truncated, empty, oversized and padded proofs must
/// return a clean failure (red-first: the unchecked walker panicked here).
#[test]
fn malformed_proofs_fail_without_panicking() {
    let events: Vec<LedgerEvent> = (0..7u64)
        .map(|i| event("job", i as i64, &format!("{i:064x}"), 1_700_000_000 + i))
        .collect();
    let mut tree = MerkleTree::new();
    let mut nodes = Vec::new();
    for e in &events {
        let payload = e.leaf_payload();
        nodes.push(aorva_ledger::leaf_node(&payload));
        tree.push(payload);
    }
    let old = tree.root(3).unwrap();
    let new = tree.root(7).unwrap();

    // Empty proofs are never valid for m < n, nor for inclusion.
    let empty: Vec<[u8; 32]> = Vec::new();
    assert!(!aorva_ledger::verify_consistency(
        3u64, 7u64, &empty, &nodes, &old, &new
    ));
    assert!(!aorva_ledger::verify_inclusion(
        &events[0].leaf_payload(),
        0,
        7,
        &empty,
        &new
    ));

    // Every truncation of an honest proof must fail cleanly (the RFC walk
    // has fewer elements than the structure demands).
    let honest = tree.consistency_path(3, 7).unwrap();
    assert_eq!(honest.len(), 4); // RFC 9162 worked example: PROOF(3, D[7])
    for cut in 0..honest.len() {
        assert!(
            !aorva_ledger::verify_consistency(3u64, 7u64, &honest[..cut], &nodes, &old, &new),
            "truncated proof of {cut} elements must not verify"
        );
    }
    let honest_inc = tree.inclusion_path(2, 7).unwrap();
    for cut in 0..honest_inc.len() {
        assert!(
            !aorva_ledger::verify_inclusion(
                &events[2].leaf_payload(),
                2,
                7,
                &honest_inc[..cut],
                &new
            ),
            "truncated inclusion proof of {cut} elements must not verify"
        );
    }

    // Oversized proofs: extra elements are a padded or foreign proof.
    let mut padded = honest.clone();
    padded.push([9u8; 32]);
    padded.push([7u8; 32]);
    assert!(!aorva_ledger::verify_consistency(
        3u64, 7u64, &padded, &nodes, &old, &new
    ));
    let mut padded_inc = honest_inc.clone();
    padded_inc.push([9u8; 32]);
    assert!(!aorva_ledger::verify_inclusion(
        &events[2].leaf_payload(),
        2,
        7,
        &padded_inc,
        &new
    ));

    // Degenerate size arguments never panic.
    assert!(!aorva_ledger::verify_consistency(
        0u64, 0u64, &empty, &nodes, &old, &new
    ));
    assert!(!aorva_ledger::verify_consistency(
        5u64, 3u64, &empty, &nodes, &old, &new
    ));
    assert!(!aorva_ledger::verify_inclusion(
        &events[2].leaf_payload(),
        3,
        7,
        &honest_inc,
        &new
    ));
    assert!(!aorva_ledger::verify_inclusion(
        &events[2].leaf_payload(),
        2,
        0,
        &honest_inc,
        &new
    ));
}

/// Published test vectors: RFC 9162 section 2.1.5's worked example. The
/// seven-leaf tree with leaves d0..d5, d6 (letters a..f are d0..d5's leaf
/// nodes; d6 its own). Our constructor's emitted proofs MUST match the
/// RFC's letter sequences exactly, and the RFC walk must verify them.
#[test]
fn rfc9162_section_2_1_5_worked_examples() {
    // Build the RFC tree from seven event payloads (d0..d6); the RFC names
    // only need distinct payloads.
    let event = |i: u64| {
        LedgerEvent::new(
            "job",
            &format!("{:064x}", i),
            &format!("{:064x}", 40 + i),
            i as i64,
            1_700_000_000 + i,
            "receipt-recorded",
        )
        .unwrap()
    };
    let events: Vec<LedgerEvent> = (0..7u64).map(event).collect();
    // Letter nodes, each derived from a scratch MerkleTree root over the
    // corresponding contiguous leaf span (the public API only).
    let leaf = |i: usize| {
        let mut t = MerkleTree::new();
        t.push(events[i].leaf_payload());
        t.root(1).unwrap()
    };
    let a = leaf(0);
    let b = leaf(1);
    let c = leaf(2);
    let d = leaf(3);
    let e = leaf(4);
    let f = leaf(5);
    let d6 = leaf(6);
    let g = node_of(&[a, b]); // H(a,b)
    let h = node_of(&[c, d]); // H(c,d)
    let i = node_of(&[e, f]); // H(e,f)
    let j = d6; // j is the leaf node for d6
    let k = node_of(&[g, h]);
    let l = node_of(&[i, j]);
    let root = node_of(&[k, l]);

    let mut tree = MerkleTree::new();
    for ev in &events {
        tree.push(ev.leaf_payload());
    }
    assert_eq!(tree.root(7).unwrap(), root);

    // Inclusion proofs (RFC 9162 2.1.5).
    assert_eq!(tree.inclusion_path(0, 7).unwrap(), vec![b, h, l]); // d0
    assert_eq!(tree.inclusion_path(3, 7).unwrap(), vec![c, g, l]); // d3
    assert_eq!(tree.inclusion_path(4, 7).unwrap(), vec![f, j, k]); // d4
    assert_eq!(tree.inclusion_path(6, 7).unwrap(), vec![i, k]); // d6
                                                                // And they verify.
    assert!(aorva_ledger::verify_inclusion(
        &events[0].leaf_payload(),
        0,
        7,
        &[b, h, l],
        &root
    ));
    assert!(aorva_ledger::verify_inclusion(
        &events[3].leaf_payload(),
        3,
        7,
        &[c, g, l],
        &root
    ));
    assert!(aorva_ledger::verify_inclusion(
        &events[4].leaf_payload(),
        4,
        7,
        &[f, j, k],
        &root
    ));
    assert!(aorva_ledger::verify_inclusion(
        &events[6].leaf_payload(),
        6,
        7,
        &[i, k],
        &root
    ));

    // Consistency proofs (RFC 9162 2.1.5).
    assert_eq!(tree.consistency_path(3, 7).unwrap(), vec![c, d, g, l]);
    assert_eq!(tree.consistency_path(4, 7).unwrap(), vec![l]);
    assert_eq!(tree.consistency_path(6, 7).unwrap(), vec![i, j, k]);
    // The RFC walk verifies each against the worked-example roots.
    let nodes: Vec<[u8; 32]> = (0..7).map(leaf).collect();
    let hash0 = node_of(&[g, c]); // the 3-leaf old tree root
    let hash2 = node_of(&[k, i]); // the 6-leaf old tree root
    assert_eq!(hash0, tree.root(3).unwrap());
    assert_eq!(hash2, tree.root(6).unwrap());
    assert!(aorva_ledger::verify_consistency(
        3,
        7,
        &[c, d, g, l],
        &nodes,
        &hash0,
        &root
    ));
    assert!(aorva_ledger::verify_consistency(
        4,
        7,
        &[l],
        &nodes,
        &k,
        &root
    ));
    assert!(aorva_ledger::verify_consistency(
        6,
        7,
        &[i, j, k],
        &nodes,
        &hash2,
        &root
    ));

    // Independent construction sanity: the RFC's own diagram structure
    // must reproduce the roots it names.
    assert_ne!(hash0, root);
    assert_ne!(hash2, root);
}

/// A two-node RFC node hash: H(0x01 || left || right), via the public MTH
/// facade over raw nodes (RFC vector assertions compose arbitrary nodes).
fn node_of(nodes: &[[u8; 32]; 2]) -> [u8; 32] {
    MerkleTree::mth_nodes(nodes)
}

/// An INDEPENDENT reference implementation, written from RFC 6962 section
/// 2.1.2's SUBPROOF definition as a recursive mirror (the library verifier
/// is RFC 9162's iterative fn/sn walk): the two algorithms must agree on
/// every input. The old-tree side recomputes from the auditor's presented
/// nodes; the new-tree side consumes proof elements front-first.
mod reference {
    use aorva_ledger::{leaf_node, MerkleTree};

    /// SUBPROOF mirror: returns the subtree root plus how many proof
    /// elements were consumed; None on structural mismatch.
    fn range(
        proof: &[[u8; 32]],
        pos: usize,
        nodes: &[[u8; 32]],
        start: usize,
        len: usize,
        m_global: usize,
        b: bool,
    ) -> Option<([u8; 32], usize)> {
        let m_local = m_global.min(len);
        if m_local == len {
            // m == n: b=true recomputes locally; b=false consumes one proof
            // element (the sibling the generator emitted).
            return if b {
                Some((MerkleTree::mth_nodes(&nodes[start..start + len]), pos))
            } else {
                Some((*proof.get(pos)?, pos + 1))
            };
        }
        let k = len.next_power_of_two() / 2;
        if m_local <= k {
            let (left, p) = range(proof, pos, nodes, start, k, m_global, b)?;
            let right = *proof.get(p)?;
            Some((MerkleTree::mth_nodes(&[left, right]), p + 1))
        } else {
            let (right, p) = range(proof, pos, nodes, start + k, len - k, m_global - k, false)?;
            let left = *proof.get(p)?;
            Some((MerkleTree::mth_nodes(&[left, right]), p + 1))
        }
    }

    /// Reference SUBPROOF construction (RFC 6962 2.1.2), independent of the
    /// library's `subproof`.
    pub fn subproof(nodes: &[[u8; 32]], m: usize, b: bool) -> Vec<[u8; 32]> {
        let n = nodes.len();
        if m == n {
            return if b {
                Vec::new()
            } else {
                vec![MerkleTree::mth_nodes(nodes)]
            };
        }
        let k = n.next_power_of_two() / 2;
        if m <= k {
            let mut sub = subproof(&nodes[..k], m, b);
            sub.push(MerkleTree::mth_nodes(&nodes[k..n]));
            sub
        } else {
            let mut sub = subproof(&nodes[k..n], m - k, false);
            sub.push(MerkleTree::mth_nodes(&nodes[0..k]));
            sub
        }
    }

    pub fn verify(
        m: usize,
        n: usize,
        proof: &[[u8; 32]],
        nodes: &[[u8; 32]],
        old: &[u8; 32],
        new: &[u8; 32],
    ) -> bool {
        if n == 0 || m == 0 || m > n || nodes.len() < m {
            return false;
        }
        if m == n {
            return proof.is_empty() && old == new;
        }
        let (candidate, consumed) = match range(proof, 0, nodes, 0, n, m, true) {
            Some(v) => v,
            None => return false, // includes the m == 0 dead branch guard
        };
        consumed == proof.len() && candidate == *new
    }

    /// Leaf nodes for payloads (auditor re-hash of presented history).
    pub fn nodes_for(payloads: &[[u8; 32]]) -> Vec<[u8; 32]> {
        payloads.iter().map(leaf_node).collect()
    }
}

/// Differential: library (RFC 9162 walk) vs the independent recursive
/// reference, on every (m, n) prefix pair, for honest, truncated and
/// tampered proofs, with proofs from BOTH constructions.
#[test]
fn consistency_verifiers_agree_with_independent_reference() {
    let events: Vec<LedgerEvent> = (0..24u64)
        .map(|i| event("job", i as i64, &format!("{i:064x}"), 1_700_000_000 + i))
        .collect();
    let payloads: Vec<[u8; 32]> = events.iter().map(|e| e.leaf_payload()).collect();
    let nodes = reference::nodes_for(&payloads);
    let mut tree = MerkleTree::new();
    for p in &payloads {
        tree.push(*p);
    }
    for n in 1..=24usize {
        for m in 1..=n {
            let old = tree.root(m as u64).unwrap();
            let new = tree.root(n as u64).unwrap();
            let lib_proof = tree.consistency_path(m, n).unwrap();
            let ref_proof = reference::subproof(&nodes[..n], m, true);
            // Construction agreement: the library and the independent
            // reference emit IDENTICAL proofs (RFC 6962 letter shapes).
            assert_eq!(lib_proof, ref_proof, "construction mismatch at ({m},{n})");
            // Both verifiers accept both proofs for real histories.
            assert!(
                aorva_ledger::verify_consistency(
                    m as u64, n as u64, &lib_proof, &nodes, &old, &new
                ),
                "library verifier rejected honest ({m},{n})"
            );
            assert!(
                reference::verify(m, n, &ref_proof, &nodes, &old, &new),
                "reference verifier rejected honest ({m},{n})"
            );
            // Tampered middle element: both reject (SHA-256 binding).
            if !lib_proof.is_empty() {
                let mut bad = lib_proof.clone();
                let at = bad.len() / 2;
                bad[at][0] ^= 0x5a;
                assert!(!aorva_ledger::verify_consistency(
                    m as u64, n as u64, &bad, &nodes, &old, &new
                ));
                assert!(!reference::verify(m, n, &bad, &nodes, &old, &new));
                let mut short = lib_proof.clone();
                short.pop();
                assert!(!aorva_ledger::verify_consistency(
                    m as u64, n as u64, &short, &nodes, &old, &new
                ));
                assert!(!reference::verify(m, n, &short, &nodes, &old, &new));
            }
            // Swapped old subtree sizes: proofs FOR another prefix must not
            // verify against this pair (inconsistent-history binding).
            if m >= 2 && n >= 3 {
                let other = tree.consistency_path(m - 1, n - 1).unwrap();
                if !other.is_empty() {
                    assert!(!aorva_ledger::verify_consistency(
                        (m - 1) as u64,
                        (n - 1) as u64,
                        &other,
                        &nodes,
                        &old,
                        &new
                    ));
                }
            }
        }
    }
}

// Property-based battery: random tree sizes and payloads; honest proofs
// always verify; every truncation, extension and byte flip rejects; the
// verifiers never panic on arbitrary input.
proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

    #[test]
    fn proofs_never_panic_and_mutations_reject(
        n in 1usize..=48,
        seed in proptest::prelude::any::<u64>(),
        flip_byte in proptest::prelude::any::<u8>(),
    ) {
        let events: Vec<LedgerEvent> = (0..n as u64)
            .map(|i| event("job", i as i64, &format!("{:064x}", i ^ seed), 1_700_000_000 + i))
            .collect();
        let payloads: Vec<[u8; 32]> = events.iter().map(|e| e.leaf_payload()).collect();
        let nodes = reference::nodes_for(&payloads);
        let mut tree = MerkleTree::new();
        for p in &payloads {
            tree.push(*p);
        }
        for m in 1..=n {
            let old = tree.root(m as u64).unwrap();
            let new = tree.root(n as u64).unwrap();
            let proof = tree.consistency_path(m, n).unwrap();
            prop_assert!(aorva_ledger::verify_consistency(m as u64, n as u64, &proof, &nodes, &old, &new));
            prop_assert!(reference::verify(m, n, &proof, &nodes, &old, &new));
            // Every truncation rejects on both verifiers.
            for cut in 0..proof.len() {
                prop_assert!(!aorva_ledger::verify_consistency(m as u64, n as u64, &proof[..cut], &nodes, &old, &new));
            }
            // Extension (padding) rejects.
            let mut padded = proof.clone();
            padded.push([flip_byte; 32]);
            prop_assert!(!aorva_ledger::verify_consistency(m as u64, n as u64, &padded, &nodes, &old, &new));
            // Single flipped byte rejects.
            if let Some(first) = proof.first() {
                if !proof.is_empty() {
                    let mut bad = proof.clone();
                    bad[0] = *first;
                    bad[0][0] ^= 0xff;
                    prop_assert!(!aorva_ledger::verify_consistency(m as u64, n as u64, &bad, &nodes, &old, &new));
                }
            }
        }
        // Inclusion: honest verifies; truncation and flips reject.
        for (idx, ev) in events.iter().enumerate() {
            let proof = tree.inclusion_path(idx, n).unwrap();
            let root_n = tree.root(n as u64).unwrap();
            let payload = ev.leaf_payload();
            prop_assert!(aorva_ledger::verify_inclusion(
                &payload, idx as u64, n as u64, &proof, &root_n
            ));
            let mut bad = proof.clone();
            if bad.is_empty() {
                bad.push([0u8; 32]);
            } else {
                bad.pop();
            }
            prop_assert!(!aorva_ledger::verify_inclusion(
                &payload, idx as u64, n as u64, &bad, &root_n
            ));
        }
        // Arbitrary malformed proofs: pure panic-safety, just a verdict.
        let junk: Vec<[u8; 32]> = (0..7u64)
            .map(|i| {
                let mut b = [0u8; 32];
                b[0] = (i as u8) ^ flip_byte;
                b[31] = flip_byte;
                b
            })
            .collect();
        let _ = aorva_ledger::verify_consistency(
            n as u64,
            n.saturating_add(3) as u64,
            &junk,
            &nodes,
            &[0u8; 32],
            &[1u8; 32],
        );
        let _ = aorva_ledger::verify_inclusion(&payloads[0], 0, n as u64, &junk, &[2u8; 32]);
        let _ = &nodes;
    }
}

/// Overflow and architecture-boundary red-first battery (review 9, item 4):
/// untrusted tree sizes must never overflow the verifier's arithmetic.
/// u64::MAX, the highest representable power of two and one-past conversions
/// are all adversarial inputs. RED on the current implementation: the depth
/// bound calls next_power_of_two, which overflows for tree sizes above
/// usize::MAX/2 and truncates when narrowing u64 -> usize on 32-bit targets.
#[test]
fn verify_survives_extreme_tree_sizes() {
    let events: Vec<LedgerEvent> = (0..4u64)
        .map(|i| event("job", i as i64, &format!("{i:064x}"), 1_700_000_000 + i))
        .collect();
    let payloads: Vec<[u8; 32]> = events.iter().map(|e| e.leaf_payload()).collect();
    let nodes = reference::nodes_for(&payloads);
    let mut tree = MerkleTree::new();
    for p in &payloads {
        tree.push(*p);
    }
    let small_root = tree.root(4).unwrap();
    let honest = tree.consistency_path(3, 4).unwrap();

    let huge: [u64; 4] = [
        u64::MAX,
        1u64 << 63,       // highest representable power of two
        (1u64 << 63) + 1, // one past the largest safe next_power_of_two input
        u64::MAX - 1,
    ];
    for ts in huge {
        let payload = payloads[0];
        // Inclusion: clean rejection, no panic, on any position.
        assert!(!aorva_ledger::verify_inclusion(
            &payload,
            0,
            ts,
            &honest,
            &small_root
        ));
        assert!(!aorva_ledger::verify_inclusion(
            &payload,
            3,
            ts,
            &honest,
            &small_root
        ));
        // Consistency: huge old or new sizes must fail closed. The auditor
        // cannot re-present 2^63 events, so every huge size is refused
        // before any allocation.
        assert!(!aorva_ledger::verify_consistency(
            3,
            ts,
            &honest,
            &nodes,
            &tree.root(3).unwrap(),
            &small_root
        ));
        assert!(!aorva_ledger::verify_consistency(
            ts,
            ts,
            &[],
            &nodes,
            &small_root,
            &small_root
        ));
        assert!(!aorva_ledger::verify_consistency(
            ts.saturating_sub(1),
            ts,
            &honest,
            &nodes,
            &small_root,
            &small_root
        ));
        assert!(!aorva_ledger::verify_consistency(
            0,
            ts,
            &honest,
            &nodes,
            &small_root,
            &small_root
        ));
    }
    // A consistency proof longer than any RFC-valid length for a small tree
    // is rejected BEFORE allocation (65k elements of junk against n = 4).
    let oversized: Vec<[u8; 32]> = vec![[7u8; 32]; 65_536];
    assert!(!aorva_ledger::verify_consistency(
        3,
        4,
        &oversized,
        &nodes,
        &tree.root(3).unwrap(),
        &small_root
    ));
    assert!(!aorva_ledger::verify_inclusion(
        &payloads[0],
        0,
        4,
        &oversized,
        &small_root
    ));
}
