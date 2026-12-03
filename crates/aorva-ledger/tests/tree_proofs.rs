//! Negative tests for the transparency ledger: tampering, omission,
//! reordering, truncation and inconsistent checkpoints must be detectable.

use aorva_ledger::{leaf_node, LedgerCheckpoint, LedgerEvent, MerkleTree};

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
    let tampered = event("job", 3, &"f".repeat(1), events[3].committed_at);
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
                    m,
                    n,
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
                    m,
                    n,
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
        5,
        n,
        &proof,
        &omitted_nodes,
        &old_root,
        &new_root
    ));

    let mut reordered = events.clone();
    reordered.swap(0, 1);
    let reordered_nodes = leaf_nodes(&reordered, 5);
    assert!(!aorva_ledger::verify_consistency(
        5,
        n,
        &proof,
        &reordered_nodes,
        &old_root,
        &new_root
    ));

    let mut forged = proof.clone();
    forged[0] = [7u8; 32];
    assert!(!aorva_ledger::verify_consistency(
        5,
        n,
        &forged,
        &leaf_nodes(&events, 5),
        &old_root,
        &new_root
    ));

    assert!(!aorva_ledger::verify_consistency(
        4,
        n,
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
