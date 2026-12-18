use aorva_ledger::rr_audit::{verify_receipt_inclusion, InclusionError};
use aorva_ledger::{checkpoint_bytes, verify_inclusion, LedgerCheckpoint, LedgerEvent, MerkleTree};
use aorva_store::signing::rr::receipt::{
    verify_receipt, ReceiptBundle, ReceiptTrust, SignedBytes, VerifiedReceipt,
};
use aorva_store::signing::vk_from_hex;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn field<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hash(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

struct Fixture {
    receipt: VerifiedReceipt,
    ledger: VerifyingKey,
    event: LedgerEvent,
    checkpoint: LedgerCheckpoint,
    proof: Vec<[u8; 32]>,
    tree: MerkleTree,
    index: u64,
}

impl Fixture {
    fn new() -> Self {
        let chain: Value = serde_json::from_str(include_str!(
            "../../../examples/randomised-response/canonical_vectors_v2.json"
        ))
        .unwrap();
        let vector: Value = serde_json::from_str(include_str!(
            "../../../examples/randomised-response/receipt_vectors_v2.json"
        ))
        .unwrap();
        let receipt = verify_receipt(
            &ReceiptTrust {
                operator_key: &vk_from_hex(field(&chain, "operator_public_hex")).unwrap(),
                verifier_key: &vk_from_hex(field(&vector, "verifier_public_hex")).unwrap(),
                verifier_id: "vector-verifier",
                job: "vector-job",
                auth_id: "vector-auth",
                policy: "vector-policy",
                now: vector["audit_now"].as_u64().unwrap(),
            },
            &ReceiptBundle {
                token: SignedBytes {
                    bytes: field(&chain, "token_ascii").as_bytes(),
                    signature: &unhex(field(&chain, "token_signature_hex")),
                },
                evidence: SignedBytes {
                    bytes: field(&chain, "evidence_ascii").as_bytes(),
                    signature: &unhex(field(&chain, "evidence_signature_hex")),
                },
                receipt: SignedBytes {
                    bytes: field(&vector, "receipt_ascii").as_bytes(),
                    signature: &unhex(field(&vector, "receipt_signature_hex")),
                },
                artifact: &unhex(field(&chain, "artifact_hex")),
            },
        )
        .unwrap();

        let event = LedgerEvent::new(
            receipt.job(),
            receipt.evidence_digest(),
            receipt.receipt_hash(),
            2,
            receipt.verified_at(),
            "receipt-recorded",
        )
        .unwrap();
        assert_eq!(
            event.canonical_bytes(),
            field(&vector, "event_ascii").as_bytes()
        );
        assert_eq!(
            event.leaf_payload(),
            hash(field(&vector, "event_leaf_payload"))
        );
        let signed: Value = serde_json::from_str(
            field(&vector, "checkpoint_ascii")
                .strip_prefix("AORVA-LEDGER-CHECKPOINT-v1\n")
                .unwrap(),
        )
        .unwrap();
        let checkpoint = LedgerCheckpoint {
            ledger_id: field(&signed, "ledger_id").into(),
            root: hash(field(&signed, "root")),
            tree_size: field(&signed, "tree_size").parse().unwrap(),
            signed_at: field(&signed, "signed_at").parse().unwrap(),
            version: 1,
            signature: unhex(field(&vector, "checkpoint_signature_hex")),
        };
        assert_eq!(
            checkpoint_bytes(
                &checkpoint.ledger_id,
                &checkpoint.root,
                checkpoint.tree_size,
                checkpoint.signed_at
            ),
            field(&vector, "checkpoint_ascii").as_bytes()
        );

        let proof: Vec<[u8; 32]> = vector["inclusion_path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| hash(value.as_str().unwrap()))
            .collect();
        let mut tree = MerkleTree::new();
        let neighbors = vector["neighbor_events_ascii"].as_array().unwrap();
        tree.push(Sha256::digest(neighbors[0].as_str().unwrap().as_bytes()).into());
        tree.push(event.leaf_payload());
        tree.push(Sha256::digest(neighbors[1].as_str().unwrap().as_bytes()).into());
        assert_eq!(tree.root(3), Some(checkpoint.root));
        assert_eq!(tree.inclusion_path(1, 3), Some(proof.clone()));
        Self {
            receipt,
            ledger: vk_from_hex(field(&vector, "ledger_public_hex")).unwrap(),
            event,
            checkpoint,
            proof,
            tree,
            index: vector["inclusion_index"].as_u64().unwrap(),
        }
    }

    fn verify(&self) -> Result<(), InclusionError> {
        verify_receipt_inclusion(
            &self.receipt,
            "vector-ledger",
            &self.ledger,
            &self.event,
            self.index,
            &self.checkpoint,
            &self.proof,
        )
    }

    fn signer(&self) -> SigningKey {
        let signer = SigningKey::from_bytes(&[0x44; 32]);
        assert_eq!(signer.verifying_key(), self.ledger);
        signer
    }
}

#[test]
fn rr_receipt_inclusion_matches_independent_python_vector() {
    let f = Fixture::new();
    assert_eq!(f.verify(), Ok(()));
}

#[test]
fn rr_receipt_inclusion_refuses_authenticated_event_substitution() {
    let f = Fixture::new();
    assert_eq!(f.verify(), Ok(()));
    let other = "f".repeat(64);
    for (job, evidence, receipt, sequence, epoch) in [
        (
            "other-job",
            f.receipt.evidence_digest(),
            f.receipt.receipt_hash(),
            2,
            15,
        ),
        (f.receipt.job(), &other, f.receipt.receipt_hash(), 2, 15),
        (f.receipt.job(), f.receipt.evidence_digest(), &other, 2, 15),
        (
            f.receipt.job(),
            f.receipt.evidence_digest(),
            f.receipt.receipt_hash(),
            0,
            15,
        ),
        (
            f.receipt.job(),
            f.receipt.evidence_digest(),
            f.receipt.receipt_hash(),
            2,
            16,
        ),
    ] {
        let event =
            LedgerEvent::new(job, evidence, receipt, sequence, epoch, "receipt-recorded").unwrap();
        // A genuine signed checkpoint and proof of this WRONG event must not
        // pass the receipt-specific semantic boundary.
        let mut tree = MerkleTree::new();
        tree.push(event.leaf_payload());
        let checkpoint =
            LedgerCheckpoint::sign("vector-ledger", tree.root(1).unwrap(), 1, 25, &f.signer());
        assert!(verify_inclusion(
            &event.leaf_payload(),
            0,
            1,
            &[],
            &checkpoint.root
        ));
        assert_eq!(
            verify_receipt_inclusion(
                &f.receipt,
                "vector-ledger",
                &f.ledger,
                &event,
                0,
                &checkpoint,
                &[]
            ),
            Err(InclusionError::EventBinding)
        );
    }
    assert_eq!(f.verify(), Ok(()));
}

#[test]
fn rr_receipt_inclusion_refuses_wrong_trust_root_scope_and_time() {
    let f = Fixture::new();
    assert_eq!(f.verify(), Ok(()));
    let verify = |ledger_id: &str, key: &VerifyingKey, checkpoint: &LedgerCheckpoint| {
        verify_receipt_inclusion(
            &f.receipt, ledger_id, key, &f.event, f.index, checkpoint, &f.proof,
        )
    };
    let foreign_key = SigningKey::from_bytes(&[0x55; 32]).verifying_key();
    assert_eq!(
        verify("vector-ledger", &foreign_key, &f.checkpoint),
        Err(InclusionError::CheckpointSignature)
    );
    let wrong_ledger =
        LedgerCheckpoint::sign("other-ledger", f.checkpoint.root, 3, 25, &f.signer());
    assert_eq!(
        verify("vector-ledger", &f.ledger, &wrong_ledger),
        Err(InclusionError::LedgerIdentity)
    );

    let mut changed = f.checkpoint.clone();
    changed.version = 2;
    assert_eq!(
        verify("vector-ledger", &f.ledger, &changed),
        Err(InclusionError::CheckpointVersion)
    );
    let mut changed = f.checkpoint.clone();
    changed.signature[0] ^= 1;
    assert_eq!(
        verify("vector-ledger", &f.ledger, &changed),
        Err(InclusionError::CheckpointSignature)
    );
    for time in [14, 41] {
        let signed =
            LedgerCheckpoint::sign("vector-ledger", f.checkpoint.root, 3, time, &f.signer());
        assert_eq!(
            verify("vector-ledger", &f.ledger, &signed),
            Err(InclusionError::Time)
        );
    }
    assert_eq!(f.verify(), Ok(()));
}

#[test]
fn rr_receipt_inclusion_refuses_wrong_path_index_size_and_root() {
    let f = Fixture::new();
    assert_eq!(f.verify(), Ok(()));
    let verify = |index: u64, checkpoint: &LedgerCheckpoint, path: &[[u8; 32]]| {
        verify_receipt_inclusion(
            &f.receipt,
            "vector-ledger",
            &f.ledger,
            &f.event,
            index,
            checkpoint,
            path,
        )
    };
    assert_eq!(
        verify(0, &f.checkpoint, &f.proof),
        Err(InclusionError::Proof)
    );
    assert_eq!(
        verify(3, &f.checkpoint, &f.proof),
        Err(InclusionError::Proof)
    );
    assert_eq!(
        verify(f.index, &f.checkpoint, &f.proof[..1]),
        Err(InclusionError::Proof)
    );
    let mut padded = f.proof.clone();
    padded.push([0; 32]);
    assert_eq!(
        verify(f.index, &f.checkpoint, &padded),
        Err(InclusionError::Proof)
    );
    let mut corrupted = f.proof.clone();
    corrupted[0][0] ^= 1;
    assert_eq!(
        verify(f.index, &f.checkpoint, &corrupted),
        Err(InclusionError::Proof)
    );

    let root = f.tree.root(2).unwrap();
    let wrong_size = LedgerCheckpoint::sign("vector-ledger", root, 2, 25, &f.signer());
    assert_eq!(
        verify(f.index, &wrong_size, &f.proof),
        Err(InclusionError::Proof)
    );
    let wrong_root = LedgerCheckpoint::sign("vector-ledger", [0; 32], 3, 25, &f.signer());
    assert_eq!(
        verify(f.index, &wrong_root, &f.proof),
        Err(InclusionError::Proof)
    );
    assert_eq!(f.verify(), Ok(()));
}
