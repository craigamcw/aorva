//! Offline RR receipt inclusion at a particular signed ledger checkpoint.
//!
//! Reuses the existing version-1 event and checkpoint framing. The event
//! commits the version-2 receipt hash; neither a SQL append nor admission is
//! enabled by this module. Inclusion does not establish current eligibility,
//! witnessed consistency, completeness, execution provenance or privacy.

use aorva_store::signing::rr::receipt::VerifiedReceipt;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::{checkpoint_bytes, verify_inclusion, LedgerCheckpoint, LedgerEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InclusionError {
    LedgerIdentity,
    CheckpointVersion,
    CheckpointSignature,
    EventBinding,
    Time,
    Proof,
}

/// Verify inclusion of the exact authenticated receipt. Caller must choose
/// the ledger identity and checkpoint public key independently of the
/// evidence package. The receipt's audit clock also bounds the checkpoint.
/// The version-1 event's committed_at field is the receipt verification
/// epoch, as in the existing authoritative event constructor.
pub fn verify_receipt_inclusion(
    receipt: &VerifiedReceipt,
    ledger_id: &str,
    ledger_key: &VerifyingKey,
    event: &LedgerEvent,
    leaf_index: u64,
    checkpoint: &LedgerCheckpoint,
    proof: &[[u8; 32]],
) -> Result<(), InclusionError> {
    if ledger_id.is_empty() || checkpoint.ledger_id != ledger_id {
        return Err(InclusionError::LedgerIdentity);
    }
    if checkpoint.version != 1 {
        return Err(InclusionError::CheckpointVersion);
    }
    let signature = Signature::from_slice(&checkpoint.signature)
        .map_err(|_| InclusionError::CheckpointSignature)?;
    let bytes = checkpoint_bytes(
        &checkpoint.ledger_id,
        &checkpoint.root,
        checkpoint.tree_size,
        checkpoint.signed_at,
    );
    ledger_key
        .verify_strict(&bytes, &signature)
        .map_err(|_| InclusionError::CheckpointSignature)?;
    if event.version() != 1
        || event.kind() != "receipt-recorded"
        || event.seq() <= 0
        || event.job_id() != receipt.job()
        || event.evidence_digest() != receipt.evidence_digest()
        || event.receipt_hash() != receipt.receipt_hash()
        || event.committed_at() != receipt.verified_at()
    {
        return Err(InclusionError::EventBinding);
    }
    if checkpoint.signed_at < event.committed_at() || checkpoint.signed_at > receipt.audited_at() {
        return Err(InclusionError::Time);
    }
    if !verify_inclusion(
        &event.leaf_payload(),
        leaf_index,
        checkpoint.tree_size,
        proof,
        &checkpoint.root,
    ) {
        return Err(InclusionError::Proof);
    }
    Ok(())
}
