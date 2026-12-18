//! Aorva transparency ledger.
//!
//! Append-only, RFC 6962-style Merkle tree over versioned,
//! domain-separated receipt events, with signed tree checkpoints and
//! independently verifiable inclusion and consistency proofs.
//!
//! Guarantees and their limits are documented in docs/TRANSPARENCY_LEDGER.md:
//! the ledger provides tamper EVIDENCE for observed history, never tamper
//! prevention, and commits receipt existence only.

pub mod event;
pub mod persistence;
pub mod proofs;
pub mod rr_audit;
pub mod tree;

pub use event::{LedgerEvent, LedgerEventError, LEDGER_EVENT_DOMAIN};
pub use persistence::{
    complete_populated_v20_upgrade, prepare_populated_v20_upgrade, Ledger, LedgerError,
    LedgerIdentity, PublicationAuthority,
};
pub use proofs::{
    checkpoint_bytes, verify_consistency, verify_inclusion, CheckpointError, LedgerCheckpoint,
    CHECKPOINT_DOMAIN,
};
pub use tree::{leaf_node, MerkleTree};
