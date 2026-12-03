//! Versioned, domain-separated canonical ledger events.
//!
//! The canonical event bytes are exactly what a leaf commits: an auditor can
//! re-derive the leaf hash from the event alone, with no store involvement.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Domain separator binding event bytes to ledger event version 1.
pub const LEDGER_EVENT_DOMAIN: &str = "AORVA-LEDGER-EVENT-v1";

/// The event kinds the ledger commits today; anything else is rejected so
/// unknown semantics cannot silently enter an audited tree.
pub const EVENT_KINDS: &[&str] = &["receipt-recorded"];

#[derive(Debug)]
pub enum LedgerEventError {
    UnsupportedVersion,
    UnknownKind,
    MalformedDigest,
    EmptyJob,
}

/// A receipt-existence commitment. Only the receipt's hash is committed: the
/// ledger never re-verifies receipt signatures (see docs/INTERFACE_MATRIX.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEvent {
    version: u64,
    kind: String,
    job_id: String,
    evidence_digest: String,
    receipt_hash: String,
    seq: i64,
    committed_at: u64,
}

impl LedgerEvent {
    pub fn version(&self) -> u64 {
        self.version
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }
    pub fn job_id(&self) -> &str {
        &self.job_id
    }
    pub fn evidence_digest(&self) -> &str {
        &self.evidence_digest
    }
    pub fn receipt_hash(&self) -> &str {
        &self.receipt_hash
    }
    pub fn seq(&self) -> i64 {
        self.seq
    }
    pub fn committed_at(&self) -> u64 {
        self.committed_at
    }
}

fn canonical_json(map: &BTreeMap<String, String>) -> String {
    // BTreeMap iterates keys in alphabetical order; serde_json emits compact
    //, deterministic UTF-8 for string values.
    let json: serde_json::Value = map
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
        .collect::<serde_json::Map<String, serde_json::Value>>()
        .into();
    serde_json::to_string(&json).expect("canonical json of string map")
}

impl LedgerEvent {
    /// Construct and validate: version 1 ONLY (unsupported versions fail
    /// closed), kind from the supported set, 64-hex digests.
    pub fn new(
        job_id: &str,
        evidence_digest: &str,
        receipt_hash: &str,
        seq: i64,
        committed_at: u64,
        kind: &str,
    ) -> Result<Self, LedgerEventError> {
        let event = Self {
            version: 1,
            kind: kind.to_string(),
            job_id: job_id.to_string(),
            evidence_digest: evidence_digest.to_string(),
            receipt_hash: receipt_hash.to_string(),
            seq,
            committed_at,
        };
        event.validate()?;
        Ok(event)
    }

    fn validate(&self) -> Result<(), LedgerEventError> {
        if self.version != 1 {
            return Err(LedgerEventError::UnsupportedVersion);
        }
        if !EVENT_KINDS.contains(&self.kind.as_str()) {
            return Err(LedgerEventError::UnknownKind);
        }
        for d in [&self.evidence_digest, &self.receipt_hash] {
            let ok = d.len() == 64
                && d.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
            if !ok {
                return Err(LedgerEventError::MalformedDigest);
            }
        }
        if self.job_id.is_empty() {
            return Err(LedgerEventError::EmptyJob);
        }
        Ok(())
    }

    /// The leaf-committed canonical bytes: the versioned domain prefix
    /// followed by alphabetical-key JSON.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut map = BTreeMap::new();
        map.insert("committed_at".to_string(), self.committed_at.to_string());
        map.insert("evidence_digest".to_string(), self.evidence_digest.clone());
        map.insert("job_id".to_string(), self.job_id.clone());
        map.insert("kind".to_string(), self.kind.clone());
        map.insert("receipt_hash".to_string(), self.receipt_hash.clone());
        map.insert("seq".to_string(), self.seq.to_string());
        map.insert("version".to_string(), self.version.to_string());
        let mut bytes = LEDGER_EVENT_DOMAIN.as_bytes().to_vec();
        bytes.push(b'\n');
        bytes.extend_from_slice(canonical_json(&map).as_bytes());
        bytes
    }

    /// The SHA-256 of the canonical event bytes: the Merkle leaf payload.
    pub fn leaf_payload(&self) -> [u8; 32] {
        Sha256::digest(self.canonical_bytes()).into()
    }
}
