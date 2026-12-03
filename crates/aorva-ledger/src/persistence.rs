//! PostgreSQL persistence for the transparency ledger.
//!
//! Events and checkpoints live in append-only tables (migrations 019 and
//! 020 in the store's published schema set). Appends are AUTHORITATIVE: a
//! ledger event can only be created for a receipt the accounting store has
//! already persisted, in the same database transaction, under a
//! transaction-scoped advisory lock serialising concurrent appends per
//! ledger id. The tree is recomputed from committed events on demand;
//! recomputation is O(n log n) per checkpoint, the documented prototype
//! trade-off for this research milestone.

use aorva_store::Store;
use sqlx::PgPool;

use crate::event::LedgerEvent;
use crate::proofs::LedgerCheckpoint;
use crate::tree::{leaf_node, MerkleTree};

/// A row of ledger_checkpoints as retrieved by checkpoint():
/// (root, signature, signed_at_epoch, canonical_payload, protocol_version).
type CheckpointRow = (String, String, Option<i64>, Option<String>, i64);

#[derive(Debug)]
pub enum LedgerError {
    Sql(String),
    NotAppended(String),
    UnknownReceipt,
    UnsupportedReceiptVersion,
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LedgerError::Sql(m) => write!(f, "ledger database error: {m}"),
            LedgerError::NotAppended(m) => write!(f, "ledger integrity: {m}"),
            LedgerError::UnknownReceipt => write!(f, "ledger integrity: unknown receipt"),
            LedgerError::UnsupportedReceiptVersion => {
                write!(f, "ledger ingestion: unsupported receipt protocol version")
            }
        }
    }
}

/// The ledger's Ed25519 identity: a versioned identifier plus the operator
/// signing key held in trusted configuration (never provisioned from the
/// ledger's own tables).
pub struct LedgerIdentity {
    pub ledger_id: String,
    pub operator: ed25519_dalek::SigningKey,
}

/// An append-only ledger bound to a pool. Event order is the insertion
/// order; receipt events commit the receipt hash recorded by the store.
pub struct Ledger {
    pool: PgPool,
    identity: LedgerIdentity,
}

impl Ledger {
    pub fn connect(store: &Store, identity: LedgerIdentity) -> Result<Self, LedgerError> {
        Ok(Self {
            pool: store.pool_ref().clone(),
            identity,
        })
    }

    /// Authoritatively commit the receipt-existence event for one persisted
    /// receipt. The receipt MUST already exist in `verification_receipt`
    /// (same database); the event fields are read from that row, never
    /// accepted from the caller. The whole operation is one transaction:
    ///
    /// 1. the receipt row is re-read inside the transaction, so the event
    ///    provably derives from a committed receipt;
    /// 2. the canonical event bytes are built by Rust (byte-exact
    ///    canonicalisation stays in one language) and the append flows
    ///    through the definer function `append_receipt_ledger_event`
    ///    (migration 023): direct INSERT on the ledger tables is revoked
    ///    from runtime roles, and the definer re-verifies every SQL-checkable
    ///    binding - the leaf hash is the SHA-256 of the submitted canonical
    ///    bytes, the bytes carry the version-1 domain prefix and embed the
    ///    referenced receipt hash, and the referenced receipt exists with
    ///    protocol version 1;
    /// 3. inside the definer a transaction-scoped advisory lock keyed on the
    ///    ledger id serialises concurrent appends before the leaf index is
    ///    allocated, and the UNIQUE (ledger_id, receipt_hash) index makes a
    ///    repeat call return the existing leaf;
    /// 4. the durable outbox obligation written transactionally alongside
    ///    the receipt (migration 022) is consumed in the same transaction as
    ///    the event insert.
    ///
    /// Receipt-to-ledger completeness (property B): every accepted receipt
    /// durably has either exactly one event in the designated ledger or one
    /// pending outbox obligation; `deliver_pending` closes the gap
    /// recoverably after a crash.
    ///
    /// Unsupported receipt protocol versions fail closed at this boundary
    /// (version 1 only, matching receipt ingestion and release).
    pub async fn commit_receipt(&self, receipt_hash: &str) -> Result<u64, LedgerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // Idempotency: an already-committed receipt keeps its leaf.
        let existing: Option<(i64,)> = sqlx::query_as(
            "SELECT leaf_index FROM ledger_events \
             WHERE ledger_id = $1 AND receipt_hash = $2",
        )
        .bind(&self.identity.ledger_id)
        .bind(receipt_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        if let Some((leaf,)) = existing {
            return Ok(leaf as u64);
        }
        // The authoritative source: the persisted receipt row itself,
        // identified by its globally unique receipt hash.
        let row: Option<(String, String, String, i64, i64)> = sqlx::query_as(
            "SELECT job_id, evidence_digest, receipt_hash, seq, \
                    EXTRACT(EPOCH FROM verified_at)::bigint AS epoch \
             FROM verification_receipt \
             WHERE receipt_hash = $1 AND protocol_version = 1",
        )
        .bind(receipt_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        let Some((job_id, evidence_digest, receipt_hash_row, seq, verified_at)) = row else {
            // Distinguishing an unknown receipt from an unsupported version
            // keeps the audit trail legible; both fail closed.
            let known: Option<i64> = sqlx::query_scalar(
                "SELECT protocol_version FROM verification_receipt WHERE receipt_hash = $1",
            )
            .bind(receipt_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
            return match known {
                Some(_) => Err(LedgerError::UnsupportedReceiptVersion),
                None => Err(LedgerError::UnknownReceipt),
            };
        };
        // Validated construction: only version 1 events with known kinds
        // and 64-hex digests can enter the tree (LedgerEvent::new fails
        // closed otherwise).
        let event = LedgerEvent::new(
            &job_id,
            &evidence_digest,
            &receipt_hash_row,
            seq,
            verified_at as u64,
            "receipt-recorded",
        )
        .map_err(|e| LedgerError::NotAppended(format!("event validation failed: {e:?}")))?;
        let payload = hex(&event.leaf_payload());
        let canonical = hex(&event.canonical_bytes());
        let (leaf_index,): (i64,) =
            sqlx::query_as("SELECT append_receipt_ledger_event($1, $2, $3, $4)")
                .bind(&self.identity.ledger_id)
                .bind(receipt_hash)
                .bind(&payload)
                .bind(&canonical)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| LedgerError::Sql(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        Ok(leaf_index as u64)
    }

    /// Recoverably deliver every outstanding receipt-to-ledger obligation.
    /// Pending rows are receipts accepted by the store whose ledger event
    /// does not yet exist (the crash window between receipt acceptance and
    /// ledger commitment); delivery is the same idempotent authoritative
    /// append as a fresh commit, so a crash during delivery leaves the
    /// obligation and a retry completes it.
    pub async fn deliver_pending(&self, limit: usize) -> Result<Vec<(String, u64)>, LedgerError> {
        let pending: Vec<(String,)> = sqlx::query_as(
            "SELECT o.receipt_hash FROM ledger_outbox o \
             WHERE NOT EXISTS ( \
               SELECT 1 FROM ledger_events e \
                WHERE e.ledger_id = $1 AND e.receipt_hash = o.receipt_hash) \
             ORDER BY o.created_at \
             LIMIT $2",
        )
        .bind(&self.identity.ledger_id)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        let mut out = Vec::new();
        for (hash,) in pending {
            let leaf = self.commit_receipt(&hash).await?;
            out.push((hash, leaf));
        }
        Ok(out)
    }

    /// The committed events of this ledger, in leaf order (auditor view).
    pub async fn events(&self) -> Result<Vec<(u64, String)>, LedgerError> {
        let rows: Vec<(i64, String)> = sqlx::query_as(
            "SELECT leaf_index, leaf_payload FROM ledger_events \
             WHERE ledger_id = $1 ORDER BY leaf_index",
        )
        .bind(&self.identity.ledger_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        Ok(rows.into_iter().map(|(i, p)| (i as u64, p)).collect())
    }

    /// Rebuild the tree from committed events and return the canonical
    /// signed checkpoint for the tree's current size.
    ///
    /// Checkpoint identity is enforced on both write and retrieval
    /// (migration 021): the exact signed-at epoch, the canonical signed
    /// payload bytes and the protocol version are persisted alongside the
    /// root and signature, so requesting a checkpoint at a LATER time
    /// returns the ORIGINAL authenticated checkpoint unchanged (review 9
    /// item 3); a different root already persisted at the same size is a
    /// hard integrity error, and the stored canonical payload must equal
    /// the one recomputed from the stored fields before the stored
    /// signature is accepted.
    pub async fn checkpoint(&self, signed_at: u64) -> Result<LedgerCheckpoint, LedgerError> {
        let events = self
            .events()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        let mut tree = MerkleTree::new();
        for (i, payload_hex) in events.iter().enumerate() {
            if i as u64 != payload_hex.0 {
                return Err(LedgerError::NotAppended(format!(
                    "leaf index gap at position {i}: recorded {}",
                    payload_hex.0
                )));
            }
            let payload = unhex(&payload_hex.1)
                .ok_or_else(|| LedgerError::NotAppended("malformed leaf payload".to_string()))?;
            tree.push(payload);
        }
        let size = tree.size();
        let root = tree
            .root(size)
            .ok_or_else(|| LedgerError::NotAppended("empty ledger root".to_string()))?;
        let stored: Option<CheckpointRow> = sqlx::query_as(
            "SELECT root, signature, signed_at_epoch, canonical_payload, protocol_version \
             FROM ledger_checkpoints WHERE ledger_id = $1 AND tree_size = $2",
        )
        .bind(&self.identity.ledger_id)
        .bind(size as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        let Some((root_hex, sig_hex, stored_epoch, stored_canonical, stored_version)) = stored
        else {
            // First checkpoint at this size: sign, persist the exact signed
            // values, and return the freshly signed checkpoint.
            let checkpoint = LedgerCheckpoint::sign(
                &self.identity.ledger_id,
                root,
                size,
                signed_at,
                &self.identity.operator,
            );
            sqlx::query(
                "INSERT INTO ledger_checkpoints(ledger_id, tree_size, root, signature, \
                 signed_at, signed_at_epoch, canonical_payload, protocol_version) \
                 VALUES ($1, $2, $3, $4, to_timestamp($5::bigint), $5, $6, 1)",
            )
            .bind(&self.identity.ledger_id)
            .bind(size as i64)
            .bind(hex(&checkpoint.root))
            .bind(hex(&checkpoint.signature))
            .bind(signed_at as i64)
            .bind(hex(&crate::proofs::checkpoint_bytes(
                &self.identity.ledger_id,
                &root,
                size,
                signed_at,
            )))
            .execute(&self.pool)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
            return Ok(checkpoint);
        };
        // A checkpoint already exists at this size: the ORIGINAL one is
        // canonical regardless of the requested timestamp.
        if root_hex != hex(&root) {
            return Err(LedgerError::NotAppended(format!(
                "checkpoint identity violation: root for size {size} differs from computed root"
            )));
        }
        if stored_version != 1 {
            return Err(LedgerError::NotAppended(format!(
                "checkpoint protocol version {stored_version} is unsupported"
            )));
        }
        let epoch = stored_epoch.ok_or_else(|| {
            LedgerError::NotAppended("stored checkpoint lacks its signed timestamp".to_string())
        })?;
        let canonical_hex = stored_canonical.ok_or_else(|| {
            LedgerError::NotAppended("stored checkpoint lacks canonical payload".to_string())
        })?;
        // Identity: the stored canonical payload must be exactly the
        // canonical bytes of the stored fields, and the stored signature
        // must verify against the trusted operator key over those bytes.
        let recomputed =
            crate::proofs::checkpoint_bytes(&self.identity.ledger_id, &root, size, epoch as u64);
        if hex(&recomputed) != canonical_hex {
            return Err(LedgerError::NotAppended(
                "stored checkpoint canonical payload does not match its fields".to_string(),
            ));
        }
        let mut sig_bytes = [0u8; 64];
        for (j, chunk) in sig_hex.as_bytes().chunks(2).enumerate() {
            sig_bytes[j] = u8::from_str_radix(
                std::str::from_utf8(chunk).map_err(|_| {
                    LedgerError::NotAppended("malformed stored signature".to_string())
                })?,
                16,
            )
            .map_err(|_| LedgerError::NotAppended("malformed stored signature".to_string()))?;
        }
        let stored_checkpoint = LedgerCheckpoint {
            ledger_id: self.identity.ledger_id.clone(),
            root,
            tree_size: size,
            signed_at: epoch as u64,
            version: 1,
            signature: sig_bytes.to_vec(),
        };
        stored_checkpoint
            .verify(&self.identity.operator.verifying_key())
            .map_err(|e| {
                LedgerError::NotAppended(format!("persisted checkpoint signature invalid: {e:?}"))
            })?;
        Ok(stored_checkpoint)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Auditor helper: the leaf nodes for a set of canonical event bytes, for
/// use with consistency verification (the auditor re-hashes history itself
/// rather than trusting stored hashes).
pub fn leaf_nodes_from_payloads(payloads: &[[u8; 32]]) -> Vec<[u8; 32]> {
    payloads.iter().map(leaf_node).collect()
}
