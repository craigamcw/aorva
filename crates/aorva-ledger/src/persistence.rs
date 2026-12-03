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
    /// 1. a transaction-scoped advisory lock keyed on the ledger id
    ///    serialises concurrent appends (the leaf index is allocatable only
    ///    under it, mirroring the receipt ingestion pattern of migration
    ///    014);
    /// 2. the receipt row is re-read inside the transaction, so the event
    ///    provably derives from a committed receipt (receipt persistence
    ///    and ledger commitment are therefore atomic: no outbox needed
    ///    while both live in one database);
    /// 3. the leaf index is allocated under the lock;
    /// 4. the event is inserted with a UNIQUE (ledger_id, receipt_hash)
    ///    binding, so one receipt commits at most once per ledger and a
    ///    repeat call returns the existing leaf.
    ///
    /// Unsupported receipt protocol versions fail closed at this boundary
    /// (version 1 only, matching receipt ingestion and release).
    pub async fn commit_receipt(&self, receipt_hash: &str) -> Result<u64, LedgerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // Deterministic 64-bit lock key from the ledger id text.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(('x' || substr(md5($1), 1, 16))::bit(64)::bigint)",
        )
        .bind(&self.identity.ledger_id)
        .execute(&mut *tx)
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
        let Some((job_id, evidence_digest, receipt_hash, seq, verified_at)) = row else {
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
            &receipt_hash,
            seq,
            verified_at as u64,
            "receipt-recorded",
        )
        .map_err(|e| LedgerError::NotAppended(format!("event validation failed: {e:?}")))?;
        let payload = hex(&event.leaf_payload());
        let (leaf_index,): (i64,) = sqlx::query_as(
            "INSERT INTO ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash) \
             SELECT $1, COALESCE(MAX(leaf_index) + 1, 0), $3, $2 \
             FROM ledger_events WHERE ledger_id = $1 \
             RETURNING leaf_index",
        )
        .bind(&self.identity.ledger_id)
        .bind(receipt_hash)
        .bind(&payload)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        Ok(leaf_index as u64)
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

    /// Rebuild the tree from committed events, sign a checkpoint at the
    /// tree's current size, PERSIST it, and return the persisted checkpoint.
    ///
    /// Checkpoint identity is enforced on write: the (ledger_id, tree_size)
    /// primary key pins one checkpoint per size, an idempotent re-checkpoint
    /// of the same history returns the canonical persisted row, and a
    /// different root already persisted at the same size is a hard integrity
    /// error (it would mean the append-only property was violated).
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
        let checkpoint = LedgerCheckpoint::sign(
            &self.identity.ledger_id,
            root,
            size,
            signed_at,
            &self.identity.operator,
        );
        let root_hex = hex(&checkpoint.root);
        let sig_hex = hex(&checkpoint.signature);
        // Persist idempotently; the PK (ledger_id, tree_size) pins identity.
        sqlx::query(
            "INSERT INTO ledger_checkpoints(ledger_id, tree_size, root, signature) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (ledger_id, tree_size) DO NOTHING",
        )
        .bind(&self.identity.ledger_id)
        .bind(size as i64)
        .bind(&root_hex)
        .bind(&sig_hex)
        .execute(&self.pool)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // The persisted row is canonical: compare it against what we just
        // computed and refuse divergence.
        let (stored_root, stored_sig): (String, String) = sqlx::query_as(
            "SELECT root, signature FROM ledger_checkpoints \
             WHERE ledger_id = $1 AND tree_size = $2",
        )
        .bind(&self.identity.ledger_id)
        .bind(size as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        if stored_root != root_hex {
            return Err(LedgerError::NotAppended(format!(
                "checkpoint identity violation: root for size {size} differs from computed root"
            )));
        }
        if stored_sig != sig_hex {
            // A different signature over the same root binds the same tree;
            // the canonical witnessed one is the persisted row.
            let mut sig_bytes = [0u8; 64];
            for (j, chunk) in stored_sig.as_bytes().chunks(2).enumerate() {
                sig_bytes[j] = u8::from_str_radix(
                    std::str::from_utf8(chunk).map_err(|_| {
                        LedgerError::NotAppended("malformed stored signature".to_string())
                    })?,
                    16,
                )
                .map_err(|_| LedgerError::NotAppended("malformed stored signature".to_string()))?;
            }
            let stored = LedgerCheckpoint {
                ledger_id: self.identity.ledger_id.clone(),
                root,
                tree_size: size,
                signed_at: checkpoint.signed_at,
                version: 1,
                signature: sig_bytes.to_vec(),
            };
            // The persisted signature must verify against the operator key.
            stored
                .verify(&self.identity.operator.verifying_key())
                .map_err(|e| {
                    LedgerError::NotAppended(format!(
                        "persisted checkpoint signature invalid: {e:?}"
                    ))
                })?;
            return Ok(stored);
        }
        Ok(checkpoint)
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
