//! PostgreSQL persistence for the transparency ledger.
//!
//! Events and checkpoints live in append-only tables (migration 019 in the
//! store's published schema set). The tree is recomputed from committed
//! events on demand: recomputation is O(n log n) per checkpoint, the
//! documented prototype trade-off for this research milestone.

use aorva_store::Store;
use sqlx::PgPool;

use crate::event::LedgerEvent;
use crate::proofs::LedgerCheckpoint;
use crate::tree::{leaf_node, MerkleTree};

#[derive(Debug)]
pub enum LedgerError {
    Sql(String),
    NotAppended(String),
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LedgerError::Sql(m) => write!(f, "ledger database error: {m}"),
            LedgerError::NotAppended(m) => write!(f, "ledger integrity: {m}"),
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

    /// Commit ONE event. Append-only semantics are enforced by allocating
    /// the next leaf index serialised per ledger id inside the INSERT.
    pub async fn commit(&self, event: &LedgerEvent) -> Result<u64, LedgerError> {
        let payload = hex(&event.leaf_payload());
        let (leaf_index,): (i64,) = sqlx::query_as(
            "INSERT INTO ledger_events(ledger_id, leaf_index, leaf_payload) \
             SELECT $1, COALESCE(MAX(leaf_index) + 1, 0), $2 \
             FROM ledger_events WHERE ledger_id = $1 \
             RETURNING leaf_index",
        )
        .bind(&self.identity.ledger_id)
        .bind(&payload)
        .fetch_one(&self.pool)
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

    /// Rebuild the tree from committed events and produce the next signed
    /// checkpoint at the tree's current size.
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
        Ok(LedgerCheckpoint::sign(
            &self.identity.ledger_id,
            root,
            size,
            signed_at,
            &self.identity.operator,
        ))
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
