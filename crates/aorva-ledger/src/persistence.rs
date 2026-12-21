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
use crate::proofs::{checkpoint_bytes, LedgerCheckpoint};
use crate::tree::{leaf_node, MerkleTree};

/// Rows for the populated-v20 upgrade procedure.
mod hist {
    /// (receipt_hash, job_id, evidence_digest, seq, leaf_payload, leaf_index,
    /// epoch, ledger_id) - a historical event joined with its receipt.
    pub type SourceRow = (String, String, String, i64, String, i64, i64, String);
    /// (receipt_hash, leaf_index, canonical_hex, leaf_payload, job_id, seq,
    /// epoch, ledger_id) - the validated reconstruction, ready to stash.
    pub type StashedRow = (String, i64, String, String, String, i64, i64, String);
}

/// The maintenance-mode advisory lock key (fixed constant, mirrored by
/// migration 025's definer): historical upgrade preparation and restoration
/// hold it for their WHOLE transaction, and every runtime append takes it
/// first, so the two are exclusively serialised - enforced, not expected
/// (review 11, P1).
pub const LEDGER_MAINTENANCE_LOCK: i64 = 618970019642690137;

/// A row of ledger_checkpoints as retrieved by checkpoint():
/// (root, signature, signed_at_epoch, canonical_payload, protocol_version).
type CheckpointRow = (String, String, Option<i64>, Option<String>, i64);

#[derive(Debug)]
pub enum LedgerError {
    Sql(String),
    NotAppended(String),
    UnknownReceipt,
    UnsupportedReceiptVersion,
    /// Refused while the durable historical-recovery state is not healthy
    /// (migration 026): runtime appends and checkpoints must not touch the
    /// ledger tree during an incomplete historical upgrade.
    MaintenanceWindow(String),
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
            LedgerError::MaintenanceWindow(m) => write!(f, "ledger maintenance: {m}"),
        }
    }
}

/// Map the authoritative definer's refusals to the typed ledger errors.
/// Every append and retry is routed through the definer (review 13 P0), so
/// its refusals are the system's refusals; the messages below mirror the
/// SQL exceptions verbatim.
fn map_definer_error(e: sqlx::Error) -> LedgerError {
    if let sqlx::Error::Database(db) = &e {
        let message = db.message();
        if message.contains("ledger recovery in progress") {
            return LedgerError::MaintenanceWindow(message.to_string());
        }
        if message.contains("unknown receipt") {
            return LedgerError::UnknownReceipt;
        }
        if message.contains("unsupported receipt protocol version") {
            return LedgerError::UnsupportedReceiptVersion;
        }
        if message.contains("not the designated ledger")
            || message.contains("no designated ledger identity configured")
        {
            return LedgerError::NotAppended(format!("append refused: {message}"));
        }
    }
    LedgerError::Sql(e.to_string())
}

/// Durable maintenance-state guard (review 12 HIGH, migration 026): runtime
/// ledger operations refuse while an incomplete historical recovery is in
/// progress. The marker persists ACROSS the prepare/complete transaction
/// boundary, so the guard covers the whole upgrade window, not just the
/// individual transactions. Older (pre-026) runtimes do not read this
/// marker; the documented procedure requires quiescing them before the
/// upgrade begins.
async fn ensure_recovery_healthy(executor: impl sqlx::PgExecutor<'_>) -> Result<(), LedgerError> {
    match sqlx::query_as::<_, (String,)>("SELECT state FROM ledger_recovery_state WHERE id = 1")
        .fetch_optional(executor)
        .await
    {
        Ok(Some((s,))) if s == "healthy" => Ok(()),
        Ok(Some((s,))) => Err(LedgerError::MaintenanceWindow(format!(
            "ledger recovery in progress (maintenance state {s}); \
             append and checkpoint operations are refused until restoration completes"
        ))),
        Ok(None) => Ok(()),
        // A pre-026 database has no recovery marker at all: the relation
        // itself is missing, which is healthy by absence (SQLSTATE 42P01).
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42P01") => Ok(()),
        Err(e) => Err(LedgerError::Sql(e.to_string())),
    }
}

/// The ledger's Ed25519 identity: a versioned identifier plus the operator
/// signing key held in trusted configuration (never provisioned from the
/// ledger's own tables).
#[derive(Clone)]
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

    /// Connect with an EXPLICIT database URL: used by review-13 restricted
    /// -session tests to exercise the authoritative boundary under the
    /// verification role's own privileges (the definer does every mutation;
    /// the Rust layer only reads).
    pub async fn connect_restricted(
        url: &str,
        identity: LedgerIdentity,
    ) -> Result<Self, LedgerError> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(url)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        Ok(Self { pool, identity })
    }

    /// Same delivery, but executed against an alternate pool URL (restricted
    /// credential probe for a given ledger identity).
    pub async fn commit_receipt_with_pool(
        &self,
        url: &str,
        receipt_hash: &str,
    ) -> Result<u64, LedgerError> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(url)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        let scoped = Self {
            pool,
            identity: self.identity.clone(),
        };
        let result = scoped.commit_receipt(receipt_hash).await;
        scoped.pool.close().await;
        result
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
    ///    supported protocol version 1 or 2;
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
    /// (versions 1 and 2; event/checkpoint framing stays version 1; RR release remains disabled).
    pub async fn commit_receipt(&self, receipt_hash: &str) -> Result<u64, LedgerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // One maintenance lock for the whole delivery (review 13 P0): the
        // health check below is held under the same lock the authoritative
        // definer re-acquires inside its own transaction (xact-level locks
        // are re-entrant), so recovery can never interleave between the
        // health check and the append.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(LEDGER_MAINTENANCE_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // Durable maintenance state (review 12 HIGH): refuse while an
        // incomplete historical recovery is in progress (typed error early;
        // the definer remains the authoritative refusal point under the lock).
        ensure_recovery_healthy(&mut *tx).await?;
        // Review 13 P0: there is NO application-layer fast path. Every
        // delivery - first append, idempotent retry, redundant-obligation
        // consumption - goes through the authoritative definer function,
        // which performs the maintenance, designation and recovery checks
        // and the obligation consumption under the installer's role.
        // The authoritative source: the persisted receipt row itself,
        // identified by its globally unique receipt hash.
        let row: Option<(String, String, String, i64, i64)> = sqlx::query_as(
            "SELECT job_id, evidence_digest, receipt_hash, seq, \
                    EXTRACT(EPOCH FROM verified_at)::bigint AS epoch \
             FROM verification_receipt \
             WHERE receipt_hash = $1 AND protocol_version IN (1,2)",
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
                .map_err(map_definer_error)?;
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
    /// root and signature. Creation is idempotent UNDER CONCURRENCY
    /// (review 10, P1): the freshly signed row is inserted with ON CONFLICT
    /// DO NOTHING first, then the STORED row is authoritatively retrieved
    /// and verified, so two racing requests at different timestamps both
    /// succeed and both return the SAME original checkpoint.
    ///
    /// A different root already persisted at the same size is a hard
    /// integrity error. Checkpoints written before migration 021 lack the
    /// signed metadata and are refused by the documented historical
    /// policy: they are never rewritten or re-signed, and the NULL columns
    /// keep them distinguishable (review 10, P0).
    pub async fn checkpoint(&self, signed_at: u64) -> Result<LedgerCheckpoint, LedgerError> {
        // Review 13 P0 (Medium): checkpoint creation holds the maintenance
        // lock for the ENTIRE operation - health check, authoritative event
        // snapshot and persistence - inside ONE transaction, so an
        // interleaved historical recovery cannot split the check from the
        // act (check-then-act race closed; the definer appends and the
        // repair procedures take the same lock, consistently as the FIRST
        // lock, with the per-ledger lock second).
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(LEDGER_MAINTENANCE_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(('x' || substr(md5($1), 1, 16))::bit(64)::bigint)",
        )
        .bind(&self.identity.ledger_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // Durable maintenance state (review 12 HIGH): refused while an
        // incomplete historical recovery is in progress - now atomically
        // with the snapshot and persistence under the same lock.
        ensure_recovery_healthy(&mut *tx).await?;
        let rows: Vec<(i64, String)> = sqlx::query_as(
            "SELECT leaf_index, leaf_payload FROM ledger_events \
             WHERE ledger_id = $1 ORDER BY leaf_index",
        )
        .bind(&self.identity.ledger_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        let mut events: Vec<(u64, String)> = Vec::with_capacity(rows.len());
        for (i, p) in rows {
            let idx = u64::try_from(i).map_err(|e| LedgerError::Sql(e.to_string()))?;
            events.push((idx, p));
        }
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
        // Race-safe first write: the freshly signed checkpoint claims the
        // (ledger, size) slot if it is free; a racing request loses quietly
        // and falls through to authoritative retrieval.
        let fresh = LedgerCheckpoint::sign(
            &self.identity.ledger_id,
            root,
            size,
            signed_at,
            &self.identity.operator,
        );
        sqlx::query(
            "INSERT INTO ledger_checkpoints(ledger_id, tree_size, root, signature, \
             signed_at, signed_at_epoch, canonical_payload, protocol_version) \
             VALUES ($1, $2, $3, $4, to_timestamp($5::bigint), $5, $6, 1) \
             ON CONFLICT (ledger_id, tree_size) DO NOTHING",
        )
        .bind(&self.identity.ledger_id)
        .bind(size as i64)
        .bind(hex(&fresh.root))
        .bind(hex(&fresh.signature))
        .bind(signed_at as i64)
        .bind(hex(&checkpoint_bytes(
            &self.identity.ledger_id,
            &root,
            size,
            signed_at,
        )))
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // Authoritative retrieval: the STORED row wins over the freshly
        // signed one in every race.
        let stored: Option<CheckpointRow> = sqlx::query_as(
            "SELECT root, signature, signed_at_epoch, canonical_payload, protocol_version \
             FROM ledger_checkpoints WHERE ledger_id = $1 AND tree_size = $2",
        )
        .bind(&self.identity.ledger_id)
        .bind(size as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        let Some((root_hex, sig_hex, stored_epoch, stored_canonical, stored_version)) = stored
        else {
            return Err(LedgerError::NotAppended(
                "checkpoint vanished after insert: database integrity failure".to_string(),
            ));
        };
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
            LedgerError::NotAppended(
                "historical checkpoint lacks signed metadata: recovery policy refuses retrieval \
                 and never re-signs a previously witnessed commitment; see \
                 docs/TRANSPARENCY_LEDGER.md (historical checkpoint recovery)"
                    .to_string(),
            )
        })?;
        let canonical_hex = stored_canonical.ok_or_else(|| {
            LedgerError::NotAppended(
                "historical checkpoint lacks canonical payload: recovery policy refuses retrieval \
                 and never re-signs a previously witnessed commitment; see \
                 docs/TRANSPARENCY_LEDGER.md (historical checkpoint recovery)"
                    .to_string(),
            )
        })?;
        // Identity: the stored canonical payload must be exactly the
        // canonical bytes of the stored fields, and the stored signature
        // must verify against the trusted operator key over those bytes.
        let recomputed = checkpoint_bytes(&self.identity.ledger_id, &root, size, epoch as u64);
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
        tx.commit()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        Ok(stored_checkpoint)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex_raw(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks(2) {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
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

/// The controlled artifact publication authority (review 14 P2): the
/// enforcement point for the release policy against ACTUAL bytes. The Rust
/// side performs no release-policy logic and no mutations of its own - it
/// calls the authoritative definers (`register_artifact`,
/// `request_publication`, `record_disclosure`, migration 029), which verify
/// the byte/hash binding, the release policy at the authorisation point, the
/// ledger-checkpoint coverage that binds the artifact to authenticated
/// execution evidence, the single-use permit, and re-checked eligibility at
/// the disclosure point. Decisions and disclosures are recorded separately.
pub struct PublicationAuthority {
    pool: sqlx::PgPool,
}

impl PublicationAuthority {
    pub fn connect(store: &Store) -> Self {
        Self {
            pool: store.pool_ref().clone(),
        }
    }

    pub fn from_pool(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    /// Connect with an explicit URL (the publication authority's restricted
    /// session: the tables carry no direct privileges for the role).
    pub async fn connect_restricted(url: &str) -> Result<Self, LedgerError> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(url)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        Ok(Self { pool })
    }

    /// Register artifact bytes into controlled storage. Refused unless the
    /// bytes are the canonical payload of a persisted protocol-1 checkpoint.
    pub async fn register_artifact(&self, hex_bytes: &str) -> Result<String, LedgerError> {
        let (hash,): (String,) = sqlx::query_as("SELECT register_artifact($1)")
            .bind(hex_bytes)
            .fetch_one(&self.pool)
            .await
            .map_err(map_definer_error)?;
        Ok(hash)
    }

    /// Request publication: evaluates the release policy at the authorisation
    /// point and returns the single-use permit.
    pub async fn request_publication(
        &self,
        job: &str,
        artifact_hash: &str,
    ) -> Result<String, LedgerError> {
        let (token,): (String,) = sqlx::query_as("SELECT request_publication($1, $2)")
            .bind(job)
            .bind(artifact_hash)
            .fetch_one(&self.pool)
            .await
            .map_err(map_definer_error)?;
        Ok(token)
    }

    /// Record the disclosure: consumes the single-use permit, re-checks
    /// current eligibility, and records the disclosure event separately.
    pub async fn record_disclosure(
        &self,
        job: &str,
        permit_token: &str,
        disclosed_by: &str,
    ) -> Result<String, LedgerError> {
        let (hash,): (String,) = sqlx::query_as("SELECT record_disclosure($1, $2, $3)")
            .bind(job)
            .bind(permit_token)
            .bind(disclosed_by)
            .fetch_one(&self.pool)
            .await
            .map_err(map_definer_error)?;
        Ok(hash)
    }

    // -------- Review 15 (P2): the corrected model-checkpoint boundary. -----
    //
    // The protected artifact is the ACTUAL TRAINED MODEL (the serialised
    // weights bytes), not the ledger checkpoint: the ledger checkpoint is
    // supporting audit evidence, and its signature is verified HERE against
    // the trusted-configuration operator key (review 15 P0: persisted
    // checkpoint presence is not signature authenticity).

    /// Register the actual trained model checkpoint bytes into controlled
    /// storage. Refused unless the bytes hash EXACTLY to the workload's
    /// authoritative settled artifact digest.
    pub async fn register_model_checkpoint(
        &self,
        job: &str,
        hex_checkpoint_bytes: &str,
    ) -> Result<String, LedgerError> {
        let (digest,): (String,) = sqlx::query_as("SELECT register_model_checkpoint($1, $2)")
            .bind(job)
            .bind(hex_checkpoint_bytes)
            .fetch_one(&self.pool)
            .await
            .map_err(map_definer_error)?;
        Ok(digest)
    }

    /// The publication authorisation point for the actual trained model
    /// checkpoint. VERIFY SIGNATURES FIRST: a persisted protocol-1 checkpoint
    /// covering the workload's effective passing receipt must verify against
    /// the TRUSTED CONFIGURATION operator key (review 15 P0 - persisted
    /// checkpoint presence is not signature authenticity); only then is the
    /// authoritative definer called to re-check eligibility, the three-way
    /// digest binding and receipt inclusion, and to issue the expiring
    /// single-use permit.
    /// Review 17: the authenticator needs only the operator's trusted PUBLIC
    /// verification key - the checkpoint signer keeps its private key, and
    /// this authentication identity verifies with the key configured from
    /// trusted configuration.
    pub async fn authorise_model_publication(
        &self,
        operator_verifying_key: &ed25519_dalek::VerifyingKey,
        ledger_id: &str,
        job: &str,
        artifact_hash: &str,
    ) -> Result<String, LedgerError> {
        use crate::tree::MerkleTree;
        use ed25519_dalek::Verifier;
        // Review 18 lock-order correction (on top of review 16): the ENTIRE
        // authorisation is one transaction, and the locks follow the SAME
        // global order the SQL definers use - LEDGER_MAINTENANCE (with the
        // durable recovery refusal) -> domain -> job - so the authoriser
        // never waits for a maintenance lock while a maintenance-bound
        // holder waits on a domain lock the authoriser holds.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(LEDGER_MAINTENANCE_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        ensure_recovery_healthy(&mut *tx).await?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock( \
                 hashtextextended('aorva_domain:population-v1', 0)), \
                 pg_advisory_xact_lock(hashtextextended('aorva_publication:' || $1, 0))",
        )
        .bind(job)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // The SINGLE authoritative receipt identity (the same selection the
        // release gate uses - migration 031's authoritative_receipt()).
        let Some((verdict, receipt_hash)) = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT verdict, receipt_hash FROM authoritative_receipt($1)",
        )
        .bind(job)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?
        else {
            return Err(LedgerError::NotAppended(
                "publication refused: no authoritative receipt is associated with the committed evidence digest"
                    .to_string(),
            ));
        };
        let Some(receipt_hash) = receipt_hash else {
            return Err(LedgerError::NotAppended(
                "publication refused: no authoritative receipt is associated with the committed evidence digest"
                    .to_string(),
            ));
        };
        if verdict != "pass" || receipt_hash.is_empty() {
            return Err(LedgerError::NotAppended(
                "publication refused: the authoritative receipt for the committed evidence is not an authenticated pass receipt"
                    .to_string(),
            ));
        }
        // Commitment of THAT SPECIFIC receipt in the designated ledger.
        let Some((leaf_index,)) = sqlx::query_as::<_, (i64,)>(
            "SELECT e.leaf_index FROM ledger_events e \
                 WHERE e.ledger_id = \
                   (SELECT ledger_id FROM ledger_designation WHERE id = 1) \
                 AND e.receipt_hash = $1",
        )
        .bind(&receipt_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?
        else {
            return Err(LedgerError::NotAppended(
                "publication refused: the authoritative receipt has not been committed to the designated ledger (no inclusion)"
                    .to_string(),
            ));
        };
        // The SIGNATURE verification and the MERKLE verification: the
        // covering protocol-1 checkpoint must verify against the trusted
        // operator key AND its signed root must equal the root of the
        // committed event prefix recomputed from the ledger's own event
        // bytes (the existing Merkle implementation; the recomputed prefix
        // IS the inclusion proof - review 16 P0: a tree size alone is not
        // inclusion). The events are read INSIDE the serialised transaction.
        // The Rust identity must BE the designated ledger: checkpoint_bytes
        // is bound to the ledger id, so a mixed identity would verify a
        // foreign ledger's commitment.
        let (designated,): (String,) =
            sqlx::query_as("SELECT ledger_id FROM ledger_designation WHERE id = 1")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| LedgerError::Sql(e.to_string()))?;
        if designated != ledger_id {
            return Err(LedgerError::NotAppended(
                "publication refused: the operator identity does not designate this ledger"
                    .to_string(),
            ));
        }
        let rows: Vec<(String, String, i64, i64)> = sqlx::query_as(
            "SELECT root, signature, tree_size, COALESCE(signed_at_epoch, 0) \
             FROM ledger_checkpoints \
             WHERE ledger_id = \
               (SELECT ledger_id FROM ledger_designation WHERE id = 1) \
             AND protocol_version = 1 AND tree_size > $1 \
             ORDER BY tree_size ASC LIMIT 8",
        )
        .bind(leaf_index)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        let verifying_key = operator_verifying_key;
        let mut accepted: Option<(i64, String)> = None;
        for (root_hex, sig_hex, size_raw, epoch) in &rows {
            let Some(root_bytes) = unhex(root_hex) else {
                continue;
            };
            let Some(sig_bytes) = unhex_raw(sig_hex) else {
                continue;
            };
            if sig_bytes.len() != 64 {
                continue;
            }
            let Ok(sig) = ed25519_dalek::Signature::from_slice(&sig_bytes) else {
                continue;
            };
            let Ok(size) = u64::try_from(*size_raw) else {
                continue;
            };
            let bytes = checkpoint_bytes(ledger_id, &root_bytes, size, *epoch as u64);
            if verifying_key.verify(&bytes, &sig).is_err() {
                continue;
            }
            // Merkle inclusion: recompute the committed prefix root from the
            // ledger's own event bytes and compare it with the SIGNED root.
            let events: Vec<(i64, String)> = sqlx::query_as(
                "SELECT leaf_index, leaf_payload FROM ledger_events \
                 WHERE ledger_id = \
                   (SELECT ledger_id FROM ledger_designation WHERE id = 1) \
                 AND leaf_index < $1 ORDER BY leaf_index",
            )
            .bind(size_raw)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
            if (events.len() as u64) != size {
                // A checkpoint beyond the committed prefix cannot be verified
                // against a full-tree recomputation; the ledger's checkpoints
                // snapshot exactly the committed prefix, so a mismatch is a
                // foreign checkpoint and is skipped.
                continue;
            }
            let mut tree = MerkleTree::new();
            let mut contiguous = true;
            for (k, payload_hex) in events.iter().enumerate() {
                if events[k].0 != k as i64 {
                    contiguous = false;
                    break;
                }
                let Some(payload) = unhex(payload_hex.1.as_str()) else {
                    contiguous = false;
                    break;
                };
                tree.push(payload);
            }
            if !contiguous {
                continue;
            }
            if tree.root(size) != Some(root_bytes) {
                continue;
            }
            accepted = Some((*size_raw, root_hex.clone()));
            break;
        }
        let Some((size, root_hex)) = accepted else {
            return Err(LedgerError::NotAppended(
                "publication refused: NO persisted checkpoint covering the authoritative receipt verifies against the trusted operator key with Merkle inclusion and prefix recomputation (unauthentic checkpoint)"
                    .to_string(),
            ));
        };
        // The AUTHENTICATED ACCEPTANCE RECORD: written by the trusted
        // verification boundary inside the same serialised transaction; the
        // SQL definer requires it, so a direct SQL caller cannot obtain a
        // permit without the Rust-side authentication (review 16 P0).
        sqlx::query(
            "SELECT accept_verified_checkpoint( \
               (SELECT ledger_id FROM ledger_designation WHERE id = 1), $1, $2, $3)",
        )
        .bind(size)
        .bind(&root_hex)
        .bind(&receipt_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_definer_error)?;
        // The authoritative definer: eligibility, three-way digest binding,
        // the SAME receipt identity's inclusion against the accepted
        // checkpoint, and the expiring single-use permit bound to the
        // receipt hash, checkpoint identity and artifact digest.
        let (token,): (String,) = sqlx::query_as("SELECT request_model_publication($1, $2)")
            .bind(job)
            .bind(artifact_hash)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_definer_error)?;
        tx.commit()
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
        Ok(token)
    }

    /// The ACTUAL EGRESS: consume the permit, re-check eligibility at the
    /// disclosure point and TRANSFER the trained model checkpoint bytes out
    /// of controlled storage through the controlled interface. There is no
    /// other path to the bytes.
    pub async fn record_model_disclosure(
        &self,
        job: &str,
        permit_token: &str,
        disclosed_by: &str,
    ) -> Result<String, LedgerError> {
        let (bytes,): (String,) = sqlx::query_as("SELECT record_model_disclosure($1, $2, $3)")
            .bind(job)
            .bind(permit_token)
            .bind(disclosed_by)
            .fetch_one(&self.pool)
            .await
            .map_err(map_definer_error)?;
        Ok(bytes)
    }

    /// The externally acknowledged outcome: a separate audited record
    /// (transfer_started -> confirmed_delivery). Distinct from the durable
    /// disclosure fact: an interrupted transfer stays potentially-disclosed
    /// until its outcome is established; the acknowledgement is recorded
    /// only after the external consumer reports receipt.
    pub async fn confirm_egress(&self, job: &str, permit_token: &str) -> Result<(), LedgerError> {
        sqlx::query("SELECT confirm_egress($1, $2)")
            .bind(job)
            .bind(permit_token)
            .execute(&self.pool)
            .await
            .map_err(map_definer_error)?;
        Ok(())
    }

    /// Conservative reconciliation of unresolved transfers: past the horizon
    /// the state becomes potentially_disclosed - the absence of an
    /// acknowledgement does NOT imply the absence of disclosure. Returns
    /// the number of records reconciled.
    pub async fn reconcile_egress(&self) -> Result<i64, LedgerError> {
        let (moved,): (i64,) = sqlx::query_as("SELECT reconcile_egress()")
            .fetch_one(&self.pool)
            .await
            .map_err(map_definer_error)?;
        Ok(moved)
    }
}

/// Populated-database upgrade procedure for version-20 databases (review
/// 10, P0). Migration 023's literal `ADD COLUMN event_canonical text NOT
/// NULL` cannot apply to a populated table (no default, no backfill in the
/// published migration) and published migrations are never rewritten, so
/// the documented compatibility procedure works around it WITHOUT weakening
/// or regenerating anything:
///
/// 1. [`prepare_populated_v20_upgrade`]: reconstruct every historical
///    event's canonical bytes from its AUTHORITATIVE receipt and validate
///    the reconstruction against the stored leaf payload. ANY divergence
///    fails explicitly with the offending receipt hash and NO change is
///    made. On success the validated rows are moved to a scratch table so
///    migration 023 applies to an empty ledger_events (its own NOT NULL/CHECK
///    then guarantees the shape for all future rows).
/// 2. Complete the upgrade with `Store::install_schema` (migrations 21-24
///    apply; migration 024's backfill temporarily records obligations for
///    the vacated receipts - the invariant is restored by step 3).
/// 3. [`complete_populated_v20_upgrade`]: re-insert the validated rows with
///    their reconstructed canonical bytes and ORIGINAL leaf indices, and
///    consume the temporarily-recorded obligations in the same transaction,
///    restoring E_L(r) + O_L(r) = 1 atomically. Idempotent: an empty
///    scratch table is a no-op.
pub async fn prepare_populated_v20_upgrade(pool: &sqlx::PgPool) -> Result<usize, LedgerError> {
    // The WHOLE procedure - validation, stash and delete - runs inside ONE
    // transaction holding the maintenance lock, which every runtime append
    // takes first: concurrent appends cannot slip events in between
    // validation and deletion (review 11, P1: enforced maintenance
    // boundary).
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LEDGER_MAINTENANCE_LOCK)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    let (populated,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ledger_events")
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    if populated == 0 {
        return Ok(0);
    }
    // Durable maintenance state (review 12 HIGH): the marker is set INSIDE
    // this transaction and survives its commit, so runtime appends and
    // checkpoints stay refused across the whole upgrade - migrations install
    // between prepare and complete.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ledger_recovery_state ( \
             id smallint PRIMARY KEY CHECK (id = 1), \
             state text NOT NULL CHECK (state IN ('healthy', 'preparing')), \
             updated_at timestamptz NOT NULL DEFAULT now())",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| LedgerError::Sql(e.to_string()))?;
    sqlx::query(
        "INSERT INTO ledger_recovery_state(id, state) VALUES (1, 'preparing') \
         ON CONFLICT (id) DO UPDATE SET state = 'preparing', updated_at = now()",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| LedgerError::Sql(e.to_string()))?;
    let rows: Vec<hist::SourceRow> = sqlx::query_as(
        "SELECT e.receipt_hash, r.job_id, r.evidence_digest, r.seq, e.leaf_payload, \
                e.leaf_index, EXTRACT(EPOCH FROM r.verified_at)::bigint AS epoch, e.ledger_id \
         FROM ledger_events e JOIN verification_receipt r ON r.receipt_hash = e.receipt_hash \
         WHERE EXTRACT(EPOCH FROM r.verified_at)::bigint IS NOT NULL",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| LedgerError::Sql(e.to_string()))?;
    let (orphans,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM ledger_events e WHERE NOT EXISTS ( \
           SELECT 1 FROM verification_receipt r WHERE r.receipt_hash = e.receipt_hash)",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| LedgerError::Sql(e.to_string()))?;
    if orphans > 0 {
        return Err(LedgerError::NotAppended(format!(
            "{orphans} historical event(s) reference receipts that no longer exist; \
             reconstruction is impossible and the upgrade would fail explicitly - \
             resolve the orphaned events with an operator procedure before repairing"
        )));
    }
    // Validation BEFORE any change: reconstruct, compare with the stored
    // leaf payload.
    let mut validated: Vec<hist::StashedRow> = Vec::new();
    for (receipt_hash, job_id, evidence_digest, seq, stored_leaf, leaf_index, epoch, ledger_id) in
        rows
    {
        let event = LedgerEvent::new(
            &job_id,
            &evidence_digest,
            &receipt_hash,
            seq,
            epoch as u64,
            "receipt-recorded",
        )
        .map_err(|e| {
            LedgerError::NotAppended(format!(
                "historical event for receipt {receipt_hash} cannot be reconstructed: {e:?}"
            ))
        })?;
        let payload = hex(&event.leaf_payload());
        if payload != stored_leaf {
            return Err(LedgerError::NotAppended(format!(
                "historical event for receipt {receipt_hash} does not match its receipt: \
                 reconstruction hash diverges from the stored leaf commitment; refusing to repair"
            )));
        }
        validated.push((
            receipt_hash,
            leaf_index,
            hex(&event.canonical_bytes()),
            stored_leaf,
            job_id,
            seq,
            epoch,
            ledger_id,
        ));
    }
    // Stash into a scratch table (idempotent-prepare guard) and vacate.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ledger_events_upgrade20_scratch ( \
             ledger_id text NOT NULL, leaf_index bigint NOT NULL, \
             leaf_payload text NOT NULL CHECK (leaf_payload ~ '^[0-9a-f]{64}$'), \
             receipt_hash text NOT NULL, event_payload_hex text NOT NULL, \
             job_id text NOT NULL, seq bigint NOT NULL, epoch bigint NOT NULL)",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| LedgerError::Sql(e.to_string()))?;
    let (already,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ledger_events_upgrade20_scratch")
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    if already > 0 {
        return Err(LedgerError::NotAppended(
            "a previous prepare already stashed upgrade rows; complete the upgrade with \
             complete_populated_v20_upgrade instead of preparing twice"
                .to_string(),
        ));
    }
    for (receipt_hash, leaf_index, canonical_hex, leaf_payload, job_id, seq, epoch, ledger_id) in
        &validated
    {
        sqlx::query(
            "INSERT INTO ledger_events_upgrade20_scratch(ledger_id, leaf_index, leaf_payload, \
                receipt_hash, event_payload_hex, job_id, seq, epoch) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(ledger_id)
        .bind(leaf_index)
        .bind(leaf_payload)
        .bind(receipt_hash)
        .bind(canonical_hex)
        .bind(job_id)
        .bind(seq)
        .bind(epoch)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    }
    sqlx::query("DELETE FROM ledger_events")
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    Ok(validated.len())
}

/// Phase 3 of the populated-database upgrade: restore the validated
/// historical events with their reconstructed canonical bytes and ORIGINAL
/// leaf indices, consuming the temporarily-backfilled obligations in the
/// same transaction. Idempotent; the scratch table is dropped on success.
pub async fn complete_populated_v20_upgrade(pool: &sqlx::PgPool) -> Result<usize, LedgerError> {
    // Exclusive with appends and with prepare (review 11, P1).
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LEDGER_MAINTENANCE_LOCK)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    let (has_scratch,): (bool,) =
        sqlx::query_as("SELECT to_regclass('ledger_events_upgrade20_scratch') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
    if !has_scratch {
        // Defensive: a stale 'preparing' marker with no scratch table means
        // the procedure finished (or never had rows); restore runtime health
        // so the ledger is not wedged (review 12 HIGH).
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS ledger_recovery_state ( \
                 id smallint PRIMARY KEY CHECK (id = 1), \
                 state text NOT NULL CHECK (state IN ('healthy', 'preparing')), \
                 updated_at timestamptz NOT NULL DEFAULT now())",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        sqlx::query(
            "INSERT INTO ledger_recovery_state(id, state) VALUES (1, 'healthy') \
             ON CONFLICT (id) DO UPDATE SET state = 'healthy', updated_at = now()",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        return Ok(0);
    }
    // Designation-scoped restoration: the obligation of a restored event is
    // consumed ONLY when the event's ledger IS the designated one; an event
    // restored into a historical NON-designated ledger keeps its obligation,
    // so the designated ledger's invariant E_L(r) + O_L(r) = 1 holds after
    // restoration (review 11, P1: wrong-ledger historical commitments).
    // Refusing while unset keeps the invariant well-defined.
    let designated: Option<(String,)> =
        sqlx::query_as("SELECT ledger_id FROM ledger_designation WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| LedgerError::Sql(e.to_string()))?;
    let Some((designated_id,)) = designated else {
        return Err(LedgerError::NotAppended(
            "restoration requires the designated ledger identity to be configured first: \
             the receipt-to-ledger invariant cannot be established for an unknown ledger"
                .to_string(),
        ));
    };
    let rows: Vec<(String, i64, String, String, String)> = sqlx::query_as(
        "SELECT ledger_id, leaf_index, leaf_payload, receipt_hash, event_payload_hex \
         FROM ledger_events_upgrade20_scratch ORDER BY ledger_id, leaf_index",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| LedgerError::Sql(e.to_string()))?;
    let count = rows.len();
    for (ledger_id, leaf_index, leaf_payload, receipt_hash, canonical_hex) in rows {
        sqlx::query(
            "INSERT INTO ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash, \
                event_canonical) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&ledger_id)
        .bind(leaf_index)
        .bind(&leaf_payload)
        .bind(&receipt_hash)
        .bind(&canonical_hex)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
        // Consume the obligation only for designated-ledger restorations.
        if ledger_id == designated_id {
            sqlx::query("DELETE FROM ledger_outbox WHERE receipt_hash = $1")
                .bind(&receipt_hash)
                .execute(&mut *tx)
                .await
                .map_err(|e| LedgerError::Sql(e.to_string()))?;
        }
    }
    sqlx::query("DROP TABLE ledger_events_upgrade20_scratch")
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    // The historical upgrade is complete: restore runtime health atomically
    // with the restoration (review 12 HIGH).
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ledger_recovery_state ( \
             id smallint PRIMARY KEY CHECK (id = 1), \
             state text NOT NULL CHECK (state IN ('healthy', 'preparing')), \
             updated_at timestamptz NOT NULL DEFAULT now())",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| LedgerError::Sql(e.to_string()))?;
    sqlx::query(
        "INSERT INTO ledger_recovery_state(id, state) VALUES (1, 'healthy') \
         ON CONFLICT (id) DO UPDATE SET state = 'healthy', updated_at = now()",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| LedgerError::Sql(e.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| LedgerError::Sql(e.to_string()))?;
    Ok(count)
}
