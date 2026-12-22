//! SQLx-backed authoritative store for the aorva privacy domain.
//! Experimental: executes the reference schema from storage/schema.sql on the
//! connected database. Reconciliation values remain trusted operator inputs;
//! accountant evidence is not validated here. Use only on disposable or
//! operator-controlled databases with synthetic or approved data.
#![forbid(unsafe_code)]
pub mod signing;
/// Test resource lifecycle: tracked test resources, the safe abandoned-
/// resource sweep and the cluster-capacity preflight (review 19).
pub mod test_resources;

/// The administrative base URL pointing at the shared `postgres` database
/// on the same server, for cluster-level maintenance (test-resource sweeps).
pub fn test_admin_base(url: &str) -> String {
    let scheme_end = url.find("://").map(|i| i + 3).unwrap_or(0);
    let (scheme, rest) = url.split_at(scheme_end);
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    format!("{scheme}{authority}/postgres")
}
use sqlx::postgres::PgPoolOptions;
use sqlx::{raw_sql, PgPool, Row};

/// Budget state of a workload, mirroring the SQL domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Reserved,
    Running,
    Cancelled,
    Uncertain,
    Committed,
    ChargedUncertain,
}

fn parse_state(s: &str) -> Result<String, Error> {
    match s {
        "reserved" | "running" | "cancelled" | "uncertain" | "committed" | "charged_uncertain" => {
            Ok(s.to_string())
        }
        other => Err(Error::Db(format!("unknown state {other}"))),
    }
}

/// Review 35 (migration 038): the structured outcome of ONE authoritative
/// admission decision (`admit_signed_receipt`). A successfully retained
/// objection is a DISTINCT outcome - deliberately not an error and not an
/// ordinary database failure - and admitted, replayed and duplicate states
/// are separately observable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionOutcome {
    /// The accepted-receipt obligation was created.
    Accepted,
    /// The receipt hash is already an accepted receipt (replay identity:
    /// idempotent, no state change).
    AcceptedReplay,
    /// The verified adverse receipt was refused stale and its verbatim
    /// authenticated envelope was retained as a NEW journal row.
    RetainedNew,
    /// The identical objection was ALREADY retained (replay resistance: the
    /// journal is unchanged).
    RetainedDuplicate,
}

/// Map the definer's structured outcome string onto the enum; an unknown
/// string is a genuine database/protocol error, never a retention.
fn admission_outcome(outcome: &str) -> Result<AdmissionOutcome, Error> {
    match outcome {
        "accepted" => Ok(AdmissionOutcome::Accepted),
        "accepted_replay" => Ok(AdmissionOutcome::AcceptedReplay),
        "retained_new" => Ok(AdmissionOutcome::RetainedNew),
        "retained_duplicate" => Ok(AdmissionOutcome::RetainedDuplicate),
        other => Err(Error::Db(format!("unknown admission outcome: {other}"))),
    }
}

/// Errors are typed at the SQL boundary; anything unmapped is reported verbatim.
#[derive(Debug)]
pub enum Error {
    Invalid,
    Conflict,
    Exhausted,
    Missing,
    Transition,
    /// The operator verification key is not configured in trusted config.
    NotConfigured,
    /// Start token has expired.
    Expired,
    /// A receipt declares a receipt protocol version without defined
    /// parsing and validation rules; never interpreted under version-1
    /// semantics.
    UnsupportedProtocol,
    /// A versioned or RR-profile report was submitted to legacy evidence parsing.
    UnsupportedEvidenceProtocol,
    /// Specific refusal from the RR signed-evidence/artifact boundary.
    RrVerification(signing::rr::VerificationError),
    /// Specific refusal from RR v2 receipt authentication.
    RrReceipt(signing::rr::receipt::ReceiptError),
    Db(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Invalid => write!(f, "invalid budget or digest"),
            Error::Conflict => write!(f, "conflicting retry"),
            Error::Exhausted => write!(f, "reservation denied (cap or frozen domain)"),
            Error::Missing => write!(f, "unknown job"),
            Error::Transition => write!(f, "transition denied"),
            Error::NotConfigured => write!(f, "operator verification key not configured"),
            Error::Expired => write!(f, "start token expired"),
            Error::UnsupportedProtocol => write!(f, "unsupported receipt protocol version"),
            Error::UnsupportedEvidenceProtocol => write!(f, "unsupported legacy evidence protocol"),
            Error::RrVerification(reason) => write!(f, "RR verification refused: {reason:?}"),
            Error::RrReceipt(reason) => write!(f, "RR receipt refused: {reason:?}"),
            Error::Db(m) => write!(f, "database error: {m}"),
        }
    }
}

impl std::error::Error for Error {}

fn pg_i64(v: u64) -> Result<i64, Error> {
    i64::try_from(v).map_err(|_| Error::Invalid)
}

fn valid_digest(s: &str) -> Result<(), Error> {
    if s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

fn map_db(e: sqlx::Error) -> Error {
    if let sqlx::Error::Database(db) = &e {
        let msg = db.message().to_string();
        if msg.contains("invalid budget") {
            return Error::Invalid;
        }
        if msg.contains("conflicting retry") {
            return Error::Conflict;
        }
        if msg.contains("reservation denied") {
            return Error::Exhausted;
        }
        if msg.contains("transition denied") {
            return Error::Transition;
        }
        if msg.contains("query returned no rows") {
            return Error::Missing;
        }
    }
    Error::Db(e.to_string())
}

/// Trusted configuration of the store process. The operator verification key
/// lives here, NOT in reconciliation arguments: callers cannot choose the
/// trust root, they can only operate a store whose trust root the operator
/// provisioned.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Hex-encoded Ed25519 verifying key of the operator.
    pub operator_vk_hex: String,
    /// Hex-encoded Ed25519 verifying key of the independent verifier. Receipt
    /// ingestion requires it; anchored here so receipts cannot choose their
    /// own trust root.
    pub verifier_vk_hex: Option<String>,
}

/// Pools connections against one database holding the single population.
pub struct Store {
    pool: PgPool,
    operator_vk: Option<ed25519_dalek::VerifyingKey>,
    verifier_vk: Option<String>,
}

/// Extract the receipt signature hex from the envelope; persisted so the
/// ledger milestone can re-verify without the generating process.
fn hex_envelope_sig(envelope_json: &str) -> Result<String, Error> {
    use serde_json::Value;
    let env: Value = serde_json::from_str(envelope_json).map_err(|_| Error::Invalid)?;
    env.get("receipt_sig_hex")
        .and_then(|x| x.as_str())
        .map(|x| x.to_string())
        .ok_or(Error::Invalid)
}

/// Shared execution-time token window checks: internal window consistency,
/// expiry, and future-dating beyond clock skew.
fn validate_window(payload: &signing::StartTokenPayload, now: u64) -> Result<(), Error> {
    if payload.exp <= payload.iat {
        return Err(Error::Invalid);
    }
    if now >= payload.exp {
        return Err(Error::Expired);
    }
    if payload.iat > now + TOKEN_CLOCK_SKEW_SECS {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Wall-clock allowance for token dating at the execution boundary.
pub const TOKEN_CLOCK_SKEW_SECS: u64 = 300;

/// Versioned schema migrations, applied in ascending order by
/// [`Store::install_schema`]. New DDL lands as the next numbered file.
const MIGRATIONS: &[(i64, &str)] = &[
    (
        1,
        include_str!("../../../storage/migrations/001_baseline.sql"),
    ),
    (
        2,
        include_str!("../../../storage/migrations/002_evidence_digest_format.sql"),
    ),
    (
        3,
        include_str!("../../../storage/migrations/003_execution_authorisation.sql"),
    ),
    (
        4,
        include_str!("../../../storage/migrations/004_verification_receipts.sql"),
    ),
    (
        5,
        include_str!("../../../storage/migrations/005_least_privilege.sql"),
    ),
    (
        6,
        include_str!("../../../storage/migrations/006_authoritative_boundary.sql"),
    ),
    (
        7,
        include_str!("../../../storage/migrations/007_start_claims.sql"),
    ),
    (
        8,
        include_str!("../../../storage/migrations/008_receipt_semantics.sql"),
    ),
    (
        9,
        include_str!("../../../storage/migrations/009_signed_receipts.sql"),
    ),
    (
        10,
        include_str!("../../../storage/migrations/010_race_safe_roles.sql"),
    ),
    (
        11,
        include_str!("../../../storage/migrations/011_test_account_remediation.sql"),
    ),
    (
        12,
        include_str!("../../../storage/migrations/012_compliance_receipts.sql"),
    ),
    (
        13,
        include_str!("../../../storage/migrations/013_definer_hardening.sql"),
    ),
    (
        14,
        include_str!("../../../storage/migrations/014_locked_receipt_ingestion.sql"),
    ),
    (
        15,
        include_str!("../../../storage/migrations/015_receipt_canonical_persistence.sql"),
    ),
    (
        16,
        include_str!("../../../storage/migrations/016_migration_checksums.sql"),
    ),
    (
        17,
        include_str!("../../../storage/migrations/017_receipt_integrity.sql"),
    ),
    (
        18,
        include_str!("../../../storage/migrations/018_release_check_privileges.sql"),
    ),
    (
        19,
        include_str!("../../../storage/migrations/019_transparency_ledger.sql"),
    ),
    (
        20,
        include_str!("../../../storage/migrations/020_ledger_authoritative_appends.sql"),
    ),
    (
        21,
        include_str!("../../../storage/migrations/021_checkpoint_canonical_persistence.sql"),
    ),
    (
        22,
        include_str!("../../../storage/migrations/022_receipt_ledger_outbox.sql"),
    ),
    (
        23,
        include_str!("../../../storage/migrations/023_authoritative_ledger_append.sql"),
    ),
    (
        24,
        include_str!("../../../storage/migrations/024_ledger_designation_and_backfill.sql"),
    ),
    (
        25,
        include_str!(
            "../../../storage/migrations/025_structural_validation_and_scoped_backfill.sql"
        ),
    ),
    (
        26,
        include_str!(
            "../../../storage/migrations/026_durable_maintenance_and_designation_reconciliation.sql"
        ),
    ),
    (
        27,
        include_str!("../../../storage/migrations/027_trusted_ledger_administration.sql"),
    ),
    (
        28,
        include_str!("../../../storage/migrations/028_race_safe_trusted_administration.sql"),
    ),
    (
        29,
        include_str!("../../../storage/migrations/029_controlled_artifact_publication.sql"),
    ),
    (
        30,
        include_str!("../../../storage/migrations/030_corrected_controlled_publication.sql"),
    ),
    (
        31,
        include_str!("../../../storage/migrations/031_enforced_publication_boundary.sql"),
    ),
    (
        32,
        include_str!("../../../storage/migrations/032_publication_boundary_closure.sql"),
    ),
    (
        33,
        include_str!("../../../storage/migrations/033_service_identity_separation.sql"),
    ),
    (
        34,
        include_str!("../../../storage/migrations/034_rr_profile_gate.sql"),
    ),
    (
        35,
        include_str!("../../../storage/migrations/035_review29_receipt_ordering.sql"),
    ),
    (
        36,
        include_str!("../../../storage/migrations/036_review30_receipt_selection_and_currency.sql"),
    ),
    (
        37,
        include_str!("../../../storage/migrations/037_review32_retained_stale_adverse.sql"),
    ),
    (
        38,
        include_str!("../../../storage/migrations/038_review33_retained_refusal_architecture.sql"),
    ),
    (
        39,
        include_str!("../../../storage/migrations/039_review35_authoritative_admission.sql"),
    ),
    (
        40,
        include_str!("../../../storage/migrations/040_review36_legacy_admission_revoke.sql"),
    ),
    (
        41,
        include_str!("../../../storage/migrations/041_rr_v2_settlement.sql"),
    ),
    (
        42,
        include_str!("../../../storage/migrations/042_rr_v2_receipt_admission.sql"),
    ),
    (
        43,
        include_str!("../../../storage/migrations/043_rr_locked_start.sql"),
    ),
    (
        44,
        include_str!("../../../storage/migrations/044_rr_start_revocation.sql"),
    ),
    (
        45,
        include_str!("../../../storage/migrations/045_rr_incident_containment.sql"),
    ),
    (
        46,
        include_str!("../../../storage/migrations/046_rr_publication_policy.sql"),
    ),
];

fn backoff_ms(attempt: u32) -> u64 {
    40 * u64::from(attempt + 1)
}

impl Store {
    /// Connect with a bounded pool. Call [`Store::install_schema`] and
    /// [`Store::seed`] on a fresh database before use.
    pub async fn connect(url: &str, max_connections: u32) -> sqlx::Result<Self> {
        PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(url)
            .await
            .map(|pool| Self {
                pool,
                operator_vk: None,
                verifier_vk: None,
            })
    }

    /// Connect with the operator trust root anchored in configuration. The key
    /// is parsed here, at the trust boundary, so an invalid key fails loudly.
    pub async fn connect_with_config(
        url: &str,
        max_connections: u32,
        config: &StoreConfig,
    ) -> sqlx::Result<Self> {
        let vk = signing::vk_from_hex(&config.operator_vk_hex).map_err(|_| {
            sqlx::Error::Configuration("AORVA operator key: invalid ed25519 hex".into())
        })?;
        if let Some(vk_hex) = &config.verifier_vk_hex {
            signing::vk_from_hex(vk_hex).map_err(|_| {
                sqlx::Error::Configuration("AORVA verifier key: invalid ed25519 hex".into())
            })?;
        }
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(url)
            .await?;
        Ok(Self {
            pool,
            operator_vk: Some(vk),
            verifier_vk: config.verifier_vk_hex.clone(),
        })
    }

    /// Test and tooling access to the pool for direct SQL assertions.
    pub fn pool_ref(&self) -> &sqlx::PgPool {
        &self.pool
    }

    /// Apply versioned schema migrations (storage/migrations/*.sql, ascending).
    /// Idempotent: applied versions are recorded in schema_migrations; an
    /// install predating the migration runner is stamped at the baseline
    /// version. Each migration runs inside its own transaction.
    pub async fn install_schema(&self) -> sqlx::Result<()> {
        // Concurrent startup across DIFFERENT databases cannot share the
        // per-database advisory lock, and CREATE ROLE is a cluster-level
        // object: collisions surface as transient unique_violation errors.
        // Retry with backoff until the version table is complete or the
        // attempt budget is exhausted; a retry after a competing runner has
        // advanced finds the pending set smaller and converges.
        // Bookkeeping precedes everything: a database installed by an
        // earlier store version has a schema_migrations WITHOUT the checksum
        // column, and recording a pending migration's checksum must not fail
        // before migration 016 (which formalises the column) is reached.
        self.upgrade_bookkeeping().await?;
        // Fail-closed ordering: the RECORDED history is verified BEFORE any
        // new migration is applied, so a divergent published migration or a
        // broken version history aborts the install before new changes land.
        self.verify_publications().await?;
        for attempt in 0..6u32 {
            match self.install_schema_once().await {
                Ok(()) => return self.verify_publications().await,
                Err(e) => {
                    let current = self.max_applied_version().await.unwrap_or(0);
                    if current as usize >= MIGRATIONS.len() {
                        // The version table looks complete: surface the real
                        // reason (a verification refusal) rather than the
                        // stale transient error.
                        return self.verify_publications().await;
                    }
                    if attempt + 1 == 6 {
                        return Err(e);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(backoff_ms(attempt))).await;
                }
            }
        }
        self.verify_publications().await
    }

    /// Bring the schema_migrations table up to the current bookkeeping shape:
    /// the checksum column exists on every database this version can record
    /// into. Installer-owned bookkeeping DDL, idempotent, not a published
    /// migration.
    async fn upgrade_bookkeeping(&self) -> sqlx::Result<()> {
        if !sqlx::query_scalar::<_, bool>(
            "SELECT to_regclass('public.schema_migrations') IS NOT NULL AS ok",
        )
        .fetch_one(&self.pool)
        .await?
        {
            // Fresh database: the installer creates the bookkeeping table in
            // its current shape before applying the first migration.
            return Ok(());
        }
        sqlx::query("ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum text")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Highest recorded migration version (0 when unset).
    async fn max_applied_version(&self) -> sqlx::Result<i64> {
        let row: (i64,) = sqlx::query_as("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.0)
    }

    /// One serialised pass; returns Ok when no pending migrations remain.
    async fn install_schema_once(&self) -> sqlx::Result<()> {
        // Concurrent startup: every step runs inside a transaction holding
        // the migration advisory lock; the version table is re-read AFTER the
        // lock so competing runners serialise and each migration lands
        // exactly once.
        loop {
            let mut tx = self.pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('aorva_schema_migrations'))")
                .execute(&mut *tx)
                .await?;
            raw_sql(
                "CREATE TABLE IF NOT EXISTS schema_migrations \
                 (version bigint PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(), \
                 checksum text)",
            )
            .execute(&mut *tx)
            .await?;
            let legacy: bool =
                sqlx::query("SELECT to_regclass('public.privacy_domain') IS NOT NULL AS ok")
                    .fetch_one(&mut *tx)
                    .await?
                    .get("ok");
            let current: Option<i64> =
                sqlx::query("SELECT MAX(version) AS v FROM schema_migrations")
                    .fetch_one(&mut *tx)
                    .await?
                    .get("v");
            if legacy && current.is_none() {
                sqlx::query("INSERT INTO schema_migrations(version) VALUES (1)")
                    .execute(&mut *tx)
                    .await?;
            }
            let current: i64 =
                sqlx::query("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations")
                    .fetch_one(&mut *tx)
                    .await?
                    .get("v");
            let next = MIGRATIONS.iter().find(|(v, _)| *v > current).copied();
            match next {
                Some((version, sql)) => {
                    raw_sql(sql).execute(&mut *tx).await?;
                    sqlx::query("INSERT INTO schema_migrations(version, checksum) VALUES ($1, $2)")
                        .bind(version)
                        .bind(signing::digest_hex(sql.as_bytes()))
                        .execute(&mut *tx)
                        .await?;
                    tx.commit().await?;
                }
                None => {
                    tx.commit().await?;
                    break;
                }
            }
        }
        Ok(())
    }

    /// Checksum policy (migration 016): a recorded version must match its
    /// published file bytes; a recorded version without a file is a
    /// divergent schema; a legacy NULL checksum is backfilled once. ALWAYS
    /// runs at the end of [`install_schema`], even when the version table is
    /// already complete, so a divergent published migration can never be
    /// masked by the fast path.
    async fn verify_publications(&self) -> sqlx::Result<()> {
        if !sqlx::query_scalar::<_, bool>(
            "SELECT to_regclass('public.schema_migrations') IS NOT NULL AS ok",
        )
        .fetch_one(&self.pool)
        .await?
        {
            // Fresh database: nothing recorded yet; the table appears when
            // migrations start landing.
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        let recorded_versions: Vec<i64> =
            sqlx::query("SELECT version FROM schema_migrations ORDER BY version")
                .fetch_all(&mut *tx)
                .await?
                .into_iter()
                .map(|r| r.get::<i64, _>("version"))
                .collect();
        // Contiguous version history: the recorded set must be exactly
        // 1..=max; holes mean an install that skipped or lost a migration.
        if !recorded_versions
            .iter()
            .enumerate()
            .all(|(i, v)| *v == i as i64 + 1)
        {
            return Err(sqlx::Error::Configuration(Box::<dyn std::error::Error + Send + Sync>::from(
                format!(
                    "schema_migrations versions must form a contiguous prefix (1..=max); got {recorded_versions:?}"
                ),
            )));
        }
        let recorded: Vec<(i64, Option<String>)> =
            sqlx::query_as("SELECT version, checksum FROM schema_migrations ORDER BY version")
                .fetch_all(&mut *tx)
                .await?;
        for (version, checksum) in &recorded {
            let Some((_, sql)) = MIGRATIONS.iter().find(|(v, _)| v == version) else {
                return Err(sqlx::Error::Configuration(Box::<dyn std::error::Error + Send + Sync>::from(
                    format!(
                        "migration {version} recorded in schema_migrations but absent from the published set"
                    ),
                )));
            };
            let want = signing::digest_hex(sql.as_bytes());
            match checksum {
                None => {
                    sqlx::query("UPDATE schema_migrations SET checksum = $1 WHERE version = $2")
                        .bind(&want)
                        .bind(version)
                        .execute(&mut *tx)
                        .await?;
                }
                Some(have) if *have == want => {}
                Some(_) => {
                    return Err(sqlx::Error::Configuration(Box::<dyn std::error::Error + Send + Sync>::from(
                        format!(
                            "migration {version} diverges from its published checksum: history is immutable, corrections land as new migrations"
                        ),
                    )));
                }
            }
        }
        tx.commit().await
    }

    /// The published migration table, exposed verbatim for compatibility
    /// fixtures that must reconstruct historical database states.
    pub fn published_migrations() -> &'static [(i64, &'static str)] {
        MIGRATIONS
    }

    /// Bootstrap the single population (operator-controlled, immutable policy).
    pub async fn seed(&self, cap_e: u64, cap_d: u64, policy: &str) -> Result<(), Error> {
        // Bootstrap conflict rejection: an existing configuration is either
        // identical (no-op) or this call is an operator error.
        let existing: Option<(String, String)> = sqlx::query_as(
            "SELECT policy, cap_e::text || '|' || cap_d::text \
             FROM privacy_domain WHERE id = 'population-v1'",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db)?;
        let want_caps = format!("{}|{}", pg_i64(cap_e)?, pg_i64(cap_d)?);
        if let Some((have_policy, have_caps)) = existing {
            if have_policy != policy || have_caps != want_caps {
                return Err(Error::Db(
                    "conflicting bootstrap configuration: domain already seeded with different caps or policy".into(),
                ));
            }
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO privacy_domain (id, policy, cap_e, cap_d)
             VALUES ('population-v1', $1, $2::numeric, $3::numeric)",
        )
        .bind(policy)
        .bind(pg_i64(cap_e)?)
        .bind(pg_i64(cap_d)?)
        .execute(&self.pool)
        .await
        .map_err(map_db)?;
        Ok(())
    }

    /// Designate THE transparency ledger identity (trusted configuration
    /// stored in the database; administrative path only). The ledger's
    /// definer append refuses commitments made in the name of any other
    /// ledger, and refuses everything while no designation exists, so
    /// receipt-to-ledger obligations can only ever be discharged by the
    /// designated ledger (review 10: designated-ledger binding). A
    /// conflicting later designation is refused: historical commitments are
    /// pinned to the ledger identity they were made under.
    pub async fn designate_ledger(&self, ledger_id: &str) -> Result<(), Error> {
        if ledger_id.is_empty() || ledger_id.len() > 128 {
            return Err(Error::Invalid);
        }
        // Migration 026 supersedes the bare designation INSERT with a
        // reconciling definer: the obligation set is settled transactionally
        // at first configuration (redundant obligations removed, missing
        // ones created), and designation is refused while an incomplete
        // historical recovery is in progress. Identical re-designation is
        // the idempotent no-op (false return); divergence is refused.
        let fresh: (bool,) = sqlx::query_as("SELECT designate_ledger($1)")
            .bind(ledger_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Db(e.to_string()))?;
        let _ = fresh;
        Ok(())
    }

    /// Reserve a workload budget. Idempotent on identical (job, config, budget).
    pub async fn reserve(
        &self,
        job: &str,
        config_digest: &str,
        budget_e: u64,
        budget_d: u64,
    ) -> Result<String, Error> {
        valid_digest(config_digest)?;
        let state: String =
            sqlx::query("SELECT reserve_job($1, $2, $3::numeric, $4::numeric) AS state")
                .bind(job)
                .bind(config_digest)
                .bind(pg_i64(budget_e)?)
                .bind(pg_i64(budget_d)?)
                .fetch_one(&self.pool)
                .await
                .map_err(map_db)?
                .get("state");
        parse_state(&state)
    }

    /// start | cancel | uncertain | charge_uncertain.
    ///
    /// For the pinned RR profile, an explicit running-to-uncertain decision
    /// freezes the whole domain and retains the full hold. A later explicit
    /// charge_uncertain moves that hold to spent without thawing the domain.
    /// RR recovery actions accept no evidence claims.
    ///
    /// `reconcile` is NOT accepted here: reconciliation requires the verified
    /// execution-binding chain (operator token -> pinned worker key ->
    /// worker-signed evidence) and is exposed only through
    /// [`Store::reconcile_with_evidence`]. There is no unsigned path through
    /// this API, and the SQL boundary rejects evidence-less reconciles too.
    pub async fn transition(
        &self,
        job: &str,
        action: &str,
        reported_e: Option<u64>,
        reported_d: Option<u64>,
        artifact: Option<&str>,
    ) -> Result<String, Error> {
        if action == "reconcile" {
            return Err(Error::Invalid);
        }
        if action == "start" {
            // Execution REQUIRES a bound, operator-signed authorisation (see
            // start_execution). A plain start would decouple the state
            // machine from the authorisation the reconciliation later settles.
            return Err(Error::Transition);
        }
        self.do_transition(
            job, action, reported_e, reported_d, artifact, None, None, None,
        )
        .await
    }

    /// Atomically bind a UNIQUE execution authorisation to a reserved
    /// workload and move it to running. The operator-signed token is verified
    /// against the configured trust root at binding time; its canonical
    /// payload digest is persisted, and reconciliation must present the SAME
    /// authorisation (auth_id + payload digest) to settle. Distinct
    /// invariants: binding is consumed exactly once (execution replay is
    /// impossible); settlement stays one-way (duplicate settlement is
    /// impossible for committed jobs). Repeated EXECUTION therefore requires
    /// a fresh reservation and a fresh authorisation, and is covered by the
    /// budget caps.
    pub async fn start_execution(&self, job: &str, token: &str) -> Result<String, Error> {
        let Some(operator_vk) = self.operator_vk else {
            return Err(Error::NotConfigured);
        };
        let (payload, payload_bytes) = signing::verify_start_token_full(token, &operator_vk)?;
        if payload.job != job || payload.auth_id.is_empty() {
            return Err(Error::Invalid);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if payload.config_digest == signing::rr::PROFILE_DIGEST {
            use signing::rr::{validate_token, VerificationError};
            validate_token(&payload, &payload_bytes, now).map_err(Error::RrVerification)?;
            if payload.iat > now {
                return Err(Error::RrVerification(VerificationError::TokenWindow));
            }
            let state: String = sqlx::query_scalar("SELECT public.bind_rr_v2_execution($1, $2)")
                .bind(job)
                .bind(&payload_bytes)
                .fetch_one(&self.pool)
                .await
                .map_err(map_db)?;
            return parse_state(&state);
        }
        validate_window(&payload, now)?;
        let token_digest = signing::digest_hex(&payload_bytes);
        let state: String = sqlx::query(
            "SELECT bind_execution($1, $2, $3, $4, $5, $6::numeric, $7::numeric) AS state",
        )
        .bind(job)
        .bind(&payload.auth_id)
        .bind(&token_digest)
        .bind(&payload.config_digest)
        .bind(&payload.policy)
        .bind(pg_i64(payload.cap_e)?)
        .bind(pg_i64(payload.cap_d)?)
        .fetch_one(&self.pool)
        .await
        .map_err(map_db)?
        .get("state");
        parse_state(&state)
    }

    // do_transition mirrors SQL transition_job's parameter list 1:1; grouping
    // into a struct would add churn without changing the boundary contract.
    #[allow(clippy::too_many_arguments)]
    async fn do_transition(
        &self,
        job: &str,
        action: &str,
        reported_e: Option<u64>,
        reported_d: Option<u64>,
        artifact: Option<&str>,
        evidence_digest: Option<&str>,
        bound_auth_id: Option<&str>,
        bound_token_digest: Option<&str>,
    ) -> Result<String, Error> {
        if let Some(a) = artifact {
            valid_digest(a)?;
        }
        let re = reported_e.map(pg_i64).transpose()?;
        let rd = reported_d.map(pg_i64).transpose()?;
        let state: String = sqlx::query(
            "SELECT transition_job($1, $2, $3::numeric, $4::numeric, $5, $6, $7, $8) AS state",
        )
        .bind(job)
        .bind(action)
        .bind(re)
        .bind(rd)
        .bind(artifact)
        .bind(evidence_digest)
        .bind(bound_auth_id)
        .bind(bound_token_digest)
        .fetch_one(&self.pool)
        .await
        .map_err(map_db)?
        .get("state");
        parse_state(&state)
    }

    /// Reconcile ONLY through a verified execution-binding chain:
    /// operator-signed start token -> token-pinned worker key -> worker-signed
    /// canonical evidence. The reported budget comes from the authenticated
    /// evidence, not from the caller. The accountant estimate inside the
    /// evidence stays an untrusted input; independent recomputation from the
    /// evidence parameters is the verifier's step
    /// (examples/private-training/verify_evidence.py).
    pub async fn reconcile_with_evidence(
        &self,
        job: &str,
        token: &str,
        evidence_bytes: &[u8],
        evidence_sig: &[u8],
    ) -> Result<String, Error> {
        let Some(operator_vk) = self.operator_vk else {
            return Err(Error::NotConfigured);
        };
        let (payload, payload_bytes) = signing::verify_start_token_full(token, &operator_vk)?;
        if payload.job != job || payload.auth_id.is_empty() {
            return Err(Error::Invalid);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        validate_window(&payload, now)?;
        // Byte-exact canonical input required: the signed, hashed and stored
        // bytes are one and the same sequence. Parse-equivalent but
        // differently-encoded submissions are rejected before signature checks.
        let evidence = signing::parse_evidence(evidence_bytes)?;
        if evidence.auth_id != payload.auth_id {
            // Unique execution authorisation: the evidence must belong to the
            // token's single authorisation. Replay against a settled job is
            // impossible through the state machine (running -> committed once).
            return Err(Error::Invalid);
        }
        if evidence_bytes != signing::evidence_canonical_bytes(&evidence) {
            return Err(Error::Invalid);
        }
        signing::verify_evidence(&payload.worker_key, &evidence, evidence_sig)?;
        if evidence.job != job || evidence.config_digest != payload.config_digest {
            return Err(Error::Invalid);
        }
        let row: Option<(String, String, String, String, String, String)> = sqlx::query_as(
            "SELECT config_digest, policy, e::text AS e, d::text AS d, \
             COALESCE(auth_id, '') AS auth_id, COALESCE(token_digest, '') AS token_digest \
             FROM workload WHERE id = $1",
        )
        .bind(job)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db)?;
        let Some((cfg, policy, e_text, d_text, bound_auth, bound_digest)) = row else {
            return Err(Error::Missing);
        };
        if cfg != evidence.config_digest {
            return Err(Error::Invalid);
        }
        // Signed token claims must COVER the authoritative reservation (the
        // operator may over-grant, but may not under-cover it); policy must
        // match exactly. Reservations remain the accounting bound in SQL.
        // (Claims are checked before the binding match so a semantically wrong
        // authorisation reports its actual defect.)
        let authorized_e: u64 = e_text.parse().map_err(|_| Error::Db("e parse".into()))?;
        let authorized_d: u64 = d_text.parse().map_err(|_| Error::Db("d parse".into()))?;
        if payload.policy != policy || payload.cap_e < authorized_e || payload.cap_d < authorized_d
        {
            return Err(Error::Invalid);
        }
        // The reconciling token must be THE authorisation bound at execution
        // start: same auth id, same signed payload bytes. This closes the gap
        // between authorisation (start) and settlement (reconcile); the SQL
        // transition enforces the same equality at the persistence boundary.
        if bound_auth.is_empty()
            || bound_auth != payload.auth_id
            || bound_digest != signing::digest_hex(&payload_bytes)
        {
            return Err(Error::Invalid);
        }
        let digest = signing::digest_hex(evidence_bytes);
        self.do_transition(
            job,
            "reconcile",
            Some(evidence.epsilon_fixed),
            Some(evidence.delta_fixed),
            Some(&evidence.artifact),
            Some(&digest),
            Some(&payload.auth_id),
            Some(&signing::digest_hex(&payload_bytes)),
        )
        .await
    }

    /// Submit the fixed RR profile's exact signed claims and output envelope
    /// to its authoritative settlement definer. The configured operator key
    /// is the trust root; neither signature verification nor the artifact
    /// check grants execution or release. Migration 034 still prevents RR
    /// from entering running state in an ordinary installation.
    pub async fn reconcile_rr_v2(
        &self,
        job: &str,
        token_bytes: &[u8],
        token_sig: &[u8],
        evidence_bytes: &[u8],
        evidence_sig: &[u8],
        artifact: &[u8],
    ) -> Result<String, Error> {
        let operator_vk = self.operator_vk.as_ref().ok_or(Error::NotConfigured)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Invalid)?
            .as_secs();
        let evidence = signing::rr::verify(
            operator_vk,
            token_bytes,
            token_sig,
            evidence_bytes,
            evidence_sig,
            now,
        )
        .map_err(Error::RrVerification)?;
        if evidence.job != job {
            return Err(Error::RrVerification(
                signing::rr::VerificationError::Binding,
            ));
        }
        signing::rr::verify_artifact(&evidence, artifact).map_err(Error::RrVerification)?;
        let state: String =
            sqlx::query_scalar("SELECT public.settle_rr_v2($1, $2, $3, $4, $5, $6)")
                .bind(job)
                .bind(token_bytes)
                .bind(token_sig)
                .bind(signing::vk_hex(operator_vk))
                .bind(evidence_bytes)
                .bind(evidence_sig)
                .fetch_one(&self.pool)
                .await
                .map_err(map_db)?;
        parse_state(&state)
    }

    /// Authenticate a version-2 statement against the authoritative 041
    /// evidence; the service supplies the verifier ID from trusted config,
    /// never from the request. A passing statement requires artifact bytes.
    /// Failure/revocation binds the same frame without requiring an artifact.
    /// This creates no release credential. All writes go through one definer.
    pub async fn record_rr_receipt(
        &self,
        job: &str,
        verifier_id: &str,
        canonical: &[u8],
        signature: &[u8],
        artifact: Option<&[u8]>,
    ) -> Result<AdmissionOutcome, Error> {
        use signing::rr::receipt::{admission, ReceiptBundle, ReceiptTrust, SignedBytes};
        let operator_key = self.operator_vk.as_ref().ok_or(Error::NotConfigured)?;
        let verifier_hex = self.verifier_vk.as_ref().ok_or(Error::NotConfigured)?;
        valid_digest(verifier_hex)?;
        let verifier_key = signing::vk_from_hex(verifier_hex)?;
        // Classification only: all immutable identity/chronology checks are
        // repeated by the locked SQL mutation, never by a second write path.
        let row = sqlx::query(
            "SELECT w.auth_id,w.policy,s.operator_vk,s.token_payload,s.token_signature, \
             s.evidence_payload,s.evidence_signature,s.evidence_digest, \
             floor(extract(epoch FROM a.happened_at))::bigint AS committed_at, \
             floor(extract(epoch FROM clock_timestamp()))::bigint AS epoch \
             FROM public.rr_v2_settlement_evidence s JOIN public.workload w ON w.id=s.job_id \
             JOIN public.accounting_event a ON a.seq=s.event_seq \
             WHERE s.job_id=$1 AND s.protocol_version=2",
        )
        .bind(job)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db)?
        .ok_or_else(|| Error::Db("RR receipt requires versioned settlement".into()))?;
        let operator: String = row.try_get("operator_vk").map_err(map_db)?;
        if operator != signing::vk_hex(operator_key) {
            return Err(Error::RrReceipt(
                signing::rr::receipt::ReceiptError::Binding,
            ));
        }
        let auth: String = row.try_get("auth_id").map_err(map_db)?;
        let policy: String = row.try_get("policy").map_err(map_db)?;
        let token: Vec<u8> = row.try_get("token_payload").map_err(map_db)?;
        let token_sig: Vec<u8> = row.try_get("token_signature").map_err(map_db)?;
        let evidence: Vec<u8> = row.try_get("evidence_payload").map_err(map_db)?;
        let evidence_sig: Vec<u8> = row.try_get("evidence_signature").map_err(map_db)?;
        let now: i64 = row.try_get("epoch").map_err(map_db)?;
        let digest: String = row.try_get("evidence_digest").map_err(map_db)?;
        let committed_at: i64 = row.try_get("committed_at").map_err(map_db)?;
        let trust = ReceiptTrust {
            operator_key,
            verifier_key: &verifier_key,
            verifier_id,
            job,
            auth_id: &auth,
            policy: &policy,
            now: u64::try_from(now).map_err(|_| Error::Invalid)?,
        };
        let settled = admission::Settlement {
            evidence_digest: &digest,
            committed_at: u64::try_from(committed_at).map_err(|_| Error::Invalid)?,
        };
        let bundle = ReceiptBundle {
            token: SignedBytes {
                bytes: &token,
                signature: &token_sig,
            },
            evidence: SignedBytes {
                bytes: &evidence,
                signature: &evidence_sig,
            },
            receipt: SignedBytes {
                bytes: canonical,
                signature,
            },
            artifact: artifact.unwrap_or_default(),
        };
        if canonical.starts_with(admission::ADVERSE_DOMAIN.as_bytes()) {
            admission::check_adverse(
                &trust,
                &settled,
                &bundle.token,
                &bundle.evidence,
                &bundle.receipt,
            )
            .map_err(Error::RrReceipt)?;
        } else {
            admission::check_pass(&trust, &settled, &bundle).map_err(Error::RrReceipt)?;
        }
        let outcome: String = sqlx::query_scalar("SELECT public.admit_rr_v2_receipt($1,$2,$3,$4)")
            .bind(job)
            .bind(canonical)
            .bind(signature)
            .bind(verifier_hex)
            .fetch_one(&self.pool)
            .await
            .map_err(map_db)?;
        admission_outcome(&outcome)
    }

    /// Record an authenticated receipt envelope produced by the independent
    /// verifier. Review 35 (migration 038's admit_signed_receipt) consolidates
    /// the boundary into ONE authoritative admission decision: the signature
    /// is verified here against the trusted verifier key (unchanged boundary
    /// split; PostgreSQL does not verify Ed25519), then the definer takes the
    /// SHARED publication lock and the frame lock BEFORE any check, validates
    /// the complete admission conditions (verdict, supported protocol
    /// version, shape and non-negative reservation-bounded exposure, the
    /// acceptance ceiling, the authoritative workload including authorisation
    /// and token bindings, the active committed frame), and decides under
    /// those continuously-held locks: it either creates the accepted-receipt
    /// obligation, RETAINS a verified stale-adverse objection (policy S7), or
    /// refuses. There is no savepoint and no lock release: admission and
    /// retention are one decision spanning one continuously-locked
    /// transaction. DURABILITY: the guarantee begins at the successful commit
    /// of this transaction, not at submission; an uncommitted admission
    /// creates no obligation and prevents no egress. The structured outcome
    /// distinguishes an admitted receipt, a replay of an already-accepted
    /// receipt, a newly retained objection and a duplicate retention - a
    /// successfully retained objection is NOT an error and NOT an ordinary
    /// database failure.
    pub async fn record_signed_receipt(
        &self,
        envelope_json: &str,
    ) -> Result<AdmissionOutcome, Error> {
        // S2/A3 (migration 034): the admission boundary shares the SQL
        // boundary's acceptance ceiling - a receipt dated beyond the cluster
        // clock plus the documented tolerance is refused here with the
        // policy's reason, so a verifier clock error can never hand an
        // out-of-ceiling date to the SQL boundary.
        let Some(verifier_vk_hex) = self.verifier_vk.clone() else {
            return Err(Error::NotConfigured);
        };
        valid_digest(&verifier_vk_hex)?;
        let (r, canonical) = signing::parse_signed_receipt(envelope_json, &verifier_vk_hex)?;
        let ceiling: i64 = sqlx::query_scalar("SELECT extract(epoch from now())::bigint + 300")
            .fetch_one(&self.pool)
            .await
            .map_err(map_db)?;
        if i64::try_from(r.verified_at).map_err(|_| Error::Invalid)? > ceiling {
            return Err(Error::Db(
                "receipt dated beyond the acceptance ceiling".into(),
            ));
        }
        if !matches!(r.verdict.as_str(), "pass" | "fail" | "revoked") {
            return Err(Error::Invalid);
        }
        // Receipt protocol versions fail closed: only version 1 has defined
        // parsing and validation rules; a future version must never be
        // interpreted with version-1 semantics.
        if r.version != 1 {
            return Err(Error::UnsupportedProtocol);
        }
        valid_digest(&r.evidence_digest)?;
        valid_digest(&r.token_digest)?;
        if r.job.is_empty() || r.auth_id.is_empty() {
            return Err(Error::Invalid);
        }
        let sig_hex = hex_envelope_sig(envelope_json)?;
        let receipt_hash = signing::digest_hex(canonical.as_bytes());
        let verified_epoch = i64::try_from(r.verified_at).map_err(|_| Error::Invalid)?;
        let epsilon = pg_i64(r.epsilon_fixed)?;
        let delta = pg_i64(r.delta_fixed)?;
        let version = pg_i64(r.version)?;
        // Review 35 (R34-H01): ONE authoritative definer call (migration
        // 038). The locks are held from before the first check until this
        // commit; the retained journal row (if the decision is a stale-
        // adverse retention) lands in the SAME lock span.
        let mut tx = self.pool.begin().await.map_err(map_db)?;
        let outcome: String = sqlx::query_scalar(
            "SELECT admit_signed_receipt(\
                 $1, $2, $3, $4::numeric, $5::numeric, $6, $7, $8, \
                 $9::bigint, $10, $11, $12, $13, $14, $15::bigint)",
        )
        .bind(&r.job)
        .bind(&r.auth_id)
        .bind(&r.evidence_digest)
        .bind(epsilon)
        .bind(delta)
        .bind(&r.accountant)
        .bind(&r.verifier_id)
        .bind(&r.verdict)
        .bind(verified_epoch)
        .bind(&r.token_digest)
        .bind(verifier_vk_hex)
        .bind(sig_hex)
        .bind(receipt_hash)
        .bind(canonical)
        .bind(version)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db)?;
        tx.commit().await.map_err(map_db)?;
        admission_outcome(&outcome)
    }

    /// The SAME authoritative admission mechanism (one definer: migration
    /// 038's admit_signed_receipt), executed INSIDE a caller-owned
    /// transaction (review 15: the shared revocation/publication boundary is
    /// exercised deterministically by the ledger integration tests).
    ///
    /// Outcome semantics on a caller-owned transaction (review 35 / R34-F4):
    /// the returned outcome is PROVISIONAL - the caller's commit decides
    /// durability, and a caller rollback cancels BOTH admission and the
    /// retention (documented; the pool-owned API retains in its own
    /// committed transaction). A successfully retained objection comes back
    /// as Ok(RetainedNew)/Ok(RetainedDuplicate) - deliberately NOT an error,
    /// so it cannot be confused with an unsuccessful database operation. A
    /// genuine refusal (invalid envelope, beyond-ceiling date, unsupported
    /// protocol version, non-authoritative frame, stale pass) raises inside
    /// the definer and aborts the caller's transaction, as every raising
    /// definer does.
    pub async fn record_signed_receipt_in(
        &self,
        executor: &mut sqlx::PgConnection,
        envelope_json: &str,
    ) -> Result<AdmissionOutcome, Error> {
        let Some(verifier_vk_hex) = self.verifier_vk.clone() else {
            return Err(Error::NotConfigured);
        };
        valid_digest(&verifier_vk_hex)?;
        let (r, canonical) = signing::parse_signed_receipt(envelope_json, &verifier_vk_hex)?;
        if !matches!(r.verdict.as_str(), "pass" | "fail" | "revoked") {
            return Err(Error::Invalid);
        }
        if r.version != 1 {
            return Err(Error::UnsupportedProtocol);
        }
        valid_digest(&r.evidence_digest)?;
        valid_digest(&r.token_digest)?;
        if r.job.is_empty() || r.auth_id.is_empty() {
            return Err(Error::Invalid);
        }
        let sig_hex = hex_envelope_sig(envelope_json)?;
        let receipt_hash = signing::digest_hex(canonical.as_bytes());
        let verified_epoch = i64::try_from(r.verified_at).map_err(|_| Error::Invalid)?;
        let outcome: String = sqlx::query_scalar(
            "SELECT admit_signed_receipt(\
                 $1, $2, $3, $4::numeric, $5::numeric, $6, $7, $8, \
                 $9::bigint, $10, $11, $12, $13, $14, $15::bigint)",
        )
        .bind(&r.job)
        .bind(&r.auth_id)
        .bind(&r.evidence_digest)
        .bind(pg_i64(r.epsilon_fixed)?)
        .bind(pg_i64(r.delta_fixed)?)
        .bind(&r.accountant)
        .bind(&r.verifier_id)
        .bind(&r.verdict)
        .bind(verified_epoch)
        .bind(&r.token_digest)
        .bind(verifier_vk_hex)
        .bind(sig_hex)
        .bind(receipt_hash)
        .bind(canonical)
        .bind(pg_i64(r.version)?)
        .fetch_one(&mut *executor)
        .await
        .map_err(map_db)?;
        admission_outcome(&outcome)
    }

    /// Decision only: actual publication must be mediated by controlled
    /// artifact storage. All mismatch dimensions return false, not errors.
    pub async fn release_check(
        &self,
        job: &str,
        artifact: &str,
        config_digest: &str,
        policy: &str,
    ) -> Result<bool, Error> {
        let ok: bool = sqlx::query("SELECT release_check($1, $2, $3, $4) AS ok")
            .bind(job)
            .bind(artifact)
            .bind(config_digest)
            .bind(policy)
            .fetch_one(&self.pool)
            .await
            .map_err(map_db)?
            .get("ok");
        Ok(ok)
    }

    /// (spent_e, spent_d, held_e, held_d), parsed from numeric text to u64.
    pub async fn totals(&self) -> Result<(u64, u64, u64, u64), Error> {
        let row = sqlx::query(
            "SELECT spent_e::text AS se, spent_d::text AS sd, held_e::text AS he,
                    held_d::text AS hd
             FROM privacy_domain WHERE id = 'population-v1'",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_db)?;
        let numeric = |k: &str| {
            row.get::<String, _>(k)
                .parse::<u64>()
                .map_err(|_| Error::Db("totals parse".into()))
        };
        Ok((
            numeric("se")?,
            numeric("sd")?,
            numeric("he")?,
            numeric("hd")?,
        ))
    }

    /// Acquire a dedicated connection for transactions and maintenance.
    pub async fn acquire(&self) -> sqlx::Result<sqlx::pool::PoolConnection<sqlx::Postgres>> {
        self.pool.acquire().await
    }

    /// Clone a handle to the shared pool, for spawning owned concurrent tasks.
    pub fn pool(&self) -> PgPool {
        self.pool.clone()
    }

    /// Wrap an existing pool handle (cheap Arc clone) in a store. The trust
    /// root stays unconfigured: reconcile returns NotConfigured until a store
    /// is built through connect_with_config.
    pub fn from_pool(pool: PgPool) -> Self {
        Self {
            pool,
            operator_vk: None,
            verifier_vk: None,
        }
    }

    pub async fn state_of(&self, job: &str) -> Result<Option<String>, Error> {
        let row = sqlx::query("SELECT state FROM workload WHERE id = $1")
            .bind(job)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db)?;
        row.map(|r| parse_state(&r.get::<String, _>("state")))
            .transpose()
    }

    pub async fn frozen(&self) -> Result<bool, Error> {
        let ok: bool = sqlx::query("SELECT frozen FROM privacy_domain WHERE id = 'population-v1'")
            .fetch_one(&self.pool)
            .await
            .map_err(map_db)?
            .get("frozen");
        Ok(ok)
    }
}
