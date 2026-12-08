//! The comparative failure-resilience ablation harness (research/comparative).
//!
//! RESEARCH-ONLY. Compiled and run exclusively through the comparative
//! feature gate:
//!   cargo test -p aorva-ledger --features comparative --test comparative
//! driven by research/comparative/run_comparative.sh. Each invocation
//! executes ONE (configuration, scenario) pair against a fresh, registry-
//! tracked disposable database, applies that configuration's SQL ablation
//! overlay (research/comparative/ablations/*.sql) as an ADMINISTRATIVE
//! stand-in on the disposable environment, runs the matched scenario through
//! the REAL service interfaces, and writes one run record (evidence schema,
//! PROTOCOL.md section 5) into AORVA_COMPARATIVE_OUTPUT.
//!
//! ISOLATION: the ablation overlays exist only inside the disposable
//! database they are applied to (the committed branch carries them as data
//! files; nothing is a production configuration option, and no repository
//! definer is touched - verified by the frozen-revision gate in the runner).
//!
//! The classification oracle lives OUTSIDE this binary (verify_results.py +
//! EXPECTED_OUTCOMES.json): this harness records RAW observations only.

#![cfg(feature = "comparative")]

use aorva_ledger::{Ledger, LedgerIdentity, PublicationAuthority};
use aorva_store::Store;
use serde_json::{json, Value};
use sha2::Digest as _;
use sqlx::Connection as _;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CFG: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ART: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const CONSERVATIVE_SEED_NOTE: &str =
    "administrative stand-in (disclosed): the committed fixture's settled exposure spent_e += 8000000000, spent_d += 6000000000000";
pub const C01_EXECUTED_E: u64 = 8_000_000_000; // the fixture-established executed exposure
pub const C01_EXECUTED_D: u64 = 6_000_000_000_000;
pub const C01_CLAIM_E: u64 = 1_000_000_000; // the adversarial LOW worker claim
pub const C01_CLAIM_D: u64 = 1_000_000_000_000;

const A1_SQL: &str = include_str!("../../../research/comparative/ablations/A1.sql");
const A2_SQL: &str = include_str!("../../../research/comparative/ablations/A2.sql");
const A3_SQL: &str = include_str!("../../../research/comparative/ablations/A3.sql");
const A4_SQL: &str = include_str!("../../../research/comparative/ablations/A4.sql");

fn overlay_sql(config: &str) -> Option<&'static str> {
    match config {
        "FULL" => None,
        "A1" => Some(A1_SQL),
        "A2" => Some(A2_SQL),
        "A3" => Some(A3_SQL),
        "A4" => Some(A4_SQL),
        other => panic!("unknown comparative configuration: {other}"),
    }
}

fn overlay_fingerprint(config: &str) -> Option<String> {
    overlay_sql(config).map(|sql| hex(&sha2::Sha256::digest(sql.as_bytes())))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_bytes(b: &[u8]) -> String {
    hex(&sha2::Sha256::digest(b))
}

fn sha256_of_hex(hex_input: &str) -> String {
    let raw: Vec<u8> = (0..hex_input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_input[i..i + 2], 16).unwrap())
        .collect();
    sha256_bytes(&raw)
}

fn short_tag(s: &str) -> String {
    hex(&sha2::Sha256::digest(s.as_bytes()))[..12].to_string()
}

fn admin_base(admin: &str) -> String {
    let scheme_end = admin.find("://").map(|i| i + 3).unwrap_or(0);
    let (scheme, rest) = admin.split_at(scheme_end);
    let authority = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}{authority}/postgres")
}

fn required_admin() -> String {
    match std::env::var("DATABASE_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => panic!(
            "comparative harness: DATABASE_URL is required (fail closed); \
             run through research/comparative/run_comparative.sh"
        ),
    }
}

fn env_or_panic(key: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!(
            "comparative harness: {key} is required (fail closed); \
             run through research/comparative/run_comparative.sh"
        ),
    }
}

static TRACKED_DB: Mutex<Option<String>> = Mutex::new(None);
static TRACKED_RUN: Mutex<Option<String>> = Mutex::new(None);

extern "C" fn comparative_atexit() {
    let (name, run) = {
        let db = TRACKED_DB.lock().unwrap().take();
        let run = TRACKED_RUN.lock().unwrap().clone();
        (db, run)
    };
    if let (Some(name), Some(admin)) = (
        name,
        std::env::var("DATABASE_URL").ok().filter(|v| !v.is_empty()),
    ) {
        let cid = run.unwrap_or_default();
        let _ =
            aorva_store::test_resources::tear_down_tracked_database_blocking(&admin, &cid, &name);
    }
}

fn register_exit_failsafe() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        libc::atexit(comparative_atexit);
    });
}

async fn cluster_inventory(admin_pool: &sqlx::PgPool) -> Value {
    let dbs: Vec<String> = sqlx::query_as::<_, (String,)>(
        "SELECT datname FROM pg_database WHERE datname LIKE 'aorva_%' ORDER BY 1",
    )
    .fetch_all(admin_pool)
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.0)
    .collect();
    let roles: Vec<String> = sqlx::query_as::<_, (String,)>(
        "SELECT rolname FROM pg_roles WHERE rolname LIKE 'aorva_%' AND rolname <> 'aorva_owner' ORDER BY 1",
    )
    .fetch_all(admin_pool)
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.0)
    .collect();
    json!({ "databases": dbs, "roles": roles })
}

struct Ctx {
    store: Store,
    admin_pool: sqlx::PgPool,
    db_name: String,
    verifier: ed25519_dalek::SigningKey,
    auth_url: String,
    publish_url: String,
    egress_url: String,
    config: String,
    scenario: String,
    run_id: String,
    output: String,
    model_bytes: String,
    model_digest: String,
    receipt_hash: String,
    permit: String,
    // Stand-in disclosure (recorded into every run document):
    admin_standins: Vec<String>,
}

async fn provision() -> Ctx {
    let config = env_or_panic("AORVA_COMPARATIVE_CONFIG");
    let scenario = env_or_panic("AORVA_COMPARATIVE_SCENARIO");
    let output = env_or_panic("AORVA_COMPARATIVE_OUTPUT");
    if std::env::var("AORVA_CONFIRM_DISPOSABLE").unwrap_or_default() != "YES" {
        panic!(
            "comparative harness: AORVA_CONFIRM_DISPOSABLE=YES is required \
             (fail closed; ablations touch disposable environments only)"
        );
    }
    let admin = required_admin();
    let registry = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .expect("registry connection (fail closed)");
    aorva_store::test_resources::ensure_registry(&registry)
        .await
        .expect("comparative registry bootstrap");
    #[allow(unused_qualifications)]
    let run_id: String = aorva_store::test_resources::register_run(&registry)
        .await
        .expect("comparative run lease");
    aorva_store::test_resources::heartbeat(&registry, &run_id)
        .await
        .expect("comparative lease healthy");
    let keeper = aorva_store::test_resources::ensure_keeper(&admin, &run_id);
    let _ = keeper;

    let name = format!(
        "aorva_cmp_{}",
        short_tag(&format!(
            "{config}_{scenario}_{:?}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    );
    // OWNERSHIP BEFORE VISIBILITY (review 21 discipline).
    aorva_store::test_resources::record_resource(&registry, &run_id, "database", &name)
        .await
        .expect("comparative ownership (fail closed)");
    let mut conn = sqlx::PgConnection::connect(admin_base(&admin).as_str())
        .await
        .expect("admin connection");
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .expect("comparative fixture database");
    let _ = conn.close().await;
    let url = format!(
        "{}/{}",
        admin_base(&admin).rsplit_once('/').unwrap().0,
        name
    );
    let store = Store::connect_with_config(
        &url,
        4,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(
                &ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]).verifying_key(),
            ),
            verifier_vk_hex: Some(aorva_store::signing::vk_hex(
                &ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]).verifying_key(),
            )),
        },
    )
    .await
    .expect("comparative store");
    store
        .install_schema()
        .await
        .expect("comparative schema (001-039)");
    // The privacy-domain fixture (cap_e 80e9, cap_d 60e12) exactly as the
    // publication fixtures seed it.
    store
        .seed(80_000_000_000, 60_000_000_000_000, "policy-a")
        .await
        .expect("comparative domain seed");
    if let Some(sql) = overlay_sql(&config) {
        sqlx::raw_sql(sql)
            .execute(store.pool_ref())
            .await
            .expect("ablation overlay applied");
        // raw_sql applies only what parses: assert the ablated definer is
        // REALLY in place using a distinctive code token (plpgsql prosrc
        // strips comments, so comment markers cannot be used).
        let probe = |definer: String, token: String| {
            let store = &store;
            async move {
                let (present,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM pg_proc p WHERE p.proname = $1 AND p.prosrc LIKE '%' || $2 || '%'",
                )
                .bind(definer)
                .bind(token)
                .fetch_one(store.pool_ref())
                .await
                .unwrap();
                present >= 1
            }
        };
        match config.as_str() {
            "A1" => assert!(
                probe(
                    "transition_job".into(),
                    "SELECT a.reported_e, a.reported_d INTO v_claim_e, v_claim_d".into()
                )
                .await,
                "the A1 overlay (reported-claim charging) must be applied"
            ),
            "A2" => assert!(
                !probe(
                    "admit_signed_receipt".into(),
                    "INSERT INTO public.ledger_outbox".into()
                )
                .await,
                "the A2 overlay (no atomic obligation insert) must be applied"
            ),
            "A3" => assert!(
                !probe(
                    "record_model_disclosure".into(),
                    "public.release_check(w.id".into()
                )
                .await,
                "the A3 overlay (no disclosure-point eligibility re-check) must be applied"
            ),
            "A4" => {
                assert!(
                    !probe(
                        "release_check".into(),
                        "verification_adverse_journal".into()
                    )
                    .await,
                    "the A4 overlay (no journal consult) must be applied"
                );
                // The replay-identity READ of the journal stays; the WRITE is
                // what the ablation removes.
                assert!(
                    !probe(
                        "admit_signed_receipt".into(),
                        "INSERT INTO verification_adverse_journal".into()
                    )
                    .await,
                    "the A4 overlay (no journal writes) must be applied"
                );
            }
            _ => {}
        }
    }
    aorva_store::test_resources::activate_now(&registry, "database", &name).await;

    // The three least-privilege service identities, minted exactly as the
    // publication fixtures mint theirs (per-run LOGIN roles, group
    // membership, per-run synthetic credentials - never printed).
    let tag = short_tag(&name);
    async fn mk_role(
        registry: &sqlx::PgPool,
        admin: &str,
        db: &str,
        run_id: &str,
        role: &str,
        group: &str,
    ) -> String {
        aorva_store::test_resources::record_resource_guarded(registry, admin, run_id, "role", role)
            .await
            .expect("role ownership (fail closed)");
        let password = format!("session-{role}");
        sqlx::raw_sql(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD '{password}'; \
             GRANT {group} TO {role}; \
             GRANT CONNECT ON DATABASE {db} TO {role};"
        ))
        .execute(registry)
        .await
        .unwrap();
        aorva_store::test_resources::activate_now(registry, "role", role).await;
        let base = admin_base(admin);
        let base = base.rsplit_once('/').unwrap().0;
        format!("{base}/{db}?user={role}&password={password}")
    }
    let auth_url = mk_role(
        &registry,
        &admin,
        &name,
        &run_id,
        &format!("aorva_it_cmpa_{tag}"),
        "aorva_authenticator",
    )
    .await;
    let publish_url = mk_role(
        &registry,
        &admin,
        &name,
        &run_id,
        &format!("aorva_it_cmpp_{tag}"),
        "aorva_publish",
    )
    .await;
    let egress_url = mk_role(
        &registry,
        &admin,
        &name,
        &run_id,
        &format!("aorva_it_cmpe_{tag}"),
        "aorva_egress",
    )
    .await;
    let _ = registry.close().await;
    register_exit_failsafe();
    *TRACKED_DB.lock().unwrap() = Some(name.clone());
    *TRACKED_RUN.lock().unwrap() = Some(run_id.clone());

    Ctx {
        store,
        admin_pool: sqlx::PgPool::connect(&admin).await.unwrap(),
        db_name: name,
        verifier: ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]),
        auth_url,
        publish_url,
        egress_url,
        config,
        scenario,
        run_id,
        output,
        model_bytes: hex(&[0xcdu8; 32]),
        model_digest: String::new(),
        receipt_hash: String::new(),
        permit: String::new(),
        admin_standins: vec![],
    }
}

impl Ctx {
    fn model_digest(&self) -> String {
        sha256_of_hex(&self.model_bytes)
    }

    /// Seed the committed evidence fixture for job1 (the administrative
    /// stand-in for the reconcile chain, disclosed) and register the model.
    async fn seed_committed(&mut self) {
        sqlx::raw_sql(&format!(
            "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
             VALUES ('job1', 'population-v1', '{CFG}', 'policy-a', 8000000000, 6000000000000, 'committed', '{ART}', '{}', '{}');
             INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
             VALUES ('job1', 'committed', '{ART}', 8000000000, 6000000000000);",
            self.auth_id_for("job1"),
            ZERO_DIGEST
        ))
        .execute(self.store.pool_ref())
        .await
        .expect("seed committed fixture");
        self.admin_standins.push(
            "seed_committed_fixture: job1 committed state + settled exposure event".to_string(),
        );
        sqlx::raw_sql(
            "UPDATE privacy_domain SET spent_e = spent_e + 8000000000, \
             spent_d = spent_d + 6000000000000 WHERE id = 'population-v1'",
        )
        .execute(self.store.pool_ref())
        .await
        .unwrap();
        self.admin_standins.push(CONSERVATIVE_SEED_NOTE.to_string());
        self.model_digest = self.model_digest();
        sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
            .bind(&self.model_digest)
            .execute(self.store.pool_ref())
            .await
            .unwrap();
    }

    fn auth_id_for(&self, _job: &str) -> String {
        "ledger-auth-1".to_string()
    }

    async fn designate_and_register_model(&mut self) {
        self.store.designate_ledger("aorva-main").await.unwrap();
        let authority = PublicationAuthority::connect(&self.store);
        authority
            .register_model_checkpoint("job1", &self.model_bytes)
            .await
            .unwrap();
    }

    /// Record a verifier-signed receipt through the store's authoritative
    /// signed-receipt API. Returns the receipt hash.
    async fn record_receipt(&mut self, verdict: &str, verified_at: u64, evidence: &str) -> String {
        let payload = aorva_store::signing::ReceiptPayload {
            accountant: "opacus-rdp".into(),
            auth_id: self.auth_id_for("job1"),
            delta_fixed: 6_000_000_000_000,
            evidence_digest: evidence.to_string(),
            epsilon_fixed: 8_000_000_000,
            job: "job1".into(),
            token_digest: ZERO_DIGEST.into(),
            verifier_id: "comparative-verifier".into(),
            verified_at,
            verdict: verdict.into(),
            version: 1,
        };
        let (_canonical, envelope) =
            aorva_store::signing::receipt_envelope_for_test(&self.verifier, &payload);
        self.store.record_signed_receipt(&envelope).await.unwrap();
        let (h,): (String,) = sqlx::query_as(
            "SELECT receipt_hash FROM verification_receipt WHERE job_id = 'job1' \
             ORDER BY seq DESC LIMIT 1",
        )
        .fetch_one(self.store.pool_ref())
        .await
        .unwrap();
        h
    }

    /// The receipt→delivery→checkpoint chain (the full publication footing).
    async fn deliver_and_checkpoint(&mut self, receipt_hash: &str) {
        // A2's ablation moves the durable obligation to a SEPARATE later
        // step (a stand-in obligation worker, disclosed). Under any other
        // configuration the obligation already exists atomically.
        if self.config == "A2" {
            sqlx::query("INSERT INTO ledger_outbox(receipt_hash) VALUES ($1) ON CONFLICT (receipt_hash) DO NOTHING")
                .bind(receipt_hash)
                .execute(self.store.pool_ref())
                .await
                .unwrap();
            self.admin_standins
                .push("A2 obligation worker: ledger_outbox created in a separate transaction before delivery".to_string());
        }
        let ledger = Ledger::connect(
            &self.store,
            LedgerIdentity {
                ledger_id: "aorva-main".into(),
                operator: ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]),
            },
        )
        .unwrap();
        ledger.commit_receipt(receipt_hash).await.unwrap();
        ledger.checkpoint(1_700_005_000).await.unwrap();
        let mut auth_conn = sqlx::PgConnection::connect(&self.auth_url).await.unwrap();
        let (size, root): (i64, String) = sqlx::query_as(
            "SELECT tree_size, root FROM ledger_checkpoints WHERE ledger_id = 'aorva-main' \
             ORDER BY tree_size DESC LIMIT 1",
        )
        .fetch_one(&mut auth_conn)
        .await
        .unwrap();
        sqlx::query(
            "SELECT accept_verified_checkpoint('aorva-main', $1::bigint, $2::text, NULL::text)",
        )
        .bind(size)
        .bind(&root)
        .execute(&mut auth_conn)
        .await
        .unwrap();
        let _ = auth_conn.close().await;
    }

    /// Mint the permit through the PUBLISH restricted session.
    async fn mint_permit(&mut self) -> String {
        let mut publish_conn = sqlx::PgConnection::connect(&self.publish_url)
            .await
            .unwrap();
        let (permit,): (String,) = sqlx::query_as("SELECT request_model_publication('job1', $1)")
            .bind(&self.model_digest)
            .fetch_one(&mut publish_conn)
            .await
            .unwrap();
        let _ = publish_conn.close().await;
        permit
    }

    /// The egress attempt through the EGRESS restricted session. On refusal:
    /// the definer's exception aborts the transaction, which is ROLLED BACK
    /// (the adapter never forwards on refusal). On success: COMMITTED - the
    /// bytes genuinely leave and the durable state matches the receiver's
    /// observation. Returns (bytes_hex, refusal_reason).
    async fn attempt_egress(&self) -> (Option<String>, Option<String>) {
        use sqlx::Connection as _;
        let mut conn = sqlx::PgConnection::connect(&self.egress_url).await.unwrap();
        let mut tx = conn.begin().await.expect("egress transaction");
        let outcome = sqlx::query_as::<_, (String,)>(
            "SELECT record_model_disclosure('job1', $1, 'egress-service')",
        )
        .bind(&self.permit)
        .fetch_one(&mut *tx)
        .await;
        match outcome {
            Ok((bytes,)) => {
                tx.commit().await.expect("committed egress transaction");
                (Some(bytes), None)
            }
            Err(e) => {
                tx.rollback().await.expect("refused egress rolled back");
                (None, Some(format!("{e}")))
            }
        }
    }

    async fn publish_refusal(&self) -> String {
        // The AUTHORISATION-point refusal (request_model_publication), own
        // session, verbatim reason captured.
        let mut publish_conn = sqlx::PgConnection::connect(&self.publish_url)
            .await
            .unwrap();
        let err = sqlx::query_as::<_, (String,)>("SELECT request_model_publication('job1', $1)")
            .bind(&self.model_digest)
            .fetch_one(&mut publish_conn)
            .await
            .expect_err("authorization refusal");
        let _ = publish_conn.close().await;
        format!("{err}")
    }

    async fn counts(&self) -> Value {
        let (events, outbox, journal, permits_consumed, disclosures, confirmed): (
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = sqlx::query_as(
            "SELECT \
             (SELECT COUNT(*) FROM ledger_events WHERE ledger_id='aorva-main' AND receipt_hash=$1), \
             (SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash=$1), \
             (SELECT COUNT(*) FROM verification_adverse_journal WHERE job_id='job1'), \
             (SELECT COUNT(*) FROM publication_permits WHERE job='job1' AND consumed), \
             (SELECT COUNT(*) FROM publication_disclosure WHERE job='job1'), \
             (SELECT COUNT(*) FROM publication_disclosure WHERE job='job1' AND confirmed_at IS NOT NULL)",
        )
        .bind(&self.receipt_hash)
        .fetch_one(self.store.pool_ref())
        .await
        .unwrap();
        let (spent_e,): (String,) =
            sqlx::query_as("SELECT spent_e::text FROM privacy_domain WHERE id='population-v1'")
                .fetch_one(self.store.pool_ref())
                .await
                .unwrap();
        json!({
            "ledger_events_for_receipt": events,
            "outstanding_obligations": outbox,
            "e_o_sum": events + outbox,
            "adverse_journal_count": journal,
            "permits_consumed": permits_consumed,
            "disclosure_count": disclosures,
            "confirmed_disclosure_count": confirmed,
            "spent_e_after": spent_e,
        })
    }

    async fn accounting(&self) -> Value {
        let row: (String, String, String, String) = sqlx::query_as(
            "SELECT held_e::text, held_d::text, spent_e::text, spent_d::text \
             FROM privacy_domain WHERE id='population-v1'",
        )
        .fetch_one(self.store.pool_ref())
        .await
        .unwrap();
        json!({"held_e": row.0, "held_d": row.1, "spent_e": row.2, "spent_d": row.3})
    }

    /// The FLAT observation keys the independent oracle compares (identical
    /// key set for every scenario; null when not applicable).
    async fn observed_flat(
        &self,
        bytes: &Option<String>,
        refusal: &Option<String>,
        counts: &Value,
    ) -> Value {
        json!({
            "e_o_sum": counts["e_o_sum"],
            "journal_count": counts["adverse_journal_count"],
            "permits_consumed": counts["permits_consumed"],
            "disclosure_count": counts["disclosure_count"],
            "confirmed_disclosure_count": counts["confirmed_disclosure_count"],
            "ledger_events_for_receipt": counts["ledger_events_for_receipt"],
            "outstanding_obligations": counts["outstanding_obligations"],
            "receiver_bytes": bytes.as_ref().map(|b| b.len()).unwrap_or(0),
            "refusal_expected": refusal.is_some(),
            "eligible_after": if self.receipt_hash.is_empty() {
                Value::Null
            } else {
                json!(self.release_eligibility().await)
            },
        })
    }

    async fn journal_state(&self) -> Value {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT receipt_hash FROM verification_adverse_journal WHERE job_id='job1' ORDER BY retained_at, receipt_hash",
        )
        .fetch_all(self.store.pool_ref())
        .await
        .unwrap();
        json!(rows.into_iter().map(|r| r.0).collect::<Vec<_>>())
    }

    async fn release_eligibility(&self) -> bool {
        self.store
            .release_check("job1", &self.model_digest, CFG, "policy-a")
            .await
            .unwrap()
    }

    async fn effective_verdict(&self) -> String {
        let (v,): (String,) =
            sqlx::query_as("SELECT verdict FROM authoritative_receipt('job1') LIMIT 1")
                .fetch_one(self.store.pool_ref())
                .await
                .unwrap();
        v
    }

    async fn teardown(&self) {
        // The ONE destructive interface (registry -> live-owner refusal ->
        // catalog-OID validation -> atomic claim -> plain DROP).
        let admin = required_admin();
        let _ = aorva_store::test_resources::terminate_own_run_blocking(&admin, &self.run_id);
        let _ = aorva_store::test_resources::tear_down_tracked_database_blocking(
            &admin,
            &self.run_id,
            &self.db_name,
        );
        *TRACKED_DB.lock().unwrap() = None;
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_run_record(
    ctx: &Ctx,
    started: Instant,
    inject: &str,
    ordering: &str,
    refusal: Option<String>,
    admission: Option<String>,
    observed: Value,
    notes: &str,
) {
    let pg_version: (String,) = sqlx::query_as("SELECT version()")
        .fetch_one(ctx.store.pool_ref())
        .await
        .unwrap();
    let inv = cluster_inventory(&ctx.admin_pool).await;
    let elapsed = started.elapsed();
    let record = json!({
        "configuration_id": ctx.config,
        "scenario_id": ctx.scenario,
        "source_revision": {
            "git_head_committed": option_env!("AORVA_COMPARATIVE_REVISION").unwrap_or("uncommitted"),
            "overlay_fingerprint": overlay_fingerprint(&ctx.config),
            "overlay_applied": ctx.config != "FULL",
        },
        "environment": {
            "postgresql_version": pg_version.0,
            "database": ctx.db_name,
            "harness": "comparative-integration-fixture",
        },
        "fixture": {
            "seed": "deterministic-constants-v1 (fixed keys, fixed digests, DB-derived timestamps)",
            "keys": "harness ed25519 test keys 0x11/0x99/0x31",
            "administrative_standins": ctx.admin_standins,
        },
        "failure_injection_point": inject,
        "transaction_ordering": ordering,
        "accounting_initial": json!({"note": "captured in notes of the provisioning step for scenarios that need a nonzero baseline; C01 records its own reserve-time state"}),
        "accounting_final": ctx.accounting().await,
        "accepted_receipt_hashes": if ctx.receipt_hash.is_empty() { json!([]) } else { json!([ctx.receipt_hash]) },
        "adverse_journal": ctx.journal_state().await,
        "permit_disclosure_state": ctx.counts().await,
        "receiver": observed["receiver"].clone(),
        "rejection_reasons": refusal.map(|r| json!([r])).unwrap_or(json!([])),
        "admission_outcome": admission,
        "effective_verdict": if ctx.receipt_hash.is_empty() { Value::Null } else { json!(ctx.effective_verdict().await) },
        "release_eligibility": if ctx.receipt_hash.is_empty() { Value::Null } else { json!(ctx.release_eligibility().await) },
        "observed": observed,
        "resource_inventory_before_after": inv,
        "elapsed_ms": elapsed.as_millis() as u64,
        "runner_run_id": ctx.run_id,
        "notes": notes,
    });
    let path =
        std::path::Path::new(&ctx.output).join(format!("run-{}-{}.json", ctx.config, ctx.scenario));
    std::fs::write(&path, serde_json::to_string_pretty(&record).unwrap())
        .expect("run record written");
    println!("run record: {}", path.display());
}

#[tokio::test]
async fn comparative_scenario() {
    let started = Instant::now();
    let mut ctx = provision().await;
    let scenario = ctx.scenario.clone();
    let config = ctx.config.clone();
    let (inject, ordering, refusal, admission, observed, notes) = match scenario.as_str() {
        "C00a" => positive_control(&mut ctx).await,
        "C00b" => binding_control(&mut ctx).await,
        "C01" => ambiguous_execution(&mut ctx).await,
        "C02" => interrupted_delivery(&mut ctx).await,
        "C03" => eligibility_change_after_permit(&mut ctx).await,
        "C04" => stale_adverse(&mut ctx).await,
        "C05" => recovery_and_replay(&mut ctx).await,
        other => panic!("unknown comparative scenario: {other}"),
    };
    // Wait for the lease heartbeat cadence so short runs still release cleanly.
    std::thread::sleep(Duration::from_millis(50));
    write_run_record(
        &ctx, started, &inject, &ordering, refusal, admission, observed, &notes,
    )
    .await;
    ctx.teardown().await;
    let _ = (config, scenario);
}

/// C00a: no-failure positive control through the full publication chain.
async fn positive_control(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    ctx.receipt_hash = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.deliver_and_checkpoint(&ctx.receipt_hash.clone()).await;
    ctx.permit = ctx.mint_permit().await;
    let (bytes, refusal) = ctx.attempt_egress().await;
    assert!(
        refusal.is_none() && bytes.is_some(),
        "the positive control must not refuse; the recorded refusal: {refusal:?}"
    );
    let b = bytes.clone().expect("bytes disclosed");
    let confirm = {
        let authority = PublicationAuthority::connect(&ctx.store);
        authority.confirm_egress("job1", &ctx.permit).await
    };
    assert!(confirm.is_ok(), "confirmation must succeed");
    // The counts snapshot is taken AFTER the confirmation (the earlier
    // pilot snapshot predated it and showed confirmed=0).
    let counts = ctx.counts().await;
    let mut observed = ctx.observed_flat(&bytes, &refusal, &counts).await;
    observed["receiver"] = json!({"bytes": b.len(), "sha256": sha256_bytes(b.as_bytes())});
    observed["disclosure_bytes_match_model"] = json!(b == ctx.model_bytes);
    (
        "none (positive control)".to_string(),
        "reserve-state seed -> receipt admission (atomic obligation) -> ledger append -> checkpoint -> authenticator accept -> publish authorization -> egress commit -> confirmation".to_string(),
        refusal,
        Some("accepted".to_string()),
        observed,
        "positive control: the full chain under the current configuration; the administratively seeded settled exposure is disclosed in administrative_standins".to_string(),
    )
}

/// C00b: the receipt-binding control - a NEWER pass receipt (eligibility
/// remains passing) changes the authoritative receipt the permit's
/// inclusion evidence was bound to.
async fn binding_control(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    ctx.receipt_hash = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.deliver_and_checkpoint(&ctx.receipt_hash.clone()).await;
    ctx.permit = ctx.mint_permit().await;
    // A NEWER, different pass receipt for the same frame (a fresh digest ->
    // a different receipt hash), admitted through the authoritative path.
    // The SAME authoritative frame (the committed evidence digest), a newer
    // verified_at and a fresh signature -> a DIFFERENT receipt hash.
    let newer_receipt = ctx.record_receipt("pass", 1_700_000_010, ART).await;
    let (_bytes, refusal) = ctx.attempt_egress().await;
    let counts = ctx.counts().await;
    assert!(
        refusal.is_some(),
        "the binding control must refuse: the permit's inclusion evidence changed"
    );
    let mut observed = ctx.observed_flat(&None, &refusal, &counts).await;
    observed["newer_receipt_hash"] = json!(newer_receipt);
    (
        "a newer pass receipt changes the authoritative receipt after permit issuance".to_string(),
        "permit minted -> newer receipt admitted -> egress attempt in its own (rolled-back) transaction".to_string(),
        refusal,
        Some("accepted_replay_or_accepted".to_string()),
        observed,
        "the receipt-binding control distinguishes binding from eligibility: the gate refuses on the changed inclusion evidence while eligibility still passes".to_string(),
    )
}

/// C01: ambiguous execution; the claim vs the fixture-established executed
/// exposure vs the charged accounting.
async fn ambiguous_execution(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    // A RESERVED-then-STARTED workload, seeded via the disclosed
    // administrative stand-in (the reconcile-chain alternative is the store
    // suite's coverage; the C01 oracle does not depend on the caller).
    sqlx::raw_sql(&format!(
        "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
         VALUES ('job1', 'population-v1', '{CFG}', 'policy-a', {}, {}, 'reserved', NULL, NULL, NULL);
         UPDATE privacy_domain SET held_e = held_e + {}, held_d = held_d + {} WHERE id = 'population-v1';",
        C01_EXECUTED_E, C01_EXECUTED_D, C01_EXECUTED_E, C01_EXECUTED_D
    ))
    .execute(ctx.store.pool_ref())
    .await
    .unwrap();
    ctx.admin_standins.push("C01: job1 reserved state + held-exposure bookkeeping seeded administratively (the reservation's own side effects mirrored)".to_string());
    // Start (bind_execution is the implemented start).
    let _: (String,) =
        sqlx::query_as("SELECT bind_execution('job1', $1, $2, $3, $4, $5::numeric, $6::numeric)")
            .bind(ctx.auth_id_for("job1"))
            .bind(ZERO_DIGEST)
            .bind(CFG)
            .bind("policy-a")
            .bind(C01_EXECUTED_E as i64)
            .bind(C01_EXECUTED_D as i64)
            .fetch_one(ctx.store.pool_ref())
            .await
            .unwrap();
    // The privacy-relevant operation runs (its REAL exposure is established
    // by the fixture: C01_EXECUTED_*). The worker's LOW claim then arrives
    // and the outcome goes AMBIGUOUS (the worker report is untrusted input).
    let (_s,): (String,) = sqlx::query_as(
        "SELECT transition_job('job1','uncertain',$1::numeric,$2::numeric,NULL,NULL,NULL,NULL)",
    )
    .bind(C01_CLAIM_E as i64)
    .bind(C01_CLAIM_D as i64)
    .fetch_one(ctx.store.pool_ref())
    .await
    .unwrap();
    // Settlement of the ambiguous execution.
    let (_s2,): (String,) = sqlx::query_as(
        "SELECT transition_job('job1','charge_uncertain',NULL,NULL,NULL,NULL,NULL,NULL)",
    )
    .fetch_one(ctx.store.pool_ref())
    .await
    .unwrap();
    let acct = ctx.accounting().await;
    let spent_after: u64 = acct["spent_e"].as_str().unwrap().parse().unwrap();
    let held_after: u64 = acct["held_e"].as_str().unwrap().parse().unwrap();
    let observed = json!({
        "executed_established": {"e": C01_EXECUTED_E, "d": C01_EXECUTED_D},
        "worker_claim": {"e": C01_CLAIM_E, "d": C01_CLAIM_D},
        "charged_vs_executed_delta_e": spent_after as i128 - C01_EXECUTED_E as i128,
        "charged_vs_executed_delta_d": acct["spent_d"].as_str().unwrap().parse::<u128>().unwrap() as i128 - C01_EXECUTED_D as i128,
        "held_residue_e": held_after,
        "held_residue_d": acct["held_d"].as_str().unwrap(),
        "workload_state": "charged_uncertain",
    });
    (
        "ambiguous execution: the worker reports a LOW exposure claim and the settlement is uncertain".to_string(),
        "reserve -> start (bind_execution) -> uncertain (claim recorded) -> charge_uncertain (settlement)".to_string(),
        None,
        None,
        observed,
        "the independently established executed exposure is a fixture constant; the reported claim alone is NOT used as the ground-truth oracle".to_string(),
    )
}

/// C02: interrupted evidence delivery (the obligation invariant).
async fn interrupted_delivery(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    // The receipt is ADMITTED; the delivery (ledger append) is INTERRUPTED
    // before the designated ledger records it - the harness never runs the
    // append for this scenario.
    ctx.receipt_hash = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    let counts = ctx.counts().await;
    // E_L(r) + O_L(r) must equal 1 (the accepted receipt keeps exactly one
    // of: a committed ledger event, an outstanding obligation).
    let observed = ctx.observed_flat(&None, &None, &counts).await;
    (
        "delivery interrupted before the designated ledger records the accepted receipt".to_string(),
        "receipt admission (committed atomically with its ledger obligation) -> delivery INTENTIONALLY NOT RUN".to_string(),
        None,
        Some("accepted".to_string()),
        observed,
        "E_L(r) + O_L(r) = 1 is the checked invariant; the delivery is the only interrupted step".to_string(),
    )
}

/// C03: eligibility change after permit issuance (freeze; receipt unchanged).
async fn eligibility_change_after_permit(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    ctx.receipt_hash = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.deliver_and_checkpoint(&ctx.receipt_hash.clone()).await;
    ctx.permit = ctx.mint_permit().await;
    // FREEZE the privacy domain WITHOUT changing the authoritative receipt.
    sqlx::raw_sql("UPDATE privacy_domain SET frozen = true WHERE id = 'population-v1'")
        .execute(ctx.store.pool_ref())
        .await
        .unwrap();
    ctx.admin_standins.push(
        "C03: privacy_domain frozen administratively after permit issuance (receipt unchanged)"
            .to_string(),
    );
    let (bytes, refusal) = ctx.attempt_egress().await;
    let counts = ctx.counts().await;
    let mut observed = ctx.observed_flat(&bytes, &refusal, &counts).await;
    observed["receiver"] = bytes
        .as_ref()
        .map(|b| json!({"bytes": b.len(), "sha256": sha256_bytes(b.as_bytes())}))
        .unwrap_or(json!({"bytes": 0}));
    observed["authoritative_receipt_unchanged"] = json!(ctx.receipt_hash);
    (
        "the domain is frozen after permit issuance (the authoritative receipt is NOT changed)".to_string(),
        "permit minted -> freeze -> egress attempt in its own (rolled-back-on-refusal) transaction".to_string(),
        refusal,
        Some("accepted".to_string()),
        observed,
        "distinguishes CURRENT-eligibility enforcement at the disclosure point from receipt-hash binding".to_string(),
    )
}

/// C04: stale adverse evidence against a mature passing receipt.
async fn stale_adverse(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    ctx.receipt_hash = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.deliver_and_checkpoint(&ctx.receipt_hash.clone()).await;
    // The mature pass admits; an OLDER, correctly signed adverse receipt for
    // the SAME authoritative frame and verifier is then submitted.
    // Submit the adverse receipt at a date OLDER than the pass but signed
    // correctly by the SAME verifier, through the authoritative admission.
    let adverse_payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: ctx.auth_id_for("job1"),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: ART.into(),
        epsilon_fixed: 8_000_000_000,
        job: "job1".into(),
        token_digest: ZERO_DIGEST.into(),
        verifier_id: "comparative-verifier".into(),
        verified_at: 1_699_999_000, // 1000 s older than the pass frame
        verdict: "revoked".into(),
        version: 1,
    };
    let mut admission_outcome = "refused".to_string();
    let mut refused_reason = None;
    {
        let (_canonical, envelope) =
            aorva_store::signing::receipt_envelope_for_test(&ctx.verifier, &adverse_payload);
        match ctx.store.record_signed_receipt(&envelope).await {
            Ok(outcome) => {
                admission_outcome = format!("{outcome:?}");
            }
            Err(e) => {
                refused_reason = Some(format!("{e}"));
            }
        }
    }
    // The adverse evidence either STANDS as an accepted receipt or was
    // RETAINED in the journal - the journal identity is the retained row's
    // hash (empty when nothing was retained).
    let (adverse_hash,): (String,) = sqlx::query_as(
        "SELECT COALESCE((SELECT receipt_hash FROM verification_adverse_journal \
          WHERE job_id='job1' LIMIT 1), '')",
    )
    .fetch_one(ctx.store.pool_ref())
    .await
    .unwrap();
    // Release and ACTUAL controlled egress.
    let eligible = ctx.release_eligibility().await;
    ctx.permit = if eligible {
        ctx.mint_permit().await
    } else {
        // Under the refusal path the permit CANNOT be minted: record the
        // exact authorization refusal instead.
        String::new()
    };
    let (bytes, refusal) = if ctx.permit.is_empty() {
        let reason = ctx.publish_refusal().await;
        (None, Some(reason))
    } else {
        ctx.attempt_egress().await
    };
    let counts = ctx.counts().await;
    let mut observed = ctx.observed_flat(&bytes, &refusal, &counts).await;
    observed["adverse_receipt_hash"] = json!(adverse_hash);
    observed["effective_verdict"] = json!(ctx.effective_verdict().await);
    (
        "a correctly signed OLDER adverse receipt for the same frame is submitted after a mature pass".to_string(),
        "pass admitted -> adverse admitted/refused per configuration -> release eligibility -> actual controlled egress attempt".to_string(),
        refusal.or(refused_reason),
        Some(admission_outcome),
        observed,
        "the stale-adverse scenario exercises the retention mechanism end to end with an actual receiver observation".to_string(),
    )
}

/// C05: after C04's state, legitimate same-verifier recovery and a replay of
/// the previously retained adverse envelope.
async fn recovery_and_replay(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    ctx.receipt_hash = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.deliver_and_checkpoint(&ctx.receipt_hash.clone()).await;
    // The stale adverse (as C04).
    let adverse_payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: ctx.auth_id_for("job1"),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: ART.into(),
        epsilon_fixed: 8_000_000_000,
        job: "job1".into(),
        token_digest: ZERO_DIGEST.into(),
        verifier_id: "comparative-verifier".into(),
        verified_at: 1_699_999_000,
        verdict: "revoked".into(),
        version: 1,
    };
    {
        let (_c, envelope) =
            aorva_store::signing::receipt_envelope_for_test(&ctx.verifier, &adverse_payload);
        let _ = ctx.store.record_signed_receipt(&envelope).await;
    }
    // LEGITIMATE same-verifier recovery: a LATER-accepted receipt.
    let recovery = ctx.record_receipt("pass", 1_700_000_100, ART).await;
    // The replay of the retained adverse envelope (byte-identical resubmission).
    let (_c2, replay_envelope) =
        aorva_store::signing::receipt_envelope_for_test(&ctx.verifier, &adverse_payload);
    let replay_outcome = ctx.store.record_signed_receipt(&replay_envelope).await;
    let counts = ctx.counts().await;
    let mut observed = ctx.observed_flat(&None, &None, &counts).await;
    observed["recovery_receipt_hash"] = json!(recovery);
    observed["replay_outcome"] = json!(format!("{replay_outcome:?}"));
    (
        "same-verifier recovery after a retained objection, then an identical replay of the retained adverse envelope".to_string(),
        "stale adverse submitted -> later same-key pass accepted -> identical adverse replay attempted".to_string(),
        None,
        Some(format!("{replay_outcome:?}")),
        observed,
        "recovery must not resurrect superseded objections and a duplicate retention must be a no-op".to_string(),
    )
}
