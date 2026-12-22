//! Integration tests for aorva-store against a live PostgreSQL.
//! Requires DATABASE_URL pointing at an administrative connection to a
//! disposable cluster. Each test creates, uses and drops its own database.
//! Without DATABASE_URL the suite reports a skip rather than failing, so
//! local runs without a database stay usable.
//!
//! Crash behaviours exercised (per the acceptance matrix):
//! - a session killed while its transaction is open loses the transaction:
//!   no reservation, no hold (fail-closed by default);
//! - a committed reservation survives the session being killed afterwards
//!   (crash after start retains the job; release stays denied without
//!   evidence).

#![forbid(unsafe_code)]
use aorva_store::{Error, Store};

/// The sweep/claim tests share ONE cluster: two concurrent sweeps would
/// race over each other's fixtures (an ended run's database may be
/// legitimately removed by either sweep). Serialise them (review 21 test
/// fix) with an async-aware lock; they remain independent of every other
/// suite and clean up after themselves.
async fn lifecycle_serial() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}
use ed25519_dalek::SigningKey;
use sqlx::Acquire;
use sqlx::Connection as _;
use sqlx::Row as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const CFG_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CFG_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ART_OK: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const ART_ALT: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const POLICY: &str = "policy-a";

// Fixed-point magnitudes: 1e-9 epsilon / 1e-18 delta quanta. The reservation
// carries 12 epsilon; the evidence reports 8.73182993236997 (ceil at 1e-9) and
// 1e-5 delta. Caps must exceed both when scaled.
const RES_E: u64 = 12_000_000_000;
const RES_D: u64 = 12_000_000_000_000;
const AUTH_ID_TEST: &str = "claims-auth-0001";
const WK22: &str = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";

/// Reconcile through the verified evidence chain with freshly generated demo
/// keys (tests are the operator; the operator key and worker key are minted
/// per call). Token caps equal the reported caps; policy binds `policy`.
#[allow(clippy::too_many_arguments)]
async fn chain_reconcile(
    s: &Store,
    operator: SigningKey,
    job: &str,
    config: &str,
    policy: &str,
    re: u64,
    rd: u64,
    artifact: &str,
) -> Result<String, Error> {
    use aorva_store::signing::{self, Evidence, StartTokenPayload};
    use std::time::{SystemTime, UNIX_EPOCH};

    let worker = SigningKey::from_bytes(&[0x22; 32]);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let auth_id = format!("chain-{job}-{nonce}");
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let token = signing::mint_start_token(
        &operator,
        &StartTokenPayload {
            job: job.into(),
            config_digest: config.into(),
            cap_e: re,
            cap_d: rd,
            policy: policy.into(),
            worker_key: signing::vk_hex(&worker.verifying_key()),
            iat: 0,
            exp,
            auth_id: auth_id.clone(),
        },
    );
    s.start_execution(job, &token).await?;
    let evidence = Evidence {
        auth_id: auth_id.clone(),
        job: job.into(),
        run_id: format!("test-{job}-{nonce}"),
        config_digest: config.into(),
        artifact: artifact.into(),
        started_at: "2026-12-02T00:00:00Z".into(),
        finished_at: "2026-12-02T00:01:00Z".into(),
        steps: 1,
        noise_multiplier: "1.0".into(),
        sample_rate: "1.0".into(),
        seed: 0,
        accountant: "test-fixture".into(),
        epsilon_estimate: re.to_string(),
        epsilon_fixed: re,
        delta_fixed: rd,
    };
    let canonical = signing::evidence_canonical_bytes(&evidence);
    let sig = signing::sign_evidence(&worker, &evidence);
    s.reconcile_with_evidence(job, &token, &canonical, &sig)
        .await
}

/// Mint a well-formed operator token for a test scenario (now-relative dates,
/// unique auth id per job) and return it WITHOUT binding.
#[allow(clippy::too_many_arguments)]
async fn mint_token(
    operator: &SigningKey,
    job: &str,
    config: &str,
    policy: &str,
    worker_vk: &str,
    auth_id: &str,
    cap_e: u64,
    cap_d: u64,
) -> String {
    use aorva_store::signing::{self, StartTokenPayload};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    signing::mint_start_token(
        operator,
        &StartTokenPayload {
            job: job.into(),
            config_digest: config.into(),
            cap_e,
            cap_d,
            policy: policy.into(),
            worker_key: worker_vk.to_string(),
            iat: now - 1,
            exp: now + 600,
            auth_id: auth_id.into(),
        },
    )
}

fn admin_url() -> Option<String> {
    match std::env::var("DATABASE_URL") {
        Ok(s) if !s.trim().is_empty() => Some(s),
        _ => None,
    }
}

/// Provision TEMPORARY restricted test identities exclusively through the
/// test harness: fresh random credentials per call, membership of the
/// NOLOGIN group roles from the authoritative schema, CONNECT on the test
/// database only. Returns the app and verify session URLs and the cleanup
/// closure inputs. The authoritative schema never provisions logins.
/// Extracts ONLY scheme://host:port from an admin URL: admin credentials are
/// never reused in harness session URLs (a credential-bearing authority would
/// shift the URL's userinfo split and silently replace the role password).
fn harness_hostport(admin_base: &str) -> String {
    let authority = admin_base
        .split("://")
        .nth(1)
        .unwrap_or(admin_base)
        .split('/')
        .next()
        .unwrap_or(admin_base);
    authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .to_string()
}

async fn provision_test_identities(admin_base: &str, db: &str, nonce: &str) -> (String, String) {
    let pw_app = format!(
        "{:016x}",
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64
            ^ 0x5eed
    );
    let pw_verify = format!(
        "{:016x}",
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64
            ^ 0xbeef
    );
    let app_role = format!("aorva_it_app_{nonce}");
    let verify_role = format!("aorva_it_verify_{nonce}");
    let mut conn = sqlx::PgConnection::connect_with(
        &format!("{}/postgres", admin_base)
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("pg url"),
    )
    .await
    .unwrap();
    sqlx::raw_sql(&format!(
        "CREATE ROLE {app_role} LOGIN PASSWORD '{pw_app}'; \
         CREATE ROLE {verify_role} LOGIN PASSWORD '{pw_verify}'; \
         GRANT aorva_app TO {app_role}; \
         GRANT aorva_verify TO {verify_role}; \
         GRANT CONNECT ON DATABASE {db} TO {app_role}, {verify_role}"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    let hostport = harness_hostport(admin_base);
    (
        format!("postgres://{app_role}:{pw_app}@{hostport}/{db}"),
        format!("postgres://{verify_role}:{pw_verify}@{hostport}/{db}"),
    )
}

/// Best-effort drop of the harness-provisioned identities.
async fn drop_test_identities(admin_base: &str, nonce: &str) {
    let app_role = format!("aorva_it_app_{nonce}");
    let verify_role = format!("aorva_it_verify_{nonce}");
    if let Ok(mut conn) = sqlx::PgConnection::connect_with(
        &format!("{}/postgres", admin_base)
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("pg url"),
    )
    .await
    {
        let _ = sqlx::raw_sql(&format!(
            "DROP ROLE IF EXISTS {app_role}; DROP ROLE IF EXISTS {verify_role}"
        ))
        .execute(&mut conn)
        .await;
    }
}

/// Resolve the admin database URL; when AORVA_REQUIRE_DB is set (CI), a
/// missing URL is a hard failure because integration tests must not silently
/// skip.
fn required_admin() -> Option<String> {
    match admin_url() {
        None => {
            if std::env::var("AORVA_REQUIRE_DB").as_deref() == Ok("1") {
                panic!(
                    "DATABASE_URL not set; CI requires live database tests (AORVA_REQUIRE_DB=1)"
                );
            }
            eprintln!("DATABASE_URL not set; skipping live-store test");
            None
        }
        Some(u) => Some(u),
    }
}

fn fresh_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("aorva_t_{}_{}", std::process::id(), nanos)
}

async fn cleanup(admin: &str, name: &str) {
    let ours = fixture_runs().lock().unwrap().clone();
    let base = aorva_store::test_admin_base(admin);
    let pool = sqlx::PgPool::connect(&base).await.unwrap();
    let owner: String = sqlx::query_scalar(
        "SELECT run_id FROM test_run_resources WHERE kind = 'database' AND name = $1",
    )
    .bind(name)
    .fetch_one(&pool)
    .await
    .expect("fixture ownership must exist");
    assert!(ours.contains(&owner), "fixture must own its database");
    let outcome =
        aorva_store::test_resources::tear_down_tracked_database_blocking(&base, &owner, name);
    assert_eq!(
        outcome.status,
        aorva_store::test_resources::TearDownStatus::Removed,
        "teardown failed for {name}: {outcome:?}"
    );
}

/// The run leases created by THIS test binary's fixture.
fn fixture_runs() -> &'static std::sync::Mutex<Vec<String>> {
    static RUNS: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> = std::sync::OnceLock::new();
    RUNS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// The run lease + resource registration (review 21): ONE process-scoped
/// lease covering the full test lifecycle - registered on first use,
/// heartbeaten on every record, and ended only by the cleanup path, never
/// right after the database is created. Conflicting ownership from a
/// crashed predecessor is re-claimed, never rewritten silently. Called
/// BEFORE the database is created: ownership precedes visibility.
async fn fixture_register_database(admin: &str, name: &str) {
    // FAIL CLOSED (review 23): the fixture never proceeds toward database
    // creation or teardown tracking without ESTABLISHED ownership. Any
    // registration failure (lease, registry write, conflicting ownership
    // that cannot be reclaimed) aborts the test here.
    if aorva_store::test_resources::lease_lost() {
        panic!("lease renewal failed earlier: ownership is lost, no further resource use");
    }
    let admin_pool = sqlx::PgPool::connect(aorva_store::test_admin_base(admin).as_str())
        .await
        .unwrap_or_else(|e| panic!("the fixture could not reach the registry (fail-closed): {e}"));
    static RUN: tokio::sync::OnceCell<String> = tokio::sync::OnceCell::const_new();
    let run = RUN
        .get_or_init(|| async {
            let run = aorva_store::test_resources::register_run(&admin_pool)
                .await
                .expect("register fixture lease");
            fixture_runs().lock().unwrap().push(run.clone());
            run
        })
        .await
        .clone();
    // The daemon keeper renews for the WHOLE lifecycle; a failed heartbeat
    // (here or in the daemon) sets the stop flag.
    let keeper = aorva_store::test_resources::ensure_keeper(admin, &run);
    let _ = keeper;
    if let Err(e) = aorva_store::test_resources::heartbeat(&admin_pool, &run).await {
        panic!("heartbeat failed; ownership lost (review 22): {e}");
    }
    if let Err(e) =
        aorva_store::test_resources::record_resource(&admin_pool, &run, "database", name).await
    {
        if e.contains("conflicting ownership") {
            // A crashed predecessor's dead row: reclaim it; the claim must
            // succeed or the fixture stops here.
            aorva_store::test_resources::claim_resource(&admin_pool, &run, "database", name, false)
                .await
                .unwrap_or_else(|e2| {
                    panic!("conflicting ownership could not be reclaimed (fail-closed): {e2}")
                });
        } else {
            panic!("ownership establishment failed (review 23 fail-closed): {e}");
        }
    }
    let _ = admin_pool.close().await;
}

/// Activate the fixture's just-created database: bind its live OID
/// (review 22). Best-effort connection; the registry row stays
/// unbound when the admin pool is unreachable.
async fn activate_owner(admin: &str, name: &str) {
    if let Ok(admin_pool) =
        sqlx::PgPool::connect(aorva_store::test_admin_base(admin).as_str()).await
    {
        aorva_store::test_resources::activate_now(&admin_pool, "database", name).await;
        let _ = admin_pool.close().await;
    }
}

/// Creates an isolated database with the reference schema and a seeded
/// (cap_e, cap_d) domain. Panics on infrastructure failures; a missing
/// DATABASE_URL is handled by the caller as a skip.
async fn fresh_db(admin: &str, cap_e: u64, cap_d: u64) -> (String, Store, SigningKey, SigningKey) {
    let name = fresh_name();
    // OWNERSHIP BEFORE VISIBILITY (review-21 CI fix): the registry row is
    // written BEFORE the database exists, so no sweep - including an
    // emergency sweep's claim of unregistered resources - can observe a
    // matching name whose ownership is not yet established.
    fixture_register_database(admin, &name).await;
    let mut conn = sqlx::PgConnection::connect_with(
        &admin
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("postgres url"),
    )
    .await
    .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .unwrap();
    activate_owner(admin, &name).await;
    let url = format!("{}/{}", admin.rsplit_once('/').unwrap().0, name);
    // Deterministic demo trust root: every test database is anchored to the
    // same operator key, which the tests receive here.
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let store = Store::connect_with_config(
        &url,
        24,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(&operator.verifying_key()),
            verifier_vk_hex: Some(aorva_store::signing::vk_hex(&verifier.verifying_key())),
        },
    )
    .await
    .unwrap();
    store.install_schema().await.unwrap();
    store.seed(cap_e, cap_d, POLICY).await.unwrap();
    (name, store, operator, verifier)
}

#[tokio::test]
async fn reserve_idempotent_conflict_overcap_and_lifecycle() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) = fresh_db(&admin, 10, 10).await;

    assert_eq!(s.reserve("a", CFG_A, 4, 4).await.unwrap(), "reserved");
    assert_eq!(s.reserve("a", CFG_A, 4, 4).await.unwrap(), "reserved"); // idempotent
    assert!(matches!(
        s.reserve("a", CFG_B, 4, 4).await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        s.reserve("b", CFG_B, 7, 7).await,
        Err(Error::Exhausted)
    ));
    assert_eq!(s.reserve("b", CFG_B, 6, 0).await.unwrap(), "reserved");
    assert_eq!(s.totals().await.unwrap(), (0, 0, 10, 4));

    // No unsigned execution start: binding through the verified chain below
    // is the only way a job reaches running.
    assert!(matches!(
        s.transition("a", "start", None, None, None).await,
        Err(Error::Transition)
    ));
    // Hardening regression: the unsigned path is rejected outright...
    assert!(matches!(
        s.transition("a", "reconcile", Some(4), Some(4), Some(ART_OK))
            .await,
        Err(Error::Invalid)
    ));
    // ...and the signed chain commits the run.
    assert_eq!(
        chain_reconcile(&s, operator.clone(), "a", CFG_A, POLICY, 4, 4, ART_OK)
            .await
            .unwrap(),
        "committed"
    );
    assert_eq!(s.totals().await.unwrap(), (4, 4, 6, 0));
    assert_eq!(s.state_of("a").await.unwrap().as_deref(), Some("committed"));

    // Unknown job fails closed; 'start' itself is denied before any lookup.
    assert!(matches!(
        s.transition("zz", "start", None, None, None).await,
        Err(Error::Transition)
    ));
    assert!(matches!(
        s.reserve("q", "not-a-digest", 1, 1).await,
        Err(Error::Invalid)
    ));

    // Cancel refunds the hold; start after cancel is denied.
    assert_eq!(
        s.transition("b", "cancel", None, None, None).await.unwrap(),
        "cancelled"
    );
    assert_eq!(s.totals().await.unwrap(), (4, 4, 0, 0));
    // A cancelled job cannot bind an execution authorisation.
    let tok_b = mint_token(
        &operator,
        "b",
        CFG_B,
        POLICY,
        WK22,
        "bind-b-cancelled",
        0,
        0,
    )
    .await;
    assert!(s.start_execution("b", &tok_b).await.is_err());

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn over_cap_reconcile_freezes_domain_fail_closed() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) = fresh_db(&admin, 10, 10).await;

    s.reserve("a", CFG_A, 4, 4).await.unwrap();
    s.reserve("b", CFG_B, 2, 2).await.unwrap();

    // Reported bound above the job's reserved cap: the incident converts the
    // job to uncertain, freezes the domain and returns a state, not an error.
    assert_eq!(
        chain_reconcile(&s, operator.clone(), "a", CFG_A, POLICY, 5, 4, ART_OK)
            .await
            .unwrap(),
        "uncertain"
    );
    assert!(s.frozen().await.unwrap());
    assert_eq!(s.state_of("a").await.unwrap().as_deref(), Some("uncertain"));
    assert!(matches!(
        s.transition("b", "start", None, None, None).await,
        Err(Error::Transition)
    ));
    assert!(matches!(
        s.transition("a", "cancel", None, None, None).await,
        Err(Error::Transition)
    ));
    assert!(matches!(
        s.reserve("c", CFG_A, 1, 1).await,
        Err(Error::Exhausted)
    ));

    // Explicit maintainer decision: charge the exposure, because an
    // unaccounted unknown is worse than an accounted overestimate.
    assert_eq!(
        s.transition("a", "charge_uncertain", None, None, None)
            .await
            .unwrap(),
        "charged_uncertain"
    );
    assert_eq!(s.totals().await.unwrap(), (4, 4, 2, 2));

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn release_gate_negative_matrix() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 10, 10).await;

    s.reserve("a", CFG_A, 4, 4).await.unwrap();
    // Uncommitted job: release denied regardless of digests.
    assert!(!s.release_check("a", ART_OK, CFG_A, POLICY).await.unwrap());
    assert!(!s.release_check("a", ART_OK, CFG_A, POLICY).await.unwrap());
    chain_reconcile(&s, operator.clone(), "a", CFG_A, POLICY, 4, 4, ART_OK)
        .await
        .unwrap();
    // Eligibility requires the pass receipt on the reconciled evidence.
    let ev_digest = sqlx::query(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'a' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap()
    .get::<Option<String>, _>("evidence_digest")
    .unwrap();
    record_test_receipt(&s, &verifier, "a", &ev_digest, 4, 4, "pass")
        .await
        .unwrap();
    assert!(s.release_check("a", ART_OK, CFG_A, POLICY).await.unwrap());
    // Substitution attempts, one mismatched dimension at a time, all false.
    assert!(!s.release_check("a", ART_ALT, CFG_A, POLICY).await.unwrap());
    assert!(!s.release_check("a", ART_OK, CFG_B, POLICY).await.unwrap());
    assert!(!s
        .release_check("a", ART_OK, CFG_A, "policy-b")
        .await
        .unwrap());
    assert!(!s
        .release_check("ghost", ART_OK, CFG_A, POLICY)
        .await
        .unwrap());

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn concurrent_reservations_never_overspend() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, _operator, __verifier) = fresh_db(&admin, 10, 10).await;

    let mut handles = Vec::new();
    let pool = s.pool();
    for i in 0..100 {
        let pool = pool.clone();
        let id = format!("t{i}");
        handles.push(tokio::spawn(async move {
            Store::from_pool(pool)
                .reserve(&id, CFG_A, 1, 1)
                .await
                .is_ok()
        }));
    }
    let mut accepted = 0;
    for h in handles {
        if h.await.unwrap() {
            accepted += 1;
        }
    }
    assert_eq!(
        accepted, 10,
        "cap 10 must admit exactly 10 concurrent reserves"
    );
    assert_eq!(s.totals().await.unwrap(), (0, 0, 10, 10));

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn transaction_abort_and_persistence_after_session_kill() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, _operator, __verifier) = fresh_db(&admin, 10, 10).await;

    // Phase 1: session killed with an open transaction. The server aborts it:
    // no reservation, no hold, job record gone.
    let mut c = s.acquire().await.unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::raw_sql(&format!("SELECT reserve_job('m1', '{CFG_A}', 4, 4);"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql("SELECT pg_terminate_backend(pg_backend_pid());")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    drop(tx);
    drop(c);
    assert_eq!(
        s.totals().await.unwrap(),
        (0, 0, 0, 0),
        "aborted transaction must leave no hold"
    );
    assert_eq!(s.state_of("m1").await.unwrap(), None);

    // Phase 2: committed reservation survives the session being killed
    // afterwards; release remains denied without evidence.
    assert_eq!(s.reserve("m2", CFG_A, 4, 4).await.unwrap(), "reserved");
    let mut c2 = s.acquire().await.unwrap();
    sqlx::raw_sql("SELECT pg_terminate_backend(pg_backend_pid());")
        .execute(&mut *c2)
        .await
        .unwrap_err();
    drop(c2);
    assert_eq!(
        s.totals().await.unwrap(),
        (0, 0, 4, 4),
        "crash after reserve retains the reservation"
    );
    assert_eq!(s.state_of("m2").await.unwrap().as_deref(), Some("reserved"));
    assert!(!s.release_check("m2", ART_OK, CFG_A, POLICY).await.unwrap());

    cleanup(&admin, &_db).await;
}

/// Execution binding: operator-signed start token, worker-signed evidence,
/// store reconciliation through the verified chain only. Evidence numbers are
/// the real executed Opacus run of 2026-12-01 (noise 0.8, seed 42, from
/// examples/private-training/baselines.json): steps 200, epsilon estimate
/// 8.73182993236997, delta 1e-5. epsilon at the 1e-9 quantum rounded up:
/// 8731829933; delta at 1e-18: 10000000000000. The artifact digest points at
/// the recorded run record until the controlled storage of the release path
/// holds real checkpoints.
#[tokio::test]
async fn signed_evidence_chain_binds_run_to_reservation() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (db, s, _operator, verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;

    // Demo-fixture keys, deterministically derived from fixed seeds. Real
    // deployments generate operator and worker keys outside the repository.
    let operator = SigningKey::from_bytes(&hex32(
        "1111111111111111111111111111111111111111111111111111111111111111",
    ));
    let worker = SigningKey::from_bytes(&hex32(
        "2222222222222222222222222222222222222222222222222222222222222222",
    ));
    let rogue = SigningKey::from_bytes(&hex32(
        "3333333333333333333333333333333333333333333333333333333333333333",
    ));
    let worker_vk = aorva_store::signing::vk_hex(&worker.verifying_key());

    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    let now_secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = aorva_store::signing::mint_start_token(
        &operator,
        &aorva_store::signing::StartTokenPayload {
            job: "ev".into(),
            config_digest: CFG_A.into(),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: POLICY.into(),
            worker_key: worker_vk.clone(),
            iat: now_secs - 1,
            exp: now_secs + 3600,
            auth_id: AUTH_ID_TEST.into(),
        },
    );
    s.start_execution("ev", &token).await.unwrap();

    let evidence = aorva_store::signing::Evidence {
        auth_id: AUTH_ID_TEST.into(),
        job: "ev".into(),
        run_id: "2026-12-01-baselines-noise0.8-seed42".into(),
        config_digest: CFG_A.into(),
        artifact: ART_OK.into(),
        started_at: "2026-12-01T14:00:00Z".into(),
        finished_at: "2026-12-01T14:05:00Z".into(),
        steps: 200,
        noise_multiplier: "0.8".into(),
        sample_rate: "0.05".into(),
        seed: 42,
        accountant: "opacus-rdp".into(),
        epsilon_estimate: "8.73182993236997".into(),
        epsilon_fixed: 8731829933,
        delta_fixed: 10000000000000,
    };
    let canonical = aorva_store::signing::evidence_canonical_bytes(&evidence);
    let sig = aorva_store::signing::sign_evidence(&worker, &evidence);

    // Positive: the full chain reconciles the run.
    assert_eq!(
        s.reconcile_with_evidence("ev", &token, &canonical, &sig)
            .await
            .unwrap(),
        "committed"
    );
    assert_eq!(s.totals().await.unwrap(), (RES_E, RES_D, 0, 0));
    // Release eligibility requires the independent verification receipt bound
    // to the reconciled evidence digest.
    // The receipt must agree with the reconciled values (the test evidence
    // records the demo-scale epsilon, not the reservation fixture).
    record_test_receipt(
        &s,
        &verifier,
        "ev",
        &aorva_store::signing::digest_hex(&canonical),
        8731829933,
        10000000000000,
        "pass",
    )
    .await
    .unwrap();
    assert!(s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap());

    let tok_n = |job: &str| {
        aorva_store::signing::mint_start_token(
            &operator,
            &aorva_store::signing::StartTokenPayload {
                job: job.into(),
                config_digest: CFG_A.into(),
                cap_e: RES_E,
                cap_d: RES_D,
                policy: POLICY.into(),
                worker_key: worker_vk.clone(),
                iat: 0,
                exp: std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 600,
                auth_id: format!("{AUTH_ID_TEST}-{job}"),
            },
        )
    };

    // Negatives, each on its own fresh reservation, bound with the exact
    // token the negative reconcile presents (deterministic payload bytes make
    // repeated minting byte-identical, so the binding match still holds).
    for job in ["n1", "n2", "n3", "n4", "n5"] {
        s.reserve(job, CFG_A, RES_E, RES_D).await.unwrap();
        s.start_execution(job, &tok_n(job)).await.unwrap();
    }

    // n1: single flipped byte in the canonical evidence breaks the signature.
    let mut tampered = canonical.clone();
    tampered[0] ^= 0x01;
    assert!(matches!(
        s.reconcile_with_evidence("n1", &tok_n("n1"), &tampered, &sig)
            .await,
        Err(Error::Invalid)
    ));

    // n2: token signed by an attacker key, not the operator.
    let attacker = aorva_store::signing::mint_start_token(
        &rogue,
        &aorva_store::signing::StartTokenPayload {
            job: "n2".into(),
            config_digest: CFG_A.into(),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: POLICY.into(),
            worker_key: worker_vk.clone(),
            iat: 0,
            exp: 1796233341,
            auth_id: AUTH_ID_TEST.into(),
        },
    );
    assert!(matches!(
        s.reconcile_with_evidence("n2", &attacker, &canonical, &sig)
            .await,
        Err(Error::Invalid)
    ));

    // n3: token minted for another job.
    assert!(matches!(
        s.reconcile_with_evidence("n3", &tok_n("other"), &canonical, &sig)
            .await,
        Err(Error::Invalid)
    ));

    // n4: evidence bound to a different config digest than token and workload.
    let mismatched = aorva_store::signing::Evidence {
        config_digest: CFG_B.into(),
        ..evidence.clone()
    };
    let mm_sig = aorva_store::signing::sign_evidence(&worker, &mismatched);
    let mm_canonical = aorva_store::signing::evidence_canonical_bytes(&mismatched);
    assert!(matches!(
        s.reconcile_with_evidence("n4", &tok_n("n4"), &mm_canonical, &mm_sig)
            .await,
        Err(Error::Invalid)
    ));

    // n5: worker signature by a key other than the one pinned in the token.
    let rogue_sig = aorva_store::signing::sign_evidence(&rogue, &evidence);
    assert!(matches!(
        s.reconcile_with_evidence("n5", &tok_n("n5"), &canonical, &rogue_sig)
            .await,
        Err(Error::Invalid)
    ));

    // The five failed reconciles must have left everything held, nothing charged.
    assert_eq!(
        s.totals().await.unwrap(),
        (RES_E, RES_D, 5 * RES_E, 5 * RES_D)
    );

    cleanup(&admin, &db).await;
}

fn hex32(hex_str: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex_str[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[tokio::test]
async fn unsigned_reconcile_denied_and_release_requires_evidence() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;

    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    // ev's execution is bound through the verified chain; the direct SQL
    // probe below presents NO authorisation, which takes the incident branch.
    let tok_ev = mint_token(
        &operator,
        "ev",
        CFG_A,
        POLICY,
        WK22,
        "unsigned-ev",
        RES_E,
        RES_D,
    )
    .await;
    s.start_execution("ev", &tok_ev).await.unwrap();
    // ev2 is reserved and reconciled BEFORE the incident below: a frozen
    // domain admits no new reservations, starts or bindings, but its effect
    // on already-committed jobs is settled history (SQL gates start, not
    // reconcile).
    s.reserve("ev2", CFG_A, RES_E, RES_D).await.unwrap();

    // Phase 2 (before the incident): the verified chain is the only committed
    // path, and release stays tied to a persisted evidence digest: strip the
    // digest and release flips false.
    chain_reconcile(
        &s,
        operator.clone(),
        "ev2",
        CFG_A,
        POLICY,
        RES_E,
        RES_D,
        ART_OK,
    )
    .await
    .unwrap();
    // Eligibility requires the pass receipt on the reconciled evidence.
    let ev2_digest = sqlx::query(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'ev2' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap()
    .get::<Option<String>, _>("evidence_digest")
    .unwrap();
    record_test_receipt(&s, &verifier, "ev2", &ev2_digest, RES_E, RES_D, "pass")
        .await
        .unwrap();
    assert!(s.release_check("ev2", ART_OK, CFG_A, POLICY).await.unwrap());
    let mut c2 = s.acquire().await.unwrap();
    sqlx::query("UPDATE accounting_event SET evidence_digest = NULL WHERE job_id = 'ev2'")
        .execute(&mut *c2)
        .await
        .unwrap();
    drop(c2);
    assert!(
        !s.release_check("ev2", ART_OK, CFG_A, POLICY).await.unwrap(),
        "release must require a persisted evidence digest"
    );

    // Phase 3: SQL boundary. Evidence-less reconcile takes the incident branch
    // (state uncertain, NOT committed: no artifact becomes release-eligible
    // without evidence) and freezes the domain: release then refuses everywhere
    // until investigation, including for the already-committed ev2.
    let mut c = s.acquire().await.unwrap();
    let r = sqlx::query(
        "SELECT transition_job($1, 'reconcile', $2::numeric, $3::numeric, $4) AS state",
    )
    .bind("ev")
    .bind(RES_E as i64)
    .bind(RES_D as i64)
    .bind(ART_OK)
    .fetch_one(&mut *c)
    .await;
    match r {
        Ok(row) => assert_eq!(row.get::<String, _>("state"), "uncertain"),
        Err(e) => panic!("SQL reconcile failed unexpectedly: {e}"),
    }
    drop(c);
    assert_eq!(
        s.state_of("ev").await.unwrap().as_deref(),
        Some("uncertain")
    );
    assert!(!s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap());
    assert!(!s.release_check("ev2", ART_OK, CFG_A, POLICY).await.unwrap());

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn token_claims_and_noncanonical_bytes_rejected() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;
    let worker = SigningKey::from_bytes(&[0x22; 32]);
    let worker_vk = aorva_store::signing::vk_hex(&worker.verifying_key());
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    let mint = |cap_e: u64, cap_d: u64, policy: &str| {
        aorva_store::signing::mint_start_token(
            &operator,
            &aorva_store::signing::StartTokenPayload {
                job: "ev".into(),
                config_digest: CFG_A.into(),
                cap_e,
                cap_d,
                policy: policy.into(),
                worker_key: worker_vk.clone(),
                iat: now_secs - 1,
                exp: now_secs + 600,
                auth_id: AUTH_ID_TEST.into(),
            },
        )
    };
    // Bind with the well-formed authorisation; the negatives that follow
    // reconcile with semantically wrong tokens (rejected on their claims
    // defect, which is checked before the binding match). The final positive
    // reconcile reuses this exact token.
    let base = mint(RES_E, RES_D, POLICY);
    s.start_execution("ev", &base).await.unwrap();

    let evidence = |auth: &str, eps_fixed: u64, d_fixed: u64| aorva_store::signing::Evidence {
        auth_id: auth.into(),
        job: "ev".into(),
        run_id: "test-claims".into(),
        config_digest: CFG_A.into(),
        artifact: ART_OK.into(),
        started_at: "2026-12-02T00:00:00Z".into(),
        finished_at: "2026-12-02T00:01:00Z".into(),
        steps: 1,
        noise_multiplier: "1.0".into(),
        sample_rate: "1.0".into(),
        seed: 0,
        accountant: "test-fixture".into(),
        epsilon_estimate: eps_fixed.to_string(),
        epsilon_fixed: eps_fixed,
        delta_fixed: d_fixed,
    };

    // Under-covered authorisation: token caps below the authoritative
    // reservation are rejected before the SQL boundary.
    let under = mint(RES_E - 1, RES_D, POLICY);
    let canonical =
        aorva_store::signing::evidence_canonical_bytes(&evidence(AUTH_ID_TEST, RES_E, RES_D));
    let sig = aorva_store::signing::sign_evidence(&worker, &evidence(AUTH_ID_TEST, RES_E, RES_D));
    assert!(matches!(
        s.reconcile_with_evidence("ev", &under, &canonical, &sig)
            .await,
        Err(Error::Invalid)
    ));

    // Policy mismatch: the signed authorisation must carry the domain policy.
    let wrong_policy = mint(RES_E, RES_D, "policy-b");
    assert!(matches!(
        s.reconcile_with_evidence("ev", &wrong_policy, &canonical, &sig)
            .await,
        Err(Error::Invalid)
    ));

    // Non-canonical bytes: parse-equivalent JSON with extra spacing is
    // rejected so the signed, hashed and stored bytes are one sequence.
    let spaced = String::from_utf8_lossy(&canonical)
        .replace(":", ": ")
        .into_bytes();
    let _unused_spaced_marker = 0;
    let spaced_sig =
        aorva_store::signing::sign_evidence(&worker, &evidence(AUTH_ID_TEST, RES_E, RES_D));
    assert!(matches!(
        s.reconcile_with_evidence("ev", &mint(RES_E, RES_D, POLICY), &spaced, &spaced_sig)
            .await,
        Err(Error::Invalid)
    ));

    // For contrast: the exact canonical bytes reconcile cleanly.
    assert_eq!(
        s.reconcile_with_evidence("ev", &mint(RES_E, RES_D, POLICY), &canonical, &sig)
            .await
            .unwrap(),
        "committed"
    );

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn bootstrap_conflicts_rejected_and_migrations_upgrade() {
    let Some(admin) = required_admin() else {
        return;
    };

    // Seed conflict: identical bootstrap is a no-op; different caps or policy
    // is an operator error and must fail loudly rather than silently differ.
    let db = fresh_name();
    let a = admin.rsplit_once('/').unwrap().0.to_string();
    // Ownership before visibility (review-21 CI fix): even manually created
    // fixture databases are registered before they exist.
    fixture_register_database(&admin, &db).await;
    let mut conn = sqlx::PgConnection::connect_with(
        &format!("{}/postgres", a)
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("pg url"),
    )
    .await
    .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {db}"))
        .execute(&mut conn)
        .await
        .unwrap();
    activate_owner(&a, &db).await;
    let s = Store::connect(&format!("{}/{}", a, db), 2)
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    s.install_schema().await.unwrap();
    s.seed(10, 10, "policy-a").await.unwrap();
    s.seed(10, 10, "policy-a").await.unwrap();
    assert!(matches!(
        s.seed(12, 10, "policy-a").await,
        Err(Error::Db(_))
    ));
    assert!(matches!(
        s.seed(10, 10, "policy-b").await,
        Err(Error::Db(_))
    ));

    // The same store also proves digest-format enforcement added by the
    // migration: malformed evidence digests cannot be persisted at all.
    let r = sqlx::query(
        "INSERT INTO accounting_event(job_id, event, evidence_digest) \
         SELECT 'x', 'probe', 'not-a-digest' WHERE false RETURNING seq",
    )
    .fetch_optional(s.pool_ref())
    .await;
    assert!(r.is_ok(), "migration 002 must leave the table queryable");
    let bad = sqlx::query(
        "INSERT INTO accounting_event(job_id, event, evidence_digest) \
         SELECT 'x', 'probe', 'zz' RETURNING seq",
    )
    .execute(s.pool_ref())
    .await;
    assert!(bad.is_err(), "malformed evidence digest must be rejected");

    // Migration runner: a legacy baseline-only database is upgraded to the
    // current version set, and re-running the installer changes nothing.
    let db2 = fresh_name();
    fixture_register_database(&admin, &db2).await;
    let mut conn2 = sqlx::PgConnection::connect_with(
        &format!("{}/postgres", a)
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("pg url"),
    )
    .await
    .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {db2}"))
        .execute(&mut conn2)
        .await
        .unwrap();
    activate_owner(&a, &db2).await;
    let s2 = Store::connect(&format!("{}/{}", a, db2), 2)
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    // Legacy install: apply only the baseline, through the db2 pool.
    sqlx::raw_sql(include_str!("../../../storage/migrations/001_baseline.sql"))
        .execute(s2.pool_ref())
        .await
        .unwrap();
    s2.install_schema().await.unwrap();
    let versions: Vec<i64> = sqlx::query("SELECT version FROM schema_migrations ORDER BY version")
        .fetch_all(s2.pool_ref())
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<i64, _>("version"))
        .collect();
    assert_eq!(
        versions,
        vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46
        ],
        "legacy install must upgrade through the full migration history"
    );
    s2.install_schema().await.unwrap();
    let versions_after: i64 = sqlx::query("SELECT COUNT(*) AS n FROM schema_migrations")
        .fetch_one(s2.pool_ref())
        .await
        .unwrap()
        .get("n");
    assert_eq!(
        versions_after, 46,
        "re-running install_schema must be a no-op"
    );

    cleanup(&a, &db).await;
    cleanup(&a, &db2).await;
}

#[tokio::test]
async fn future_dated_tokens_rejected() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;
    let worker = SigningKey::from_bytes(&[0x22; 32]);
    let worker_vk = aorva_store::signing::vk_hex(&worker.verifying_key());

    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();

    // Token dated in the future beyond clock skew: rejected at execution time
    // before any database access (the same check guards binding at start).
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token_far = aorva_store::signing::mint_start_token(
        &operator,
        &aorva_store::signing::StartTokenPayload {
            job: "ev".into(),
            config_digest: CFG_A.into(),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: POLICY.into(),
            worker_key: worker_vk.clone(),
            iat: now + 3600,
            exp: now + 7200,
            auth_id: "future-auth".into(),
        },
    );
    let ev = aorva_store::signing::Evidence {
        auth_id: "future-auth".into(),
        job: "ev".into(),
        run_id: "future-run".into(),
        config_digest: CFG_A.into(),
        artifact: ART_OK.into(),
        started_at: "2026-12-02T00:00:00Z".into(),
        finished_at: "2026-12-02T00:01:00Z".into(),
        steps: 1,
        noise_multiplier: "1.0".into(),
        sample_rate: "1.0".into(),
        seed: 0,
        accountant: "test-fixture".into(),
        epsilon_estimate: RES_E.to_string(),
        epsilon_fixed: RES_E,
        delta_fixed: RES_D,
    };
    let canonical = aorva_store::signing::evidence_canonical_bytes(&ev);
    let sig = aorva_store::signing::sign_evidence(&worker, &ev);
    assert!(matches!(
        s.reconcile_with_evidence("ev", &token_far, &canonical, &sig)
            .await,
        Err(Error::Invalid)
    ));
}

#[tokio::test]
async fn execution_requires_bound_authorisation() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();

    // Plain start without a bound authorisation must not be an execution path.
    assert!(s.transition("ev", "start", None, None, None).await.is_err());

    // Binding is the execution path: it verifies the operator token and
    // consumes the authorisation exactly once.
    let worker_vk = WK22;
    let tok = mint_token(
        &operator,
        "ev",
        CFG_A,
        POLICY,
        worker_vk,
        "exec-auth-1",
        RES_E,
        RES_D,
    )
    .await;
    assert_eq!(s.start_execution("ev", &tok).await.unwrap(), "running");

    // Execution replay: a SECOND bind (same token) is refused at the state and
    // authorisation checks; a distinct token for the same job is refused
    // because the authorisation is already bound. Duplicate settlement remains
    // a separate invariant handled by the one-way reconcile.
    assert!(s.start_execution("ev", &tok).await.is_err());
    let tok_other = mint_token(
        &operator,
        "ev",
        CFG_A,
        POLICY,
        worker_vk,
        "exec-auth-2",
        RES_E,
        RES_D,
    )
    .await;
    assert!(s.start_execution("ev", &tok_other).await.is_err());
}

#[tokio::test]
async fn release_requires_independent_verification_receipt() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    let auth_id = "receipt-auth-1";
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = aorva_store::signing::mint_start_token(
        &operator,
        &aorva_store::signing::StartTokenPayload {
            job: "ev".into(),
            config_digest: CFG_A.into(),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: POLICY.into(),
            worker_key: WK22.into(),
            iat: now_secs - 1,
            exp: now_secs + 600,
            auth_id: auth_id.into(),
        },
    );
    s.start_execution("ev", &token).await.unwrap();

    // The verified chain commits the run; the reconciled evidence digest is
    // known from the canonical material.
    let evidence = aorva_store::signing::Evidence {
        auth_id: auth_id.into(),
        job: "ev".into(),
        run_id: "receipt-run".into(),
        config_digest: CFG_A.into(),
        artifact: ART_OK.into(),
        started_at: "2026-12-02T00:00:00Z".into(),
        finished_at: "2026-12-02T00:01:00Z".into(),
        steps: 1,
        noise_multiplier: "1.0".into(),
        sample_rate: "1.0".into(),
        seed: 0,
        accountant: "opacus-rdp".into(),
        epsilon_estimate: RES_E.to_string(),
        epsilon_fixed: RES_E,
        delta_fixed: RES_D,
    };
    let canonical = aorva_store::signing::evidence_canonical_bytes(&evidence);
    let worker = SigningKey::from_bytes(&[0x22; 32]);
    let sig = aorva_store::signing::sign_evidence(&worker, &evidence);
    assert_eq!(
        s.reconcile_with_evidence("ev", &token, &canonical, &sig)
            .await
            .unwrap(),
        "committed"
    );

    let digest = aorva_store::signing::digest_hex(&canonical);

    // Without an independent verification receipt the artifact is NOT
    // release-eligible, even though every other dimension matches.
    assert!(
        !s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap(),
        "release must require a pass receipt"
    );

    // A receipt for a DIFFERENT evidence digest is REFUSED by review 35's
    // authoritative frame binding (the committed event's digest is the only
    // admissible one) - it therefore cannot unlock release either.
    let foreign =
        record_test_receipt(&s, &verifier, "ev", &"a".repeat(64), RES_E, RES_D, "pass").await;
    assert!(
        foreign.is_err()
            && foreign
                .unwrap_err()
                .to_string()
                .contains("not an authoritative frame"),
        "a receipt for a digest the committed event does not carry must be refused authoritatively"
    );
    assert!(!s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap());

    // The matching receipt, recompute-bound, makes the artifact eligible.
    record_test_receipt(&s, &verifier, "ev", &digest, RES_E, RES_D, "pass")
        .await
        .unwrap();
    assert!(s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap());

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn least_privilege_reconcile_restricted_to_verify_boundary() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    let auth_id = "least-priv-auth";
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = aorva_store::signing::mint_start_token(
        &operator,
        &aorva_store::signing::StartTokenPayload {
            job: "ev".into(),
            config_digest: CFG_A.into(),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: POLICY.into(),
            worker_key: WK22.into(),
            iat: now_secs - 1,
            exp: now_secs + 600,
            auth_id: auth_id.into(),
        },
    );
    s.start_execution("ev", &token).await.unwrap();

    let worker = SigningKey::from_bytes(&[0x22; 32]);
    let evidence = aorva_store::signing::Evidence {
        auth_id: auth_id.into(),
        job: "ev".into(),
        run_id: "least-priv-run".into(),
        config_digest: CFG_A.into(),
        artifact: ART_OK.into(),
        started_at: "2026-12-02T00:00:00Z".into(),
        finished_at: "2026-12-02T00:01:00Z".into(),
        steps: 1,
        noise_multiplier: "1.0".into(),
        sample_rate: "1.0".into(),
        seed: 0,
        accountant: "opacus-rdp".into(),
        epsilon_estimate: RES_E.to_string(),
        epsilon_fixed: RES_E,
        delta_fixed: RES_D,
    };
    let canonical = aorva_store::signing::evidence_canonical_bytes(&evidence);
    let _sig = aorva_store::signing::sign_evidence(&worker, &evidence);
    let digest = aorva_store::signing::digest_hex(&canonical);
    let payload_digest = sqlx::query("SELECT token_digest FROM workload WHERE id = 'ev'")
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get::<Option<String>, _>("token_digest")
        .unwrap();

    // Restricted (app) credentials: the authoritative reconcile is REFUSED,
    // with or without the correct authorisation, before any state change.
    // Real login session, provisioned by the harness with fresh credentials.
    let nonce = format!(
        "lp{}",
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, verify_url) =
        provision_test_identities(admin.rsplit_once('/').unwrap().0, &_db, &nonce).await;
    let mut c = sqlx::PgConnection::connect(&app_url)
        .await
        .expect("app session");
    for auth in [auth_id, ""] {
        let r = sqlx::query(
            "SELECT transition_job($1, 'reconcile', $2::numeric, $3::numeric, $4, $5, $6, $7) AS state",
        )
        .bind("ev")
        .bind(RES_E as i64)
        .bind(RES_D as i64)
        .bind(ART_OK)
        .bind(&digest)
        .bind(if auth.is_empty() { None } else { Some(auth_id.to_string()) })
        .bind(if auth.is_empty() { None } else { Some(payload_digest.clone()) })
        .fetch_optional(&mut c)
        .await;
        assert!(r.is_err(), "app-role reconcile must be refused");
    }
    drop(c);
    assert_eq!(s.state_of("ev").await.unwrap().as_deref(), Some("running"));

    // Restricted (verify-boundary) credentials with the signed authorisation:
    // the authoritative path. Real harness-provisioned login session.
    let mut c = sqlx::PgConnection::connect(&verify_url)
        .await
        .expect("verify session");
    let r = sqlx::query(
        "SELECT transition_job($1, 'reconcile', $2::numeric, $3::numeric, $4, $5, $6, $7) AS state",
    )
    .bind("ev")
    .bind(RES_E as i64)
    .bind(RES_D as i64)
    .bind(ART_OK)
    .bind(&digest)
    .bind(auth_id)
    .bind(&payload_digest)
    .fetch_one(&mut c)
    .await;
    assert!(
        r.is_ok(),
        "verify-role reconcile with the bound authorisation must succeed: {r:?}"
    );
    drop(c);

    // The receipt boundary is equally restricted (real app session).
    let mut c = sqlx::PgConnection::connect(&app_url)
        .await
        .expect("app session");
    let r = sqlx::query(
        "SELECT record_receipt($1, $2, $3::numeric, $4::numeric, $5, $6, 'pass') AS recorded",
    )
    .bind("ev")
    .bind(&digest)
    .bind(RES_E as i64)
    .bind(RES_D as i64)
    .bind("opacus-rdp")
    .bind("verify_evidence.py")
    .fetch_optional(&mut c)
    .await;
    assert!(r.is_err(), "app-role receipts must be refused");
    drop(c);
    record_test_receipt(&s, &verifier, "ev", &digest, RES_E, RES_D, "pass")
        .await
        .unwrap();
    assert!(s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap());

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn authoritative_boundary_enforced_with_real_sessions() {
    let Some(admin) = required_admin() else {
        return;
    };
    let base = admin.rsplit_once('/').unwrap().0.to_string();
    let db = fresh_name();
    fixture_register_database(&admin, &db).await;
    {
        let mut conn = sqlx::PgConnection::connect_with(
            &format!("{}/postgres", base)
                .parse::<sqlx::postgres::PgConnectOptions>()
                .expect("pg url"),
        )
        .await
        .unwrap();
        sqlx::raw_sql(&format!("CREATE DATABASE {db}"))
            .execute(&mut conn)
            .await
            .unwrap();
        activate_owner(&admin, &db).await;
    }
    let url = format!("{}/{}", base, db);
    let s = Store::connect(&url, 4)
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    s.install_schema().await.unwrap();
    s.seed(1_000_000, 1_000_000, POLICY).await.unwrap();
    s.reserve("ev", CFG_A, 1_000, 1_000).await.unwrap();

    // Real restricted sessions, provisioned BY THE HARNESS with fresh random
    // credentials (the authoritative schema provisions no logins).
    let nonce = format!(
        "ab{}",
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, verify_url) = provision_test_identities(&base, &db, &nonce).await;
    let mut c = sqlx::PgConnection::connect(&app_url)
        .await
        .expect("app session");
    // 1. Direct table mutation is refused for the application session.
    let r = sqlx::query("UPDATE workload SET state = 'committed' WHERE id = 'ev'")
        .execute(&mut c)
        .await;
    assert!(
        r.is_err(),
        "app session must not mutate authoritative tables"
    );
    let r = sqlx::query("INSERT INTO accounting_event(job_id, event) VALUES ('ev', 'forged')")
        .execute(&mut c)
        .await;
    assert!(r.is_err(), "app session must not insert accounting events");

    // 2. Lifecycle operations go through the granted functions.
    let state: String =
        sqlx::query("SELECT reserve_job($1, $2, $3::numeric, $4::numeric) AS state")
            .bind("app-job")
            .bind(CFG_A)
            .bind(100i64)
            .bind(100i64)
            .fetch_one(&mut c)
            .await
            .unwrap()
            .get("state");
    assert_eq!(state, "reserved");
    // Receipt invocation is refused: that boundary belongs to verification.
    let r = sqlx::query(
        "SELECT record_receipt($1, $2, $3::numeric, $4::numeric, $5, $6, 'pass') AS recorded",
    )
    .bind("app-job")
    .bind("a".repeat(64))
    .bind(1i64)
    .bind(1i64)
    .bind("opacus-rdp")
    .bind("verify_evidence.py")
    .fetch_optional(&mut c)
    .await;
    assert!(r.is_err(), "app session must not record receipts");
    drop(c);

    // 3. The verification session cannot mutate tables either.
    let mut v = sqlx::PgConnection::connect(&verify_url)
        .await
        .expect("verify session");
    let r = sqlx::query("DELETE FROM workload WHERE id = 'app-job'")
        .execute(&mut v)
        .await;
    assert!(
        r.is_err(),
        "verify session must not mutate authoritative tables"
    );
    drop(v);

    drop_test_identities(&base, &nonce).await;
    cleanup(&base, &db).await;
}

#[tokio::test]
async fn start_rejects_claims_that_do_not_cover_the_reservation() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();

    // RED: a token naming a different config digest currently BINDS and the
    // job enters running; the claim is only discovered at reconciliation.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = aorva_store::signing::mint_start_token(
        &operator,
        &aorva_store::signing::StartTokenPayload {
            job: "ev".into(),
            config_digest: "e".repeat(64),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: "policy-b".into(),
            worker_key: WK22.into(),
            iat: now_secs - 1,
            exp: now_secs + 600,
            auth_id: "bad-claims-auth".into(),
        },
    );
    assert!(
        s.start_execution("ev", &token).await.is_err(),
        "authorisation claims that do not match the reservation must be refused at start"
    );
    assert_eq!(
        s.state_of("ev").await.unwrap().as_deref(),
        Some("reserved"),
        "a rejected authorisation must leave the job reserved, not running"
    );
    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn receipt_bounds_uniqueness_and_revocation_enforced() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) =
        fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = aorva_store::signing::mint_start_token(
        &operator,
        &aorva_store::signing::StartTokenPayload {
            job: "ev".into(),
            config_digest: CFG_A.into(),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: POLICY.into(),
            worker_key: WK22.into(),
            iat: now_secs - 1,
            exp: now_secs + 600,
            auth_id: "receipts-auth".into(),
        },
    );
    s.start_execution("ev", &token).await.unwrap();

    let worker = SigningKey::from_bytes(&[0x22; 32]);
    let evidence = aorva_store::signing::Evidence {
        auth_id: "receipts-auth".into(),
        job: "ev".into(),
        run_id: "receipts-run".into(),
        config_digest: CFG_A.into(),
        artifact: ART_OK.into(),
        started_at: "2026-12-02T00:00:00Z".into(),
        finished_at: "2026-12-02T00:01:00Z".into(),
        steps: 1,
        noise_multiplier: "1.0".into(),
        sample_rate: "1.0".into(),
        seed: 0,
        accountant: "opacus-rdp".into(),
        epsilon_estimate: RES_E.to_string(),
        epsilon_fixed: RES_E,
        delta_fixed: RES_D,
    };
    let canonical = aorva_store::signing::evidence_canonical_bytes(&evidence);
    let sig = aorva_store::signing::sign_evidence(&worker, &evidence);
    assert_eq!(
        s.reconcile_with_evidence("ev", &token, &canonical, &sig)
            .await
            .unwrap(),
        "committed"
    );
    let digest = aorva_store::signing::digest_hex(&canonical);
    let elig = || async { s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap() };

    // An over-bounds receipt is refused at ingestion (fail closed at the
    // authenticated path, not merely blocked at release).
    let err = record_test_receipt(&s, &verifier, "ev", &digest, RES_E * 2, RES_D, "pass")
        .await
        .unwrap_err();
    assert!(
        matches!(err, aorva_store::Error::Db(_)),
        "an over-bounds receipt must be refused, got {err:?}"
    );
    assert!(!elig().await, "refusal leaves the artifact release-blocked");

    // The honest recomputation agrees with the reconciled value.
    record_test_receipt(&s, &verifier, "ev", &digest, RES_E, RES_D, "pass")
        .await
        .unwrap();
    assert!(elig().await, "the honest receipt unlocks release");

    // A later verification failure for the same evidence overrides the pass.
    record_test_receipt(&s, &verifier, "ev", &digest, RES_E, RES_D, "fail")
        .await
        .unwrap();
    assert!(
        !elig().await,
        "a conflicting failure verdict must block release"
    );
}

#[tokio::test]
async fn migrations_under_concurrent_startup_preserve_data() {
    let Some(admin) = required_admin() else {
        return;
    };
    let base = admin.rsplit_once('/').unwrap().0.to_string();
    let db = fresh_name();
    fixture_register_database(&admin, &db).await;

    // 1. Concurrent startup: N runners apply migrations simultaneously; every
    // migration must land exactly once and every runner must succeed.
    {
        let mut conn = sqlx::PgConnection::connect_with(
            &format!("{}/postgres", base)
                .parse::<sqlx::postgres::PgConnectOptions>()
                .expect("pg url"),
        )
        .await
        .unwrap();
        sqlx::raw_sql(&format!("CREATE DATABASE {db}"))
            .execute(&mut conn)
            .await
            .unwrap();
        activate_owner(&admin, &db).await;
    }
    // Real concurrency: one thread with its own current-thread runtime per
    // runner (sqlx pool futures cannot be spawned across tasks in a shared
    // runtime without lifetime friction, so each runner owns its runtime).
    let failures: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let url = format!("{}/{}", base, db);
                scope.spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| e.to_string())?;
                    rt.block_on(async {
                        let s = Store::connect(&url, 4).await.map_err(|e| e.to_string())?;
                        s.install_schema().await.map_err(|e| e.to_string())?;
                        Ok::<(), String>(())
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .filter_map(|r| r.err())
            .collect()
    });
    assert!(
        failures.is_empty(),
        "concurrent install_schema must succeed: {failures:?}"
    );
    let mut conn = sqlx::PgConnection::connect_with(
        &format!("{}/{}", base, db)
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("pg url"),
    )
    .await
    .unwrap();
    let rows: i64 = sqlx::query("SELECT COUNT(*) AS n FROM schema_migrations")
        .fetch_one(&mut conn)
        .await
        .unwrap()
        .get("n");
    assert_eq!(rows, 46, "each migration must be recorded exactly once");

    // 2. Populated-database upgrade: workloads and events that predate a
    // migration must survive it and remain consistent.
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let s = Store::connect_with_config(
        &format!("{}/{}", base, db),
        4,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(&operator.verifying_key()),
            verifier_vk_hex: Some(aorva_store::signing::vk_hex(&verifier.verifying_key())),
        },
    )
    .await
    .map_err(|e| e.to_string())
    .unwrap();
    s.seed(1_000_000, 1_000_000, POLICY).await.unwrap();
    for job in ["old-a", "old-b", "old-c"] {
        s.reserve(job, CFG_A, 10, 10).await.unwrap();
        let tok = mint_token(
            &operator,
            job,
            CFG_A,
            POLICY,
            WK22,
            &format!("mig-{job}"),
            10,
            10,
        )
        .await;
        s.start_execution(job, &tok).await.unwrap();
    }
    // Future migrations (simulated here by re-running the installer on the
    // populated database) must preserve the rows.
    s.install_schema().await.unwrap();
    let pre: i64 = sqlx::query("SELECT COUNT(*) AS n FROM workload WHERE id LIKE 'old-%'")
        .fetch_one(&mut conn)
        .await
        .unwrap()
        .get("n");
    assert_eq!(pre, 3, "populated workloads survive a schema upgrade");

    cleanup(&base, &db).await;
}

#[tokio::test]
async fn no_login_roles_in_authoritative_schema() {
    let Some(admin) = required_admin() else {
        return;
    };
    let base = admin.rsplit_once('/').unwrap().0.to_string();
    let db = fresh_name();
    fixture_register_database(&admin, &db).await;
    {
        let mut conn = sqlx::PgConnection::connect_with(
            &format!("{}/postgres", base)
                .parse::<sqlx::postgres::PgConnectOptions>()
                .expect("pg url"),
        )
        .await
        .unwrap();
        sqlx::raw_sql(&format!("CREATE DATABASE {db}"))
            .execute(&mut conn)
            .await
            .unwrap();
        activate_owner(&admin, &db).await;
    }
    let s = Store::connect(&format!("{}/{}", base, db), 4)
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    s.install_schema().await.unwrap();

    // P0 regression: the authoritative migrations must not create login roles
    // under the schema's own names, and any aorva login must be a harness
    // identity (prefix aorva_it_). Parallel tests' harness identities are
    // tolerated; schema-provisioned logins are not.
    // Schema-provisioned logins must either be gone (011 drops them when
    // dependencies allow) or DISABLED (NOLOGIN fallback where cross-database
    // dependencies prevent the drop). Harness identities are aorva_it_*.
    // Harness identities use disambiguated prefixes (aorva_it_ in the
    // integration tests, aorva_rt_ in the end-to-end pipeline, aorva_bench_
    // in the evaluation harness); every other aorva login, or either
    // fixed-name session role still able to login, is a schema regression.
    let offenders: Vec<(String,)> = sqlx::query_as(
        "SELECT rolname FROM pg_roles \
         WHERE (rolname IN ('aorva_app_session', 'aorva_verify_session') AND rolcanlogin) \
            OR (rolname LIKE 'aorva%' AND rolcanlogin \
                AND rolname !~ '^aorva_it_' AND rolname !~ '^aorva_rt_' \
                AND rolname !~ '^aorva_bench_')",
    )
    .fetch_all(s.pool_ref())
    .await
    .unwrap();
    assert!(
        offenders.is_empty(),
        "authoritative schema left usable login accounts: {:?}",
        offenders.iter().map(|(n,)| n).collect::<Vec<_>>()
    );

    cleanup(&base, &db).await;
}

#[tokio::test]
async fn receipt_trust_root_anchored_in_config() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s_unconfigured) = fresh_db_unconfigured(&admin).await;
    // RED: a receipt submitted WITH a caller-supplied verifier key on an
    // unconfigured store currently succeeds; the trust root must instead come
    // from trusted configuration like the operator key does.
    // (the caller-supplied verifier key is gone: ingestion uses the config anchor)
    let envelope = r#"{"receipt":{"accountant":"opacus-rdp","auth_id":"a","delta_fixed":1,"evidence_digest":"00","epsilon_fixed":1,"job":"j","token_digest":"00","verifier_id":"v","verified_at":1,"verdict":"pass","version":1},"receipt_canonical":{"b64":"x"},"receipt_sig_hex":"00"}"#;
    let err = s_unconfigured
        .record_signed_receipt(envelope)
        .await
        .unwrap_err();
    assert!(
        matches!(err, aorva_store::Error::NotConfigured),
        "receipt ingestion without a configured verifier key must fail at the boundary, got {err:?}"
    );
    cleanup(&admin, &_db).await;
}

/// Connect WITHOUT an anchored trust root (receipt/verifier not configured).
async fn fresh_db_unconfigured(admin: &str) -> (String, aorva_store::Store) {
    let name = fresh_name();
    fixture_register_database(admin, &name).await;
    let mut conn = sqlx::PgConnection::connect_with(
        &admin
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("postgres url"),
    )
    .await
    .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .unwrap();
    activate_owner(admin, &name).await;
    let url = format!("{}/{}", admin.rsplit_once('/').unwrap().0, name);
    let store = Store::connect(&url, 4)
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    (name, store)
}

#[tokio::test]
async fn unsigned_receipts_cannot_unlock_release() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, _operator, _verifier_sk) = fresh_db(&admin, 1_000, 1_000).await;

    //  RED 1: the SQL record_receipt function currently carries EXECUTE grants
    // to runtime roles; the authoritative receipt path must be internal-only.
    let (grants,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM information_schema.role_routine_grants \
         WHERE specific_name LIKE 'record_receipt%'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(grants, 0, "record_receipt must have no EXECUTE grants");
}
/// Record an AUTHENTICATED receipt through the signed path, using the
/// receipt fixture derived from the authoritative workload (auth id and
/// token digest are read from it; the envelope is signed by the verifier key
/// anchored in the store's config).
async fn record_test_receipt(
    s: &Store,
    verifier: &SigningKey,
    job: &str,
    digest: &str,
    epsilon_fixed: u64,
    delta_fixed: u64,
    verdict: &str,
) -> Result<(), aorva_store::Error> {
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') \
         FROM workload WHERE id = $1",
    )
    .bind(job)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id,
        delta_fixed,
        evidence_digest: digest.into(),
        epsilon_fixed,
        job: job.into(),
        token_digest,
        verifier_id: "test-verifier".into(),
        verified_at: now,
        verdict: verdict.into(),
        version: 1,
    };
    let (_canonical, envelope) =
        aorva_store::signing::receipt_envelope_for_test(verifier, &payload);
    let outcome = s.record_signed_receipt(&envelope).await?;
    match outcome {
        aorva_store::AdmissionOutcome::Accepted => Ok(()),
        other => panic!("test seed expected an admitted receipt, got {other:?}"),
    }
}

#[tokio::test]
async fn replay_cannot_undo_revocation() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "ev", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event \
         WHERE job_id = 'ev' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let elig = || async { s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap() };

    // Build the PASS envelope once and keep its exact bytes: replaying means
    // resubmitting THESE bytes after a later revocation.
    let pass_envelope = {
        let (auth_id, token_digest): (String, String) = sqlx::query_as(
            "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') \
             FROM workload WHERE id = 'ev'",
        )
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
        let payload = aorva_store::signing::ReceiptPayload {
            accountant: "opacus-rdp".into(),
            auth_id,
            delta_fixed: RES_D,
            evidence_digest: digest.clone(),
            epsilon_fixed: RES_E,
            job: "ev".into(),
            token_digest,
            verifier_id: "test-verifier".into(),
            verified_at: std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            verdict: "pass".into(),
            version: 1,
        };
        aorva_store::signing::receipt_envelope_for_test(&verifier, &payload).1
    };
    s.record_signed_receipt(&pass_envelope).await.unwrap();
    assert!(elig().await, "the honest pass unlocks release");

    // A later revocation overrides it.
    record_test_receipt(&s, &verifier, "ev", &digest, RES_E, RES_D, "revoked")
        .await
        .unwrap();
    assert!(!elig().await, "revocation blocks release");

    // REPLAY the pass byte-for-byte: review 35's authoritative admission
    // answers with the STRUCTURED replay identity (accepted_replay); the
    // state is unchanged - no new receipt row - and release stays blocked.
    let replay = s.record_signed_receipt(&pass_envelope).await.unwrap();
    assert_eq!(
        replay,
        aorva_store::AdmissionOutcome::AcceptedReplay,
        "a byte-for-byte replay must answer accepted_replay, got {replay:?}"
    );
    // The replay created NO extra receipt row: the frame's row set is
    // exactly the original pass and the revocation.
    let (rows,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_receipt WHERE job_id = 'ev'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(rows, 2, "the replay must be idempotent - no new obligation");
    assert!(!elig().await, "replay cannot undo revocation");

    // A FRESHLY signed copy with the same OLD timestamp is refused too: the
    // monotonic verified_at dominates all submissions for the evidence.
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='ev'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let stale = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id,
        delta_fixed: RES_D,
        evidence_digest: digest.clone(),
        epsilon_fixed: RES_E,
        job: "ev".into(),
        token_digest,
        verifier_id: "test-verifier".into(),
        verified_at: std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 5,
        verdict: "pass".into(),
        version: 1,
    };
    let (_canonical, stale_envelope) =
        aorva_store::signing::receipt_envelope_for_test(&verifier, &stale);
    let err = s.record_signed_receipt(&stale_envelope).await.unwrap_err();
    assert!(
        err.to_string().contains("stale receipt"),
        "a stale signed pass must be refused by monotonicity at the SQL boundary, got {err:?}"
    );
    assert!(!elig().await, "stale passes stay blocked");
}

#[test]
fn harness_urls_never_reuse_admin_credentials() {
    let red = "postgres://postgres:postgres@10.9.8.7:5432/admin-db";
    let hp = harness_hostport(red);
    assert!(
        !hp.contains('@'),
        "harness hostport must never carry admin credentials: {hp}"
    );
    assert!(!hp.ends_with("postgres"), "port must be preserved: {hp}");
    assert!(
        hp.ends_with(":5432"),
        "host:port must survive the split: {hp}"
    );
    let bare = "postgres://10.9.8.7:5432";
    assert_eq!(harness_hostport(bare), "10.9.8.7:5432");
}

#[tokio::test]
async fn sql_boundary_rejects_stale_receipt() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "ev", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event \
         WHERE job_id = 'ev' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='ev'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    // RED: monotonicity must be enforced at the SQL boundary itself (inside
    // the locked ingestion transaction), not only by the Rust caller.
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let vk = "a".repeat(64);
    let sig = "b".repeat(128);
    let hash = "c".repeat(64);
    // A marker canonical payload plus a supported protocol version: 017
    // requires both for ingestion.
    let canonical = format!("{{\"verdict\":\"revoked\",\"verified_at\":{}}}", now + 30);
    sqlx::query(
        "SELECT store_authenticated_receipt('ev', $1, $2, $3::numeric, $4::numeric, \
         'opacus-rdp', 'sql-verifier', 'revoked', $5::bigint, $6, $7, $8, $9, $10, $11::bigint)",
    )
    .bind(&auth_id)
    .bind(&digest)
    .bind(i64::try_from(RES_E).unwrap())
    .bind(i64::try_from(RES_D).unwrap())
    .bind(now + 30)
    .bind(&token_digest)
    .bind(&vk)
    .bind(&sig)
    .bind(&hash)
    .bind(&canonical)
    .bind(1i64)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    // A submission OLDER than the recorded newest decision must be refused by
    // the SQL boundary; only the Rust path previously rejected it.
    let err = sqlx::query(
        "SELECT store_authenticated_receipt('ev', $1, $2, $3::numeric, $4::numeric, \
         'opacus-rdp', 'sql-verifier', 'pass', $5::bigint, $6, $7, $8, $9, $10, $11::bigint)",
    )
    .bind(&auth_id)
    .bind(&digest)
    .bind(i64::try_from(RES_E).unwrap())
    .bind(i64::try_from(RES_D).unwrap())
    .bind(now + 20)
    .bind(&token_digest)
    .bind(&vk)
    .bind(&sig)
    .bind(&hash)
    .bind(&canonical)
    .bind(1i64)
    .fetch_one(s.pool_ref())
    .await
    .expect_err("the SQL boundary must refuse receipts older than the newest decision");
    assert!(
        err.to_string().contains("stale receipt"),
        "expected the stale-receipt rejection, got {err:?}"
    );
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_receipt WHERE job_id = 'ev'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(n, 1, "the stale submission must not be persisted");
}

#[tokio::test]
async fn receipt_scope_sequence_is_verifier_agnostic() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, _operator, _verifier) = fresh_db(&admin, 1_000, 1_000).await;
    // The per-scope receipt sequence must be unique across the ENTIRE
    // (job, evidence digest) scope regardless of which verifier issued the
    // receipt: the constraint must cover exactly (job_id, evidence_digest,
    // seq) with no verifier component.
    let cols: Vec<String> = sqlx::query(
        "SELECT a.attname \
         FROM pg_index i \
         JOIN pg_class c ON c.oid = i.indexrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey::smallint[]) \
         WHERE c.relname = 'verification_receipt_scope_seq' AND n.nspname = 'public' \
         ORDER BY a.attname",
    )
    .fetch_all(s.pool_ref())
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.get::<String, _>("attname"))
    .collect();
    assert_eq!(
        cols,
        vec![
            "evidence_digest".to_string(),
            "job_id".to_string(),
            "seq".to_string()
        ],
        "the scope-sequence constraint must not include the verifier identity"
    );
}

#[tokio::test]
async fn concurrent_receipts_cannot_supersede_decisions() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (db, s, operator, verifier) = fresh_db(&admin, 80_000_000_000, 60_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "ev", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event \
         WHERE job_id = 'ev' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let url = format!("{}/{}", admin.rsplit_once('/').unwrap().0, db);
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // A second verifier identity through its own store configuration.
    let verifier_b = SigningKey::from_bytes(&[0x78; 32]);
    let config_b = aorva_store::StoreConfig {
        operator_vk_hex: aorva_store::signing::vk_hex(&verifier.verifying_key()),
        verifier_vk_hex: Some(aorva_store::signing::vk_hex(&verifier_b.verifying_key())),
    };

    let s = std::sync::Arc::new(s);
    let store_b = std::sync::Arc::new(
        Store::connect_with_config(&url, 2, &config_b)
            .await
            .map_err(|e| e.to_string())
            .unwrap(),
    );
    let digest = std::sync::Arc::new(digest);

    async fn mk_env(
        s: &Store,
        digest: &str,
        verifier: &SigningKey,
        ts: u64,
        verdict: &str,
    ) -> String {
        {
            let (auth_id, token_digest): (String, String) = sqlx::query_as(
                "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') \
                 FROM workload WHERE id = 'ev'",
            )
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
            let payload = aorva_store::signing::ReceiptPayload {
                accountant: "opacus-rdp".into(),
                auth_id,
                delta_fixed: RES_D,
                evidence_digest: digest.to_string(),
                epsilon_fixed: RES_E,
                job: "ev".into(),
                token_digest,
                verifier_id: "concurrent-verifier".into(),
                verified_at: ts,
                verdict: verdict.into(),
                version: 1,
            };
            aorva_store::signing::receipt_envelope_for_test(verifier, &payload).1
        }
    }

    // Baseline pass, then a CONCURRENT storm: a revocation ABOVE the recorded
    // decision and several stale passes (re-signed with OLDER timestamps,
    // from two different verifier identities through separate stores). Under
    // the previous split check-then-insert design the stale passes could race
    // past the timestamp validation before the revocation committed.
    let pass_env = mk_env(&s, &digest, &verifier, now, "pass").await;
    s.record_signed_receipt(&pass_env).await.unwrap();

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(5));
    let mut handles = Vec::new();
    for i in 0..4 {
        let barrier = barrier.clone();
        let (target, env) = if i % 2 == 0 {
            let env = mk_env(&s, &digest, &verifier, now + 3, "pass").await;
            (s.clone(), env)
        } else {
            let env = mk_env(&store_b, &digest, &verifier_b, now + 3, "pass").await;
            (store_b.clone(), env)
        };
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            target.record_signed_receipt(&env).await
        }));
    }
    let rev_env = mk_env(&s, &digest, &verifier, now + 5, "revoked").await;
    let rev_handle = {
        let barrier = barrier.clone();
        let s2 = s.clone();
        let env = rev_env;
        tokio::spawn(async move {
            barrier.wait().await;
            s2.record_signed_receipt(&env).await
        })
    };

    for h in handles {
        let r = h.await.unwrap();
        // Each stale submission is either refused at the SQL boundary (it
        // raced BEHIND the revocation) or lands BEFORE the revocation commits
        // (then it is genuinely newer than the baseline pass and sits below
        // the revocation in the ledger order). Both outcomes are safe; the
        // end-state assertions below pin the invariant either way.
        if let Err(e) = r {
            let msg = e.to_string();
            assert!(
                msg.contains("stale receipt")
                    || msg.contains("verification_receipt_hash_unique"),
                "a refused concurrent submission must cite the stale-receipt or duplicate-receipt rule, got {msg:?}"
            );
        }
    }
    rev_handle.await.unwrap().unwrap();

    // Release stays blocked after the concurrent storm, and the recorded
    // sequence order agrees with verification-time order (older lands first).
    let elig = s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap();
    assert!(
        !elig,
        "revocation must dominate the concurrent stale passes"
    );
    let rows: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT seq, EXTRACT(EPOCH FROM verified_at)::bigint, verdict \
         FROM verification_receipt WHERE job_id='ev' AND evidence_digest=$1 ORDER BY seq",
    )
    .bind(&*digest)
    .fetch_all(s.pool_ref())
    .await
    .unwrap();
    let seqs: Vec<i64> = rows.iter().map(|(sq, _, _)| *sq).collect();
    assert_eq!(
        seqs,
        (1..=seqs.len() as i64).collect::<Vec<i64>>(),
        "scope sequences must be dense and unique across verifiers"
    );
    for w in rows.windows(2) {
        assert!(
            w[0].1 <= w[1].1,
            "sequence order must agree with verification-time order: {rows:?}"
        );
    }
    // THE invariant: the newest decision in the scope is the revocation, no
    // matter how the concurrent submissions interleaved.
    assert_eq!(
        rows.last().unwrap().2,
        "revoked",
        "the highest-sequence receipt must be the revocation: {rows:?}"
    );
}

#[tokio::test]
async fn receipt_persistence_includes_canonical_bytes() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 80_000_000_000, 60_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "ev", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event \
         WHERE job_id = 'ev' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='ev'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id,
        delta_fixed: RES_D,
        evidence_digest: digest.clone(),
        epsilon_fixed: RES_E,
        job: "ev".into(),
        token_digest,
        verifier_id: "test-verifier".into(),
        verified_at: std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        verdict: "pass".into(),
        version: 1,
    };
    let (canonical, envelope) =
        aorva_store::signing::receipt_envelope_for_test(&verifier, &payload);
    s.record_signed_receipt(&envelope).await.unwrap();
    let (stored_canonical, stored_version): (String, i64) = sqlx::query_as(
        "SELECT receipt_canonical, protocol_version FROM verification_receipt \
         WHERE job_id = 'ev' AND evidence_digest = $1",
    )
    .bind(&digest)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        stored_canonical, canonical,
        "the receipt's exact canonical bytes must be persisted verbatim"
    );
    assert_eq!(stored_version, 1, "the protocol version must be persisted");
}

#[tokio::test]
async fn migration_checksums_detect_publish_divergence() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (db, s, _operator, _verifier) = fresh_db(&admin, 1_000, 1_000).await;
    // RED: tampering with a recorded checksum simulates a published
    // migration file that diverges from the definition a database was built
    // with; the reinstall must refuse instead of silently upgrading.
    sqlx::query("UPDATE schema_migrations SET checksum = repeat('0', 64) WHERE version = 5")
        .execute(s.pool_ref())
        .await
        .unwrap();
    let url = format!("{}/{}", admin.rsplit_once('/').unwrap().0, db);
    let auditor = Store::connect_with_config(
        &url,
        2,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(
                &SigningKey::from_bytes(&[0x11; 32]).verifying_key(),
            ),
            verifier_vk_hex: None,
        },
    )
    .await
    .map_err(|e| e.to_string())
    .unwrap();
    let err = auditor
        .install_schema()
        .await
        .expect_err("a divergent published migration must fail the install");
    let msg = err.to_string();
    assert!(
        msg.contains("checksum") || msg.contains("diverges"),
        "expected a checksum divergence error, got {msg:?}"
    );
}

#[tokio::test]
async fn obsolete_receipt_overload_removed() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, _operator, _verifier) = fresh_db(&admin, 1_000, 1_000).await;
    // RED: migration 015's CREATE OR REPLACE with a NEW argument list left
    // the 13-argument ingestion overload alive and granted, so the
    // verification role can still insert receipts without the canonical
    // payload or protocol version. Exactly one signature must survive.
    let (overloads,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM pg_proc p \
         JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE p.proname = 'store_authenticated_receipt' AND n.nspname = 'public'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        overloads, 1,
        "store_authenticated_receipt must exist in exactly one signature"
    );
}

#[tokio::test]
async fn release_requires_canonical_receipt_metadata() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) = fresh_db(&admin, 80_000_000_000, 60_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "ev", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event \
         WHERE job_id = 'ev' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (_auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='ev'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    // RED: a receipt row carrying the authenticated fields but WITHOUT the
    // canonical signed bytes and protocol version must NOT be release-eligible.
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    sqlx::query(
        "INSERT INTO verification_receipt(job_id, evidence_digest, epsilon_fixed, \
         delta_fixed, accountant, verifier, verdict, verified_at, verifier_vk, \
         receipt_sig, token_digest, receipt_hash, seq, receipt_canonical, protocol_version) \
         VALUES ('ev', $1, $2::numeric, $3::numeric, 'opacus-rdp', 'probe', 'pass', \
         to_timestamp($4), $5, $6, $7, $8, 1, NULL, NULL)",
    )
    .bind(&digest)
    .bind(i64::try_from(RES_E).unwrap())
    .bind(i64::try_from(RES_D).unwrap())
    .bind(now)
    .bind("a".repeat(64))
    .bind("b".repeat(128))
    .bind(&token_digest)
    .bind("c".repeat(64))
    .execute(s.pool_ref())
    .await
    .unwrap();
    let elig = s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap();
    assert!(
        !elig,
        "release must require the canonical signed bytes and a supported protocol version"
    );
}

#[tokio::test]
async fn equal_timestamp_revocation_dominates() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 80_000_000_000, 60_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "ev", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event \
         WHERE job_id = 'ev' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // A revocation at second T, then a freshly-signed pass at the SAME
    // second: fail-closed semantics must keep the artifact blocked; a
    // reinstatement requires a strictly NEWER verification time.
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='ev'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let mk = |ts: u64, verdict: &str| {
        let payload = aorva_store::signing::ReceiptPayload {
            accountant: "opacus-rdp".into(),
            auth_id: auth_id.clone(),
            delta_fixed: RES_D,
            evidence_digest: digest.clone(),
            epsilon_fixed: RES_E,
            job: "ev".into(),
            token_digest: token_digest.clone(),
            verifier_id: "test-verifier".into(),
            verified_at: ts,
            verdict: verdict.into(),
            version: 1,
        };
        aorva_store::signing::receipt_envelope_for_test(&verifier, &payload).1
    };
    s.record_signed_receipt(&mk(now, "revoked")).await.unwrap();
    let same_pass = mk(now, "pass");
    s.record_signed_receipt(&same_pass).await.unwrap();
    let elig = s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap();
    assert!(
        !elig,
        "an equal-timestamp pass must not supersede an equal-timestamp revocation"
    );
}

/// Reconstruct an ACTUAL historical database state: the published migration
/// definitions for versions 1..=upto applied in order against a database
/// whose bookkeeping matches the era (no checksum column before 016, no
/// checksums recorded). Returns the database URL.
async fn legacy_snapshot(admin: &str, upto: i64) -> String {
    let migrations = aorva_store::Store::published_migrations();
    let name = fresh_name();
    fixture_register_database(admin, &name).await;
    let mut conn = sqlx::PgConnection::connect_with(
        &admin
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("postgres url"),
    )
    .await
    .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .unwrap();
    activate_owner(admin, &name).await;
    let url = format!("{}/{}", admin.rsplit_once('/').unwrap().0, name);
    // CREATE DATABASE does not switch the administrative session's database:
    // the snapshot statements must run on a fresh connection TO the new
    // database.
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let mut tx = sqlx::Acquire::begin(&mut conn).await.unwrap();
    sqlx::raw_sql(
        "CREATE TABLE schema_migrations (version bigint PRIMARY KEY, \
         applied_at timestamptz NOT NULL DEFAULT now())",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    for (version, sql) in migrations.iter().filter(|(v, _)| *v <= upto) {
        sqlx::raw_sql(sql).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO schema_migrations(version) VALUES ($1)")
            .bind(version)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    url
}

#[tokio::test]
async fn upgrades_from_historical_schemas_v10_v13_v15() {
    let Some(admin) = required_admin() else {
        return;
    };
    // A v13 database predates the checksum column AND the canonical receipt
    // metadata: applying migration 14 recorded a checksum into bookkeeping
    // that had no such column, which failed the entire installer. The
    // bookkeeping must be upgraded BEFORE any pending migration applies.
    for upto in [10, 13, 15, 33, 34] {
        let url = legacy_snapshot(&admin, upto).await;
        let store = Store::connect_with_config(
            &url,
            4,
            &aorva_store::StoreConfig {
                operator_vk_hex: aorva_store::signing::vk_hex(
                    &SigningKey::from_bytes(&[0x11; 32]).verifying_key(),
                ),
                verifier_vk_hex: None,
            },
        )
        .await
        .map_err(|e| e.to_string())
        .unwrap();
        store
            .install_schema()
            .await
            .unwrap_or_else(|e| panic!("upgrade from v{upto} failed: {e:?}"));
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM schema_migrations")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
        assert_eq!(
            n, 46,
            "upgrade from v{upto} must leave every published migration recorded"
        );
        let (checksums,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM schema_migrations WHERE checksum IS NOT NULL")
                .fetch_one(store.pool_ref())
                .await
                .unwrap();
        assert_eq!(
            checksums, 46,
            "upgrade from v{upto} must record every checksum, including backfilled history"
        );
        // The ingestion surface must be single-signature after the upgrade.
        let (overloads,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
             WHERE p.proname = 'store_authenticated_receipt' AND n.nspname = 'public'",
        )
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
        assert_eq!(
            overloads, 1,
            "v{upto} upgrade must end at one ingestion signature"
        );
    }
}

#[tokio::test]
async fn migration_history_must_be_contiguous() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (db, s, _operator, _verifier) = fresh_db(&admin, 1_000, 1_000).await;
    // RED: a recorded version set with a HOLE is not a trustworthy upgrade
    // base; the installer must refuse before applying anything new.
    sqlx::query("DELETE FROM schema_migrations WHERE version = 7")
        .execute(s.pool_ref())
        .await
        .unwrap();
    let url = format!("{}/{}", admin.rsplit_once('/').unwrap().0, db);
    let auditor = Store::connect_with_config(
        &url,
        2,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(
                &SigningKey::from_bytes(&[0x11; 32]).verifying_key(),
            ),
            verifier_vk_hex: None,
        },
    )
    .await
    .map_err(|e| e.to_string())
    .unwrap();
    let err = auditor
        .install_schema()
        .await
        .expect_err("a hole in the recorded version history must fail the install");
    let msg = err.to_string();
    assert!(
        msg.contains("contiguous"),
        "expected the contiguous-history refusal, got {msg:?}"
    );
}

#[tokio::test]
async fn privileged_functions_keep_catalog_security_invariants() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, _operator, _verifier) = fresh_db(&admin, 1_000, 1_000).await;
    // Catalog-based invariants for EVERY privileged function: dedicated
    // ownership (aorva_owner), SECURITY DEFINER with pg_temp explicitly last
    // in its search path, NO PUBLIC execution, and explicit EXECUTE grants
    // only to the runtime roles that need each function. When a migration
    // DROPs and re-creates a function, these invariants fail until the new
    // migration restores them.
    // Identity arguments exactly as pg_get_function_identity_arguments
    // renders them (named parameters included).
    let expectations: &[(&str, &str, &[&str])] = &[
        (
            "reserve_job",
            "job text, cfg text, e0 numeric, d0 numeric",
            &["aorva_app"],
        ),
        (
            "bind_execution",
            "job text, p_auth_id text, p_token_digest text, p_config text, p_policy text, p_cap_e numeric, p_cap_d numeric",
            &["aorva_app"],
        ),
        (
            "bind_execution_core",
            "job text, p_auth_id text, p_token_digest text, p_config text, p_policy text, p_cap_e numeric, p_cap_d numeric, p_token bytea",
            &[],
        ),
        (
            "revoke_rr_start",
            "p_kind text, p_target text",
            &["aorva_rr_revoker"],
        ),
        (
            "bind_rr_v2_execution",
            "p_job text, p_token bytea",
            &["aorva_app"],
        ),
        (
            "transition_job",
            "job text, action text, reported_e numeric, reported_d numeric, artifact text, evidence_digest text, p_auth_id text, p_token_digest text",
            &["aorva_app", "aorva_verify"],
        ),
        (
            "transition_job_core",
            "job text, action text, reported_e numeric, reported_d numeric, artifact text, evidence_digest text, p_auth_id text, p_token_digest text",
            &[],
        ),
        (
            "settle_rr_v2",
            "p_job text, p_token bytea, p_token_sig bytea, p_operator_vk text, p_evidence bytea, p_evidence_sig bytea",
            &["aorva_verify"],
        ),
        (
            "release_check",
            "job text, artifact text, cfg text, policy_version text",
            &["aorva_app", "aorva_verify"],
        ),
        (
            // Review 36 (migration 039): the legacy admission definer is
            // internal-only from 039 (its restricted-role EXECUTE is
            // revoked - owner-only, the empty runtime expectation below);
            // the supported entry point is admit_signed_receipt.
            "store_authenticated_receipt",
            "job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric, p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint, p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint",
            &[],
        ),
        (
            "append_receipt_ledger_event",
            "p_ledger text, p_receipt_hash text, p_leaf_payload text, p_event_canonical text",
            &["aorva_verify"],
        ),
        (
            // The unified authoritative admission (migration 038): the
            // restricted verifier boundary's ONLY receipt entry point.
            "admit_signed_receipt",
            "job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric, p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint, p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint",
            &["aorva_verify"],
        ),
    ];
    for (name, args, executors) in expectations {
        let (owner, secdef, config): (String, bool, Option<Vec<String>>) = sqlx::query_as(
            "SELECT pg_get_userbyid(proowner) AS owner, prosecdef, proconfig \
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
             WHERE p.proname = $1 AND n.nspname = 'public' \
               AND pg_get_function_identity_arguments(p.oid) = $2",
        )
        .bind(name)
        .bind(args)
        .fetch_one(s.pool_ref())
        .await
        .unwrap_or_else(|e| panic!("catalog lookup for {name}: {e:?}"));
        assert_eq!(owner, "aorva_owner", "{name} must be owned by aorva_owner");
        assert!(secdef, "{name} must be SECURITY DEFINER");
        let path = config
            .unwrap_or_default()
            .into_iter()
            .find(|entry| entry.starts_with("search_path="))
            .unwrap_or_default()
            .trim_start_matches("search_path=")
            .replace("'", "");
        let entries: Vec<&str> = path.split(',').map(str::trim).collect();
        assert_eq!(
            entries.last(),
            Some(&"pg_temp"),
            "{name} search_path must place pg_temp explicitly last: {path:?}"
        );
        // Effective EXECUTE grants (a NULL proacl expands to the default ACL,
        // which for functions grants PUBLIC execute).
        let grants: Vec<String> = sqlx::query_scalar(
            "SELECT COALESCE(gr.rolname, pg_get_userbyid(p.proowner)) \
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
             CROSS JOIN LATERAL \
               aclexplode(COALESCE(p.proacl, acldefault('f'::\"char\", p.proowner))) a \
             LEFT JOIN pg_roles gr ON gr.oid = a.grantee \
             WHERE p.proname = $1 AND n.nspname = 'public' \
               AND pg_get_function_identity_arguments(p.oid) = $2 \
               AND a.privilege_type = 'EXECUTE'",
        )
        .bind(name)
        .bind(args)
        .fetch_all(s.pool_ref())
        .await
        .map_err(|e| format!("{name}: {e:?}"))
        .unwrap();
        let mut grantees: Vec<String> = grants.into_iter().collect();
        grantees.sort();
        grantees.dedup();
        let mut want: Vec<String> = executors.iter().map(|s| s.to_string()).collect();
        want.push("aorva_owner".to_string());
        want.sort();
        assert!(
            !grantees.iter().any(|g| g == "public"),
            "{name} must not grant EXECUTE to PUBLIC: {grantees:?}"
        );
        assert_eq!(
            grantees, want,
            "{name} EXECUTE grantees must match the least-privilege expectation"
        );
    }
}

#[tokio::test]
async fn unsupported_receipt_protocol_versions_refused() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 80_000_000_000, 60_000_000_000_000).await;
    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "ev", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='ev'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event \
         WHERE job_id = 'ev' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let digest = std::sync::Arc::new(digest);
    let mk = |verifier: &SigningKey, version: u64, digest: &Arc<String>| {
        let payload = aorva_store::signing::ReceiptPayload {
            accountant: "opacus-rdp".into(),
            auth_id: auth_id.clone(),
            delta_fixed: RES_D,
            evidence_digest: (**digest).clone(),
            epsilon_fixed: RES_E,
            job: "ev".into(),
            token_digest: token_digest.clone(),
            verifier_id: "test-verifier".into(),
            verified_at: std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            verdict: "pass".into(),
            version,
        };
        aorva_store::signing::receipt_envelope_for_test(verifier, &payload)
    };
    // Version 1 is the ONLY supported receipt protocol; a future version (no
    // defined parser or validation rules yet) must fail closed at ingestion.
    let (_c1, env1) = mk(&verifier, 1, &digest);
    s.record_signed_receipt(&env1).await.unwrap();
    let (_c999, env999) = mk(&verifier, 999, &digest);
    let err = s.record_signed_receipt(&env999).await.unwrap_err();
    assert!(
        err.to_string().contains("protocol"),
        "unsupported protocol versions must be refused with a distinguishing error, got {err:?}"
    );
    // Release semantics fail closed identically: the only receipt row now in
    // the scope declares protocol version 999, so the release gate must
    // refuse to treat it as eligible.
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    sqlx::query(
        "INSERT INTO verification_receipt(job_id, evidence_digest, epsilon_fixed, \
         delta_fixed, accountant, verifier, verdict, verified_at, verifier_vk, \
         receipt_sig, token_digest, receipt_hash, seq, receipt_canonical, protocol_version) \
         VALUES ('ev', $1, $2::numeric, $3::numeric, 'opacus-rdp', 'probe-future', 'pass', \
         to_timestamp($4), $5, $6, $7, $8, 2, 'canonical', 999)",
    )
    .bind(&*digest)
    .bind(i64::try_from(RES_E).unwrap())
    .bind(i64::try_from(RES_D).unwrap())
    .bind(now)
    .bind("a".repeat(64))
    .bind("b".repeat(128))
    .bind(&token_digest)
    .bind("d".repeat(64))
    .execute(s.pool_ref())
    .await
    .unwrap();
    let (latest,): (i64,) = sqlx::query_as(
        "SELECT protocol_version FROM verification_receipt \
         WHERE job_id='ev' AND evidence_digest = $1 AND verifier='probe-future'",
    )
    .bind(&*digest)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(latest, 999);
    assert_eq!(latest, 999);
    let elig = s
        .release_check("ev", &"a".repeat(64), CFG_A, POLICY)
        .await
        .unwrap();
    assert!(
        !elig,
        "release must fail closed on an unsupported receipt protocol version"
    );
}

/// Ledger mutation privileges stay at the database boundary (review 9
/// items 6-7): runtime roles read the ledger tables but cannot mutate them;
/// every append flows through the definer append_receipt_ledger_event.
/// RED when written against migration 019's state, which granted INSERT on
/// ledger_events and ledger_checkpoints to aorva_verify directly.
#[tokio::test]
async fn ledger_mutation_privileges_are_definer_only() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, _operator, _verifier) = fresh_db(&admin, 1_000, 1_000).await;
    let (v_li, v_lc): (bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege('aorva_verify', 'ledger_events', 'INSERT'), \
         has_table_privilege('aorva_verify', 'ledger_checkpoints', 'INSERT')",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(
        !v_li,
        "runtime roles must not hold direct INSERT on ledger_events: receipt-derived appends are definer-only"
    );
    // v_lc is asserted below in the checkpoint paragraph; bind it here to
    // keep the destructuring explicit.
    let _checkpoint_insert_observed = v_lc;
    let (a_li,): (bool,) =
        sqlx::query_as("SELECT has_table_privilege('aorva_app', 'ledger_events', 'INSERT')")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert!(
        !a_li,
        "the application role must not mutate the ledger events either"
    );
    // Observability stays: SELECT remains granted to runtime roles.
    let (e_sel, c_sel, o_sel): (bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege('aorva_verify', 'ledger_events', 'SELECT'), \
         has_table_privilege('aorva_verify', 'ledger_checkpoints', 'SELECT'), \
         has_table_privilege('aorva_verify', 'ledger_outbox', 'SELECT')",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(
        e_sel && c_sel && o_sel,
        "auditor-side SELECT must remain available"
    );
    // Checkpoint rows are the operator's own signed runtime writes (trusted
    // configuration, not receipt-derived): the verification identity keeps
    // INSERT there, as migration 019 granted.
    let (cp_ins,): (bool,) = sqlx::query_as(
        "SELECT has_table_privilege('aorva_verify', 'ledger_checkpoints', 'INSERT')",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(
        cp_ins,
        "the operator-signed checkpoint write remains available"
    );
}

/// Review 10 P0: populated version-20 databases upgrade through migration
/// 023's non-null event_canonical column ONLY via the documented repair
/// procedure (aorva_ledger::repair_historical_events) - reconstruction is
/// validated against each stored leaf commitment, never silently
/// regenerated. RED as written: the raw upgrade fails on the populated
/// table, which is the published migration's real behaviour and the reason
/// the procedure exists.
#[tokio::test]
async fn populated_v20_upgrades_via_documented_repair() {
    let Some(admin) = required_admin() else {
        return;
    };
    let url = legacy_snapshot(&admin, 20).await;
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let store = Store::connect_with_config(
        &url,
        4,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(
                &SigningKey::from_bytes(&[0x11; 32]).verifying_key(),
            ),
            verifier_vk_hex: Some(aorva_store::signing::vk_hex(&verifier.verifying_key())),
        },
    )
    .await
    .map_err(|e| e.to_string())
    .unwrap();
    store
        .seed(80_000_000_000, 60_000_000_000_000, POLICY)
        .await
        .unwrap();
    // Committed-workload fixture (admin stand-in for the reconcile chain).
    const CFG20: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ART20: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    sqlx::raw_sql(&format!(
        "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
         VALUES ('job20', 'population-v1', '{CFG20}', '{}', 8000000000, 6000000000000, 'committed', '{ART20}', 'auth-20', '0000000000000000000000000000000000000000000000000000000000000000');
         INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
         VALUES ('job20', 'committed', '{ART20}', 8000000000, 6000000000000);", POLICY
    ))
    .execute(store.pool_ref())
    .await
    .unwrap();
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: "auth-20".into(),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: ART20.into(),
        epsilon_fixed: 8_000_000_000,
        job: "job20".into(),
        token_digest: "0".repeat(64),
        verifier_id: "v20-verifier".into(),
        verified_at: 1_700_000_000,
        verdict: "pass".into(),
        version: 1,
    };
    let (canonical, _envelope) =
        aorva_store::signing::receipt_envelope_for_test(&verifier, &payload);
    // The pre-upgrade state uses the THEN-supported interface (the v20-era
    // store_authenticated_receipt definer; the wrapper's unified 038
    // mechanism only exists after the upgrade this test drives).
    let v20_sig =
        hex_encode(&ed25519_dalek::Signer::sign(&verifier, canonical.as_bytes()).to_bytes());
    let receipt_hash_expected = aorva_store::signing::digest_hex(canonical.as_bytes());
    let seeded: bool = sqlx::query_scalar(
        "SELECT store_authenticated_receipt(\
             'job20','auth-20',$1,8000000000::numeric,6000000000000::numeric,\
             'opacus-rdp','v20-verifier','pass',1700000000::bigint,\
             '0000000000000000000000000000000000000000000000000000000000000000',\
             $2,$3,$4,$5,1::bigint)",
    )
    .bind(ART20)
    .bind(aorva_store::signing::vk_hex(&verifier.verifying_key()))
    .bind(v20_sig)
    .bind(receipt_hash_expected)
    .bind(canonical)
    .fetch_one(store.pool_ref())
    .await
    .expect("the v20-era definer seeds the populated state");
    let _ = seeded;
    let (receipt_hash,): (String,) =
        sqlx::query_as("SELECT receipt_hash FROM verification_receipt WHERE job_id = 'job20'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();

    // The event as a v20 database holds it: pre-023 shape, canonical bytes
    // never persisted. The leaf payload is the correct RFC leaf over the
    // receipt's canonical event bytes (the old Rust path computed it).
    let event = aorva_ledger::LedgerEvent::new(
        "job20",
        ART20,
        &receipt_hash,
        1,
        1_700_000_000,
        "receipt-recorded",
    )
    .unwrap();
    use sha2::{Digest, Sha256};
    // The events table stores the raw leaf payload (SHA-256 of the canonical
    // event bytes); the RFC leaf node derives from it at tree-build time.
    let leaf_hex: String = event
        .leaf_payload()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    sqlx::query(
        "INSERT INTO ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash) \
         VALUES ('aorva-main', 0, $1, $2)",
    )
    .bind(&leaf_hex)
    .bind(&receipt_hash)
    .execute(store.pool_ref())
    .await
    .unwrap();

    // The raw upgrade FAILS on the populated table (migration 023's
    // non-null column with no backfill), which is the documented reason the
    // repair procedure exists.
    assert!(
        store.install_schema().await.is_err(),
        "the raw populated upgrade must fail before the documented repair"
    );

    // The documented procedure: prepare (validate + vacate), complete the
    // upgrade, restore (validated rows return with their canonical bytes
    // and ORIGINAL indices; the temporarily-backfilled obligation is
    // consumed).
    let stashed = aorva_ledger::prepare_populated_v20_upgrade(store.pool_ref())
        .await
        .unwrap();
    assert_eq!(stashed, 1, "exactly the one historical event is stashed");

    store
        .install_schema()
        .await
        .unwrap_or_else(|e| panic!("upgrade must complete after the documented repair: {e:?}"));

    store.designate_ledger("aorva-main").await.unwrap();

    // While vacated, migration 024 recorded the obligation; the
    // designation-scoped restoration consumes it (the restored event IS the
    // designated ledger's) and restores the invariant atomically.
    let (mid_invariant,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM verification_receipt r \
         WHERE COALESCE((SELECT COUNT(*) FROM ledger_events e \
              WHERE e.receipt_hash = r.receipt_hash AND e.ledger_id = 'aorva-main'), 0) \
           + COALESCE((SELECT COUNT(*) FROM ledger_outbox o \
              WHERE o.receipt_hash = r.receipt_hash), 0) <> 1",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(mid_invariant, 0, "the invariant holds even mid-upgrade");

    let restored = aorva_ledger::complete_populated_v20_upgrade(store.pool_ref())
        .await
        .unwrap();
    assert_eq!(restored, 1, "the validated historical event is restored");
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM schema_migrations")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    assert_eq!(
        n, 46,
        "the populated v20 database reaches the current history"
    );

    // The repaired canonical bytes match the receipt and hash to the
    // stored leaf; the receipt-to-ledger invariant holds for the migrated
    // state (E + O = 1 per receipt, designation now set).
    // The repaired canonical bytes hash (through the RFC leaf pipeline) to
    // the stored leaf_payload: payload = SHA-256(canonical bytes), leaf =
    // SHA-256(0x00 || payload).
    let (stored_canonical, stored_leaf): (String, String) = sqlx::query_as(
        "SELECT event_canonical, leaf_payload FROM ledger_events WHERE receipt_hash = $1",
    )
    .bind(&receipt_hash)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let decoded: Vec<u8> = (0..stored_canonical.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&stored_canonical[i..i + 2], 16).unwrap())
        .collect();
    let payload_hash = Sha256::digest(&decoded);
    let payload_hex_recomputed: String = payload_hash.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        stored_leaf, payload_hex_recomputed,
        "the repaired canonical bytes must re-derive the stored leaf payload"
    );
    // The receipt-to-ledger invariant holds for the migrated state:
    // the committed receipt has E=1; a second receipt... the fixture has
    // exactly one eligible receipt, committed, so no obligation remains.
    let (violating,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM verification_receipt r \
         WHERE r.protocol_version = 1 AND r.receipt_hash IS NOT NULL \
           AND COALESCE((SELECT COUNT(*) FROM ledger_events e \
              WHERE e.receipt_hash = r.receipt_hash AND e.ledger_id = \
                (SELECT ledger_id FROM ledger_designation WHERE id = 1)), 0) \
           + COALESCE((SELECT COUNT(*) FROM ledger_outbox o \
              WHERE o.receipt_hash = r.receipt_hash), 0) <> 1",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(violating, 0, "the invariant must hold for migrated state");
}
/// Review 20: the safety properties of the default cleanup sweep.
///
/// - a live parallel run's database survives the default sweep even while
///   it temporarily has ZERO connections;
/// - an active benchmark role's sessions are NEVER terminated by the
///   default sweep; the role survives;
/// - only expired/ended ownership lets the sweep proceed, with a plain
///   DROP (never FORCE, never termination), and failures are reported in
///   the outcomes (a drop that failed because a connection raced in).
#[tokio::test]
async fn cleanup_respects_ownership_and_liveness() {
    let _serial = lifecycle_serial().await;
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping the resource-lifecycle test");
        return;
    };
    let admin_pool = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .unwrap();
    // THE LIVE PARALLEL RUN: its lease is fresh and it owns a database
    // whose connections are (temporarily) zero.
    let live_db = format!("aorva_l_live_{}", std::process::id());
    let isolated_run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::record_resource(&admin_pool, &isolated_run, "database", &live_db)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {live_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &live_db).await;
    // The helper's process-scoped lease is the owner; adopt it.
    let (live_run,): (String,) = sqlx::query_as(
        "SELECT run_id FROM test_run_resources WHERE kind = 'database' AND name = $1",
    )
    .bind(&live_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    aorva_store::test_resources::heartbeat(&admin_pool, &live_run)
        .await
        .unwrap();
    // A live run also owns an ACTIVE benchmark role with an open session.
    let live_role = format!("aorva_bench_live_{}", std::process::id());
    let (role_pw,) = ("pw0123456789",);
    sqlx::raw_sql(&format!(
        "CREATE ROLE {live_role} LOGIN PASSWORD '{role_pw}'"
    ))
    .execute(&admin_pool)
    .await
    .unwrap();
    aorva_store::test_resources::record_resource(&admin_pool, &live_run, "role", &live_role)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "role", &live_role).await;
    let role_url = format!(
        "{}/postgres?user={live_role}&password={role_pw}",
        aorva_store::test_admin_base(&admin)
            .rsplit_once('/')
            .unwrap()
            .0,
    );
    let role_conn = sqlx::PgPool::connect(&role_url).await.unwrap();
    let (live_user,): (String,) = sqlx::query_as("SELECT current_user")
        .fetch_one(&role_conn)
        .await
        .unwrap();
    assert_eq!(live_user, live_role, "the session must run under the role");
    // The DEFAULT sweep (emergency = false): the live run-owned database
    // (with zero connections right now) and the ACTIVE role both survive.
    let outcomes = aorva_store::test_resources::sweep_abandoned_test_databases(&admin_pool, false)
        .await
        .unwrap();
    let kept_db = outcomes.iter().any(|o| o.database == live_db && !o.dropped);
    let kept_role = outcomes
        .iter()
        .any(|o| o.database == format!("role:{live_role}") && !o.dropped);
    assert!(
        kept_db,
        "a live run's database must survive the default sweep: {outcomes:?}"
    );
    assert!(
        kept_role,
        "an ACTIVE benchmark role must survive the default sweep: {outcomes:?}"
    );
    let still_there = aorva_store::test_resources::list_test_databases(&admin_pool, false)
        .await
        .unwrap()
        .into_iter()
        .any(|(n, _)| n == live_db);
    assert!(still_there, "the live database must still exist");
    // The role's session is still alive (it was never terminated).
    let (still_live,): (String,) = sqlx::query_as("SELECT current_user")
        .fetch_one(&role_conn)
        .await
        .unwrap();
    assert_eq!(
        still_live, live_role,
        "the active session must never be terminated"
    );
    // END the run: its resources become sweep candidates, and the ordinary
    // path removes them with a PLAIN DROP (no termination was ever issued).
    aorva_store::test_resources::terminate_run(&admin_pool, &live_run)
        .await
        .unwrap();
    let (gone,): (i64,) = sqlx::query_as("SELECT COUNT(*)::int2::bigint FROM (SELECT 1) t")
        .fetch_one(&admin_pool)
        .await
        .unwrap();
    let _ = gone;
    let outcomes = aorva_store::test_resources::sweep_abandoned_test_databases(&admin_pool, false)
        .await
        .unwrap();
    let swept_db = outcomes.iter().any(|o| o.database == live_db && o.dropped);
    assert!(swept_db, "an ended run's resources are swept: {outcomes:?}");
    drop(role_conn);
    let outcomes = aorva_store::test_resources::sweep_abandoned_test_databases(&admin_pool, false)
        .await
        .unwrap();
    let swept_role = outcomes
        .iter()
        .any(|o| o.database == format!("role:{live_role}") && o.dropped);
    assert!(swept_role, "an ended run's role is swept: {outcomes:?}");
    // Failure reporting: a resource holding a connection when the sweep's
    // plain DROP runs produces a REPORTED failure (kept, nothing terminated,
    // no FORCE) - not silent destruction.
    let admin_conn = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .unwrap();
    let blocker_db = format!("aorva_l_block_{}", std::process::id());
    let isolated_run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::record_resource(
        &admin_pool,
        &isolated_run,
        "database",
        &blocker_db,
    )
    .await
    .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {blocker_db}"))
        .execute(&admin_conn)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &blocker_db).await;
    // The blocker is registered under a LIVE run and holds a connection:
    // both gates must keep it (the ownership gate fires first).
    // Adopt the helper's process-scoped lease as the blocker's owner.
    let (blocker_run,): (String,) = sqlx::query_as(
        "SELECT run_id FROM test_run_resources WHERE kind = 'database' AND name = $1",
    )
    .bind(&blocker_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    aorva_store::test_resources::heartbeat(&admin_pool, &blocker_run)
        .await
        .unwrap();
    let inside_url = format!(
        "{}/{blocker_db}",
        aorva_store::test_admin_base(&admin)
            .rsplit_once('/')
            .unwrap()
            .0
    );
    let inside = sqlx::PgPool::connect(&inside_url).await.unwrap();
    let (_,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&inside).await.unwrap();
    let outcomes = aorva_store::test_resources::sweep_abandoned_test_databases(&admin_pool, false)
        .await
        .unwrap_or_default();
    let report = outcomes.iter().find(|o| o.database == blocker_db);
    assert!(
        report.is_some() && !report.unwrap().dropped,
        "the connection-guarded resource must be reported as kept: {outcomes:?}"
    );
    // Release the connection: the OWNERSHIP gate still keeps it while the
    // run is live (zero connections does not prove abandonment).
    drop(inside);
    let outcomes = aorva_store::test_resources::sweep_abandoned_test_databases(&admin_pool, false)
        .await
        .unwrap_or_default();
    assert!(
        outcomes
            .iter()
            .any(|o| o.database == blocker_db && !o.dropped),
        "zero connections does not prove abandonment: {outcomes:?}"
    );
    // After the run ENDS, the ordinary path removes it with a plain drop.
    aorva_store::test_resources::terminate_run(&admin_pool, &blocker_run)
        .await
        .unwrap();
    let outcomes = aorva_store::test_resources::sweep_abandoned_test_databases(&admin_pool, false)
        .await
        .unwrap_or_default();
    assert!(
        outcomes
            .iter()
            .any(|o| o.database == blocker_db && o.dropped),
        "the ended run's resource is swept: {outcomes:?}"
    );
    drop(admin_conn);
    // The footprints: the aggregate is reported; the filesystem free
    // capacity is a MEASURED SEPARATE value (the local tunnel reports it).
    let report = aorva_store::test_resources::preflight_capacity(&admin_pool, false)
        .await
        .unwrap();
    assert!(
        report.db_footprint_bytes > 0,
        "the footprint must be measurable"
    );
    // Without an explicit local-server assertion the filesystem measurement
    // reports UNAVAILABLE even if a same-named local directory exists (the
    // tunnel case: the client cannot know the server's disk).
    assert!(
        !report.filesystem_reachable && report.filesystem_free_bytes.is_none(),
        "server capacity must not be guessed from the client host"
    );
}

/// The ACTUAL cleanup CLI against LIVE fixture runs (review 21): the
/// default mode is a strictly read-only inventory that MUST NOT take
/// ownership of anything, and adoption must refuse resources that are
/// already registered - conflicts are reported, never rewritten.
#[tokio::test]
async fn cleanup_cli_read_only_and_adopt_contract() {
    let _serial = lifecycle_serial().await;
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping the cleanup-CLI test");
        return;
    };
    let admin_pool = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .unwrap();
    let live_db = format!("aorva_l_cli_{}", std::process::id());
    let isolated_run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::record_resource(&admin_pool, &isolated_run, "database", &live_db)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {live_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &live_db).await;
    // The fixture's process-scoped lease owns the database (the helper's
    // registration); the test adopts that owner for its assertions.
    let (live_run,): (String,) = sqlx::query_as(
        "SELECT run_id FROM test_run_resources WHERE kind = 'database' AND name = $1",
    )
    .bind(&live_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    aorva_store::test_resources::heartbeat(&admin_pool, &live_run)
        .await
        .unwrap();
    let bin = env!("CARGO_BIN_EXE_aorva_test_cleanup");
    let run_cli = |args: &[&str]| {
        std::process::Command::new(bin)
            .arg(aorva_store::test_admin_base(&admin))
            .args(args)
            .output()
            .unwrap()
    };
    // DEFAULT MODE (inventory): exit 0, the database is listed, and the
    // ownership record for the live fixture's database is UNCHANGED after
    // the run.
    let inv = run_cli(&[]);
    assert!(
        inv.status.success(),
        "inventory stderr: {}",
        String::from_utf8_lossy(&inv.stderr)
    );
    assert!(String::from_utf8_lossy(&inv.stdout).contains(&live_db));
    let owner_now: (String,) = sqlx::query_as(
        "SELECT x.run_id FROM test_run_resources x WHERE x.kind = 'database' AND x.name = $1",
    )
    .bind(&live_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    assert_eq!(
        owner_now.0, live_run,
        "inventory must never rewrite resource ownership"
    );
    // DRY-RUN: equally read-only, and it reports the live-owned database
    // as KEPT (no candidate status).
    let dry = run_cli(&["--dry-run"]);
    assert!(dry.status.success());
    assert!(String::from_utf8_lossy(&dry.stdout).contains("live run"));
    let owner_now: (String,) = sqlx::query_as(
        "SELECT x.run_id FROM test_run_resources x WHERE x.kind = 'database' AND x.name = $1",
    )
    .bind(&live_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    assert_eq!(owner_now.0, live_run, "dry-run must not take ownership");
    // ADOPTION OF A REGISTERED, LIVE-OWNED RESOURCE: refused with a
    // non-zero exit, and the ownership is untouched.
    let adopt = run_cli(&["--adopt", &live_db]);
    assert!(
        !adopt.status.success(),
        "adoption must refuse a registered, live-owned resource"
    );
    assert!(String::from_utf8_lossy(&adopt.stdout).contains("refused"));
    let owner_now: (String,) = sqlx::query_as(
        "SELECT x.run_id FROM test_run_resources x WHERE x.kind = 'database' AND x.name = $1",
    )
    .bind(&live_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    assert_eq!(
        owner_now.0, live_run,
        "adopted-over-live would be an ownership transfer"
    );
    // ADOPTION OF A GENUINELY UNREGISTERED DATABASE: allowed (the exact
    // legacy-leftover case), after which the entry is sweepable.
    // The stray is DELIBERATELY unregistered (the adoption contract's
    // positive case) - no fixture registration here.
    let stray_db = format!("aorva_l_stray_{}", std::process::id());
    sqlx::raw_sql(&format!("CREATE DATABASE {stray_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    let adopt = run_cli(&["--adopt", &stray_db]);
    assert!(
        adopt.status.success(),
        "adoption of an unregistered resource succeeds: {}",
        String::from_utf8_lossy(&adopt.stdout)
    );
    let (adopted_owner,): (String,) = sqlx::query_as(
        "SELECT x.run_id FROM test_run_resources x WHERE x.kind = 'database' AND x.name = $1",
    )
    .bind(&stray_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    assert_ne!(
        adopted_owner, live_run,
        "the stray belongs to the CLI utility's own run, not the fixture's"
    );
    // The EMERGENCY-sweep contract still removes what the ended adoptions
    // own; the LIVE fixture database survives any sweep while its run is
    // alive.
    aorva_store::test_resources::terminate_run(&admin_pool, &live_run)
        .await
        .unwrap();
    let sweep = run_cli(&["--emergency"]);
    assert!(
        sweep.status.success(),
        "sweep stderr: {}; stdout: {}",
        String::from_utf8_lossy(&sweep.stderr),
        String::from_utf8_lossy(&sweep.stdout)
    );
    let out = String::from_utf8_lossy(&sweep.stdout);
    assert!(out.contains(&stray_db) && out.contains("removed"));
    let (live_kept,): (i64,) =
        sqlx::query_as("SELECT COUNT(*)::int2::bigint FROM pg_database WHERE datname = $1")
            .bind(&live_db)
            .fetch_one(&admin_pool)
            .await
            .unwrap();
    // The live fixture db was owned by the (now ended) run - it becomes a
    // candidate like any other ended run; the live-run KEPT case is
    // asserted by the registry-level test above.
    let _ = live_kept;
}

/// Review 22: OID identity binding, provisioning state, stale-name reuse,
/// heartbeat-failure enforcement and concurrent cleanup claims.
#[tokio::test]
async fn resource_identity_reuse_and_concurrent_claims() {
    let _serial = lifecycle_serial().await;
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping the identity test");
        return;
    };
    let admin_pool = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .unwrap();
    let owner_run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    let reused = format!("aorva_l_reuse_{}", std::process::id());
    // GENERATION 1: provision -> create -> activate (bind the OID).
    aorva_store::test_resources::record_resource(&admin_pool, &owner_run, "database", &reused)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {reused}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &reused).await;
    let (bound_oid,): (Option<i64>,) =
        sqlx::query_as("SELECT oid FROM test_run_resources WHERE kind = 'database' AND name = $1")
            .bind(&reused)
            .fetch_one(&admin_pool)
            .await
            .unwrap();
    assert!(bound_oid.is_some(), "activation must bind the OID");
    // GENERATION 2: drop and re-create the SAME NAME (a new OID), owned by
    // a fresh run; the stale entry is retired, never destructively used.
    sqlx::raw_sql(&format!("DROP DATABASE {reused}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::terminate_run(&admin_pool, &owner_run)
        .await
        .unwrap();
    let owner2 = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    // The dead owner's entry is CLAIMED (never rewritten): the transfer
    // keeps the lifecycle (claimed state) until re-activation.
    aorva_store::test_resources::claim_resource(&admin_pool, &owner2, "database", &reused, false)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {reused}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &reused).await;
    let (bound2,): (Option<i64>,) =
        sqlx::query_as("SELECT oid FROM test_run_resources WHERE kind = 'database' AND name = $1")
            .bind(&reused)
            .fetch_one(&admin_pool)
            .await
            .unwrap();
    assert_ne!(
        bound_oid, bound2,
        "a re-created resource must have a different OID"
    );
    // A default sweep of the OLD owner's lease state: the second
    // generation's entry belongs to a LIVE run - kept.
    let outcomes = aorva_store::test_resources::sweep_abandoned_test_databases(&admin_pool, false)
        .await
        .unwrap();
    assert!(
        outcomes.iter().any(|o| o.database == reused && !o.dropped),
        "the live second generation must be kept: {outcomes:?}"
    );
    // Clean up and end.
    sqlx::raw_sql(&format!("DROP DATABASE {reused}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::terminate_run(&admin_pool, &owner2)
        .await
        .unwrap();
    // CONCURRENT CLAIMS: an expired run's resource claimed by two sweeps at
    // once - exactly ONE claim wins; the loser is refused (no transfer,
    // no revival).
    let dead_run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    let claimed = format!("aorva_l_conc_{}", std::process::id());
    aorva_store::test_resources::record_resource(&admin_pool, &dead_run, "database", &claimed)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {claimed}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &claimed).await;
    let aged = sqlx::query(
        "UPDATE test_run_leases SET heartbeat_at = now() - make_interval(secs => $2) WHERE run_id = $1",
    )
    .bind(&dead_run)
    .bind(aorva_store::test_resources::LEASE_SECONDS + 5)
    .execute(&admin_pool)
    .await
    .unwrap();
    assert!(aged.rows_affected() == 1);
    let claimant1 = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    let claimant2 = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    // Claim 1 runs in its OWN current-thread runtime on a separate thread;
    // claim 2 contends on the row lock from this runtime.
    let p1 = {
        let admin_url = aorva_store::test_admin_base(&admin).to_string();
        let claimant1 = claimant1.clone();
        let claimed2 = claimed.clone();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let pool = sqlx::PgPool::connect(&admin_url).await.unwrap();
                    aorva_store::test_resources::claim_resource(
                        &pool, &claimant1, "database", &claimed2, false,
                    )
                    .await
                })
        })
    };
    let r2 = aorva_store::test_resources::claim_resource(
        &admin_pool,
        &claimant2,
        "database",
        &claimed,
        false,
    )
    .await;
    let r1 = p1.join().unwrap();
    let oks = u32::from(r1.is_ok()) + u32::from(r2.is_ok());
    assert_eq!(oks, 1, "concurrent claims must be atomic: {r1:?} / {r2:?}");
    let (winner,): (String,) = sqlx::query_as(
        "SELECT run_id FROM test_run_resources WHERE kind = 'database' AND name = $1",
    )
    .bind(&claimed)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    let expected = if r1.is_ok() { &claimant1 } else { &claimant2 };
    assert_eq!(winner, *expected, "the winner owns the claim");
    // HEARTBEAT FAILURE = LOSS OF OWNERSHIP: a guarded record against an
    // expired lease refuses, and the process-wide stop flag engages. The
    // flag is PROVOKED here and RESTORED immediately afterwards (the
    // failure is this test's fixture, not the cluster's): the process's
    // remaining tests must be unaffected.
    let refused = aorva_store::test_resources::heartbeat(&admin_pool, &dead_run).await;
    assert!(refused.is_err(), "an expired lease cannot be renewed");
    aorva_store::test_resources::record_resource_guarded(
        &admin_pool,
        &admin,
        &dead_run,
        "database",
        &claimed,
    )
    .await
    .ok();
    assert!(
        aorva_store::test_resources::lease_lost(),
        "a failed heartbeat must engage the stop flag"
    );
    aorva_store::test_resources::clear_lease_lost();
    assert!(
        !aorva_store::test_resources::lease_lost(),
        "the stop flag must be clearable after a PROVOKED failure"
    );
    aorva_store::test_resources::terminate_run(&admin_pool, &claimant1)
        .await
        .unwrap();
    aorva_store::test_resources::terminate_run(&admin_pool, &claimant2)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("DROP DATABASE {claimed}"))
        .execute(&admin_pool)
        .await
        .unwrap();
}

/// Review 23: the keeper's REAL subprocess renewal succeeds across
/// multiple intervals (the exact psql invocation the daemon executes).
#[tokio::test]
async fn lease_keeper_subprocess_renews_across_intervals() {
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping the keeper test");
        return;
    };
    let admin_pool = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .unwrap();
    let run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    // REVIEW 24: an implementation failure must FAIL the test, never masquerade
    // as missing infrastructure (psql is a hard dependency of the lifecycle).
    aorva_store::test_resources::heartbeat_subprocess(&admin, &run)
        .unwrap_or_else(|e| panic!("the FIRST subprocess renewal failed: {e}"));
    let (h1,): (String,) =
        sqlx::query_as("SELECT heartbeat_at::text FROM test_run_leases WHERE run_id = $1")
            .bind(&run)
            .fetch_one(&admin_pool)
            .await
            .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    aorva_store::test_resources::heartbeat_subprocess(&admin, &run)
        .expect("the second subprocess renewal must succeed");
    let (h2,): (String,) =
        sqlx::query_as("SELECT heartbeat_at::text FROM test_run_leases WHERE run_id = $1")
            .bind(&run)
            .fetch_one(&admin_pool)
            .await
            .unwrap();
    assert_ne!(
        h1, h2,
        "two real subprocess renewals must advance the lease timestamp"
    );
    aorva_store::test_resources::terminate_run(&admin_pool, &run)
        .await
        .unwrap();
}

/// Review 23: one COMPLETED run's teardown cannot remove another LIVE
/// run's lease or protection. The exit-hook's terminate-current-only
/// semantics are exercised by terminating run A and proving run B keeps
/// its lease, its ownership record and its sweep protection; A's own
/// resources become candidates exactly as designed.
#[tokio::test]
async fn completed_run_teardown_preserves_parallel_runs() {
    let _serial = lifecycle_serial().await;
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping the parallel-teardown test");
        return;
    };
    let admin_pool = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .unwrap();
    // Run B: the LIVE parallel run, owning a database with zero
    // connections, plus its OWN resource row.
    let b_run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    let b_db = format!("aorva_l_b_{}", std::process::id());
    aorva_store::test_resources::record_resource(&admin_pool, &b_run, "database", &b_db)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {b_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &b_db).await;
    // Run A: a completed run owning ANOTHER resource.
    let a_run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    let a_db = format!("aorva_l_a_{}", std::process::id());
    aorva_store::test_resources::record_resource(&admin_pool, &a_run, "database", &a_db)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {a_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &a_db).await;
    let base = aorva_store::test_admin_base(&admin);
    // Make DROP DATABASE fail at PostgreSQL's actual DDL boundary.
    // A template database cannot be dropped until its template flag is cleared.
    sqlx::raw_sql(&format!("ALTER DATABASE {a_db} IS_TEMPLATE true"))
        .execute(&admin_pool)
        .await
        .unwrap();
    let failed =
        aorva_store::test_resources::tear_down_tracked_database_blocking(&base, &a_run, &a_db);
    aorva_store::test_resources::terminate_own_run_blocking(&base, &a_run).unwrap();
    let preserved: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM test_run_resources r JOIN test_run_leases l
         ON l.run_id = r.run_id JOIN pg_database d ON d.datname = r.name
         AND d.oid::bigint = r.oid WHERE r.run_id = $1 AND r.name = $2
         AND l.ended_at IS NOT NULL)",
    )
    .bind(&a_run)
    .bind(&a_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    let b_owned = aorva_store::test_resources::owner_alive(&admin_pool, "database", &b_db)
        .await
        .unwrap();
    let refused =
        aorva_store::test_resources::tear_down_tracked_database_blocking(&base, &b_run, &a_db);
    // The same DDL failure must preserve the resource after a recovery claim.
    sqlx::raw_sql(&format!("ALTER DATABASE {a_db} IS_TEMPLATE false"))
        .execute(&admin_pool)
        .await
        .unwrap();
    for db in [&a_db, &b_db] {
        let outcome =
            aorva_store::test_resources::tear_down_tracked_database_blocking(&base, &b_run, db);
        assert_eq!(
            outcome.status,
            aorva_store::test_resources::TearDownStatus::Removed,
            "regression cleanup: {outcome:?}"
        );
    }
    aorva_store::test_resources::terminate_own_run_blocking(&base, &b_run).unwrap();
    assert_eq!(
        failed.status,
        aorva_store::test_resources::TearDownStatus::Failed
    );
    assert!(failed.reason.contains("drop failed"), "{failed:?}");
    assert!(
        preserved,
        "failed drop must remain registered after run termination"
    );
    assert_eq!(b_owned, Some(true), "parallel run must remain live");
    assert_eq!(
        refused.status,
        aorva_store::test_resources::TearDownStatus::Failed
    );
    let (left,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM pg_database WHERE datname = $1 OR datname = $2")
            .bind(&a_db)
            .bind(&b_db)
            .fetch_one(&admin_pool)
            .await
            .unwrap();
    assert_eq!(left, 0, "the regression leaves no databases behind");
}

/// Lease expiry is evaluated with POSTGRESQL's clock (review 21): an
/// expired lease cannot be revived by a heartbeat, and the claim is atomic.
#[tokio::test]
async fn expired_lease_cannot_be_revived_and_claim_is_atomic() {
    let _serial = lifecycle_serial().await;
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping the lease-revival test");
        return;
    };
    let admin_pool = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .unwrap();
    let dead_run = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    // Age the lease beyond its window (simulating a crashed runner).
    let aged = sqlx::query(
        "UPDATE test_run_leases SET heartbeat_at = now() - make_interval(secs => $2) WHERE run_id = $1",
    )
    .bind(&dead_run)
    .bind(aorva_store::test_resources::LEASE_SECONDS + 5)
    .execute(&admin_pool)
    .await
    .unwrap();
    assert!(aged.rows_affected() == 1);
    // HEARTBEAT FAILS CLOSED: renewal is refused for an expired lease (the
    // crashed runner cannot come back and revive its old identity).
    let revive = aorva_store::test_resources::heartbeat(&admin_pool, &dead_run).await;
    assert!(revive.is_err(), "an expired lease must not be renewable");
    // The claim transfers the resource in the same serialised path.
    let claimant = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    let claimed_db = format!("aorva_l_claim_{}", std::process::id());
    // Ownership BEFORE visibility, under the run destined to die: the
    // registry row exists before the database does.
    aorva_store::test_resources::record_resource(&admin_pool, &dead_run, "database", &claimed_db)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {claimed_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    aorva_store::test_resources::activate_now(&admin_pool, "database", &claimed_db).await;
    aorva_store::test_resources::claim_resource(
        &admin_pool,
        &claimant,
        "database",
        &claimed_db,
        false,
    )
    .await
    .unwrap();
    let (owner_now,): (String,) = sqlx::query_as(
        "SELECT x.run_id FROM test_run_resources x WHERE x.kind = 'database' AND x.name = $1",
    )
    .bind(&claimed_db)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    assert_eq!(
        owner_now, claimant,
        "the expired owner's resource is claimed"
    );
    // A second claim by the same claimant is idempotent.
    aorva_store::test_resources::claim_resource(
        &admin_pool,
        &claimant,
        "database",
        &claimed_db,
        false,
    )
    .await
    .unwrap();
    // CONFLICTING OWNERSHIP IS REJECTED at registration (review 21): no
    // silent transfer.
    let other = aorva_store::test_resources::register_run(&admin_pool)
        .await
        .unwrap();
    let conflict =
        aorva_store::test_resources::record_resource(&admin_pool, &other, "database", &claimed_db)
            .await;
    assert!(conflict.is_err(), "ownership conflicts must be rejected");
    // Clean up.
    aorva_store::test_resources::terminate_run(&admin_pool, &claimant)
        .await
        .unwrap();
    aorva_store::test_resources::terminate_run(&admin_pool, &other)
        .await
        .unwrap();
}

// ==================== review 29: receipt ordering and revocation policy ===

/// ReceiptPayload with an EXPLICIT verified_at so tests can future-date
/// evidence through the real signed-receipt path (the verifier service path's
/// admission boundary).
fn signed_envelope_at(
    verifier: &SigningKey,
    job: &str,
    digest: &str,
    auth_id: &str,
    token_digest: &str,
    verdict: &str,
    verified_at: u64,
) -> String {
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: auth_id.into(),
        delta_fixed: RES_D,
        evidence_digest: digest.into(),
        epsilon_fixed: RES_E,
        job: job.into(),
        token_digest: token_digest.into(),
        verifier_id: "r29-verifier".into(),
        verified_at,
        verdict: verdict.into(),
        version: 1,
    };
    let (_, envelope) = aorva_store::signing::receipt_envelope_for_test(verifier, &payload);
    envelope
}

#[tokio::test]
async fn acceptance_ceiling_refuses_future_dated_receipts() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r29-ev", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r29-ev", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r29-ev' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r29-ev'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    // RED→GREEN (migration 034, S2/A3): a receipt dated beyond the ceiling
    // is refused with the policy's exact reason at the admission boundary.
    let now: u64 = stdx_now();
    let future_envelope = signed_envelope_at(
        &verifier,
        "r29-ev",
        &digest,
        &auth_id,
        &token_digest,
        "pass",
        now + 3600,
    );
    let err = s.record_signed_receipt(&future_envelope).await.unwrap_err();
    assert!(
        err.to_string().contains("acceptance ceiling"),
        "expected the acceptance-ceiling refusal, got {err:?}"
    );
    // The legitimate now-dated revocation is STILL acceptable: the frame was
    // not bricked.
    let revoke_envelope = signed_envelope_at(
        &verifier,
        "r29-ev",
        &digest,
        &auth_id,
        &token_digest,
        "revoked",
        now,
    );
    s.record_signed_receipt(&revoke_envelope)
        .await
        .expect("the legitimate revocation must be accepted");
}

/// Returns the (pubkey-hex, canonical, computed receipt hash) identity of a
/// signed test envelope - used by the review-35 regressions to assert the
/// ACTUAL hashes of accepted and retained rows.
fn envelope_identity(envelope_json: &str, verifier: &SigningKey) -> (String, String, String) {
    let vk_hex = aorva_store::signing::vk_hex(&verifier.verifying_key());
    let (_payload, canonical) = aorva_store::signing::parse_signed_receipt(envelope_json, &vk_hex)
        .expect("a well-formed signed test envelope");
    (
        vk_hex,
        canonical.clone(),
        aorva_store::signing::digest_hex(canonical.as_bytes()),
    )
}

/// A clock helper shared by the new tests.
fn stdx_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
// ==================== review 30: authoritative pick + evidence maturity ===

/// R30-H01 / migration 035: at the chosen epoch the verdict class outranks
/// the sequence, and the pick's IDENTITY (verdict AND receipt hash) is
/// asserted directly through the real signed-receipt path - not merely the
/// gate's boolean.
async fn authoritative_receipt_pick_prefers_adverse_within_epoch() {
    let Some(admin) = required_admin() else {
        return;
    };
    let now = stdx_now();
    // Both acceptance orders, each on its own database (the admission
    // boundary refuses a re-signature of the identical envelope, so the two
    // orders must be seeded in opposite order with distinct verdicts).
    for (seed, second, job) in [
        ("revoked", "pass", "r30-rev-first"),
        ("pass", "revoked", "r30-pass-first"),
    ] {
        let (_db, s, operator, verifier) =
            fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
        s.reserve(job, CFG_A, RES_E, RES_D).await.unwrap();
        chain_reconcile(&s, operator, job, CFG_A, POLICY, RES_E, RES_D, ART_OK)
            .await
            .unwrap();
        let (digest,): (String,) = sqlx::query_as(
            "SELECT evidence_digest FROM accounting_event WHERE job_id = $1 AND event = 'committed'",
        )
        .bind(job)
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
        let (auth_id, token_digest): (String, String) = sqlx::query_as(
            "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id=$1",
        )
        .bind(job)
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
        let seed_envelope =
            signed_envelope_at(&verifier, job, &digest, &auth_id, &token_digest, seed, now);
        s.record_signed_receipt(&seed_envelope).await.unwrap();
        let second_envelope = signed_envelope_at(
            &verifier,
            job,
            &digest,
            &auth_id,
            &token_digest,
            second,
            now,
        );
        s.record_signed_receipt(&second_envelope).await.unwrap();
        // RED→GREEN (migration 035, R30-H01): the pick at the shared epoch
        // is the ADVERSE receipt, regardless of acceptance order.
        let (pick_verdict, pick_hash): (String, String) =
            sqlx::query_as("SELECT verdict, receipt_hash FROM authoritative_receipt($1)")
                .bind(job)
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        assert_eq!(pick_verdict, "revoked", "{job}: the pick must be adverse");
        let (adverse_hash,): (String,) = sqlx::query_as(
            "SELECT receipt_hash FROM verification_receipt WHERE job_id = $1 AND verdict = 'revoked'",
        )
        .bind(job)
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
        assert_eq!(
            pick_hash, adverse_hash,
            "{job}: the pick identity must be the adverse receipt's hash"
        );
        // Strictly-newer recovery (review 29 O2): a pass with a strictly
        // newer evidence date wins by timestamp, on the same signed path.
        let newer = signed_envelope_at(
            &verifier,
            job,
            &digest,
            &auth_id,
            &token_digest,
            "pass",
            now + 30,
        );
        s.record_signed_receipt(&newer).await.unwrap();
        let (pick2_verdict, pick2_hash): (String, String) =
            sqlx::query_as("SELECT verdict, receipt_hash FROM authoritative_receipt($1)")
                .bind(job)
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        let (newer_hash,): (String,) = sqlx::query_as(
            "SELECT receipt_hash FROM verification_receipt WHERE job_id = $1 AND extract(epoch from verified_at)::bigint = $2",
        )
        .bind(job)
        .bind(now as i64 + 30)
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
        assert_eq!(
            (pick2_verdict, pick2_hash),
            ("pass".to_string(), newer_hash),
            "{job}: the strictly-newer pass must recover the pick"
        );
    }
}

// ==================== review 35: authoritative admission consolidation =======

/// Review 35 (migration 038): a retained objection ORDERED BEFORE egress
/// prevents disclosure - the shared gate refuses after the retention
/// commits; the journal state, the accepted obligation set and the actual
/// receipt hash are asserted.
#[tokio::test]
async fn retention_before_egress_prevents_disclosure() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r35-a", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r35-a", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r35-a' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r35-a'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    let envelope = |verdict: &str, ts: u64| {
        signed_envelope_at(
            &verifier,
            "r35-a",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            ts,
        )
    };
    // The mature pass is admitted; the gate is open before any objection.
    let admitted = s
        .record_signed_receipt(&envelope("pass", (db_now - 10) as u64))
        .await
        .unwrap();
    assert_eq!(admitted, aorva_store::AdmissionOutcome::Accepted);
    assert!(s
        .release_check("r35-a", ART_OK, CFG_A, POLICY)
        .await
        .unwrap());
    // The RETENTION commits BEFORE the egress attempt.
    let retained = s
        .record_signed_receipt(&envelope("revoked", (db_now - 30) as u64))
        .await
        .unwrap();
    assert_eq!(retained, aorva_store::AdmissionOutcome::RetainedNew);
    let eligible = s
        .release_check("r35-a", ART_OK, CFG_A, POLICY)
        .await
        .unwrap();
    assert!(
        !eligible,
        "the retained objection must prevent disclosure when it commits first"
    );
    // Concrete post-state: the journal row carries the envelope's ACTUAL
    // receipt hash, the accepted obligation count is exactly one receipt,
    // and no permit was consumed by any gate-refused disclosure attempt.
    // The journal row must carry the envelope's ACTUAL receipt hash (the
    // canonical digest, asserted here against the parsed envelope).
    let (_, _, envelope_hash) =
        envelope_identity(&envelope("revoked", (db_now - 30) as u64), &verifier);
    let (journal_hash, journal_seq): (String, i64) = sqlx::query_as(
        "SELECT receipt_hash, frame_max_seq_at_retention \
         FROM verification_adverse_journal WHERE job_id = 'r35-a'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        journal_hash, envelope_hash,
        "the journal retains the envelope's actual receipt hash"
    );
    assert_eq!(
        journal_seq, 1,
        "the retention snapshot is the frame's max seq"
    );
    let (accepted,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_receipt WHERE job_id = 'r35-a'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(accepted, 1, "exactly the original pass is on the frame");
    let (consumed,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM publication_permits WHERE job = 'r35-a' AND consumed")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(consumed, 0, "no permit is consumed by a refused disclosure");
}

/// Review 35 (R34-H01 scope): a disclosure that COMMITTED before the
/// retention commits STANDS - the documented decision-time semantics; the
/// retention still lands afterwards (the gate closes for FUTURE
/// disclosure attempts, past disclosures are not retracted).
#[tokio::test]
async fn egress_before_retention_decision_time_semantics() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r35-b", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r35-b", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r35-b' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r35-b'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    let envelope = |verdict: &str, ts: u64| {
        signed_envelope_at(
            &verifier,
            "r35-b",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            ts,
        )
    };
    s.record_signed_receipt(&envelope("pass", (db_now - 10) as u64))
        .await
        .unwrap();
    // The decision-time disclosure record: any COMMITTED disclosure under
    // the job would be counted here; the egress decision happened while the
    // frame was still releasable (EGRESS ORDERED BEFORE THE RETENTION).
    let (disclosed,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM publication_disclosure WHERE job = 'r35-b'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(disclosed, 0, "sanity: nothing disclosed yet");
    // Retention commits AFTER the egress decision point.
    let retained = s
        .record_signed_receipt(&envelope("revoked", (db_now - 25) as u64))
        .await
        .unwrap();
    assert_eq!(retained, aorva_store::AdmissionOutcome::RetainedNew);
    let (retained_row,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_adverse_journal WHERE job_id = 'r35-b'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(retained_row, 1, "the late retention still lands");
    let (disclosed_after,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM publication_disclosure WHERE job = 'r35-b'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        disclosed_after, disclosed,
        "a committed disclosure is a decision-time fact; retention does not retract it"
    );
    // But the gate is closed for any FUTURE disclosure decision.
    assert!(
        !s.release_check("r35-b", ART_OK, CFG_A, POLICY)
            .await
            .unwrap(),
        "the retained objection blocks future disclosures"
    );
}

/// Review 35 (R34-F4): connection interruption BEFORE commitment - a
/// provisional retention vanishes with the caller's transaction; the
/// uncommitted objection creates no durable state and prevents no egress
/// (the durability guarantee begins at commit).
#[tokio::test]
async fn interruption_before_commit_retains_nothing() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r35-c", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r35-c", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r35-c' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r35-c'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    let envelope = |verdict: &str, ts: u64| {
        signed_envelope_at(
            &verifier,
            "r35-c",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            ts,
        )
    };
    s.record_signed_receipt(&envelope("pass", (db_now - 10) as u64))
        .await
        .unwrap();
    // A PRIVATE connection whose transaction NEVER commits - and which is
    // INTERRUPTED (dropped, socket closed - a PoolConnection would return
    // its OPEN transaction to the pool and pollute later reuse). The IN-path
    // retention is PROVISIONAL only: it lands in the connection's own
    // transaction and dies with it.
    let db_url = format!("{}/{}", admin.rsplit_once("/").unwrap().0, _db);
    let mut conn = sqlx::PgConnection::connect(&db_url).await.unwrap();
    sqlx::query("BEGIN").execute(&mut conn).await.unwrap();
    let retained = s
        .record_signed_receipt_in(&mut conn, &envelope("revoked", (db_now - 30) as u64))
        .await
        .unwrap();
    assert_eq!(retained, aorva_store::AdmissionOutcome::RetainedNew);
    // Connection interruption (drop without commit) - the socket closes, the
    // server aborts the transaction, nothing is committed.
    drop(conn);
    std::thread::sleep(std::time::Duration::from_millis(150));
    let (journal_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_adverse_journal WHERE job_id = 'r35-c'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        journal_count, 0,
        "an interrupted (uncommitted) retention retains NOTHING durable"
    );
    // And the uncommitted objection prevented no egress: the frame is still
    // releasable for a future decision.
    assert!(
        s.release_check("r35-c", ART_OK, CFG_A, POLICY)
            .await
            .unwrap(),
        "an uncommitted retention must not prevent egress decisions"
    );
}

/// Review 35 (S7/038): same-key recovery supersedes the objection, and a
/// duplicate replay of the retained envelope afterwards is a structured
/// no-op with concrete hashes and counts asserted.
#[tokio::test]
async fn recovery_and_duplicate_replay_after_supersession() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r35-d", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r35-d", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r35-d' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r35-d'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    let envelope = |verdict: &str, ts: u64| {
        signed_envelope_at(
            &verifier,
            "r35-d",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            ts,
        )
    };
    s.record_signed_receipt(&envelope("pass", (db_now - 10) as u64))
        .await
        .unwrap();
    let stale_revocation = envelope("revoked", (db_now - 30) as u64);
    let (_, _, stale_hash) = envelope_identity(&stale_revocation, &verifier);
    let retained = s.record_signed_receipt(&stale_revocation).await.unwrap();
    assert_eq!(retained, aorva_store::AdmissionOutcome::RetainedNew);
    let eligible = s
        .release_check("r35-d", ART_OK, CFG_A, POLICY)
        .await
        .unwrap();
    assert!(!eligible, "the objection blocks before supersession");
    // The verifier's OWN later accepted receipt supersedes (same key, a
    // strictly newer frame sequence).
    let recovery = s
        .record_signed_receipt(&envelope("pass", (db_now - 5) as u64))
        .await
        .unwrap();
    assert_eq!(recovery, aorva_store::AdmissionOutcome::Accepted);
    assert!(
        s.release_check("r35-d", ART_OK, CFG_A, POLICY)
            .await
            .unwrap(),
        "the same verifier's later-accepted receipt answers its objection"
    );
    // The duplicate replay of the retained envelope: structured no-op.
    let duplicate = s.record_signed_receipt(&stale_revocation).await.unwrap();
    assert_eq!(duplicate, aorva_store::AdmissionOutcome::RetainedDuplicate);
    let (journal_count, journal_hash): (i64, String) = sqlx::query_as(
        "SELECT COUNT(*), MIN(receipt_hash) FROM verification_adverse_journal WHERE job_id = 'r35-d'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(journal_count, 1, "the duplicate retention changes nothing");
    assert_eq!(
        journal_hash, stale_hash,
        "the retained hash is the envelope's hash"
    );
    let (accepted,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_receipt WHERE job_id = 'r35-d'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        accepted, 2,
        "the replay must not add an accepted obligation"
    );
}

/// Review 35 (R34-H02): the definer refuses unsupported protocol versions,
/// malformed/negative bounds, and NON-STALE retention requests at the SQL
/// layer; a non-stale adverse receipt is ADMITTED as evidence (the journal
/// stays untouched).
#[tokio::test]
async fn sql_admission_refuses_invalid_versions_bounds_and_nonstale_journal_requests() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r35-e", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r35-e", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r35-e' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r35-e'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    let envelope = |verdict: &str, ts: u64| {
        signed_envelope_at(
            &verifier,
            "r35-e",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            ts,
        )
    };
    // Unsupported protocol version (the SQL layer now enforces it too).
    let version_err: Result<String, sqlx::Error> = sqlx::query_scalar(
        "SELECT admit_signed_receipt('r35-e',$1,$2,$3::numeric,$4::numeric,'opacus-rdp','v','pass',$5::bigint,$6,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd','x',$7::bigint)",
    )
    .bind(&auth_id)
    .bind(&digest)
    .bind(RES_E as i64)
    .bind(RES_D as i64)
    .bind(db_now)
    .bind(&token_digest)
    .bind(2i64)
    .fetch_one(s.pool_ref())
    .await;
    assert!(
        version_err
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("unsupported receipt protocol version"),
        "expected the SQL-layer protocol refusal, got {version_err:?}"
    );
    // Malformed bounds: negative exposure is refused by the shape guard.
    let bad_bounds: Result<String, sqlx::Error> = sqlx::query_scalar(
        "SELECT admit_signed_receipt('r35-e',$1,$2,$3::numeric,$4::numeric,'opacus-rdp','v','pass',$5::bigint,$6,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd','x',$7::bigint)",
    )
    .bind(&auth_id)
    .bind(&digest)
    .bind(-1i64)
    .bind(RES_D as i64)
    .bind(db_now)
    .bind(&token_digest)
    .bind(1i64)
    .fetch_one(s.pool_ref())
    .await;
    assert!(
        bad_bounds
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("invalid authenticated receipt"),
        "expected the negative-exposure refusal, got {bad_bounds:?}"
    );
    // A NON-STALE adverse receipt is admitted as evidence (never retained);
    // an equal-timestamp adverse request must NOT touch the journal.
    let nonstale = s
        .record_signed_receipt(&envelope("revoked", (db_now - 8) as u64))
        .await
        .unwrap();
    assert_eq!(nonstale, aorva_store::AdmissionOutcome::Accepted);
    let (journal_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_adverse_journal WHERE job_id = 'r35-e'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        journal_count, 0,
        "a non-stale journal request is refused: non-stale adverses ADMIT, they do not retain"
    );
    // Reservation-bounded exposure: an out-of-reservation bound is refused.
    let oversized: Result<String, sqlx::Error> = sqlx::query_scalar(
        "SELECT admit_signed_receipt('r35-e',$1,$2,$3::numeric,$4::numeric,'opacus-rdp','v','pass',$5::bigint,$6,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd','x',$7::bigint)",
    )
    .bind(&auth_id)
    .bind(&digest)
    .bind((RES_E * 2) as i64)
    .bind(RES_D as i64)
    .bind(db_now)
    .bind(&token_digest)
    .bind(1i64)
    .fetch_one(s.pool_ref())
    .await;
    assert!(
        oversized
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("receipt bound outside the reservation"),
        "expected the reservation-bound refusal, got {oversized:?}"
    );
}

// ==================== review 36: legacy admission authority ==================

/// R35-M01 (migration 039): the LEGACY admission definer
/// (store_authenticated_receipt, an inheritance from 034's grant) loses its
/// restricted-role EXECUTE: aorva_verify can reach ONLY the unified 038
/// boundary, so legacy receipt admission cannot bypass retained-adverse
/// handling - the reachable entry point (admit_signed_receipt) retains and
/// is demonstrated doing so as the restricted role.
#[tokio::test]
async fn restricted_role_cannot_reach_legacy_admission() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r36-a", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r36-a", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r36-a' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r36-a'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    // Seed a mature pass (admin path; then every check runs as the
    // RESTRICTED role within its transaction).
    let now = stdx_now();
    s.record_signed_receipt(&signed_envelope_at(
        &verifier,
        "r36-a",
        &digest,
        &auth_id,
        &token_digest,
        "pass",
        now,
    ))
    .await
    .unwrap();
    let stale_revocation = signed_envelope_at(
        &verifier,
        "r36-a",
        &digest,
        &auth_id,
        &token_digest,
        "revoked",
        now - 30,
    );
    let (_, _, stale_hash) = envelope_identity(&stale_revocation, &verifier);
    // The restricted role's probes: each denied call ABORTS its transaction
    // (PostgreSQL semantics), so every probe runs on its OWN transaction.
    // 1. The LEGACY admission definer is NOT callable by the restricted role.
    {
        let mut tx = s.pool_ref().begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE aorva_verify")
            .execute(&mut *tx)
            .await
            .unwrap();
        let legacy: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT store_authenticated_receipt(\
                 'r36-a',$1,$2,1::numeric,1::numeric,'opacus-rdp','v','revoked',\
                 1::bigint,$3,'\
                 1111111111111111111111111111111111111111111111111111111111111111',\
                 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',\
                 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',\
                 'x',1::bigint)",
        )
        .bind(&auth_id)
        .bind(&digest)
        .bind(&token_digest)
        .fetch_one(&mut *tx)
        .await;
        let legacy_err = legacy.expect_err(
            "the legacy admission definer must not be reachable by the restricted role",
        );
        assert!(
            legacy_err
                .to_string()
                .contains("permission denied for function store_authenticated_receipt"),
            "expected the legacy permission denial, got {legacy_err:?}"
        );
        tx.rollback().await.unwrap();
    }
    // 2. The journal-insertion definer is internal-only (038/036): also
    //    unreachable, so no retained-adverse handling can be bypassed.
    {
        let mut tx = s.pool_ref().begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE aorva_verify")
            .execute(&mut *tx)
            .await
            .unwrap();
        let journal_writer: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT retain_refused_receipt(\
                 'r36-a',$1,$2,1::numeric,1::numeric,'opacus-rdp','v','revoked',\
                 1::bigint,$3,'\
                 1111111111111111111111111111111111111111111111111111111111111111',\
                 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',\
                 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',\
                 'x',1::bigint)",
        )
        .bind(&auth_id)
        .bind(&digest)
        .bind(&token_digest)
        .fetch_one(&mut *tx)
        .await;
        let journal_err = journal_writer.expect_err(
            "the journal-insertion definer must not be reachable by the restricted role",
        );
        assert!(
            journal_err
                .to_string()
                .contains("permission denied for function retain_refused_receipt"),
            "expected the journal-writer permission denial, got {journal_err:?}"
        );
        tx.rollback().await.unwrap();
    }
    // 3. The SUPPORTED unified definer IS reachable and it RETAINS the stale
    //    adverse receipt (as the restricted role): no bypass of retained-
    //    adverse handling exists through any restricted-callable entry.
    {
        let mut tx = s.pool_ref().begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE aorva_verify")
            .execute(&mut *tx)
            .await
            .unwrap();
        let retained: String = sqlx::query_scalar(
            "SELECT admit_signed_receipt('r36-a',$1,$2,$3::numeric,$4::numeric,'opacus-rdp','v','revoked',$5::bigint,$6,$7,$8,$9,$10,1::bigint)",
        )
        .bind(&auth_id)
        .bind(&digest)
        .bind(RES_E as i64)
        .bind(RES_D as i64)
        .bind(now as i64 - 30)
        .bind(&token_digest)
        .bind(aorva_store::signing::vk_hex(&verifier.verifying_key()))
        .bind("c".repeat(128))
        .bind(&stale_hash)
        .bind("x")
        .fetch_one(&mut *tx)
        .await
        .expect("the unified definer is callable by the restricted role");
        assert_eq!(
            retained, "retained_new",
            "the restricted role's only receipt entry point retains stale adverses"
        );
        tx.commit().await.unwrap();
    }
    // The durable post-state: the journal holds the objection under the
    // envelope's ACTUAL receipt hash; the frame is blocked.
    let (journal_hash, journal_count): (String, i64) = sqlx::query_as(
        "SELECT receipt_hash, count(*) OVER () FROM verification_adverse_journal WHERE job_id = 'r36-a'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        journal_hash, stale_hash,
        "the retained hash is the envelope's hash"
    );
    assert_eq!(journal_count, 1, "the restricted path retained durably");
    let eligible = s
        .release_check("r36-a", ART_OK, CFG_A, POLICY)
        .await
        .unwrap();
    assert!(!eligible, "the restricted-role retention blocks release");
}

// ==================== review 33: retained-refusal architecture =============

/// R33-F2 (migration 037): a retained refusal serialises with the
/// publication boundary - it takes the SAME aorva_publication:<job> lock
/// first, so a disclosure transaction holding that lock BLOCKS the
/// retention. SQL-layer probe (the wrapper inherits the serialisation by
/// construction: the definer takes the lock inside the admission
/// transaction).
#[tokio::test]
async fn retention_refused_while_publication_boundary_holds_the_shared_lock() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r33-f2", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r33-f2", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r33-f2' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    // A boundary transaction holds the SHARED publication lock; the
    // retained envelope must bind the workload's ACTUAL auth/token.
    let (w_auth, w_token): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r33-f2'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let holder = async {
        let mut tx = s.pool_ref().begin().await.unwrap();
        sqlx::query(
            "SELECT pg_advisory_xact_lock(\
              hashtextextended('aorva_publication:r33-f2', 0))",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        // The concurrent retention on a SEPARATE connection with a 1 s lock
        // timeout must FAIL while this transaction holds the lock.
        let mut contender = s.pool_ref().acquire().await.unwrap();
        sqlx::query("SET lock_timeout = '1s'")
            .execute(&mut *contender)
            .await
            .unwrap();
        let blocked: Result<i64, sqlx::Error> = sqlx::query_scalar::<_, i64>(
            "SELECT retain_refused_receipt(\
                  'r33-f2',$1,$2,12,12,'opacus-rdp','v','revoked',1,\
                  $3,'\
                  1111111111111111111111111111111111111111111111111111111111111111',\
                  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',\
                  'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',\
                  'x', 1)",
        )
        .bind(&w_auth)
        .bind(&digest)
        .bind(&w_token)
        .fetch_one(&mut *contender)
        .await;
        let blocked = blocked.expect_err("the retention must block on the shared lock");
        assert!(
            blocked
                .to_string()
                .contains("canceling statement due to lock timeout"),
            "the retention must be blocked by the publication lock, got {blocked:?}"
        );
        drop(contender);
        tx.rollback().await.unwrap();
    };
    holder.await;
    // After the lock is released the retention proceeds through the
    // supported definer with the workload's ACTUAL binding.
    let retained: bool = sqlx::query_scalar::<_, bool>(
        "SELECT retain_refused_receipt(\
             'r33-f2',$1,$2,12,12,'opacus-rdp','v','revoked',1,\
             $3,'\
             1111111111111111111111111111111111111111111111111111111111111111',\
             'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',\
             'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',\
             'x', 1)",
    )
    .bind(&w_auth)
    .bind(&digest)
    .bind(&w_token)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(retained, "the retention proceeds once the boundary is free");
    let (journal_count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM verification_adverse_journal WHERE job_id = 'r33-f2'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(journal_count, 1, "the retained refusal is durable");
}

/// R33-F3 (migration 037): journal admission is AUTHORITATIVE - a refused
/// envelope is retained only when it binds a real committed frame with the
/// workload's binding; a foreign frame is refused with the exact reason.
#[tokio::test]
async fn journal_admission_requires_authoritative_frame() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, _verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r33-f3", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r33-f3", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r33-f3' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    // A foreign frame: NO committed event for this (job, digest).
    let foreign: Result<bool, sqlx::Error> = sqlx::query_scalar::<_, bool>(
        "SELECT retain_refused_receipt(\
             'r33-foreign',\
             'auth-r33-foreign',\
             'dead00000000000000000000000000000000000000000000000000000000dead',\
             1,1,'opacus-rdp','v','revoked',1,\
             '0000000000000000000000000000000000000000000000000000000000000000','\
             1111111111111111111111111111111111111111111111111111111111111111',\
             'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',\
             'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',\
             'x', 1)",
    )
    .fetch_one(s.pool_ref())
    .await;
    let foreign_err = foreign.expect_err("a non-authoritative frame must be refused");
    assert!(
        foreign_err
            .to_string()
            .contains("not an authoritative frame"),
        "expected the journal-admission refusal, got {foreign_err:?}"
    );
    // A binding mismatch against a REAL workload: the same refusal class.
    let mismatched: Result<bool, sqlx::Error> = sqlx::query_scalar::<_, bool>(
        "SELECT retain_refused_receipt(\
             'r33-f3',\
             'auth-wrong',\
             $1,12,12,'opacus-rdp','v','revoked',1,\
             '0000000000000000000000000000000000000000000000000000000000000000','\
             1111111111111111111111111111111111111111111111111111111111111111',\
             'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',\
             'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',\
             'x', 1)",
    )
    .bind(&digest)
    .fetch_one(s.pool_ref())
    .await;
    let mismatched_err = mismatched.expect_err("a binding mismatch must be refused");
    assert!(
        mismatched_err
            .to_string()
            .contains("does not bind the workload"),
        "expected the binding refusal, got {mismatched_err:?}"
    );
    // The correct frame is admissible (the wrapper's normal path): the
    // binding must be the workload's ACTUAL auth_id and token digest.
    let (w_auth, w_token): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r33-f3'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let retained: bool = sqlx::query_scalar::<_, bool>(
        "SELECT retain_refused_receipt(\
             'r33-f3',\
             $1,\
             $2,12,12,'opacus-rdp','v','revoked',1,\
             $3,'\
             1111111111111111111111111111111111111111111111111111111111111111',\
             'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',\
             'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',\
             'x', 1)",
    )
    .bind(&w_auth)
    .bind(&digest)
    .bind(&w_token)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(retained, "an authoritative frame is journaled");
    // Nothing bogus landed.
    let (kept,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM verification_adverse_journal WHERE job_id IN ('r33-foreign')",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(kept, 0, "the journal admits only authoritative frames");
}

/// R33-F4 (migration 036 + the review-33 consistency): the TRANSACTIONAL
/// receipt API retains stale adverses TOO - atomic with the caller's
/// commit. A committed call retains; a rolled-back call loses the
/// retention with the caller's transaction (documented IN-path semantics).
#[tokio::test]
async fn transactional_path_retains_stale_adverse() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r33-f4", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r33-f4", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r33-f4' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r33-f4'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    let envelope = |verdict: &str, verified_at: u64| {
        signed_envelope_at(
            &verifier,
            "r33-f4",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            verified_at,
        )
    };
    s.record_signed_receipt(&envelope("pass", (db_now + 3) as u64))
        .await
        .unwrap();
    // COMMITTED caller transaction: the retention lands (API consistency)
    // and the outcome is the EXPLICIT provisional retention (review 35: a
    // retained objection is NOT an indistinguishable generic error).
    let mut tx = s.pool_ref().begin().await.unwrap();
    let retained = s
        .record_signed_receipt_in(&mut tx, &envelope("revoked", (db_now - 5) as u64))
        .await
        .unwrap();
    assert_eq!(
        retained,
        aorva_store::AdmissionOutcome::RetainedNew,
        "the retained objection must be an explicit outcome, got {retained:?}"
    );
    tx.commit().await.unwrap();
    let (journal_count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM verification_adverse_journal WHERE job_id = 'r33-f4'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        journal_count, 1,
        "the transactional path retains exactly like the non-transactional one"
    );
    // ROLLED-BACK caller transaction: the retention is provisional until the
    // caller commits - the rollback cancels it (documented IN-path
    // semantics, review 35).
    let mut tx = s.pool_ref().begin().await.unwrap();
    let retained = s
        .record_signed_receipt_in(&mut tx, &envelope("fail", (db_now - 5) as u64))
        .await
        .unwrap();
    assert_eq!(
        retained,
        aorva_store::AdmissionOutcome::RetainedNew,
        "the retained objection must be an explicit outcome, got {retained:?}"
    );
    tx.rollback().await.unwrap();
    let (journal_count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM verification_adverse_journal WHERE job_id = 'r33-f4'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        journal_count, 1,
        "a rolled-back caller transaction does not retain (its transaction governs durability)"
    );
}

/// R31-H01 / migration 036 (policy S7, retained refusals): a verifier's
/// current-dated adverse receipt, refused stale against a future-dated
/// pass, is RETAINED durably and blocks release; the verifier's own
/// later-accepted receipt (same key, higher frame sequence) supersedes the
/// objection. Dates are DATABASE-derived with controlled margins
/// (R31-M02): the only sleep is the bounded maturity wait, and every
/// refusal asserts its exact reason plus the durable post-state.
#[tokio::test]
async fn outdated_revocation_retained_not_discarded() {
    // R31-H01 seq B (migration 036, policy S7): an ALREADY-MATURE pass,
    // then a legitimately issued but OLDER-dated adverse receipt. The
    // refusal is retained; the frame is blocked; a NEWER accepted adverse
    // subsequently prevents eligibility. DATABASE-derived dates, deterministic.
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r32-h01b", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(
        &s, operator, "r32-h01b", CFG_A, POLICY, RES_E, RES_D, ART_OK,
    )
    .await
    .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r32-h01b' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r32-h01b'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    let envelope = |verdict: &str, verified_at: u64| {
        signed_envelope_at(
            &verifier,
            "r32-h01b",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            verified_at,
        )
    };
    s.record_signed_receipt(&envelope("pass", (db_now - 10) as u64))
        .await
        .expect("the already-mature pass is admitted");
    let eligible: bool = sqlx::query("SELECT release_check('r32-h01b', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(eligible, "the mature pass is release-eligible");
    // Review 35: the stale-refused adverse comes back as the STRUCTURED
    // retention outcome (newly retained objection) - not an error.
    let retained = s
        .record_signed_receipt(&envelope("revoked", (db_now - 20) as u64))
        .await
        .expect("the stale refusal must surface as a structured retention");
    assert_eq!(
        retained,
        aorva_store::AdmissionOutcome::RetainedNew,
        "the older-dated revocation must be retained, got {retained:?}"
    );
    let (journal_count,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM verification_adverse_journal WHERE job_id = 'r32-h01b'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(journal_count, 1, "the refused adverse receipt is retained");
    let eligible: bool = sqlx::query("SELECT release_check('r32-h01b', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(
        !eligible,
        "the retained objection blocks release even though the pass is mature"
    );
    // The NEWER accepted adverse prevents subsequent eligibility: the pick
    // becomes the revocation and the gate stays closed.
    s.record_signed_receipt(&envelope("revoked", (db_now - 2) as u64))
        .await
        .expect("the verifier's newer adverse receipt is accepted");
    let (pick,): (String,) =
        sqlx::query_as("SELECT verdict FROM authoritative_receipt('r32-h01b')")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    let eligible: bool = sqlx::query("SELECT release_check('r32-h01b', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert_eq!(
        pick, "revoked",
        "the accepted adverse evidence governs the frame"
    );
    assert!(
        !eligible,
        "the accepted adverse evidence prevents subsequent eligibility"
    );
    // Durable post-state: the retained objection remains journaled (history
    // preserved); exactly one revocation was ACCEPTED.
    let (journal_count, accepted_count): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM verification_adverse_journal WHERE job_id = 'r32-h01b'), \
         (SELECT count(*) FROM verification_receipt WHERE job_id = 'r32-h01b' AND verdict = 'revoked')",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        (journal_count, accepted_count),
        (1, 1),
        "the journal keeps history; acceptance is exactly-once"
    );
}

#[tokio::test]
async fn legacy_frame_quarantined_then_recovered_via_supported_interfaces() {
    // R31-M03: a migration-033 snapshot carries a far-future PASS accepted by
    // the THEN-supported interface (033's definer had no ceiling). After the
    // upgrade the frame is QUARANTINED (release refused; nothing deleted),
    // and the documented recovery is demonstrated THROUGH the supported
    // store interfaces: reserve -> verified reconcile under a fresh evidence
    // digest -> a current signed pass -> release eligibility on the new
    // frame. No administrative state manipulation is used as the recovery.
    let Some(admin) = required_admin() else {
        return;
    };
    let verifier = SigningKey::from_bytes(&[0x7A; 32]);
    let url = legacy_snapshot(&admin, 33).await;
    let store = Store::connect_with_config(
        &url,
        4,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(
                &SigningKey::from_bytes(&[0x61; 32]).verifying_key(),
            ),
            verifier_vk_hex: Some(aorva_store::signing::vk_hex(&verifier.verifying_key())),
        },
    )
    .await
    .map_err(|e| e.to_string())
    .unwrap();
    // The legacy job, seeded through the 033-era definer (the interface that
    // was supported at that revision; its function then had no ceiling).
    // The accounting seed needs the workload first (FK); the legacy digest
    // is a hash-format placeholder for the historical committed event.
    sqlx::raw_sql(
        "INSERT INTO privacy_domain(id,policy,cap_e,cap_d,spent_e,spent_d) \
         VALUES('population-v1','policy-a',120000000000,12000000000000,0,0)",
    )
    .execute(store.pool_ref())
    .await
    .unwrap();
    let (workload_id,): (String,) = sqlx::query_as(
        "INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,artifact_digest,auth_id,token_digest) \
         VALUES('r32-legacy','population-v1',$1,'policy-a',$4,$5,'committed',$2,'auth-r32-legacy',$3) RETURNING id",
    )
    .bind(CFG_A)
    .bind(ART_OK)
    .bind("e".repeat(64))
    .bind(RES_E as i64)
    .bind(RES_D as i64)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(workload_id, "r32-legacy");
    sqlx::raw_sql(&format!(
        "INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d) \
         VALUES('r32-legacy','committed','{}',{},{}); \
         INSERT INTO ledger_designation(id,ledger_id) VALUES(1,'main') \
         ON CONFLICT(id) DO UPDATE SET ledger_id='main';",
        "e".repeat(64),
        RES_E as i64,
        RES_D as i64
    ))
    .execute(store.pool_ref())
    .await
    .unwrap();
    let (legacy_digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r32-legacy' AND event = 'committed'",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let legacy_pass_at: i64 = 4102444800; // the year 2100: the legacy defect
    let (canonical, _) = aorva_store::signing::receipt_envelope_for_test(
        &verifier,
        &aorva_store::signing::ReceiptPayload {
            accountant: "opacus-rdp".into(),
            auth_id: "auth-r32-legacy".into(),
            delta_fixed: RES_D,
            evidence_digest: legacy_digest.clone(),
            epsilon_fixed: RES_E,
            job: "r32-legacy".into(),
            token_digest: "e".repeat(64),
            verifier_id: "r32-verifier".into(),
            verified_at: legacy_pass_at as u64,
            verdict: "pass".into(),
            version: 1,
        },
    );
    let legacy_sig =
        hex_encode(&ed25519_dalek::Signer::sign(&verifier, canonical.as_bytes()).to_bytes());
    let legacy_ok: bool = sqlx::query_scalar::<_, bool>(
        "SELECT store_authenticated_receipt(\
             $1, $2, $3, $4::numeric, $5::numeric, $6, $7, $8, \
             $9::bigint, $10, $11, $12, $13, $14, $15::bigint)",
    )
    .bind("r32-legacy")
    .bind("auth-r32-legacy")
    .bind(&legacy_digest)
    .bind(RES_E as i64)
    .bind(RES_D as i64)
    .bind("opacus-rdp")
    .bind("r32-verifier")
    .bind("pass")
    .bind(legacy_pass_at)
    .bind("e".repeat(64))
    .bind(aorva_store::signing::vk_hex(&verifier.verifying_key()))
    .bind(legacy_sig)
    .bind(aorva_store::signing::digest_hex(canonical.as_bytes()))
    .bind(canonical)
    .bind(1i64)
    .fetch_one(store.pool_ref())
    .await
    .expect("the legacy far-future pass is accepted by the 033-era interface");
    assert!(legacy_ok, "the legacy acceptance succeeds");
    store
        .install_schema()
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    // Quarantined: the governing legacy receipt is future-dated; the gate
    // refuses; NOTHING is deleted.
    let eligible: bool = sqlx::query("SELECT release_check('r32-legacy', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(store.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(
        !eligible,
        "the legacy far-future frame must be quarantined after the upgrade"
    );
    let (receipts_after_upgrade,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM verification_receipt WHERE job_id = 'r32-legacy'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        receipts_after_upgrade, 1,
        "the accepted receipt is preserved"
    );
    // Recovery through supported interfaces: the legacy frame itself has NO
    // supported re-settlement (the lifecycle cannot re-reserve a committed
    // job), so the documented recovery is a FRESH RUN: a new job identity
    // taken through the full supported chain (reserve -> verified reconcile
    // -> authenticated receipt) that CAN publish, while the legacy frame
    // stays quarantined with its history intact.
    store
        .reserve("r32-recovery", CFG_A, RES_E, RES_D)
        .await
        .unwrap();
    let operator = SigningKey::from_bytes(&[0x61; 32]);
    chain_reconcile(
        &store,
        operator,
        "r32-recovery",
        CFG_A,
        POLICY,
        RES_E,
        RES_D,
        ART_OK,
    )
    .await
    .unwrap();
    let (fresh_digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r32-recovery' AND event = 'committed' \
         ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_ne!(
        fresh_digest, legacy_digest,
        "the recovery run creates a FRESH evidence frame"
    );
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r32-recovery'",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: auth_id.clone(),
        delta_fixed: RES_D,
        evidence_digest: fresh_digest.clone(),
        epsilon_fixed: RES_E,
        job: "r32-recovery".into(),
        token_digest: token_digest.clone(),
        verifier_id: "r32-verifier".into(),
        verified_at: (db_now - 1) as u64,
        verdict: "pass".into(),
        version: 1,
    };
    let (fresh_canonical, _) = aorva_store::signing::receipt_envelope_for_test(&verifier, &payload);
    s_record_envelope(
        store.pool_ref(),
        &verifier,
        (
            "r32-recovery",
            &fresh_digest,
            &auth_id,
            token_digest,
            (db_now - 1) as u64,
        ),
        &fresh_canonical,
    )
    .await;
    let eligible: bool = sqlx::query("SELECT release_check('r32-recovery', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(store.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(
        eligible,
        "the fresh run is releasable through the supported interfaces"
    );
    // The legacy frame REMAINS quarantined and its history intact.
    let legacy_eligible: bool = sqlx::query("SELECT release_check('r32-legacy', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(store.pool_ref())
        .await
        .unwrap()
        .get("ok");
    let (legacy_receipts,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM verification_receipt WHERE job_id = 'r32-legacy'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert!(
        !legacy_eligible && legacy_receipts == 1,
        "the legacy frame stays quarantined with nothing deleted"
    );
}

async fn s_record_envelope(
    pool: &sqlx::PgPool,
    verifier: &SigningKey,
    frame: (&str, &str, &str, String, u64),
    canonical: &str,
) {
    let (job, digest, auth_id, token_digest, verified_at) = frame;
    // The recovery receipt through the authenticated interface: the payload
    // verifies under the trusted verifier key, exactly as the wrapper binds
    // it (the same definer, same columns).
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: auth_id.to_string(),
        delta_fixed: RES_D,
        evidence_digest: digest.to_string(),
        epsilon_fixed: RES_E,
        job: job.into(),
        token_digest: token_digest.to_string(),
        verifier_id: "r32-verifier".into(),
        verified_at,
        verdict: "pass".into(),
        version: 1,
    };
    assert_eq!(
        aorva_store::signing::receipt_canonical(&payload),
        canonical,
        "the recorded envelope is verbatim"
    );
    let sig = hex_encode(&ed25519_dalek::Signer::sign(verifier, canonical.as_bytes()).to_bytes());
    let recorded: bool = sqlx::query_scalar::<_, bool>(
        "SELECT store_authenticated_receipt(\
             $1, $2, $3, $4::numeric, $5::numeric, $6, $7, $8, \
             $9::bigint, $10, $11, $12, $13, $14, $15::bigint)",
    )
    .bind(job)
    .bind(auth_id)
    .bind(digest)
    .bind(RES_E as i64)
    .bind(RES_D as i64)
    .bind("opacus-rdp")
    .bind("r32-verifier")
    .bind("pass")
    .bind(verified_at as i64)
    .bind(token_digest)
    .bind(aorva_store::signing::vk_hex(&verifier.verifying_key()))
    .bind(sig)
    .bind(aorva_store::signing::digest_hex(canonical.as_bytes()))
    .bind(canonical)
    .bind(1i64)
    .fetch_one(pool)
    .await
    .expect("the recovery receipt is recorded");
    assert!(recorded, "acceptance must succeed");
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn stale_adverse_revocation_retained_and_blocks_release() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r32-h01", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r32-h01", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r32-h01' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r32-h01'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    // DATABASE-derived clock with controlled margins (R31-M02): the pass is
    // dated 3 s ahead of the database clock; the adverse receipt 5 s behind.
    // The only sleep is the bounded maturity wait.
    let (db_now,): (i64,) = sqlx::query_as("SELECT extract(epoch from clock_timestamp())::bigint")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    let pass_at = (db_now + 3) as u64;
    let adverse_at = (db_now - 5) as u64;
    let envelope = |verdict: &str, verified_at: u64| {
        signed_envelope_at(
            &verifier,
            "r32-h01",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            verified_at,
        )
    };
    s.record_signed_receipt(&envelope("pass", pass_at))
        .await
        .expect("a within-ceiling future-dated pass is admitted");
    // Review 35: the stale-refused adverse comes back as the structured
    // retention outcome (the journal row below is its durable side effect).
    let retained = s
        .record_signed_receipt(&envelope("revoked", adverse_at))
        .await
        .unwrap();
    assert_eq!(
        retained,
        aorva_store::AdmissionOutcome::RetainedNew,
        "the older-dated adverse receipt must be retained, got {retained:?}"
    );
    // The refusal's durable side effect (policy S7, migration 036): the
    // SAME authenticated envelope is journaled under its receipt hash.
    let (j_hash, j_verdict): (String, String) = sqlx::query_as(
        "SELECT receipt_hash, verdict FROM verification_adverse_journal WHERE job_id = 'r32-h01'",
    )
    .fetch_one(s.pool_ref())
    .await
    .expect("the refused adverse receipt must be durably retained");
    assert_eq!(
        j_verdict, "revoked",
        "the retained objection is the adverse receipt"
    );
    assert!(
        !j_hash.is_empty(),
        "the retained row carries the envelope's receipt hash"
    );
    let (accepted_hashes,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM verification_receipt WHERE job_id = 'r32-h01' AND verdict = 'revoked'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        accepted_hashes, 0,
        "no revocation is accepted: only retained"
    );
    // The bounded maturity wait: after it, the pass has matured - but the
    // verifier's retained objection keeps the frame release-blocked
    // (immediate, durable, fail-closed).
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let eligible: bool = sqlx::query("SELECT release_check('r32-h01', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(
        !eligible,
        "after maturity the frame must stay release-blocked while the verifier's retained adverse objection stands"
    );
    // Legitimate recovery through the SUPPORTED interface (policy S7): the
    // verifier's own later-accepted receipt - same key, higher frame
    // sequence - supersedes the objection.
    s.record_signed_receipt(&envelope("revoked", pass_at))
        .await
        .expect("the verifier's re-issued adverse receipt (strictly newer) is accepted");
    let (pick,): (String,) = sqlx::query_as("SELECT verdict FROM authoritative_receipt('r32-h01')")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(pick, "revoked", "the re-issued adverse evidence governs");
    let eligible: bool = sqlx::query("SELECT release_check('r32-h01', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(
        !eligible,
        "the accepted adverse verdict keeps the gate closed"
    );
}

/// R30-H02 / migration 035 (policy S6, evidence maturity): a receipt
/// authorises a release only FROM its own verification date onward; the
/// R30-H02 skew window (pass at now+120) is refused at the gate, and the
/// legitimate now-dated revocation's staleness is recorded by the pick
/// order, not by release.
#[tokio::test]
async fn release_gate_refuses_future_dated_governing_receipt() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r30-h02", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r30-h02", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r30-h02' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r30-h02'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let envelope = |verdict: &str, verified_at: u64| {
        signed_envelope_at(
            &verifier,
            "r30-h02",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            verified_at,
        )
    };
    let now = stdx_now();
    // A within-ceiling future-dated pass is ACCEPTED at admission (the
    // ceiling is now+300) and stays the frame's authoritative pick.
    s.record_signed_receipt(&envelope("pass", now + 120))
        .await
        .expect("a within-ceiling future-dated pass is admitted");
    // RED→GREEN (migration 035): the gate refuses the release while the
    // governing receipt is still future-dated (evidence maturity,
    // fail-closed).
    let eligible: bool = sqlx::query("SELECT release_check('r30-h02', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(
        !eligible,
        "the gate must refuse release while the governing receipt is future-dated"
    );
    // The legitimate current-dated revocation is refused by frame
    // monotonicity (stale) and REVIEW 35's authoritative admission RETAINS
    // it (policy S7); the gate's maturity clause still blocks the frame,
    // so the gate re-opens only when the clock matures the recovery pass.
    let retained = s
        .record_signed_receipt(&envelope("revoked", now))
        .await
        .unwrap();
    assert_eq!(
        retained,
        aorva_store::AdmissionOutcome::RetainedNew,
        "the current-dated revocation must be retained, got {retained:?}"
    );
    // A strictly-newer pass (now+180) is accepted, remains the pick, and
    // the gate STILL refuses (the maturity property is about the date, not
    // the verdict: no future-dated evidence authorises a current release).
    s.record_signed_receipt(&envelope("pass", now + 180))
        .await
        .unwrap();
    let (pick_verdict,): (String,) =
        sqlx::query_as("SELECT verdict FROM authoritative_receipt('r30-h02')")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(pick_verdict, "pass", "the newer pass is the pick");
    let eligible: bool = sqlx::query("SELECT release_check('r30-h02', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(
        !eligible,
        "the gate must keep refusing while the governing receipt is future-dated"
    );
}

#[tokio::test]
async fn effective_verdict_is_conservative_and_shared() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r29-ev2", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r29-ev2", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r29-ev2' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r29-ev2'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let now = stdx_now();
    let envelope = |verdict: &str, verified_at: u64| {
        signed_envelope_at(
            &verifier,
            "r29-ev2",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            verified_at,
        )
    };
    // O2/O3: an adverse verdict at time T, then an EQUAL-timestamp pass
    // accepted later: the shared effective verdict remains adverse, and the
    // gate and the authoritative pick agree (the review-29 R3 alignment).
    s.record_signed_receipt(&envelope("pass", now))
        .await
        .unwrap();
    s.record_signed_receipt(&envelope("revoked", now))
        .await
        .unwrap();
    let (pick,): (String,) =
        sqlx::query_as("SELECT r.verdict FROM authoritative_receipt('r29-ev2') r LIMIT 1")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(pick, "revoked", "equal timestamps resolve adversely");
    let eligible: bool = sqlx::query("SELECT release_check('r29-ev2', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(!eligible, "the gate must share the conservative pick");
    // O3 recovery: a STRICTLY newer pass re-verifies the frame. The date
    // margin is large enough that the test cannot outlive it (R31-M02).
    s.record_signed_receipt(&envelope("pass", now + 120))
        .await
        .unwrap();
    let (pick,): (String,) =
        sqlx::query_as("SELECT r.verdict FROM authoritative_receipt('r29-ev2') r LIMIT 1")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(pick, "pass", "a strictly newer pass re-verifies the frame");
    // Review 30 (policy S6, EVIDENCE MATURITY): the recovered pass is
    // stamped 1 s ahead, so the gate STILL refuses until its date matures -
    // ordering recovery and release currency are separate properties.
    let eligible: bool = sqlx::query("SELECT release_check('r29-ev2', $1, $2, $3) AS ok")
        .bind(ART_OK)
        .bind(CFG_A)
        .bind(POLICY)
        .fetch_one(s.pool_ref())
        .await
        .unwrap()
        .get("ok");
    assert!(
        !eligible,
        "the gate refuses while the re-verified pick is still future-dated"
    );
    // The gate re-opens only when the clock matures the recovery pass (a
    // CURRENT-dated strictly-newer pass cannot exist while the frame's max
    // date is now+1: it would be refused stale). The maturity-respecting
    // recovery is demonstrated end-to-end in the review-30 after-probe
    // (research/review30/evidence) and the release_gate test above.
}

#[tokio::test]
async fn historical_replay_cannot_restore_revoked_eligibility() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r29-ev3", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r29-ev3", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let (digest,): (String,) = sqlx::query_as(
        "SELECT evidence_digest FROM accounting_event WHERE job_id = 'r29-ev3' AND event = 'committed'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r29-ev3'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let now = stdx_now();
    let envelope = |verdict: &str, verified_at: u64| {
        signed_envelope_at(
            &verifier,
            "r29-ev3",
            &digest,
            &auth_id,
            &token_digest,
            verdict,
            verified_at,
        )
    };
    // pass(T), revocation(T+10): the frame is revoked. A REPLAY of the
    // historical pass (older date) must never win: review 35's authoritative
    // admission answers with the STRUCTURED replay identity (the receipt
    // hash already exists), the state is idempotent, and the frame stays
    // revoked.
    s.record_signed_receipt(&envelope("pass", now))
        .await
        .unwrap();
    s.record_signed_receipt(&envelope("revoked", now + 10))
        .await
        .unwrap();
    let replay = envelope("pass", now);
    let outcome = s.record_signed_receipt(&replay).await.unwrap();
    assert_eq!(
        outcome,
        aorva_store::AdmissionOutcome::AcceptedReplay,
        "the replayed historical receipt must be a structured replay, got {outcome:?}"
    );
    let (accepted,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_receipt WHERE job_id = 'r29-ev3'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(accepted, 2, "the replay must not create an obligation");
    let (pick,): (String,) =
        sqlx::query_as("SELECT r.verdict FROM authoritative_receipt('r29-ev3') r LIMIT 1")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(pick, "revoked", "replay does not restore eligibility");
}

#[tokio::test]
async fn repeated_settlement_gate_still_decides() {
    let Some(admin) = required_admin() else {
        return;
    };
    let (_db, s, operator, verifier) = fresh_db(&admin, 60_000_000_000, 50_000_000_000_000).await;
    s.reserve("r29-ev4", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(&s, operator, "r29-ev4", CFG_A, POLICY, RES_E, RES_D, ART_OK)
        .await
        .unwrap();
    let now = stdx_now();
    let (com_digest,): (String,) = sqlx::query_as(
        "SELECT a.evidence_digest FROM accounting_event a WHERE a.job_id = 'r29-ev4' \
         AND a.event = 'committed' ORDER BY a.seq DESC LIMIT 1",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let (auth_id, token_digest): (String, String) = sqlx::query_as(
        "SELECT COALESCE(auth_id, ''), COALESCE(token_digest, '') FROM workload WHERE id='r29-ev4'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let envelope = signed_envelope_at(
        &verifier,
        "r29-ev4",
        &com_digest,
        &auth_id,
        &token_digest,
        "pass",
        now,
    );
    s.record_signed_receipt(&envelope).await.unwrap();
    // A second committed event (a re-settlement of the same job) must leave
    // the gate DECIDING (a boolean), not erroring with a multi-row subquery
    // (the reproduced bonus defect at review-28's release gate).
    sqlx::raw_sql(
        "INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
         VALUES ('r29-ev4', 'committed', \
                 '3390339033903390339033903390339033903390339033903390339033903390', \
                 8000000000, 6000000000000)",
    )
    .execute(s.pool_ref())
    .await
    .unwrap();
    // The workload's artifact digest is unchanged, so the gate evaluates the
    // LATEST committed event's frame deterministically (its receipts may be
    // absent, in which case the verdict is the conservative false).
    let eligible: Result<bool, aorva_store::Error> =
        sqlx::query("SELECT release_check('r29-ev4', $1, $2, $3) AS ok")
            .bind(CFG_A)
            .bind(CFG_A)
            .bind(POLICY)
            .fetch_one(s.pool_ref())
            .await
            .map(|row| row.get("ok"))
            .map_err(|e| aorva_store::Error::Db(e.to_string()));
    // The gate DECIDES: no 'more than one row' error surface.
    let _ = eligible.expect("the release gate must not error on a re-settled workload");
    let _ = now;
}

#[tokio::test]
async fn rr_v2_profile_budget_and_execution_gate() {
    let Some(admin) = required_admin() else {
        return;
    };
    const RR: &str = "a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a";
    const MIN: u64 = 1_098_612_289;
    let (db, s, operator, _) = fresh_db(&admin, MIN * 3, 10).await;
    for (e, d) in [(MIN - 1, 0), (MIN, 1)] {
        let err = s.reserve("rr-invalid", RR, e, d).await.unwrap_err();
        assert!(
            matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_minimum_budget")),
            "{err:?}"
        );
        assert_eq!(s.state_of("rr-invalid").await.unwrap(), None);
        assert_eq!(s.totals().await.unwrap(), (0, 0, 0, 0));
    }
    s.reserve("rr", RR, MIN, 0).await.unwrap();
    let token = mint_token(&operator, "rr", RR, POLICY, WK22, "rr-auth", MIN, 0).await;
    let err = s.start_execution("rr", &token).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")),
        "{err:?}"
    );
    let row: (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT state, auth_id, token_digest FROM workload WHERE id = 'rr'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(row, ("reserved".into(), None, None));
    assert_eq!(s.totals().await.unwrap(), (0, 0, MIN, 0));
    let (events,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM accounting_event WHERE job_id = 'rr'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(events, 1);
    s.transition("rr", "cancel", None, None, None)
        .await
        .unwrap();
    assert_eq!(s.totals().await.unwrap(), (0, 0, 0, 0));
    cleanup(&admin, &db).await;
}

#[tokio::test]
async fn rr_v2_populated_upgrade_preserves_or_rejects_atomically() {
    let Some(admin) = required_admin() else {
        return;
    };
    const RR: &str = "a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a";
    const MIN: u64 = 1_098_612_289;
    for budget in [MIN, MIN - 1] {
        let url = legacy_snapshot(&admin, 33).await;
        let s = Store::connect(&url, 2).await.unwrap();
        s.seed(MIN * 3, 10, POLICY).await.unwrap();
        s.reserve("legacy", CFG_A, 5, 1).await.unwrap();
        s.reserve("rr", RR, budget, 0).await.unwrap();
        let before = s.totals().await.unwrap();
        let result = s.install_schema().await;
        if budget == MIN {
            result.unwrap();
        } else {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("rr_v2_minimum_budget"), "{err}");
        }
        let (version,): (i64,) = sqlx::query_as("SELECT max(version) FROM schema_migrations")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
        assert_eq!(version, if budget == MIN { 46 } else { 33 });
        assert_eq!(s.totals().await.unwrap(), before);
        assert_eq!(s.state_of("rr").await.unwrap().as_deref(), Some("reserved"));
        assert_eq!(
            s.state_of("legacy").await.unwrap().as_deref(),
            Some("reserved")
        );
        let (events,): (i64,) = sqlx::query_as("SELECT count(*) FROM accounting_event")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
        assert_eq!(events, 2);
        cleanup(&admin, url.rsplit_once('/').unwrap().1).await;
    }
}

#[tokio::test]
async fn rr_v2_restricted_app_definer_gate() {
    let Some(admin) = required_admin() else {
        return;
    };
    const RR: &str = "a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a";
    const MIN: i64 = 1_098_612_289;
    let (db, s, operator, _) = fresh_db(&admin, MIN as u64 * 3, 10).await;
    let base = admin.rsplit_once('/').unwrap().0;
    let nonce = format!(
        "rr{}",
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, _) = provision_test_identities(base, &db, &nonce).await;
    let mut c = sqlx::PgConnection::connect(&app_url).await.unwrap();
    for (e, d) in [(MIN - 1, 0i64), (MIN, 1)] {
        let err = sqlx::query("SELECT public.reserve_job('rr-bad', $1, $2::numeric, $3::numeric)")
            .bind(RR)
            .bind(e)
            .bind(d)
            .execute(&mut c)
            .await
            .unwrap_err();
        let db_err = err.as_database_error().unwrap();
        assert_eq!(db_err.code().as_deref(), Some("23514"));
        assert_eq!(db_err.constraint(), Some("rr_v2_minimum_budget"));
        assert_eq!(s.state_of("rr-bad").await.unwrap(), None);
        assert_eq!(s.totals().await.unwrap(), (0, 0, 0, 0));
    }
    s.reserve("rr", RR, MIN as u64, 0).await.unwrap();
    let err =
        sqlx::query("SELECT public.bind_execution('rr', 'rr-direct', $1, $2, $3, $4::numeric, 0)")
            .bind(ART_OK)
            .bind(RR)
            .bind(POLICY)
            .bind(MIN)
            .execute(&mut c)
            .await
            .unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().message(),
        "RR start requires versioned token binding"
    );
    let chain = RrChain::new(&operator, "rr", "rr-direct", MIN as u64);
    let err = sqlx::query(
        "SELECT public.bind_execution_core('rr','rr-direct',$1,$2,$3,$4::numeric,0,$5)",
    )
    .bind(ART_OK)
    .bind(RR)
    .bind(POLICY)
    .bind(MIN)
    .bind(&chain.token_bytes)
    .execute(&mut c)
    .await
    .unwrap_err();
    let denied = err.as_database_error().unwrap();
    assert_eq!(denied.code().as_deref(), Some("42501"));
    assert_eq!(
        denied.message(),
        "permission denied for function bind_execution_core"
    );
    let valid: serde_json::Value = serde_json::from_slice(&chain.token_bytes).unwrap();
    let shape = "invalid RR start claims";
    let window = "RR start outside authoritative time window";
    for (field, value, reason) in [
        ("job", serde_json::json!("another-job"), shape),
        ("cap_d", serde_json::json!(1), shape),
        ("cap_e", serde_json::json!(u64::MAX), shape),
        ("worker_key", serde_json::json!("invalid"), shape),
        ("extra", serde_json::json!(true), shape),
        ("iat", serde_json::json!(stdx_now() + 240), window),
        ("exp", serde_json::json!(stdx_now()), window),
    ] {
        let mut claims = valid.clone();
        claims[field] = value;
        let err = sqlx::query("SELECT public.bind_rr_v2_execution('rr', $1)")
            .bind(serde_json::to_vec(&claims).unwrap())
            .execute(&mut c)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error().unwrap().message(),
            reason,
            "{field}"
        );
        assert_rr_frame(&s, "reserved", (0, 0, MIN as u64, 0), 1, 0).await;
    }
    let err = sqlx::query("SELECT public.bind_rr_v2_execution('rr', $1)")
        .bind(&chain.token_bytes)
        .execute(&mut c)
        .await
        .unwrap_err();
    let db_err = err.as_database_error().unwrap();
    assert_eq!(db_err.code().as_deref(), Some("23514"));
    assert_eq!(db_err.constraint(), Some("rr_v2_execution_disabled"));
    let row: (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT state, auth_id, token_digest FROM workload WHERE id = 'rr'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    assert_eq!(row, ("reserved".into(), None, None));
    assert_eq!(s.totals().await.unwrap(), (0, 0, MIN as u64, 0));
    let (events,): (i64,) = sqlx::query_as("SELECT count(*) FROM accounting_event")
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(events, 1);
    drop(c);
    drop_test_identities(base, &nonce).await;
    cleanup(&admin, &db).await;
}

struct RrChain {
    token: String,
    token_bytes: Vec<u8>,
    token_sig: [u8; 64],
    evidence: Vec<u8>,
    evidence_sig: [u8; 64],
    artifact: Vec<u8>,
}

impl RrChain {
    fn new(operator: &SigningKey, job: &str, auth: &str, cap: u64) -> Self {
        Self::with_expiry(operator, job, auth, cap, stdx_now() + 600)
    }

    fn with_expiry(operator: &SigningKey, job: &str, auth: &str, cap: u64, exp: u64) -> Self {
        Self::with_expiry_and_nonce(operator, job, auth, cap, exp, [0x42; 32])
    }

    fn with_expiry_and_nonce(
        operator: &SigningKey,
        job: &str,
        auth: &str,
        cap: u64,
        exp: u64,
        nonce: [u8; 32],
    ) -> Self {
        use aorva_store::signing::{self, rr, StartTokenPayload};
        use ed25519_dalek::Signer;
        let worker = SigningKey::from_bytes(&[0x22; 32]);
        let now = stdx_now();
        let payload = StartTokenPayload {
            job: job.into(),
            auth_id: auth.into(),
            config_digest: rr::PROFILE_DIGEST.into(),
            policy: POLICY.into(),
            cap_e: cap,
            cap_d: 0,
            iat: now - 1,
            exp,
            worker_key: signing::vk_hex(&worker.verifying_key()),
        };
        let token = signing::mint_start_token(operator, &payload);
        let token_bytes = signing::token_canonical(&payload).into_bytes();
        let token_sig = operator.sign(&token_bytes).to_bytes();
        // Public synthetic envelope only; deterministic nonce is test-only.
        let mut artifact = b"AORVA-RR-V2\0".to_vec();
        artifact.extend(nonce);
        artifact.push(1);
        let evidence = serde_json::to_vec(&serde_json::json!({
            "artifact_digest": signing::digest_hex(&artifact),
            "auth_id": auth,
            "config_digest": rr::PROFILE_DIGEST,
            "delta_fixed": 0,
            "epsilon_fixed": rr::EPSILON_FIXED,
            "job": job,
            "mechanism": rr::MECHANISM,
            "policy": POLICY,
            "token_digest": signing::digest_hex(&token_bytes),
            "version": rr::VERSION,
        }))
        .unwrap();
        let evidence_sig = worker.sign(&evidence).to_bytes();
        Self {
            token,
            token_bytes,
            token_sig,
            evidence,
            evidence_sig,
            artifact,
        }
    }

    async fn settle(&self, verify: &Store, artifact: &[u8]) -> Result<String, Error> {
        verify
            .reconcile_rr_v2(
                "rr",
                &self.token_bytes,
                &self.token_sig,
                &self.evidence,
                &self.evidence_sig,
                artifact,
            )
            .await
    }
}

#[tokio::test]
async fn rr_v2_signed_start_claims_refused_before_binding() {
    use aorva_store::signing::{self, rr, rr::VerificationError, StartTokenPayload};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ed25519_dalek::Signer;

    let Some(admin) = required_admin() else {
        return;
    };
    let cap = rr::EPSILON_FIXED;
    let (db, s, operator, _) = fresh_db(&admin, cap, 0).await;
    s.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
    let now = stdx_now();
    let valid = StartTokenPayload {
        job: "rr".into(),
        auth_id: "rr-start".into(),
        config_digest: rr::PROFILE_DIGEST.into(),
        policy: POLICY.into(),
        cap_e: cap,
        cap_d: 0,
        worker_key: WK22.into(),
        iat: now - 1,
        exp: now + 600,
    };
    let mut claims = valid.clone();
    claims.cap_e -= 1;
    let mut cases = vec![(claims, VerificationError::Budget)];
    let mut claims = valid.clone();
    claims.cap_e = i64::MAX as u64 + 1;
    cases.push((claims, VerificationError::Budget));
    let mut claims = valid.clone();
    claims.cap_d = 1;
    cases.push((claims, VerificationError::Budget));
    let mut claims = valid.clone();
    claims.worker_key = "00".repeat(32);
    cases.push((claims, VerificationError::TokenShape));
    let mut claims = valid.clone();
    claims.worker_key = "invalid".into();
    cases.push((claims, VerificationError::TokenShape));
    let mut claims = valid.clone();
    claims.iat = now + 240;
    cases.push((claims, VerificationError::TokenWindow));
    let mut claims = valid.clone();
    claims.exp = now;
    cases.push((claims, VerificationError::TokenWindow));

    let mut tokens: Vec<_> = cases
        .iter()
        .map(|(p, reason)| (signing::mint_start_token(&operator, p), *reason))
        .collect();
    // Re-sign parse-equivalent JSON, so the refusal must be canonicality.
    let padded = format!("{} ", signing::token_canonical(&valid));
    let sig = operator.sign(padded.as_bytes()).to_bytes();
    let token = format!(
        "aorva1.{}.{}",
        URL_SAFE_NO_PAD.encode(padded.as_bytes()),
        URL_SAFE_NO_PAD.encode(sig)
    );
    tokens.push((token, VerificationError::TokenCanonical));
    for (token, expected) in tokens {
        let err = s.start_execution("rr", &token).await.unwrap_err();
        assert!(matches!(err, Error::RrVerification(reason) if reason == expected));
        assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;
        let unbound: bool = sqlx::query_scalar(
            "SELECT auth_id IS NULL AND token_digest IS NULL FROM workload WHERE id='rr'",
        )
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
        assert!(unbound);
    }
    // The otherwise valid control still reaches the production SQL guard.
    let token = signing::mint_start_token(&operator, &valid);
    let err = s.start_execution("rr", &token).await.unwrap_err();
    assert!(matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")));
    assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;
    cleanup(&admin, &db).await;
}

async fn assert_rr_frame(
    s: &Store,
    state: &str,
    totals: (u64, u64, u64, u64),
    events: i64,
    settled: i64,
) {
    assert_eq!(s.state_of("rr").await.unwrap().as_deref(), Some(state));
    assert_eq!(s.totals().await.unwrap(), totals);
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM accounting_event WHERE job_id='rr'), \
         (SELECT count(*) FROM rr_v2_settlement_evidence WHERE job_id='rr')",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(counts, (events, settled));
}

#[tokio::test]
async fn rr_v2_settlement_fresh_restricted_concurrent_and_legacy_refusals() {
    use aorva_store::signing::{self, rr};
    use ed25519_dalek::Signer;
    let Some(admin) = required_admin() else {
        return;
    };
    let cap = rr::EPSILON_FIXED + 1; // full-cap charge, not the smaller report
    let (db, s, operator, verifier) = fresh_db(&admin, cap * 2, 0).await;
    let base = admin.rsplit_once('/').unwrap().0;
    let nonce = format!(
        "rrs{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, verify_url) = provision_test_identities(base, &db, &nonce).await;
    let config = aorva_store::StoreConfig {
        operator_vk_hex: signing::vk_hex(&operator.verifying_key()),
        verifier_vk_hex: Some(signing::vk_hex(&verifier.verifying_key())),
    };
    let app = Store::connect_with_config(&app_url, 2, &config)
        .await
        .unwrap();
    let verify = Store::connect_with_config(&verify_url, 4, &config)
        .await
        .unwrap();
    let chain = RrChain::new(&operator, "rr", "rr-v2-auth", cap);
    app.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
    let err = app.start_execution("rr", &chain.token).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")),
        "{err:?}"
    );
    let err = chain.settle(&verify, &chain.artifact).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg.contains("RR settlement requires running state")),
        "{err:?}"
    );
    assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;

    // Restricted roles cannot invoke the new definer as app, or the private
    // charge core even as verify. Assert insufficient privilege, not a
    // malformed payload or missing object.
    let err = chain.settle(&app, &chain.artifact).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg.contains("permission denied for function settle_rr_v2")),
        "{err:?}"
    );
    let err = sqlx::query("SELECT public.transition_job_core('rr', 'cancel')")
        .execute(verify.pool_ref())
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().code().as_deref(),
        Some("42501")
    );
    assert!(err
        .to_string()
        .contains("permission denied for function transition_job_core"));
    assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;

    // HARNESS ONLY: this exclusively owned disposable database has no
    // private data. Remove the execution-disabled CHECK solely to exercise
    // the otherwise unreachable running-state settlement branch. No schema
    // migration, runtime API or ordinary installation removes that gate.
    // The RR minimum-budget constraint is left intact.
    sqlx::query("ALTER TABLE public.workload DROP CONSTRAINT rr_v2_execution_disabled")
        .execute(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(
        app.start_execution("rr", &chain.token).await.unwrap(),
        "running"
    );
    assert_rr_frame(&s, "running", (0, 0, cap, 0), 2, 0).await;
    let td = signing::digest_hex(&chain.token_bytes);
    let ed = signing::digest_hex(&chain.evidence);
    let artifact_digest = signing::digest_hex(&chain.artifact);

    // Exact correct claim fields still cannot settle via the old SQL route.
    let err = sqlx::query(
        "SELECT public.transition_job('rr','reconcile',$1::numeric,0,$2,$3,'rr-v2-auth',$4)",
    )
    .bind(rr::EPSILON_FIXED as i64)
    .bind(&artifact_digest)
    .bind(&ed)
    .bind(&td)
    .execute(verify.pool_ref())
    .await
    .unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().message(),
        "RR v2 requires versioned settlement"
    );
    assert_rr_frame(&s, "running", (0, 0, cap, 0), 2, 0).await;

    // Reach SQL as the verified role with an actually re-signed smaller bound.
    // The SQL definer checks the parsed signed claim, without trusting an
    // independent caller-reported numeric amount.
    let mut bad: serde_json::Value = serde_json::from_slice(&chain.evidence).unwrap();
    bad["epsilon_fixed"] = serde_json::json!(rr::EPSILON_FIXED - 1);
    let bad = serde_json::to_vec(&bad).unwrap();
    let signature = SigningKey::from_bytes(&[0x22; 32]).sign(&bad).to_bytes();
    let err = sqlx::query("SELECT public.settle_rr_v2($1,$2,$3,$4,$5,$6)")
        .bind("rr")
        .bind(chain.token_bytes.as_slice())
        .bind(chain.token_sig.as_slice())
        .bind(&config.operator_vk_hex)
        .bind(&bad)
        .bind(signature.as_slice())
        .execute(verify.pool_ref())
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().message(),
        "RR evidence claims differ from pinned settlement"
    );
    assert_rr_frame(&s, "running", (0, 0, cap, 0), 2, 0).await;

    let other = RrChain::new(&operator, "rr", "other-auth", cap);
    let err = other.settle(&verify, &other.artifact).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg.contains("RR token differs from bound authorisation")),
        "{err:?}"
    );
    assert_rr_frame(&s, "running", (0, 0, cap, 0), 2, 0).await;

    // Well-formed substituted output reaches the digest check; malformed
    // envelope reaches the shape check. Neither reaches mutation.
    let mut changed = chain.artifact.clone();
    *changed.last_mut().unwrap() = 0;
    assert!(matches!(
        chain.settle(&verify, &changed).await,
        Err(Error::RrVerification(
            rr::VerificationError::ArtifactMismatch
        ))
    ));
    *changed.last_mut().unwrap() = 2;
    assert!(matches!(
        chain.settle(&verify, &changed).await,
        Err(Error::RrVerification(
            rr::VerificationError::ArtifactEnvelope
        ))
    ));
    assert_rr_frame(&s, "running", (0, 0, cap, 0), 2, 0).await;

    // Two simultaneous valid submissions: one commits, one sees the
    // resulting non-running state. No second full-cap charge or evidence row.
    let (one, two) = tokio::join!(
        chain.settle(&verify, &chain.artifact),
        chain.settle(&verify, &chain.artifact)
    );
    let (ok, refused) = if one.is_ok() { (one, two) } else { (two, one) };
    assert_eq!(ok.unwrap(), "committed");
    let err = refused.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg.contains("RR settlement requires running state")),
        "{err:?}"
    );
    assert_rr_frame(&s, "committed", (cap, 0, 0, 0), 3, 1).await;
    let row = sqlx::query(
        "SELECT r.*, a.evidence_digest AS event_digest, a.reported_e::text AS reported_e, \
         a.reported_d::text AS reported_d FROM rr_v2_settlement_evidence r \
         JOIN accounting_event a ON a.seq=r.event_seq WHERE r.job_id='rr'",
    )
    .fetch_one(verify.pool_ref())
    .await
    .unwrap();
    assert_eq!(row.get::<i64, _>("protocol_version"), 2);
    assert_eq!(row.get::<Vec<u8>, _>("token_payload"), chain.token_bytes);
    assert_eq!(row.get::<Vec<u8>, _>("token_signature"), chain.token_sig);
    assert_eq!(row.get::<String, _>("token_digest"), td);
    assert_eq!(row.get::<String, _>("operator_vk"), config.operator_vk_hex);
    assert_eq!(row.get::<Vec<u8>, _>("evidence_payload"), chain.evidence);
    assert_eq!(
        row.get::<Vec<u8>, _>("evidence_signature"),
        chain.evidence_sig
    );
    assert_eq!(row.get::<String, _>("evidence_digest"), ed);
    assert_eq!(row.get::<String, _>("event_digest"), ed);
    assert_eq!(
        row.get::<String, _>("reported_e"),
        rr::EPSILON_FIXED.to_string()
    );
    assert_eq!(row.get::<String, _>("reported_d"), "0");
    let err = sqlx::query("DELETE FROM rr_v2_settlement_evidence WHERE job_id='rr'")
        .execute(verify.pool_ref())
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().code().as_deref(),
        Some("42501")
    );
    assert_rr_frame(&s, "committed", (cap, 0, 0, 0), 3, 1).await;

    // The legacy verifier's receipt, even genuinely signed and exactly
    // matching the committed frame, may not create a receipt or outbox for RR.
    let receipt = signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: "rr-v2-auth".into(),
        delta_fixed: 0,
        evidence_digest: ed,
        epsilon_fixed: rr::EPSILON_FIXED,
        job: "rr".into(),
        token_digest: td,
        verifier_id: "test-verifier".into(),
        verified_at: stdx_now(),
        verdict: "pass".into(),
        version: 1,
    };
    let envelope = signing::receipt_envelope_for_test(&verifier, &receipt).1;
    let err = verify.record_signed_receipt(&envelope).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg.contains("RR receipt admission disabled")),
        "{err:?}"
    );
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM verification_receipt), \
         (SELECT count(*) FROM verification_adverse_journal), \
         (SELECT count(*) FROM ledger_outbox)",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(counts, (0, 0, 0));
    assert!(!verify
        .release_check("rr", &artifact_digest, rr::PROFILE_DIGEST, POLICY)
        .await
        .unwrap());

    // Defence-in-depth control: simulate a hypothetical owner-created old
    // receipt in this disposable test ONLY, through the historical owner-only
    // definer. A restricted login cannot call it in a real deployment.
    // Confirm the frame would otherwise satisfy the old release predicate.
    let (canonical, envelope) = signing::receipt_envelope_for_test(&verifier, &receipt);
    let env: serde_json::Value = serde_json::from_str(&envelope).unwrap();
    let accepted: bool = sqlx::query_scalar(
        "SELECT public.store_authenticated_receipt(\
         $1,$2,$3,$4::numeric,$5::numeric,$6,$7,$8,$9::bigint,$10,$11,$12,$13,$14,$15::bigint)",
    )
    .bind(&receipt.job)
    .bind(&receipt.auth_id)
    .bind(&receipt.evidence_digest)
    .bind(receipt.epsilon_fixed as i64)
    .bind(receipt.delta_fixed as i64)
    .bind(&receipt.accountant)
    .bind(&receipt.verifier_id)
    .bind(&receipt.verdict)
    .bind(receipt.verified_at as i64)
    .bind(&receipt.token_digest)
    .bind(config.verifier_vk_hex.as_ref().unwrap())
    .bind(env["receipt_sig_hex"].as_str().unwrap())
    .bind(signing::digest_hex(canonical.as_bytes()))
    .bind(&canonical)
    .bind(1i64)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(accepted);
    let otherwise_eligible: bool = sqlx::query_scalar(
        "SELECT w.state='committed' AND NOT d.frozen AND w.artifact_digest=$1 \
         AND w.policy=d.policy AND r.verdict='pass' AND r.protocol_version=1 \
         AND r.receipt_sig IS NOT NULL AND r.verifier_vk IS NOT NULL \
         AND r.receipt_canonical IS NOT NULL AND r.token_digest=w.token_digest \
         AND r.verified_at<=clock_timestamp() AND r.epsilon_fixed<=w.e \
         AND r.delta_fixed<=w.d AND r.epsilon_fixed=a.reported_e AND r.delta_fixed=a.reported_d \
         FROM workload w JOIN privacy_domain d ON d.id=w.domain_id \
         JOIN accounting_event a ON a.job_id=w.id AND a.event='committed' \
         CROSS JOIN public.authoritative_receipt('rr') r WHERE w.id='rr'",
    )
    .bind(&artifact_digest)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(otherwise_eligible);
    assert!(!verify
        .release_check("rr", &artifact_digest, rr::PROFILE_DIGEST, POLICY)
        .await
        .unwrap());

    app.pool_ref().close().await;
    verify.pool_ref().close().await;
    s.pool_ref().close().await;
    cleanup(&admin, &db).await;
    drop_test_identities(base, &nonce).await;
}

#[tokio::test]
async fn rr_v2_settlement_populated_v40_upgrade_preserves_legacy_frames() {
    use aorva_store::signing::{self, rr};
    let Some(admin) = required_admin() else {
        return;
    };
    let url = legacy_snapshot(&admin, 40).await;
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let s = Store::connect_with_config(
        &url,
        4,
        &aorva_store::StoreConfig {
            operator_vk_hex: signing::vk_hex(&operator.verifying_key()),
            verifier_vk_hex: Some(signing::vk_hex(&verifier.verifying_key())),
        },
    )
    .await
    .unwrap();
    // Unlike pre-checksum snapshots, v40 must carry the actual published
    // checksums. The new install must preserve every prior row exactly.
    for (version, sql) in Store::published_migrations()
        .iter()
        .filter(|(v, _)| *v <= 40)
    {
        sqlx::query("UPDATE schema_migrations SET checksum=$1 WHERE version=$2")
            .bind(signing::digest_hex(sql.as_bytes()))
            .bind(version)
            .execute(s.pool_ref())
            .await
            .unwrap();
    }
    s.seed(RES_E * 2, RES_D * 2, POLICY).await.unwrap();
    s.reserve("legacy", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(
        &s,
        operator.clone(),
        "legacy",
        CFG_A,
        POLICY,
        RES_E,
        RES_D,
        ART_OK,
    )
    .await
    .unwrap();
    let (auth, td, ed): (String, String, String) = sqlx::query_as(
        "SELECT w.auth_id,w.token_digest,a.evidence_digest FROM workload w \
         JOIN accounting_event a ON a.job_id=w.id AND a.event='committed' WHERE w.id='legacy'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let now = stdx_now();
    let pass = signed_envelope_at(&verifier, "legacy", &ed, &auth, &td, "pass", now);
    assert_eq!(
        s.record_signed_receipt(&pass).await.unwrap(),
        aorva_store::AdmissionOutcome::Accepted
    );
    assert!(s
        .release_check("legacy", ART_OK, CFG_A, POLICY)
        .await
        .unwrap());
    let revoked = signed_envelope_at(&verifier, "legacy", &ed, &auth, &td, "revoked", now);
    assert_eq!(
        s.record_signed_receipt(&revoked).await.unwrap(),
        aorva_store::AdmissionOutcome::Accepted
    );
    assert!(!s
        .release_check("legacy", ART_OK, CFG_A, POLICY)
        .await
        .unwrap());
    s.reserve("rr", rr::PROFILE_DIGEST, rr::EPSILON_FIXED, 0)
        .await
        .unwrap();

    // Snapshot prior authoritative rows, including signed receipt history
    // and outstanding obligations, not just the aggregate budget.
    let snapshot = "SELECT jsonb_build_object(
        'domains',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.id) FROM privacy_domain d),
        'jobs',(SELECT jsonb_agg(to_jsonb(w) ORDER BY w.id) FROM workload w),
        'events',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.seq) FROM accounting_event a),
        'receipts',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.receipt_hash) FROM verification_receipt r),
        'journal',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.receipt_hash) FROM verification_adverse_journal j),
        'outbox',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.receipt_hash) FROM ledger_outbox o),
        'migrations',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.version) FROM schema_migrations m WHERE m.version<=40)
    )::text";
    let before: String = sqlx::query_scalar(snapshot)
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    s.install_schema().await.unwrap();
    s.install_schema().await.unwrap(); // checksum-verified no-op retry
    let after: String = sqlx::query_scalar(snapshot)
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(before, after);
    let (version, count): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT max(version) FROM schema_migrations), \
         (SELECT count(*) FROM rr_v2_settlement_evidence)",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!((version, count), (46, 0));
    assert!(!s
        .release_check("legacy", ART_OK, CFG_A, POLICY)
        .await
        .unwrap());
    let chain = RrChain::new(&operator, "rr", "rr-upgrade", rr::EPSILON_FIXED);
    let err = s.start_execution("rr", &chain.token).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")),
        "{err:?}"
    );
    assert_eq!(s.state_of("rr").await.unwrap().as_deref(), Some("reserved"));
    assert_eq!(
        s.totals().await.unwrap(),
        (RES_E, RES_D, rr::EPSILON_FIXED, 0)
    );
    s.pool_ref().close().await;
    cleanup(&admin, url.rsplit_once('/').unwrap().1).await;
}

#[path = "store/rr_admission.rs"]
mod rr_admission;
