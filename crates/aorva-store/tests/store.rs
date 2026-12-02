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
use ed25519_dalek::SigningKey;
use sqlx::Acquire;
use sqlx::Connection as _;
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

fn admin_url() -> Option<String> {
    match std::env::var("DATABASE_URL") {
        Ok(s) if !s.trim().is_empty() => Some(s),
        _ => None,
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
    let term =
        format!("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{name}'");
    let drop = format!("DROP DATABASE IF EXISTS {name}");
    if let Ok(mut c) = sqlx::PgConnection::connect_with(
        &admin
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("postgres url"),
    )
    .await
    {
        let _ = sqlx::raw_sql(&term).execute(&mut c).await;
        let _ = sqlx::raw_sql(&drop).execute(&mut c).await;
    }
}

/// Creates an isolated database with the reference schema and a seeded
/// (cap_e, cap_d) domain. Panics on infrastructure failures; a missing
/// DATABASE_URL is handled by the caller as a skip.
async fn fresh_db(admin: &str, cap_e: u64, cap_d: u64) -> (String, Store) {
    let name = fresh_name();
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
    let url = format!("{}/{}", admin.rsplit_once('/').unwrap().0, name);
    let store = Store::connect(&url, 24).await.unwrap();
    store.install_schema().await.unwrap();
    store.seed(cap_e, cap_d, POLICY).await.unwrap();
    (name, store)
}

#[tokio::test]
async fn reserve_idempotent_conflict_overcap_and_lifecycle() {
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping live-store test");
        return;
    };
    let (_db, s) = fresh_db(&admin, 10, 10).await;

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

    assert_eq!(
        s.transition("a", "start", None, None, None).await.unwrap(),
        "running"
    );
    assert!(matches!(
        s.transition("a", "start", None, None, None).await,
        Err(Error::Transition)
    ));
    assert_eq!(
        s.transition("a", "reconcile", Some(4), Some(4), Some(ART_OK))
            .await
            .unwrap(),
        "committed"
    );
    assert_eq!(s.totals().await.unwrap(), (4, 4, 6, 0));
    assert_eq!(s.state_of("a").await.unwrap().as_deref(), Some("committed"));

    // Unknown job and malformed digest fail closed at the boundary.
    assert!(matches!(
        s.transition("zz", "start", None, None, None).await,
        Err(Error::Missing)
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
    assert!(matches!(
        s.transition("b", "start", None, None, None).await,
        Err(Error::Transition)
    ));

    cleanup(&admin, &_db).await;
}

#[tokio::test]
async fn over_cap_reconcile_freezes_domain_fail_closed() {
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping live-store test");
        return;
    };
    let (_db, s) = fresh_db(&admin, 10, 10).await;

    s.reserve("a", CFG_A, 4, 4).await.unwrap();
    s.reserve("b", CFG_B, 2, 2).await.unwrap();
    s.transition("a", "start", None, None, None).await.unwrap();

    // Reported bound above the job's reserved cap: the incident converts the
    // job to uncertain, freezes the domain and returns a state, not an error.
    assert_eq!(
        s.transition("a", "reconcile", Some(5), Some(4), Some(ART_OK))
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
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping live-store test");
        return;
    };
    let (_db, s) = fresh_db(&admin, 10, 10).await;

    s.reserve("a", CFG_A, 4, 4).await.unwrap();
    // Uncommitted job: release denied regardless of digests.
    assert!(!s.release_check("a", ART_OK, CFG_A, POLICY).await.unwrap());
    s.transition("a", "start", None, None, None).await.unwrap();
    assert!(!s.release_check("a", ART_OK, CFG_A, POLICY).await.unwrap());
    s.transition("a", "reconcile", Some(4), Some(4), Some(ART_OK))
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
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping live-store test");
        return;
    };
    let (_db, s) = fresh_db(&admin, 10, 10).await;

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
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping live-store test");
        return;
    };
    let (_db, s) = fresh_db(&admin, 10, 10).await;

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
    let Some(admin) = admin_url() else {
        eprintln!("DATABASE_URL not set; skipping live-store test");
        return;
    };
    let (_db, s) = fresh_db(&admin, 1_000_000_000_000, 100_000_000_000_000).await;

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
    let operator_vk = aorva_store::signing::vk_hex(&operator.verifying_key());
    let worker_vk = aorva_store::signing::vk_hex(&worker.verifying_key());

    s.reserve("ev", CFG_A, RES_E, RES_D).await.unwrap();
    s.transition("ev", "start", None, None, None).await.unwrap();
    let token = aorva_store::signing::mint_start_token(
        &operator,
        &aorva_store::signing::StartTokenPayload {
            job: "ev".into(),
            config_digest: CFG_A.into(),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: POLICY.into(),
            worker_key: worker_vk.clone(),
            iat: 0,
        },
    );

    let evidence = aorva_store::signing::Evidence {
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
        s.reconcile_with_evidence("ev", &token, &canonical, &sig, &operator_vk)
            .await
            .unwrap(),
        "committed"
    );
    assert_eq!(s.totals().await.unwrap(), (RES_E, RES_D, 0, 0));
    assert!(s.release_check("ev", ART_OK, CFG_A, POLICY).await.unwrap());

    // Negatives, each on its own fresh reservation with its own token.
    for job in ["n1", "n2", "n3", "n4", "n5"] {
        s.reserve(job, CFG_A, RES_E, RES_D).await.unwrap();
        s.transition(job, "start", None, None, None).await.unwrap();
    }
    let tok_n = |job: &str| {
        aorva_store::signing::mint_start_token(
            &operator,
            &aorva_store::signing::StartTokenPayload {
                job: job.into(),
                config_digest: CFG_A.into(),
                cap_e: 12,
                cap_d: 12,
                policy: POLICY.into(),
                worker_key: worker_vk.clone(),
                iat: 0,
            },
        )
    };

    // n1: single flipped byte in the canonical evidence breaks the signature.
    let mut tampered = canonical.clone();
    tampered[0] ^= 0x01;
    assert!(matches!(
        s.reconcile_with_evidence("n1", &tok_n("n1"), &tampered, &sig, &operator_vk)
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
        },
    );
    assert!(matches!(
        s.reconcile_with_evidence("n2", &attacker, &canonical, &sig, &operator_vk)
            .await,
        Err(Error::Invalid)
    ));

    // n3: token minted for another job.
    assert!(matches!(
        s.reconcile_with_evidence("n3", &tok_n("other"), &canonical, &sig, &operator_vk)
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
        s.reconcile_with_evidence("n4", &tok_n("n4"), &mm_canonical, &mm_sig, &operator_vk)
            .await,
        Err(Error::Invalid)
    ));

    // n5: worker signature by a key other than the one pinned in the token.
    let rogue_sig = aorva_store::signing::sign_evidence(&rogue, &evidence);
    assert!(matches!(
        s.reconcile_with_evidence("n5", &tok_n("n5"), &canonical, &rogue_sig, &operator_vk)
            .await,
        Err(Error::Invalid)
    ));

    // The five failed reconciles must have left everything held, nothing charged.
    assert_eq!(
        s.totals().await.unwrap(),
        (RES_E, RES_D, 5 * RES_E, 5 * RES_D)
    );

    cleanup(&admin, &_db).await;
}

fn hex32(hex_str: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex_str[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}
