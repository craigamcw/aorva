//! Integration: authenticated receipts recorded by the store enter the
//! ledger ONLY through the authoritative receipt-derived append; signed
//! checkpoints are persisted with enforced identity; an independent auditor
//! verifies inclusion and detects appended history.

use aorva_ledger::{
    leaf_node, verify_inclusion, Ledger, LedgerError, LedgerIdentity, MerkleTree,
    PublicationAuthority,
};
use aorva_store::Store;
use ed25519_dalek::Signer;
use sqlx::Connection;

fn required_admin() -> Option<String> {
    match std::env::var("DATABASE_URL") {
        Ok(u) if !u.is_empty() => Some(u),
        _ => {
            eprintln!("DATABASE_URL not set; skipping ledger integration test");
            None
        }
    }
}

/// The bootstrap (administrative) connection: strip any database path so the
/// fixtures target {base}/postgres without appending to an existing path.
fn admin_base(admin: &str) -> String {
    let scheme_end = admin.find("://").map(|i| i + 3).unwrap_or(0);
    let (scheme, rest) = admin.split_at(scheme_end);
    let authority = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}{authority}/postgres")
}

/// The test-run resource registry: every created database is tracked under
/// the PROCESS's identity, and a destruction guard guarantees the database
/// is dropped (terminating its sessions first) even when a test panics.
/// Completed runs must leave no unexpected databases behind (review 19).
/// The integration fixture's registry path: ONE process-scoped run lease
/// (review 21 - registered on first use, heartbeat renewed on every
/// record, terminated only by the exit hook) recording each database's
/// ownership, called BEFORE the database becomes visible.
async fn fixture_register_database(admin: &str, name: &str) {
    // FAIL CLOSED (review 23/24): ownership is established BEFORE the
    // resource is tracked, and ANY failure - connection, lease, registry
    // write, unreclaimable conflict - aborts the fixture before database
    // creation.
    if aorva_store::test_resources::lease_lost() {
        panic!("lease renewal failed: ownership is lost; refusing further resource use");
    }
    let admin_pool = sqlx::PgPool::connect(aorva_store::test_admin_base(admin).as_str())
        .await
        .unwrap_or_else(|e| panic!("the fixture could not reach the registry (fail-closed): {e}"));
    {
        // ONE process-scoped run lease for the whole integration suite
        // (review 21): it registers once on first use and is terminated
        // only by the exit hook AFTER the tracked databases are dropped.
        // The daemon keeper (review 22) renews the lease every 60 seconds
        // for the FULL test lifecycle.
        let run = fixture_run_lease(&admin_pool).await;
        *fixture_run_id().lock().unwrap_or_else(|p| p.into_inner()) = run.clone();
        let keeper = aorva_store::test_resources::ensure_keeper(admin, &run);
        let _ = keeper;
        if let Err(e) = aorva_store::test_resources::heartbeat(&admin_pool, &run).await {
            panic!("heartbeat failed; ownership lost (review 22): {e}");
        }
        let established =
            match aorva_store::test_resources::record_resource(&admin_pool, &run, "database", name)
                .await
            {
                Ok(()) => Ok(()),
                Err(e) if e.contains("conflicting ownership") => {
                    // Pre-existing registry rows from a crashed earlier run of
                    // this binary: reclaim the dead owner's resource; the
                    // claim itself must succeed or the fixture stops here.
                    aorva_store::test_resources::claim_resource(
                        &admin_pool,
                        &run,
                        "database",
                        name,
                        false,
                    )
                    .await
                }
                Err(e) => Err(e),
            };
        match established {
            Ok(()) => {
                let _ = admin_pool.close().await;
                // Track ONLY after ownership is established (review 23):
                // the teardown list then refers to a validated resource.
                test_databases().lock().unwrap().push(name.to_string());
            }
            Err(e) => {
                let _ = admin_pool.close().await;
                panic!(
                    "ownership could not be established for database {name} (review 23 fail-closed): {e}"
                );
            }
        }
    }
}

extern "C" fn drop_all_tracked_at_exit() {
    // The exit hook routes through THE ONE shared destructive teardown
    // (review 24): the same claim / identity-validated / archive-on-success
    // mechanism the recovery utility uses - no second, weaker path.
    let tracked: Vec<String> = {
        let guard = test_databases().lock();
        match guard {
            Ok(g) => g.iter().cloned().collect(),
            Err(p) => {
                eprintln!("aorva-test-lifecycle: poisoned registry, recovering");
                p.into_inner().iter().cloned().collect()
            }
        }
    };
    let admin = std::env::var("DATABASE_URL").unwrap_or_default();
    if admin.is_empty() {
        eprintln!("aorva-test-lifecycle: no DATABASE_URL at exit");
        return;
    }
    let mine = {
        let guard = fixture_run_id().lock().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    };
    // The exit-hook run lease: when the async fixture registered a run, its
    // id is known; without it the teardown still validates the registry's
    // OWN liveness state per resource.
    let claimant = if mine.is_empty() {
        format!("exit-hook-{}", std::process::id())
    } else {
        mine.clone()
    };
    for name in tracked.iter() {
        let outcome = aorva_store::test_resources::tear_down_tracked_database_blocking(
            &admin, &claimant, name,
        );
        eprintln!(
            "aorva-test-lifecycle: {} ({})",
            outcome.database, outcome.reason
        );
    }
    // The CURRENT run's lease terminates here - after the tracked databases
    // are either gone (their ownership archived) or kept (ownership
    // metadata PRESERVED for the recovery utility, review 24).
    if !mine.is_empty() {
        if let Err(e) = aorva_store::test_resources::terminate_own_run_blocking(&admin, &mine) {
            eprintln!("aorva-test-lifecycle: lease termination failed: {e}");
        }
    }
}

/// THIS process's own run lease id (set when the fixture first registers)
/// so the exit hook can terminate ONLY its own lease (review 23).
fn fixture_run_id() -> &'static std::sync::Mutex<String> {
    static RUN: std::sync::OnceLock<std::sync::Mutex<String>> = std::sync::OnceLock::new();
    RUN.get_or_init(|| std::sync::Mutex::new(String::new()))
}
/// The integration fixture's process-scoped run lease: registered ONCE per
/// process, renewed on every record, terminated only by the exit hook.
async fn fixture_run_lease(pool: &sqlx::PgPool) -> String {
    static RUN: tokio::sync::OnceCell<String> = tokio::sync::OnceCell::const_new();
    RUN.get_or_init(|| async {
        aorva_store::test_resources::register_run(pool)
            .await
            .unwrap_or_else(|e| panic!("the fixture could not register its run lease: {e}"))
    })
    .await
    .clone()
}

fn test_databases() -> &'static std::sync::Mutex<Vec<String>> {
    use std::sync::Mutex;
    static RESOURCES: std::sync::OnceLock<Mutex<Vec<String>>> = std::sync::OnceLock::new();
    RESOURCES.get_or_init(|| Mutex::new(Vec::new()))
}

/// The process's unique test-run identity: pid + wall nanos at startup.
fn test_run_identity() -> &'static str {
    static RUN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    RUN.get_or_init(|| {
        format!(
            "aorva_r_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    })
}

/// Terminates the database's sessions and drops it. Errors are swallowed:
/// destruction best-effort at unwind time; the recovery utility removes
/// anything that escaped.
fn fresh_name() -> String {
    // Wall-clock resolution is not a uniqueness guarantee across threads.
    // Keep the process identity and allocate a distinct sequence per fixture.
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut sequence = NEXT.load(Ordering::Relaxed);
    loop {
        let next = sequence.checked_add(1).expect("fixture sequence exhausted");
        match NEXT.compare_exchange_weak(sequence, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(current) => sequence = current,
        }
    }
    let name = format!(
        "aorva_l_{}_{sequence}",
        test_run_identity().trim_start_matches("aorva_r_")
    );
    assert!(name.len() <= 63, "PostgreSQL identifier would be truncated");
    name
}

#[test]
fn concurrent_fixture_names_are_distinct() {
    let names: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| (0..256).map(|_| fresh_name()).collect::<Vec<_>>()))
            .collect();
        threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect()
    });
    assert_eq!(names.len(), 2048);
    assert!(names.iter().all(|name| name.len() <= 63));
    assert_eq!(
        names
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        names.len()
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(seed: u8) -> String {
    format!("{seed:064x}")
}

const CFG: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ART: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Minimal committed fixture: the store's accounting state that a receipt
/// binds to (admin stand-in for the reconcile chain, which the store suite
/// covers). Records job1 with the ART digest.
async fn seed_committed_fixture(s: &Store) -> (String, String) {
    sqlx::raw_sql(&format!(
        "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
         VALUES ('job1', 'population-v1', '{CFG}', 'policy-a', 8000000000, 6000000000000, 'committed', '{ART}', 'ledger-auth-1', '{ZERO_DIGEST}');
         INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
         VALUES ('job1', 'committed', '{ART}', 8000000000, 6000000000000);"
    ))
    .execute(s.pool_ref())
    .await
    .expect("seed committed fixture");
    ("ledger-auth-1".to_string(), "0".repeat(64))
}

/// Two extra committed workloads for the multi-append battery. Auth ids are
/// globally unique per workload, so each job carries its own binding.
async fn seed_jobs_2_3(s: &Store) -> (String, String) {
    let d2 = hex32(0x0d);
    let d3 = hex32(0x0e);
    let tok2 = hex32(0x02);
    let tok3 = hex32(0x03);

    sqlx::raw_sql(&format!(
        "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
         VALUES ('job2', 'population-v1', '{CFG}', 'policy-a', 8000000000, 6000000000000, 'committed', '{ART}', 'ledger-auth-2', '{tok2}'), \
                ('job3', 'population-v1', '{CFG}', 'policy-a', 8000000000, 6000000000000, 'committed', '{ART}', 'ledger-auth-3', '{tok3}');
         INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
         VALUES ('job2', 'committed', '{d2}', 8000000000, 6000000000000), \
                ('job3', 'committed', '{d3}', 8000000000, 6000000000000);"
    ))
    .execute(s.pool_ref())
    .await
    .expect("seed job2/job3 fixtures");
    (tok2, tok3)
}

#[allow(clippy::too_many_arguments)]
async fn record_receipt(
    store: &Store,
    verifier_key: &ed25519_dalek::SigningKey,
    job: &str,
    digest: &str,
    auth_id: &str,
    token_digest: &str,
    verified_at: u64,
) -> String {
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: auth_id.into(),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: digest.into(),
        epsilon_fixed: 8_000_000_000,
        job: job.into(),
        token_digest: token_digest.into(),
        verifier_id: "ledger-verifier".into(),
        verified_at,
        verdict: "pass".into(),
        version: 1,
    };
    let (_canonical, envelope) =
        aorva_store::signing::receipt_envelope_for_test(verifier_key, &payload);
    store.record_signed_receipt(&envelope).await.unwrap();
    sqlx::query_as::<_, (String,)>(
        "SELECT receipt_hash FROM verification_receipt WHERE job_id = $1 AND evidence_digest = $2 \
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(job)
    .bind(digest)
    .fetch_one(store.pool_ref())
    .await
    .expect("receipt recorded")
    .0
}

async fn connect_fresh() -> (Store,) {
    let Some(admin) = required_admin() else {
        eprintln!("DATABASE_URL not set; skipping ledger integration test");
        std::process::exit(0);
    };
    let name = fresh_name();
    // OWNERSHIP BEFORE VISIBILITY (review-21 CI fix): the registry row
    // exists before the database does; a concurrent sweep can never see a
    // matching name with unestablished ownership.
    fixture_register_database(&admin, &name).await;
    let mut conn = sqlx::PgConnection::connect(&admin_base(&admin))
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .unwrap();
    // Track the resource under THIS test-run's identity; the atexit hook
    // guarantees destruction after successes, failures and panics (review
    // 19), and the CLUSTER REGISTRY records ownership for the sweep's
    // safety gate (review 20): an unregistered database is never swept.
    unsafe {
        // Idempotent: exit handlers run in reverse registration order and
        // this one is registered exactly once for the process.
        static REGISTERED: std::sync::Once = std::sync::Once::new();
        REGISTERED.call_once(|| {
            libc::atexit(drop_all_tracked_at_exit);
        });
    }
    test_databases().lock().unwrap().push(name.clone());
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
    .map_err(|e| e.to_string())
    .unwrap();
    store.install_schema().await.unwrap();
    store
        .seed(80_000_000_000, 60_000_000_000_000, "policy-a")
        .await
        .unwrap();
    (store,)
}

/// End-to-end: verified receipt -> authoritative ledger append -> persisted
/// signed checkpoint -> independent auditor inclusion verification, with a
/// second receipt extending the witnessed history.
/// The designated ledger's smallest covering checkpoint root (test helper).
async fn root_hex_of(store: &Store, ledger: &str) -> String {
    root_size_of(store, ledger).await.1
}

/// The smallest covering checkpoint's (tree_size, root) for a ledger.
async fn root_size_of(store: &Store, ledger: &str) -> (i64, String) {
    let (size, root): (i64, String) = sqlx::query_as(
        "SELECT tree_size, root FROM ledger_checkpoints WHERE ledger_id = $1 ORDER BY tree_size ASC LIMIT 1",
    )
    .bind(ledger)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    (size, root)
}

#[tokio::test]
async fn receipts_flow_into_verifiable_ledger_checkpoint() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();

    // 1. The event is derived from the PERSISTED receipt: the caller names
    //    the receipt, never constructs the commitment.
    let seq1 = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let idx = ledger.commit_receipt(&seq1).await.unwrap();
    assert_eq!(idx, 0);

    // 2. Signed checkpoint at size 1, persisted with enforced identity.
    let checkpoint = ledger.checkpoint(1_700_000_100).await.unwrap();
    assert!(checkpoint.verify(&ledger_operator.verifying_key()).is_ok());
    assert_eq!(checkpoint.tree_size, 1);

    // 3. Independent auditor: re-hash the presented event bytes and verify
    //    inclusion against the trusted checkpoint root.
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT leaf_index, leaf_payload FROM ledger_events \
         WHERE ledger_id = 'aorva-main' ORDER BY leaf_index",
    )
    .fetch_all(store.pool_ref())
    .await
    .unwrap();
    let mut tree = MerkleTree::new();
    let mut payloads: Vec<[u8; 32]> = Vec::new();
    for (i, payload_hex) in rows {
        assert_eq!(i, payloads.len() as i64);
        let mut b = [0u8; 32];
        for (j, chunk) in payload_hex.as_bytes().chunks(2).enumerate() {
            b[j] =
                u8::from_str_radix(std::str::from_utf8(chunk).expect("hex payload"), 16).unwrap();
        }
        payloads.push(b);
        tree.push(b);
    }
    let proof = tree.inclusion_path(0, 1).unwrap();
    assert!(verify_inclusion(
        &payloads[0],
        0,
        1,
        &proof,
        &checkpoint.root
    ));

    // 4. Another receipt extends the history; the old checkpoint remains
    //    anchored at size 1 and the new checkpoint has a different root.
    let seq2 = record_receipt(
        &store,
        &verifier_key,
        "job1", // second receipt on the same workload, newer verified_at
        ART,    // same digest is fine: distinct verified_at
        &auth_id,
        &token_digest,
        1_700_000_200,
    )
    .await;
    let idx2 = ledger.commit_receipt(&seq2).await.unwrap();
    assert_eq!(idx2, 1);
    let later = ledger.checkpoint(1_700_000_300).await.unwrap();
    assert_eq!(later.tree_size, 2);
    assert_ne!(later.root, checkpoint.root);
    assert!(later.verify(&ledger_operator.verifying_key()).is_ok());

    // 5. Negative: an auditor holding the SIZE-1 checkpoint detects a
    //    tampered event at index 0.
    let tampered_payload = {
        let mut p = payloads[0];
        p[0] ^= 0xff;
        p
    };
    let proof_again = tree.inclusion_path(0, 1).unwrap();
    assert!(!verify_inclusion(
        &tampered_payload,
        0,
        1,
        &proof_again,
        &checkpoint.root
    ));
}

/// P1 battery: events derive from authoritative persisted receipts, appends
/// serialise under concurrency, and checkpoints persist with identity.
#[tokio::test]
async fn ledger_appends_derive_from_persisted_receipts() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    let (tok2, tok3) = seed_jobs_2_3(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();

    // 1. The event derives from a PERSISTED receipt: the caller names the
    //    receipt, never constructs the commitment.
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let idx = ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(idx, 0);

    // 2. A receipt hash that was never persisted cannot be committed.
    assert!(ledger.commit_receipt(&hex32(0x7f)).await.is_err());

    // 3. Committing the SAME receipt twice is idempotent: the same leaf.
    let again = ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(again, idx);

    // 4. Concurrent appends serialise: both receipts commit with unique
    //    indices under contention (the unchecked COALESCE(MAX)+1 raced).
    let d2 = hex32(0x0d);
    let d3 = hex32(0x0e);
    let seq2 = record_receipt(
        &store,
        &verifier_key,
        "job2",
        &d2,
        "ledger-auth-2",
        &tok2,
        1_700_000_010,
    )
    .await;
    let seq3 = record_receipt(
        &store,
        &verifier_key,
        "job3",
        &d3,
        "ledger-auth-3",
        &tok3,
        1_700_000_020,
    )
    .await;
    let (r2, r3) = tokio::join!(ledger.commit_receipt(&seq2), ledger.commit_receipt(&seq3));
    let i2 = r2.unwrap();
    let i3 = r3.unwrap();
    assert_ne!(i2, i3, "concurrent appends must not collide");
    assert!(
        i2 == 1 && i3 == 2 || i2 == 2 && i3 == 1,
        "indices must be 1 and 2, got {i2},{i3}"
    );

    // 5. Checkpoints persist and are identity-pinned: a repeat checkpoint
    //    returns the canonical persisted row.
    let cp = ledger.checkpoint(1_700_100_000).await.unwrap();
    let (stored_root, stored_size): (String, i64) = sqlx::query_as(
        "SELECT root, tree_size FROM ledger_checkpoints \
         WHERE ledger_id = 'aorva-main' AND tree_size = 3",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(stored_size, 3);
    let mut stored_bytes = [0u8; 32];
    for (j, chunk) in stored_root.as_bytes().chunks(2).enumerate() {
        stored_bytes[j] = u8::from_str_radix(std::str::from_utf8(chunk).expect("hex"), 16).unwrap();
    }
    assert_eq!(
        stored_bytes, cp.root,
        "persisted checkpoint must match the signed one"
    );
    let cp_again = ledger.checkpoint(1_700_100_000).await.unwrap();
    assert_eq!(cp_again.root, cp.root);
    assert_eq!(cp_again.tree_size, cp.tree_size);
    assert_eq!(
        cp_again.signature, cp.signature,
        "the persisted checkpoint is canonical"
    );

    // 6. Every committed event names its authoritative receipt hash.
    let missing: Vec<(i64,)> = sqlx::query_as(
        "SELECT leaf_index FROM ledger_events \
         WHERE ledger_id = 'aorva-main' AND receipt_hash IS NULL",
    )
    .fetch_all(store.pool_ref())
    .await
    .unwrap();
    assert!(
        missing.is_empty(),
        "all events must bind a persisted receipt"
    );
}

/// Review 9 item 3 regression: a checkpoint requested at a LATER time must
/// return the ORIGINAL authenticated checkpoint unchanged - the persisted
/// signed_at, canonical payload and signature, verified with the trusted
/// key (the pre-021 code reconstructed the checkpoint with the new
/// timestamp and failed signature verification).
#[tokio::test]
async fn checkpoint_returns_original_across_timestamps() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    ledger.commit_receipt(&seq).await.unwrap();

    let first = ledger.checkpoint(1_700_100_000).await.unwrap();

    let vk = ledger_operator.verifying_key();
    assert!(first.verify(&vk).is_ok());
    let first_canonical = hex_of(&crate_canonical_bytes(&ledger, &first, 1_700_100_000));

    // Much later request for the SAME tree size: identical original.
    let later = ledger.checkpoint(1_700_950_000).await.unwrap();
    assert_eq!(
        later.signed_at, first.signed_at,
        "the original signed timestamp is returned"
    );
    assert_eq!(
        later.signature, first.signature,
        "the original signature is returned"
    );
    assert_eq!(later.root, first.root);
    assert_eq!(later.tree_size, first.tree_size);
    assert!(
        later.verify(&vk).is_ok(),
        "the original checkpoint verifies"
    );
    let later_canonical = hex_of(&crate_canonical_bytes(&ledger, &later, later.signed_at));
    assert_eq!(
        later_canonical, first_canonical,
        "the canonical signed bytes are stable across retrieval"
    );

    // The stored row carries the exact signed epoch and canonical payload.
    let (stored_epoch, stored_canonical, stored_version): (i64, String, i64) = sqlx::query_as(
        "SELECT signed_at_epoch, canonical_payload, protocol_version, \
             to_char(signed_at, 'YYYY-MM-DD HH24:MI:SS') FROM ledger_checkpoints \
             WHERE ledger_id = 'aorva-main' AND tree_size = 1",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(stored_epoch, 1_700_100_000);
    assert_eq!(stored_version, 1);
    assert_eq!(
        stored_canonical, first_canonical,
        "the canonical signed payload is persisted"
    );
    let (stored_db_epoch,): (f64,) = sqlx::query_as(
        "SELECT EXTRACT(EPOCH FROM signed_at)::float8 FROM ledger_checkpoints \
         WHERE ledger_id = 'aorva-main' AND tree_size = 1",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert!(
        (stored_db_epoch - 1_700_100_000f64).abs() < 60.0,
        "the signed_at column mirrors the signed epoch, not the insert wall-clock"
    );
}

fn crate_canonical_bytes(
    _ledger: &Ledger,
    cp: &aorva_ledger::LedgerCheckpoint,
    _signed_at: u64,
) -> Vec<u8> {
    aorva_ledger::checkpoint_bytes(&cp.ledger_id, &cp.root, cp.tree_size, cp.signed_at)
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256_hex(hex_input: &str) -> String {
    use sha2::{Digest, Sha256};
    let bytes: Vec<u8> = (0..hex_input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_input[i..i + 2], 16).unwrap())
        .collect();
    hex_of(&Sha256::digest(bytes))
}

/// Review 9 items 1-2: the accepted receipt leaves a DURABLE commitment
/// obligation (migration 022's outbox), observable and recoverable across
/// the crash window between receipt acceptance and ledger commitment.
#[tokio::test]
async fn accepted_receipt_leaves_durable_commitment_obligation() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();

    // 1. Accept a receipt WITHOUT committing it to the ledger: the crash
    //    window in its rawest observable form.
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let (outbox_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1")
            .bind(&seq)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(outbox_count, 1, "acceptance wrote the durable obligation");
    let (event_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_events WHERE ledger_id = 'aorva-main'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        event_count, 0,
        "no event yet: the gap is recorded, not silent"
    );

    // 2. Recovery: the drain delivers the outstanding obligation.
    let delivered = ledger.deliver_pending(10).await.unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].0, seq);
    assert_eq!(delivered[0].1, 0);

    // 3. Post-recovery state: event exists, obligation consumed, a further
    //    drain is a no-op, and re-committing is idempotent.
    let (outbox_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1")
            .bind(&seq)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        outbox_count, 0,
        "the obligation was consumed with the event"
    );
    let again = ledger.deliver_pending(10).await.unwrap();
    assert!(again.is_empty(), "a drained outbox stays drained");
    let idx = ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(idx, 0, "re-commit after recovery is idempotent");

    // 4. The auditor retrieves the persisted canonical event bytes.
    let (canonical,): (String,) = sqlx::query_as(
        "SELECT event_canonical FROM ledger_events \
         WHERE ledger_id = 'aorva-main' AND leaf_index = 0",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert!(
        canonical.len() > 128,
        "canonical bytes are persisted for independent auditing"
    );
    assert_eq!(
        sha256_hex(&canonical),
        hex_of(&ledger_event_payload(&store).await),
        "the stored canonical bytes re-hash to the committed leaf payload"
    );
}

async fn ledger_event_payload(store: &Store) -> [u8; 32] {
    let (payload,): (String,) = sqlx::query_as(
        "SELECT leaf_payload FROM ledger_events WHERE ledger_id = 'aorva-main' AND leaf_index = 0",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let mut b = [0u8; 32];
    for (j, chunk) in payload.as_bytes().chunks(2).enumerate() {
        b[j] = u8::from_str_radix(std::str::from_utf8(chunk).expect("hex"), 16).unwrap();
    }
    b
}

/// Concurrent recovery: two drains race; each receipt delivers exactly once
/// with a unique leaf index.
#[tokio::test]
async fn concurrent_recovery_delivers_exactly_once() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();

    // Three receipts accepted with no delivery (a realistic crash backlog).
    let mut hashes = Vec::new();
    for (job, digest, at) in [
        ("job1", ART, 1_700_000_000u64),
        ("job1", ART, 1_700_000_100),
        ("job1", ART, 1_700_000_200),
    ] {
        hashes.push(
            record_receipt(
                &store,
                &verifier_key,
                job,
                digest,
                &auth_id,
                &token_digest,
                at,
            )
            .await,
        );
    }
    // Two racing drains must not duplicate or collide.
    let (a, b) = tokio::join!(ledger.deliver_pending(10), ledger.deliver_pending(10));
    let da = a.unwrap();
    let db = b.unwrap();
    // Each drain snapshots the pending queue independently. A receipt
    // already delivered by its peer need not appear in the later snapshot.
    // Require complete union coverage, no duplicates within either result,
    // stable indices across overlapping results, and the durable state below.
    let expected: std::collections::BTreeSet<_> = hashes.iter().cloned().collect();
    let mut observed = std::collections::BTreeMap::new();
    for drain in [&da, &db] {
        let mut seen = std::collections::BTreeSet::new();
        for (hash, leaf) in drain {
            assert!(expected.contains(hash), "unexpected receipt returned");
            assert!(seen.insert(hash), "duplicate receipt within one drain");
            if let Some(prior) = observed.insert(hash.clone(), *leaf) {
                assert_eq!(prior, *leaf, "receipt leaf index changed across drains");
            }
        }
    }
    assert_eq!(
        observed
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        expected
    );
    let mut leaves: Vec<u64> = observed.values().copied().collect();
    leaves.sort_unstable();
    assert_eq!(leaves, vec![0, 1, 2], "unique contiguous leaf indices");
    // Explicitly retry each original receipt, even if the racing snapshots
    // did not overlap. This exercises idempotence without scheduling assumptions.
    for hash in &hashes {
        assert_eq!(ledger.commit_receipt(hash).await.unwrap(), observed[hash]);
    }
    let (dup_hashes, event_count, outbox_left): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) - COUNT(DISTINCT receipt_hash) FROM ledger_events \
            WHERE ledger_id = 'aorva-main'), \
         (SELECT COUNT(*) FROM ledger_events WHERE ledger_id = 'aorva-main'), \
         (SELECT COUNT(*) FROM ledger_outbox)",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(dup_hashes, 0, "no duplicate receipt hashes among events");
    assert_eq!(event_count, 3, "all three receipts delivered exactly once");
    assert_eq!(outbox_left, 0, "no obligations survive recovery");

    // The canonical payload of every event verifies against its leaf hash
    // (the definer's SQL-level binding, exercised end to end).
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT leaf_payload, event_canonical FROM ledger_events \
         WHERE ledger_id = 'aorva-main' ORDER BY leaf_index",
    )
    .fetch_all(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    for (payload, canonical) in rows {
        let mut pb = [0u8; 32];
        for (j, chunk) in payload.as_bytes().chunks(2).enumerate() {
            pb[j] = u8::from_str_radix(std::str::from_utf8(chunk).expect("hex"), 16).unwrap();
        }
        let mut cb: Vec<u8> = Vec::new();
        for chunk in canonical.as_bytes().chunks(2) {
            cb.push(u8::from_str_radix(std::str::from_utf8(chunk).expect("hex"), 16).unwrap());
        }
        use sha2::{Digest, Sha256};
        assert_eq!(
            pb[..],
            Sha256::digest(cb)[..],
            "leaf payload equals SHA-256 of the canonical bytes"
        );
    }
}

/// A rejected receipt persists neither the receipt nor an obligation: the
/// accept transaction is all-or-nothing.
#[tokio::test]
async fn rejected_receipt_leaves_no_obligation() {
    let (store,) = connect_fresh().await;
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    // A receipt whose auth id does not match the workload fails validation
    // inside store_authenticated_receipt; the whole transaction rolls back.
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: "ledger-auth-2".into(),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: ART.into(),
        epsilon_fixed: 8_000_000_000,
        job: "job1".into(),
        token_digest: token_digest.clone(),
        verifier_id: "ledger-verifier".into(),
        verified_at: 1_700_000_000,
        verdict: "pass".into(),
        version: 1,
    };
    let _ = &auth_id;
    let (_canonical, envelope) =
        aorva_store::signing::receipt_envelope_for_test(&verifier_key, &payload);
    assert!(store.record_signed_receipt(&envelope).await.is_err());
    let (rows,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    assert_eq!(rows, 0, "a rejected receipt leaves no obligation");
}

/// Review 10 P0: committing to a NON-designated ledger must never discharge
/// an obligation for the designated ledger. Red-first against the previous
/// hash-only outbox (a wrong-ledger append consumed it).
#[tokio::test]
async fn wrong_ledger_cannot_consume_the_obligation() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let stranger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-other".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;

    let stranger_commit = stranger.commit_receipt(&seq).await;
    assert!(
        stranger_commit.is_err(),
        "a non-designated ledger must not append"
    );

    let (obligations, stranger_events): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1), \
         (SELECT COUNT(*) FROM ledger_events WHERE ledger_id = 'aorva-other')",
    )
    .bind(&seq)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        obligations, 1,
        "the obligation survives the wrong-ledger attempt"
    );
    assert_eq!(
        stranger_events, 0,
        "no event was written to the stranger ledger"
    );

    // The DESIGNATED ledger discharges it normally.
    let designated = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let leaf = designated.commit_receipt(&seq).await.unwrap();
    assert_eq!(leaf, 0);
    let (remaining,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    assert_eq!(remaining, 0);
}

/// Review 10 P0: receipts accepted BEFORE the outbox existed gain durable
/// obligations via migration 024's backfill and remain deliverable; the
/// receipt-to-ledger invariant (E + O = 1 per designated ledger) holds for
/// existing state, not just future transitions.
#[tokio::test]
async fn historical_receipts_gain_backfilled_obligations() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();

    // Migrations 022-024 are already applied by install_schema, so a new
    // receipt also gets its obligation; deliver two receipts and leave one
    // undelivered, then assert the invariant over the WHOLE set.
    let h1 = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let h2 = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_100,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    ledger.commit_receipt(&h1).await.unwrap();

    let violations: (i64,) = sqlx::query_as(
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
    assert_eq!(
        violations.0, 0,
        "the invariant must hold: E_L(r) + O_L(r) = 1"
    );

    // The undelivered obligation is still recoverable.
    let delivered = ledger.deliver_pending(10).await.unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].0, h2);
    let (violating,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash <> ''")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(violating, 0);
}

/// Review 10 P1: the append boundary validates the full event STRUCTURE.
/// A canonical payload whose SHA-256 matches its submitted leaf hash but
/// whose fields disagree with the authoritative receipt is refused even
/// though every pure-hash check passes. Red-first: the previous definer
/// accepted this.
#[tokio::test]
async fn append_refuses_mismatched_event_fields_despite_valid_hash() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    // Build a structurally wrong event: the receipt's TRUE seq is rec.seq,
    // but this canonical bytes use seq+7 (valid hash, wrong statement).
    let (job_id, evidence_digest, true_seq, epoch): (String, String, i64, i64) = sqlx::query_as(
        "SELECT job_id, evidence_digest, seq, EXTRACT(EPOCH FROM verified_at)::bigint \
         FROM verification_receipt WHERE receipt_hash = $1",
    )
    .bind(&seq)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let forged = aorva_ledger::LedgerEvent::new(
        &job_id,
        &evidence_digest,
        &seq,
        true_seq + 7,
        epoch as u64,
        "receipt-recorded",
    )
    .unwrap();
    let canonical_hex = hex_of(&forged.canonical_bytes());
    use sha2::{Digest, Sha256};
    let payload_hex = hex_of(&Sha256::digest(forged.canonical_bytes()));

    let res: Result<(i64,), _> =
        sqlx::query_as("SELECT append_receipt_ledger_event($1, $2, $3, $4)")
            .bind("aorva-main")
            .bind(&seq)
            .bind(&payload_hex)
            .bind(&canonical_hex)
            .fetch_one(store.pool_ref())
            .await;
    assert!(
        res.is_err(),
        "a wrong-seq event must be refused despite a valid hash"
    );

    // Wrong kind, wrong version, wrong job: crafted byte-level variants
    // whose payload hash is internally consistent.
    let good = aorva_ledger::LedgerEvent::new(
        &job_id,
        &evidence_digest,
        &seq,
        true_seq,
        epoch as u64,
        "receipt-recorded",
    )
    .unwrap();
    let variants: Vec<Vec<u8>> = vec![
        // wrong kind
        replace_once(
            good.canonical_bytes(),
            br#""kind":"receipt-recorded""#,
            br#""kind":"ghost-kind""#,
        ),
        // wrong version
        replace_once(
            good.canonical_bytes(),
            br#""version":"1""#,
            br#""version":"1x""#,
        ),
        // wrong job
        replace_once(
            good.canonical_bytes(),
            br#""job_id":"job1""#,
            br#""job_id":"jobX""#,
        ),
    ];
    for variant in variants {
        let ch = hex_of(&variant);
        let ph = hex_of(&Sha256::digest(&variant));
        let r: Result<(i64,), _> =
            sqlx::query_as("SELECT append_receipt_ledger_event($1, $2, $3, $4)")
                .bind("aorva-main")
                .bind(&seq)
                .bind(&ph)
                .bind(&ch)
                .fetch_one(store.pool_ref())
                .await;
        assert!(r.is_err(), "a structurally wrong event must be refused");
    }

    // And a CORRECT event still lands.
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let idx = ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(idx, 0);
}

/// Review 10 P1: racing checkpoint creation is idempotent - different
/// timestamps, one canonical stored row, both requests return the same
/// original checkpoint. Red-first: the previous select-then-insert could
/// collide.
#[tokio::test]
async fn concurrent_checkpoints_return_one_canonical_row() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();

    let (a, b) = tokio::join!(
        ledger.checkpoint(1_700_100_000),
        ledger.checkpoint(1_700_200_000)
    );
    let ca = a.unwrap();
    let cb = b.unwrap();
    assert_eq!(
        ca.signed_at, cb.signed_at,
        "both requests see the ORIGINAL signed timestamp"
    );
    assert_eq!(ca.signature, cb.signature);
    assert_eq!(ca.root, cb.root);
    let vk = ledger_operator.verifying_key();
    assert!(ca.verify(&vk).is_ok());
    assert!(cb.verify(&vk).is_ok());
    let (rows,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_checkpoints WHERE tree_size = 1")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(rows, 1, "exactly one canonical checkpoint row exists");
}

/// Pre-021 checkpoints (no signed metadata) are refused by POLICY, never
/// re-signed; later checkpoints remain fully functional.
#[tokio::test]
async fn historical_checkpoints_follow_the_recovery_policy() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();

    // Simulate a pre-021 checkpoint for size 1: root and signature only,
    // no signed metadata (the historical shape). The root matches the real
    // single-leaf tree so the retrieval path reaches the policy check.
    let (payload_hex,): (String,) = sqlx::query_as(
        "SELECT leaf_payload FROM ledger_events WHERE ledger_id = 'aorva-main' AND leaf_index = 0",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let mut payload_bytes = [0u8; 32];
    for (j, chunk) in payload_hex.as_bytes().chunks(2).enumerate() {
        payload_bytes[j] =
            u8::from_str_radix(std::str::from_utf8(chunk).expect("hex"), 16).unwrap();
    }
    let legacy_root = leaf_node(&payload_bytes);
    sqlx::query("DELETE FROM ledger_checkpoints WHERE ledger_id = 'aorva-main' AND tree_size = 1")
        .execute(store.pool_ref())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO ledger_checkpoints(ledger_id, tree_size, root, signature) \
         VALUES ('aorva-main', 1, $1, $2)",
    )
    .bind(hex_of(&legacy_root))
    .bind("ab".repeat(64))
    .execute(store.pool_ref())
    .await
    .unwrap();

    let res = ledger.checkpoint(1_700_300_000).await;
    let err = format!("{:?}", res.expect_err("policy refusal expected"));
    assert!(
        err.contains("historical checkpoint lacks"),
        "the refusal must name the historical recovery policy: {err}"
    );
    // The historical row was NOT rewritten or re-signed: the NULL metadata
    // keeps previously witnessed commitments distinguishable.
    let (epoch, canonical): (Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT signed_at_epoch, canonical_payload FROM ledger_checkpoints \
         WHERE ledger_id = 'aorva-main' AND tree_size = 1",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert!(
        epoch.is_none() && canonical.is_none(),
        "no silent re-signing of history"
    );

    // Appends and NEW checkpoints at larger sizes work normally.
    let seq2 = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_200,
    )
    .await;
    let idx2 = ledger.commit_receipt(&seq2).await.unwrap();
    assert_eq!(idx2, 1);
    let cp = ledger.checkpoint(1_700_100_000).await.unwrap();
    assert_eq!(cp.tree_size, 2);
    let vk = ledger_operator.verifying_key();
    assert!(cp.verify(&vk).is_ok());
}

/// Replace the first occurrence of `from` with `to` in the canonical bytes
/// (crafting structurally wrong event variants whose payload hash stays
/// internally consistent).
fn replace_once(mut bytes: Vec<u8>, from: &[u8], to: &[u8]) -> Vec<u8> {
    let pos = bytes
        .windows(from.len())
        .position(|w| w == from)
        .expect("variant source sequence must exist in the canonical bytes");
    for (k, b) in to.iter().enumerate() {
        bytes[pos + k] = *b;
    }
    bytes
}

/// Review 11 P1: JSON-escaped workload identifiers are handled consistently
/// - the SQL structural validation reconstructs the expected canonical bytes
/// with to_json escaping, matching Rust's serde_json, so a quoting job id
/// delivers instead of being accepted-then-refused (the substring matcher's
/// documented limitation).
#[tokio::test]
async fn json_escaped_job_ids_deliver_consistently() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let _ = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    // A workload whose id contains a double quote (JSON-escaping required).
    // Auth ids are globally unique, so this workload carries its own.
    let weird_job = "job\"q";
    let esc_auth = "ledger-auth-esc";
    let esc_token = hex32(0x1c);
    sqlx::query(
        "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
         VALUES ($1, 'population-v1', $2, 'policy-a', 8000000000, 6000000000000, 'committed', $3, $4, $5)",
    )
    .bind(weird_job)
    .bind(CFG)
    .bind(ART)
    .bind(esc_auth)
    .bind(&esc_token)
    .execute(store.pool_ref())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
         VALUES ($1, 'committed', $2, 8000000000, 6000000000000)",
    )
    .bind(weird_job)
    .bind(ART)
    .execute(store.pool_ref())
    .await
    .unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        weird_job,
        ART,
        esc_auth,
        &esc_token,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let idx = ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(idx, 0, "the escaped identifier delivers structurally");
    // The stored canonical bytes round-trip: re-hashing them reproduces the
    // committed leaf payload.
    let (canonical, payload): (String, String) = sqlx::query_as(
        "SELECT event_canonical, leaf_payload FROM ledger_events \
         WHERE ledger_id = 'aorva-main' AND leaf_index = 0",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let decoded: Vec<u8> = (0..canonical.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&canonical[i..i + 2], 16).unwrap())
        .collect();
    use sha2::{Digest, Sha256};
    let payload_hash = Sha256::digest(&decoded);
    let payload_recomputed: String = payload_hash.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        payload, payload_recomputed,
        "canonical bytes re-derive the leaf payload"
    );
}

/// Review 11 P1: historical upgrades containing commitments in MULTIPLE
/// ledgers. The legacy event in a NON-designated ledger must not consume the
/// designated ledger's obligation, which keeps the designated invariant
/// E_L(r) + O_L(r) = 1 after restoration. Red-first against the unscoped
/// restoration (which deleted the obligation for any restored event).
#[tokio::test]
async fn upgrades_with_commitments_in_multiple_ledgers() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    // Receipt 1 is committed to the DESIGNATED ledger (aorva-main); receipt
    // 2 to a HISTORICAL ledger (aorva-legacy-b) - the multi-ledger state the
    // pre-023 implementation permitted.
    let h_main = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let h_legacy = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_100,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    store.designate_ledger("aorva-main").await.unwrap();
    ledger.commit_receipt(&h_main).await.unwrap();
    // Receipt 2 is committed to the historical ledger via its own ledger
    // identity - refused today (designated-only), so the historical shape is
    // created directly as a v20-era row through the scratch/repair path:
    // insert the event row the old implementation would have written.
    let event = aorva_ledger::LedgerEvent::new(
        "job1",
        ART,
        &h_legacy,
        2,
        1_700_000_100,
        "receipt-recorded",
    )
    .unwrap();
    let canonical_legacy = event
        .canonical_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let payload_legacy = event
        .leaf_payload()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    sqlx::query(
        "INSERT INTO ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash, event_canonical) \
         VALUES ('aorva-legacy-b', 0, $1, $2, $3)",
    )
    .bind(&payload_legacy)
    .bind(&h_legacy)
    .bind(&canonical_legacy)
    .execute(store.pool_ref())
    .await
    .unwrap();

    // The scoped backfill (025) must NOT have dropped the legacy receipt's
    // obligation: it has no commitment in the DESIGNATED ledger.
    let (legacy_obligations,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1")
            .bind(&h_legacy)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        legacy_obligations, 1,
        "the multi-ledger historical receipt retains its obligation"
    );

    // Deliver the legacy receipt through the designated ledger after all:
    // the correct treatment is to ALSO commit it to the designated ledger
    // (the obligation belongs to 'aorva-main'), and the legacy row stays.
    let idx = ledger.commit_receipt(&h_legacy).await.unwrap();
    assert_eq!(
        idx, 1,
        "the legacy receipt is committed to the designated ledger"
    );
    let (both,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT ledger_id) FROM ledger_events WHERE receipt_hash = $1",
    )
    .bind(&h_legacy)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        both, 2,
        "both historical ledgers hold the receipt's commitments"
    );
    let (obligations_left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    assert_eq!(obligations_left, 0);

    // The designated invariant holds for every accepted receipt.
    let (violations,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM verification_receipt r \
         WHERE r.protocol_version = 1 AND r.receipt_hash IS NOT NULL \
           AND COALESCE((SELECT COUNT(*) FROM ledger_events e \
              WHERE e.receipt_hash = r.receipt_hash \
                AND e.ledger_id = (SELECT ledger_id FROM ledger_designation WHERE id = 1)), 0) \
           + COALESCE((SELECT COUNT(*) FROM ledger_outbox o \
              WHERE o.receipt_hash = r.receipt_hash), 0) <> 1",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        violations, 0,
        "E_L(r) + O_L(r) = 1 across multi-ledger history"
    );
    let _ = &store;
}

/// Review 12 HIGH: runtime ledger operations are refused while the durable
/// maintenance state marks an incomplete historical recovery. The marker
/// survives the prepare/commit boundary, so the refusal covers the WHOLE
/// upgrade window; designation (an admin step of the recovery itself) is
/// still permitted, and recovery completion restores runtime health.
#[tokio::test]
async fn runtime_operations_refused_during_recovery() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    // Simulate the recovery window exactly as prepare leaves it.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ledger_recovery_state ( \
             id smallint PRIMARY KEY CHECK (id = 1), \
             state text NOT NULL CHECK (state IN ('healthy', 'preparing')), \
             updated_at timestamptz NOT NULL DEFAULT now())",
    )
    .execute(store.pool_ref())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO ledger_recovery_state(id, state) VALUES (1, 'preparing') \
         ON CONFLICT (id) DO UPDATE SET state = 'preparing'",
    )
    .execute(store.pool_ref())
    .await
    .unwrap();
    // Runtime append refused.
    let err = ledger.commit_receipt(&seq).await.unwrap_err();
    match err {
        LedgerError::MaintenanceWindow(m) => {
            assert!(m.contains("ledger recovery in progress"), "unexpected: {m}")
        }
        other => panic!("expected the maintenance-window refusal, got {other:?}"),
    }
    // Checkpoint creation refused the same way.
    let err = ledger.checkpoint(1_700_000_100).await.unwrap_err();
    assert!(
        matches!(err, LedgerError::MaintenanceWindow(_)),
        "checkpoint must be refused during recovery, got {err:?}"
    );
    // Designation (an admin step of the recovery itself) still works.
    store.designate_ledger("aorva-main").await.unwrap();
    // Recovery completes: runtime appends are admitted again.
    sqlx::query("UPDATE ledger_recovery_state SET state = 'healthy' WHERE id = 1")
        .execute(store.pool_ref())
        .await
        .unwrap();
    let idx = ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(idx, 0, "the append succeeds once the recovery is complete");
}

/// Review 12 MEDIUM: the idempotent fast path must not leave both a valid
/// commitment and an outstanding obligation. Placing a redundant obligation
/// for an already-committed receipt (the unset-designation backfill artifact
/// of the pre-026 behaviour) and re-committing must consume it in the same
/// transaction that returns the existing leaf.
#[tokio::test]
async fn idempotent_delivery_consumes_surviving_obligation() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let idx = ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(idx, 0);
    // The redundant obligation (E = 1 AND O = 1) - the pre-026 state that
    // the unset-designation backfill could produce.
    sqlx::query(
        "INSERT INTO ledger_outbox(receipt_hash) VALUES ($1) ON CONFLICT (receipt_hash) DO NOTHING",
    )
    .bind(&seq)
    .execute(store.pool_ref())
    .await
    .unwrap();
    // The idempotent re-commit must consume it (red-first against the
    // pre-026 fast path that returned the leaf without consuming).
    let idx_again = ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(idx_again, 0, "the fast path keeps the original leaf");
    let (obligations,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1")
            .bind(&seq)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(obligations, 0, "E = 1 AND O = 1 must be impossible");
}

/// Review 12 LOW: cross-language canonicalisation vectors. The SQL definer
/// reconstructs the expected canonical bytes with to_json escaping; Rust
/// generates them with serde_json. Parity must hold byte-for-byte (hex
/// strings, no text-collation semantics) for Unicode, control characters,
/// backslashes, tabs, newlines, quotes and non-ASCII workload identifiers.
#[tokio::test]
async fn canonicalisation_vectors_across_languages() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let _ = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let vectors: Vec<(&str, &str)> = vec![
        // (label, job id)
        ("control character", "job\u{0001}ctl"),
        ("backslash", "job\\slash"),
        ("tab", "job\ttab"),
        ("newline", "job\nnewline"),
        ("quote", "job\"quoted"),
        ("non-ascii", "ümläut-😀-идентификатор"),
        ("combining marks", "e\u{0301}clair-actif"),
    ];
    for (idx, (label, job_id)) in vectors.into_iter().enumerate() {
        // Auth ids are globally unique: one per vector.
        let auth = format!("vec-auth-{idx}");
        let token = hex32(0x40 + idx as u8);
        sqlx::query(
            "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
             VALUES ($1, 'population-v1', $2, 'policy-a', 8000000000, 6000000000000, 'committed', $3, $4, $5)",
        )
        .bind(job_id)
        .bind(CFG)
        .bind(ART)
        .bind(&auth)
        .bind(&token)
        .execute(store.pool_ref())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
             VALUES ($1, 'committed', $2, 8000000000, 6000000000000)",
        )
        .bind(job_id)
        .bind(ART)
        .execute(store.pool_ref())
        .await
        .unwrap();
        let seq = record_receipt(
            &store,
            &verifier_key,
            job_id,
            ART,
            &auth,
            &token,
            1_700_000_000u64 + idx as u64,
        )
        .await;
        let got = ledger.commit_receipt(&seq).await;
        let leaf_index = match got {
            Ok(i) => i,
            Err(e) => {
                panic!("vector {label} ({job_id}) was accepted by Rust but refused by SQL: {e:?}")
            }
        };
        // Vectors commit in loop order, so the leaf index IS the position.
        assert_eq!(
            leaf_index, idx as u64,
            "vector {label}: sequential leaf allocation"
        );

        // Byte-for-byte parity: the stored canonical bytes (hex, compared
        // without collation) equal the Rust recomputation of the same event.
        let (stored_canonical, stored_leaf): (String, String) = sqlx::query_as(
            "SELECT event_canonical, leaf_payload FROM ledger_events \
             WHERE ledger_id = 'aorva-main' AND leaf_index = $1",
        )
        .bind(leaf_index as i64)
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
        let event = aorva_ledger::LedgerEvent::new(
            job_id,
            ART,
            &seq,
            1,
            1_700_000_000u64 + idx as u64,
            "receipt-recorded",
        )
        .unwrap();
        assert_eq!(
            stored_leaf,
            event
                .leaf_payload()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "vector {label}: leaf payload parity"
        );
        assert_eq!(
            stored_canonical,
            event
                .canonical_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "vector {label}: canonical bytes parity"
        );
    }
    // The designated invariant holds for every vector receipt.
    let (violations,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM verification_receipt r \
         WHERE r.protocol_version = 1 AND r.receipt_hash IS NOT NULL \
           AND COALESCE((SELECT COUNT(*) FROM ledger_events e \
              WHERE e.receipt_hash = r.receipt_hash \
                AND e.ledger_id = 'aorva-main'), 0) \
           + COALESCE((SELECT COUNT(*) FROM ledger_outbox o \
              WHERE o.receipt_hash = r.receipt_hash), 0) <> 1",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(violations, 0, "canonicalisation vectors keep the invariant");
}

/// Review 12 MEDIUM: designation reconciles obligations transactionally at
/// first configuration. A receipt already committed to the LATER-designated
/// ledger gets its redundant obligation removed; receipts lacking a
/// commitment there gain one - E_L(r) + O_L(r) = 1 from the first
/// configuration onward.
#[tokio::test]
async fn designation_reconciliation_settles_historical_obligations() {
    let (store,) = connect_fresh().await;
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    // Receipt A: committed to the to-be-designated ledger; receipt B: no
    // commitment anywhere.
    let seq_committed = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let seq_open = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_100,
    )
    .await;
    // Receipt A's commitment exists in the to-be-designated ledger as a
    // v20-era historical row (planted through the definer-free shape the
    // pre-023 implementation wrote); receipt B has none.
    let event_a = aorva_ledger::LedgerEvent::new(
        "job1",
        ART,
        &seq_committed,
        1,
        1_700_000_000,
        "receipt-recorded",
    )
    .unwrap();
    sqlx::query(
        "INSERT INTO ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash, event_canonical) \
         VALUES ('aorva-main', 0, $1, $2, $3)",
    )
    .bind(event_a.leaf_payload().iter().map(|b| format!("{b:02x}")).collect::<String>())
    .bind(&seq_committed)
    .bind(event_a.canonical_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>())
    .execute(store.pool_ref())
    .await
    .unwrap();
    // Both carry the pre-026 artifact obligations (unset-designation backfill).
    sqlx::query(
        "INSERT INTO ledger_outbox(receipt_hash) SELECT $1 UNION ALL SELECT $2 \
         ON CONFLICT (receipt_hash) DO NOTHING",
    )
    .bind(&seq_committed)
    .bind(&seq_open)
    .execute(store.pool_ref())
    .await
    .unwrap();
    // First designation reconciles: the redundant obligation is removed, the
    // missing one stays.
    store.designate_ledger("aorva-main").await.unwrap();
    let (obligation_committed, obligation_open): (i64, i64) = sqlx::query_as(
        "SELECT \
           (SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1), \
           (SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $2)",
    )
    .bind(&seq_committed)
    .bind(&seq_open)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        obligation_committed, 0,
        "the redundant obligation is removed at designation"
    );
    assert_eq!(
        obligation_open, 1,
        "the open receipt keeps exactly one obligation"
    );
    // Idempotent designation: no second reconciliation.
    store.designate_ledger("aorva-main").await.unwrap();
    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    assert_eq!(total, 1);
}

/// Review 13 P0 (High): a dedicated helper for REAL restricted sessions. The
/// session role is created with LOGIN, granted membership of the named
/// NOLOGIN group (aorva_verify / aorva_app / aorva_admin), and CONNECT on
/// the test database. It is dropped at the end of each test.
async fn create_restricted_session(
    admin_base: &str,
    db_name: &str,
    session_role: &str,
    group: &str,
) -> String {
    let mut conn = sqlx::PgConnection::connect(admin_base).await.unwrap();
    sqlx::raw_sql(&format!("DROP ROLE IF EXISTS {session_role};"))
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::raw_sql(&format!(
        "CREATE ROLE {session_role} LOGIN PASSWORD 'session-{session_role}';"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::raw_sql(&format!("GRANT {group} TO {session_role};"))
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::raw_sql(&format!(
        "GRANT CONNECT ON DATABASE {db_name} TO {session_role};"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    let scheme_authority = admin_base.rsplit_once('/').unwrap().0;
    format!("{scheme_authority}/{db_name}?user={session_role}&password=session-{session_role}")
}

/// Revoke CONNECT and drop the session role (the CONNECT grant creates a
/// database dependency that blocks DROP ROLE).
async fn drop_restricted_session(admin_base_str: &str, db_name: &str, session_role: &str) {
    let mut conn = sqlx::PgConnection::connect(admin_base_str).await.unwrap();
    sqlx::raw_sql(&format!(
        "REVOKE CONNECT ON DATABASE {db_name} FROM {session_role}; DROP ROLE IF EXISTS {session_role};"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
}

/// Review 13 P0 (High): under RESTRICTED verification credentials, idempotent
/// delivery must succeed WITHOUT any application-layer mutation - the old
/// Rust fast path DELETEd from ledger_outbox directly, which failed for the
/// restricted role (SELECT only). Every delivery now routes through the
/// authoritative definer, and the redundant-obligation consumption happens
/// inside the definer's own transaction.
#[tokio::test]
async fn restricted_session_idempotent_delivery_routes_through_definer() {
    let (store,) = connect_fresh().await;
    let admin = required_admin().unwrap();
    let (db_name,): (String,) = sqlx::query_as("SELECT current_database()")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    let session_role = format!("aorva_it_rsid_{}", std::process::id());
    let restricted_url =
        create_restricted_session(&admin_base(&admin), &db_name, &session_role, "aorva_verify")
            .await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    // The RESTRICTED verification identity performs the delivery.
    let restricted = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let _ = &restricted;
    let restricted_ledger = Ledger::connect_restricted(
        &restricted_url,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .await
    .unwrap();
    let idx = restricted_ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(
        idx, 0,
        "the restricted identity delivers through the definer"
    );
    // A redundant obligation (the artifact the old fast path deleted in the
    // application layer): the retry must consume it INSIDE the definer.
    sqlx::query(
        "INSERT INTO ledger_outbox(receipt_hash) VALUES ($1) ON CONFLICT (receipt_hash) DO NOTHING",
    )
    .bind(&seq)
    .execute(store.pool_ref())
    .await
    .unwrap();
    let idx_again = restricted_ledger.commit_receipt(&seq).await.unwrap();
    assert_eq!(idx_again, 0, "the idempotent retry keeps the original leaf");
    let (obligations,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1")
            .bind(&seq)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        obligations, 0,
        "the definer consumed the redundant obligation"
    );
    // The restricted role genuinely has no direct mutation privilege on the
    // outbox (the boundary the fast path used to bypass).
    let mut restricted_conn = sqlx::PgConnection::connect(&restricted_url).await.unwrap();
    let denied = sqlx::raw_sql("DELETE FROM ledger_outbox")
        .execute(&mut restricted_conn)
        .await;
    assert!(
        denied.is_err(),
        "the restricted role must not DELETE from ledger_outbox"
    );
    drop_restricted_session(&admin_base(&admin), &db_name, &session_role).await;
}

/// Review 13 P0 (High): under RESTRICTED credentials, a wrong-ledger
/// historical commitment is refused by the authoritative definer and the
/// designated ledger's obligation survives.
#[tokio::test]
async fn restricted_session_wrong_ledger_historical_commitment() {
    let (store,) = connect_fresh().await;
    let admin = required_admin().unwrap();
    let (db_name,): (String,) = sqlx::query_as("SELECT current_database()")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    let session_role = format!("aorva_it_rswl_{}", std::process::id());
    let restricted_url =
        create_restricted_session(&admin_base(&admin), &db_name, &session_role, "aorva_verify")
            .await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    // The designated ledger is 'aorva-main'; the receipt's historical
    // commitment lives in 'aorva-legacy-b'.
    store.designate_ledger("aorva-main").await.unwrap();
    let event =
        aorva_ledger::LedgerEvent::new("job1", ART, &seq, 1, 1_700_000_000, "receipt-recorded")
            .unwrap();
    sqlx::query(
        "INSERT INTO ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash, event_canonical) \
         VALUES ('aorva-legacy-b', 0, $1, $2, $3)",
    )
    .bind(event.leaf_payload().iter().map(|b| format!("{b:02x}")).collect::<String>())
    .bind(&seq)
    .bind(event.canonical_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>())
    .execute(store.pool_ref())
    .await
    .unwrap();
    // The designated ledger's obligation for the same receipt.
    sqlx::query(
        "INSERT INTO ledger_outbox(receipt_hash) VALUES ($1) ON CONFLICT (receipt_hash) DO NOTHING",
    )
    .bind(&seq)
    .execute(store.pool_ref())
    .await
    .unwrap();
    // The restricted identity attempts a delivery naming the WRONG ledger.
    let wrong_ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-legacy-b".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    let err = wrong_ledger
        .commit_receipt_with_pool(&restricted_url, &seq)
        .await
        .unwrap_err();
    let message = match err {
        LedgerError::NotAppended(m) => m,
        LedgerError::Sql(m) => m,
        other => panic!("unexpected error: {other:?}"),
    };
    assert!(
        message.contains("not the designated ledger"),
        "the definer must refuse the wrong ledger: {message}"
    );
    // The obligation was NOT consumed by the refused attempt.
    let (obligations,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1")
            .bind(&seq)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        obligations, 1,
        "the wrong-ledger attempt may not discharge the obligation"
    );
    drop_restricted_session(&admin_base(&admin), &db_name, &session_role).await;
}

/// Review 13 P0 (High): ledger designation is restricted to the trusted
/// administrative identity. Application and verification credentials cannot
/// establish the initial designation or alter it; an identity granted
/// aorva_admin membership can.
#[tokio::test]
async fn unauthorised_designation_refused_for_application_roles() {
    // Undesignated database: an application identity must not establish the
    // initial ledger identity.
    let (store,) = connect_fresh().await;
    let admin = required_admin().unwrap();
    let (db_name,): (String,) = sqlx::query_as("SELECT current_database()")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    let app_role = format!("aorva_it_rsap_{}", std::process::id());
    let app_url =
        create_restricted_session(&admin_base(&admin), &db_name, &app_role, "aorva_app").await;
    let mut app_conn = sqlx::PgConnection::connect(&app_url).await.unwrap();
    let denied = sqlx::query("SELECT designate_ledger('intruder')")
        .fetch_one(&mut app_conn)
        .await;
    assert!(
        denied.is_err(),
        "an application identity must not establish the initial designation"
    );
    let (none,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ledger_designation WHERE id = 1")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    assert_eq!(
        none, 0,
        "designation remains unset after the denied attempt"
    );
    // Designated database: a verification identity must not alter it.
    let verify_role = format!("aorva_it_rsdv_{}", std::process::id());
    let verify_url =
        create_restricted_session(&admin_base(&admin), &db_name, &verify_role, "aorva_verify")
            .await;
    store.designate_ledger("aorva-main").await.unwrap();
    let mut verify_conn = sqlx::PgConnection::connect(&verify_url).await.unwrap();
    let denied = sqlx::query("SELECT designate_ledger('other-ledger')")
        .fetch_one(&mut verify_conn)
        .await;
    assert!(
        denied.is_err(),
        "a verification identity must not alter the designation"
    );
    let (current,): (String,) =
        sqlx::query_as("SELECT ledger_id FROM ledger_designation WHERE id = 1")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        current, "aorva-main",
        "the designation is unchanged after the denied attempt"
    );
    // The intended administrative path: aorva_admin membership CAN designate.
    let admin_role = format!("aorva_it_rsda_{}", std::process::id());
    let admin_role_url =
        create_restricted_session(&admin_base(&admin), &db_name, &admin_role, "aorva_admin").await;
    // The designation already exists and matches: idempotent no-op.
    let mut admin_conn = sqlx::PgConnection::connect(&admin_role_url).await.unwrap();
    let ok: (bool,) = sqlx::query_as("SELECT designate_ledger('aorva-main')")
        .fetch_one(&mut admin_conn)
        .await
        .unwrap();
    assert!(!ok.0, "an identical re-designation is the idempotent no-op");
    drop_restricted_session(&admin_base(&admin), &db_name, &app_role).await;
    drop_restricted_session(&admin_base(&admin), &db_name, &verify_role).await;
    drop_restricted_session(&admin_base(&admin), &db_name, &admin_role).await;
}

/// Review 16 P1: the 029 publication prototype is HISTORICAL. Published
/// migrations are immutable, so the interface stays in the catalog with its
/// documented limitation, but migration 031 REVOKES every runtime privilege
/// on it: the superseded ledger-checkpoint route is no longer an executable
/// path on any role, and the disclosure table separates pre-031 rows
/// (conservatively ambiguous) from the corrected model disclosures.
#[tokio::test]
async fn superseded_029_publication_interfaces_are_revoked() {
    let (store,) = connect_fresh().await;
    let admin = required_admin().unwrap();
    let (db_name,): (String,) = sqlx::query_as("SELECT current_database()")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    let pub_role = format!("aorva_it_pub_{}", std::process::id());
    let pub_url =
        create_restricted_session(&admin_base(&admin), &db_name, &pub_role, "aorva_publish").await;
    let mut restricted_conn = sqlx::PgConnection::connect(&pub_url).await.unwrap();
    let junk = hex(&[0xab; 48]);
    for (name, call) in [
        ("register_artifact", "SELECT register_artifact('')"),
        (
            "request_publication",
            "SELECT request_publication('job1', '0')",
        ),
        (
            "record_disclosure",
            "SELECT record_disclosure('job1', 'x', 'y')",
        ),
    ] {
        let denied = sqlx::query(call).execute(&mut restricted_conn).await;
        let message = match &denied {
            Err(sqlx::Error::Database(db)) => db.message().to_string(),
            Err(other) => panic!("unexpected failure shape for {name}: {other:?}"),
            Ok(_) => panic!("the superseded 029 interface {name} must be revoked"),
        };
        assert!(
            message.contains("permission denied"),
            "the 029 interface {name} must be permission-denied: {message}"
        );
    }
    let _ = &junk;
    drop_restricted_session(&admin_base(&admin), &db_name, &pub_role).await;
}

/// Registration refuses an UNVERIFIED artifact: the corrected
/// register_model_checkpoint accepts bytes only when their SHA-256 equals
/// the workload's authoritative settled artifact digest (the 029
/// register_artifact route is revoked - see the revocation test above).
#[tokio::test]
async fn unverified_artifact_cannot_enter_controlled_storage() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let _ = seed_committed_fixture(&store).await;
    // Substitute: well-formed hex that does NOT hash to the settled digest.
    let junk = hex(&[0xab; 48]);
    let err = authority
        .register_model_checkpoint("job1", &junk)
        .await
        .unwrap_err();
    let message = match err {
        LedgerError::NotAppended(m) | LedgerError::Sql(m) => m,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(
        message.contains("do NOT hash to the authoritative"),
        "registration must refuse byte substitution: {message}"
    );
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM model_checkpoint_store WHERE job = 'job1'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(count, 0, "nothing entered controlled storage");
}

/// A SUBSTITUTED artifact - a request whose digest differs from the
/// workload's authoritative settled artifact digest - is refused at the
/// authorisation point by the three-way identity binding; no permit is
/// issued for a foreign artifact.
#[tokio::test]
async fn substituted_artifact_refused_at_authorisation() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    ledger.checkpoint(1_700_005_000).await.unwrap();
    let authority = PublicationAuthority::connect(&store);
    // job1's genuine registered model bytes.
    let model_bytes = hex(&[0x42u8; 32]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    // job2 (created below) carries a DIFFERENT authoritative artifact digest:
    // requesting job2's publication with job1's registered bytes is a
    // substitution at the identity-binding layer.
    const ART2: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd44";
    sqlx::raw_sql(&format!(
        "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
         VALUES ('job2', 'population-v1', '{CFG}', 'policy-a', 8000000000, 6000000000000, 'committed', '{ART2}', 'ledger-auth-2', '{ZERO_DIGEST}');
         INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
         VALUES ('job2', 'committed', '{ART2}', 8000000000, 6000000000000);"
    ))
    .execute(store.pool_ref())
    .await
    .unwrap();
    let err = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job2",
            &model_digest,
        )
        .await
        .unwrap_err();
    let message = match err {
        LedgerError::NotAppended(m) | LedgerError::Sql(m) => m,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(
        message.contains("does NOT equal the authoritative workload artifact digest")
            || message.contains("release policy does not authorise")
            || message.contains("not an authenticated pass receipt")
            || message.contains("no authoritative receipt is associated"),
        "the substituted artifact must be refused at the authorisation point: {message}"
    );
}

/// A permit issued and then a REVOCATION accepted: the disclosure re-checks
/// CURRENT eligibility AND the audit-evidence binding, and is refused - a
/// not-yet-transferred artifact cannot leave controlled storage after a
/// revocation. The revocation is recorded through the store's authoritative
/// signed-receipt path exactly as the verifier would.
#[tokio::test]
async fn revoked_artifact_blocked_at_disclosure() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    ledger.checkpoint(1_700_005_000).await.unwrap();
    let model_bytes = hex(&[0x52u8; 40]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    let permit = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await
        .unwrap();
    // The verifier REVOKES its receipt: the authoritative audit-evidence
    // receipt changes (the 031 disclosure refuses BOTH on the audit-
    // evidence policy and on the release policy).
    let revoked = {
        let payload = aorva_store::signing::ReceiptPayload {
            accountant: "opacus-rdp".into(),
            auth_id: auth_id.clone(),
            delta_fixed: 6_000_000_000_000,
            evidence_digest: ART.into(),
            epsilon_fixed: 8_000_000_000,
            job: "job1".into(),
            token_digest: token_digest.clone(),
            verifier_id: "ledger-verifier".into(),
            verified_at: 1_700_006_000,
            verdict: "revoked".into(),
            version: 1,
        };
        aorva_store::signing::receipt_envelope_for_test(&verifier_key, &payload).1
    };
    store.record_signed_receipt(&revoked).await.unwrap();
    let blocked = authority
        .record_model_disclosure("job1", &permit, "opacus-run")
        .await;
    assert!(
        blocked.is_err(),
        "the disclosure must be refused after a revocation"
    );
    // NO durable disclosure row exists: the artifact has not left storage.
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM artifact_egress WHERE job = 'job1'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(count, 0);
    // A fresh authorisation after the revocation is refused too.
    let refused = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await;
    let message = match refused {
        Err(LedgerError::NotAppended(m)) | Err(LedgerError::Sql(m)) => m,
        Err(other) => panic!("unexpected: {other:?}"),
        Ok(_) => panic!("the authorisation point must refuse the revoked workload"),
    };
    assert!(
        message.contains("not an authenticated pass receipt")
            || message.contains("release policy does not authorise"),
        "the authorisation point must refuse the released workload post-revocation: {message}"
    );
}
/// Concurrent publication requests are serialised per job and idempotent:
/// racing requests for the same (job, artifact) share one permitted decision.
#[tokio::test]
async fn concurrent_publication_shares_one_permit() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    let checkpoint = ledger.checkpoint(1_700_005_000).await.unwrap();
    let checkpoint_bytes = aorva_ledger::checkpoint_bytes(
        "aorva-main",
        &checkpoint.root,
        checkpoint.tree_size,
        checkpoint.signed_at,
    );
    let artifact_hash = authority
        .register_artifact(&hex(&checkpoint_bytes))
        .await
        .unwrap();
    let (p1, p2) = tokio::join!(
        authority.request_publication("job1", &artifact_hash),
        authority.request_publication("job1", &artifact_hash),
    );
    let t1 = p1.expect("first racing permit");
    let t2 = p2.expect("second racing permit");
    assert_eq!(t1, t2, "racing requests share the same permitted decision");
    let (decisions,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM publication_decision WHERE job = 'job1'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(decisions, 1, "exactly one publication decision");
}

// =====================================================================
// Review 15 (P2): the corrected boundary for ACTUAL MODEL CHECKPOINT
// bytes - the protected artifact is the trained machine-learning model;
// the ledger checkpoint is supporting audit evidence.
// =====================================================================

fn ledger_operator_sign_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x31; 32])
}

/// The corrected end-to-end boundary for ACTUAL MODEL BYTES: registration
/// binds the bytes to the workload's authoritative settled artifact digest,
/// the authorisation point requires the three-way digest binding plus the
/// release policy plus signature-verified inclusion, and the disclosure
/// interface TRANSFERS the bytes (egress). Confirmation is a separate record.
#[tokio::test]
async fn controlled_model_publication_egress_and_binding() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    let _leaf = ledger.commit_receipt(&seq).await.unwrap();
    let _checkpoint = ledger.checkpoint(1_700_005_000).await.unwrap();

    // The actual MODEL bytes (stand-in for the serialised trained weights)
    // and their exact digest.
    let model_raw: Vec<u8> = {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"AORVA-MODEL-CHECKPOINT-v1\n");
        bytes.extend_from_slice(&[0x42u8; 96]);
        bytes
    };
    let model_bytes = hex(&model_raw);
    let model_digest = sha256_hex(&model_bytes);

    // Pin the settlement binding: the workload's authoritative artifact
    // digest becomes the model digest (the store suite covers the verified
    // reconcile chain that sets it in production).
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    let digest = authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap_or_else(|e| panic!("register the model checkpoint: {e:?}"));
    assert_eq!(
        digest, model_digest,
        "registration binds to the authoritative digest"
    );

    // Authorisation: signature-verified inclusion under the trusted operator
    // key, then the definer's bindings and the expiring permit.
    let permit = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await
        .unwrap_or_else(|e| panic!("authorise publication: {e:?}"));
    assert_eq!(permit.len(), 64);

    // The ACTUAL EGRESS: the disclosure interface transfers the model bytes.
    let disclosed = authority
        .record_model_disclosure("job1", &permit, "opacus-run")
        .await
        .unwrap_or_else(|e| panic!("disclose: {e:?}"));
    assert_eq!(
        disclosed, model_bytes,
        "the controlled interface releases the EXACT authorised bytes"
    );

    // Confirmed external delivery is a separate audited record (the egress
    // lifecycle: transfer_started -> confirmed_delivery).
    authority.confirm_egress("job1", &permit).await.unwrap();
    let (confirmed,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM publication_disclosure \
         WHERE job = 'job1' AND confirmed_at IS NOT NULL",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(confirmed, 1);
    // The durable EGRESS lifecycle record + the permit's audit-evidence
    // binding (exact receipt hash, accepted checkpoint identity, digest).
    let (state,): (String,) = sqlx::query_as(
        "SELECT e.state FROM artifact_egress e JOIN publication_permits p \
          ON p.permit_token = e.permit_token WHERE p.job = 'job1'",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(state, "confirmed_delivery");
    let (bound_receipt, bound_size, _bound_root): (String, i64, String) = sqlx::query_as(
        "SELECT effective_receipt_hash, checkpoint_tree_size, checkpoint_root \
             FROM publication_permits WHERE job = 'job1' AND permit_token = $1",
    )
    .bind(&permit)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let (leaf,): (i64,) = sqlx::query_as(
        "SELECT leaf_index FROM ledger_events WHERE ledger_id = 'aorva-main' \
         AND receipt_hash = $1",
    )
    .bind(&bound_receipt)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert!(
        leaf < bound_size && bound_size >= 1,
        "the permit is bound to a covering checkpoint identity"
    );
    let (bound_kind,): (String,) = sqlx::query_as(
        "SELECT disclosure_kind FROM publication_disclosure WHERE permit_token = $1",
    )
    .bind(&permit)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(
        bound_kind, "model",
        "the disclosure row records its kind: an actual model disclosure"
    );
}

/// Review 15 P0 High: the requested digest must equal the authoritative
/// workload artifact digest - a foreign digest is refused and no permit is
/// issued.
#[tokio::test]
async fn requested_digest_must_equal_authoritative_artifact_digest() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    ledger.checkpoint(1_700_005_000).await.unwrap();
    let foreign_digest = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee4402";
    let refused = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            foreign_digest,
        )
        .await;
    assert!(
        refused.is_err(),
        "publication must be refused when the requested digest differs from the authoritative artifact digest"
    );
    let (permits,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM publication_permits WHERE job = 'job1'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(permits, 0, "no permit is issued for a foreign digest");
}

/// Review 15 P0: explicit receipt inclusion - the effective passing receipt
/// must be committed to the designated ledger with a covering protocol-1
/// checkpoint. Uncommitted receipts fail the check.
#[tokio::test]
async fn inclusion_requires_explicit_receipt_commitment() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    // A receipt that was never committed to the ledger (no event delivered).
    let _ = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let model_bytes = hex(&[0x77u8; 64]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    let digest = authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    assert_eq!(digest, model_digest);
    let refused = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await;
    let message = match refused {
        Err(LedgerError::NotAppended(m)) => m,
        Err(other) => panic!("publication must be refused without inclusion: {other:?}"),
        Ok(_) => panic!("publication must be refused without inclusion"),
    };
    assert!(
        message.contains("has not been committed to the designated ledger"),
        "the refusal must name the missing inclusion: {message}"
    );
}

/// Review 15 P0: permits are independently identified with explicit expiry;
/// an expired permit is refused; a still-eligible job acquires a fresh
/// permit after the crash; a consumed permit is one-time.
#[tokio::test]
async fn permits_expire_and_rotate() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    let _checkpoint = ledger.checkpoint(1_700_005_000).await.unwrap();
    let model_bytes = hex(&[0x99u8; 48]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    let p1 = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await
        .unwrap();
    // Backdate the permit: disclosure refuses the EXPIRED permit.
    sqlx::query("UPDATE publication_permits SET expires_at = now() - interval '1 second' WHERE permit_token = $1")
        .bind(&p1)
        .execute(store.pool_ref())
        .await
        .unwrap();
    let expired = authority
        .record_model_disclosure("job1", &p1, "opacus-run")
        .await;
    assert!(
        expired.is_err(),
        "an expired permit must be refused at disclosure"
    );
    // Fresh permit for the still-eligible job (independent identities).
    let p2 = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await
        .unwrap();
    assert_ne!(p1, p2, "permits are independently identified");
    assert_eq!(p2.len(), 64, "the fresh permit token is 64 hex");
    // Consumption is single-use; a fresh permit follows for the eligible job.
    authority
        .record_model_disclosure("job1", &p2, "opacus-run")
        .await
        .unwrap();
    let again = authority
        .record_model_disclosure("job1", &p2, "opacus-run")
        .await;
    assert!(again.is_err(), "consumed permit refused");
    let p3 = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await
        .unwrap();
    assert_ne!(p2, p3, "fresh permit after consumption");
}

/// Review 15 P0: revocation and disclosure SHARE the authoritative
/// concurrency boundary (030 supersedes receipt ingestion and workload
/// transitions to take the same per-job publication lock). DETERMINISTIC
/// interleave: while a disclosure transaction holds the shared lock, a
/// concurrent revocation BLOCKS (lock_timeout); after the disclosure commits
/// the revocation completes.
#[tokio::test]
async fn revocation_and_disclosure_share_one_concurrency_boundary() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    let _checkpoint = ledger.checkpoint(1_700_005_000).await.unwrap();
    let model_bytes = hex(&[0xaau8; 40]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();

    // TRANSACTION A: a disclosure flow, holding the shared boundary open.
    let mut tx_a = store.pool_ref().begin().await.unwrap();
    let (lock_id,): (i64,) =
        sqlx::query_as("SELECT hashtextextended('aorva_publication:' || 'job1', 0)")
            .fetch_one(&mut *tx_a)
            .await
            .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_id)
        .execute(&mut *tx_a)
        .await
        .unwrap();
    // TRANSACTION B: a revocation that MUST block on the shared boundary.
    let mut tx_b = store.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '120ms'")
        .execute(&mut *tx_b)
        .await
        .unwrap();
    let revoked_envelope = {
        let payload = aorva_store::signing::ReceiptPayload {
            accountant: "opacus-rdp".into(),
            auth_id: auth_id.clone(),
            delta_fixed: 6_000_000_000_000,
            evidence_digest: ART.into(),
            epsilon_fixed: 8_000_000_000,
            job: "job1".into(),
            token_digest: token_digest.clone(),
            verifier_id: "ledger-verifier".into(),
            verified_at: 1_700_006_000,
            verdict: "revoked".into(),
            version: 1,
        };
        aorva_store::signing::receipt_envelope_for_test(&verifier_key, &payload).1
    };
    let blocked = store
        .record_signed_receipt_in(&mut tx_b, &revoked_envelope)
        .await;
    let blocked_err = blocked.expect_err("the revocation must BLOCK on the shared boundary");
    let message = blocked_err.to_string();
    assert!(
        message.contains("lock") || message.contains("canceling statement"),
        "the revocation must fail with a lock timeout while the disclosure transaction holds the boundary: {message}"
    );
    // While A still holds the boundary, the disclosure commits INSIDE the
    // same transaction (the lock is re-entrant): eligibility held at its
    // point - no revocation visible yet. The flow uses the definers on tx_a
    // itself (opening the Rust authority's own transaction here would
    // self-deadlock on A's lock). The 031 boundary requires the trusted
    // ACCEPTANCE record first (which the test writes as the stand-in for the
    // Rust verification, exactly in the serialised transaction).
    let (covering,): (i64,) = sqlx::query_as(
        "SELECT MIN(tree_size) FROM ledger_checkpoints \
         WHERE ledger_id = 'aorva-main' AND protocol_version = 1",
    )
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    let (root,): (String,) = sqlx::query_as(
        "SELECT root FROM ledger_checkpoints WHERE ledger_id = 'aorva-main' AND tree_size = $1",
    )
    .bind(covering)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    sqlx::query("SELECT accept_verified_checkpoint('aorva-main', $1, $2, NULL)")
        .bind(covering)
        .bind(&root)
        .execute(&mut *tx_a)
        .await
        .unwrap();
    let (permit,): (String,) = sqlx::query_as("SELECT request_model_publication('job1', $1)")
        .bind(&model_digest)
        .fetch_one(&mut *tx_a)
        .await
        .unwrap_or_else(|e| panic!("authorise while holding the boundary: {e}"));
    let (disclosed,): (String,) =
        sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'opacus-run')")
            .bind(&permit)
            .fetch_one(&mut *tx_a)
            .await
            .unwrap_or_else(|e| panic!("disclose while holding the boundary: {e}"));
    assert_eq!(
        disclosed, model_bytes,
        "the artifact leaves through the interface"
    );
    // A's commit releases the boundary; B's revocation completes. (tx_b was
    // aborted by its expected lock timeout, so the completing revocation runs
    // on a fresh transaction.)
    tx_a.commit().await.unwrap();
    drop(tx_b);
    let mut tx_c = store.pool_ref().begin().await.unwrap();
    store
        .record_signed_receipt_in(&mut tx_c, &revoked_envelope)
        .await
        .unwrap_or_else(|e| {
            panic!("the revocation completes after the boundary is released: {e:?}")
        });
    tx_c.commit().await.unwrap();
    // The disclosure stands (it happened while eligible); the authorisation
    // point refuses after the now-effective revocation.
    let (disclosures,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM publication_disclosure WHERE job = 'job1'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(disclosures, 1);
    let second = authority.request_publication("job1", &model_digest).await;
    assert!(
        second.is_err(),
        "after the revocation the authorisation point refuses"
    );
}

/// Review 15 P0: checkpoint authenticity. Where authenticity is required the
/// persisted checkpoint's signature is verified against the trusted operator
/// key - a checkpoint row whose payload does not verify (forged, or signed
/// by a non-trusted key) cannot authorise publication, even though the row
/// exists and covers the receipt (the verification role can insert rows
/// directly: persistence alone is NOT proof of authenticity).
#[tokio::test]
async fn forged_checkpoint_signature_refused_at_authorisation() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    let leaf = ledger.commit_receipt(&seq).await.unwrap();
    // A FORGED covering checkpoint row, inserted directly (the documented
    // residual): its signature does NOT verify under the trusted key.
    // A slot ABOVE the committed leaf: the honest later checkpoint snapshots
    // at the event count (leaf+1), so checkpoint identity does not poison it;
    // the forged row still COVERS the leaf (tree_size > leaf) and its root is
    // fake, signed by a non-trusted key.
    let rogue_root: [u8; 32] = [0xdd; 32];
    let checkpoint =
        aorva_ledger::checkpoint_bytes("aorva-main", &rogue_root, leaf + 2, 1_700_005_000);
    let rogue_key = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
    let forged_sig = rogue_key.sign(&checkpoint);
    sqlx::query(
        "INSERT INTO ledger_checkpoints(ledger_id, tree_size, root, signature, protocol_version, signed_at_epoch) \
         VALUES ('aorva-main', $1, $2, $3, 1, $4)",
    )
    .bind(i64::try_from(leaf + 2).unwrap())
    .bind(hex(&rogue_root))
    .bind(hex(&forged_sig.to_bytes()))
    .bind(i64::from(1_700_005_000u32))
    .execute(store.pool_ref())
    .await
    .unwrap();
    let model_bytes = hex(&[0x55u8; 32]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    let refused = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await;
    let message = match refused {
        Err(LedgerError::NotAppended(m)) => m,
        Err(other) => {
            panic!("publication must be refused with an unauthentic checkpoint: {other:?}")
        }
        Ok(_) => panic!("publication must be refused with an unauthentic checkpoint"),
    };
    assert!(
        message.contains("unauthentic checkpoint"),
        "the refusal must name the signature failure: {message}"
    );
    // The HONEST signed checkpoint restores authorisation.
    let _honest = ledger.checkpoint(1_700_006_000).await.unwrap();
    let permit = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await
        .unwrap_or_else(|e| panic!("authorise with the honestly signed checkpoint: {e:?}"));
    assert_eq!(permit.len(), 64);
}
/// Review 16 P0: the DIRECT SQL bypass is eliminated. The publication role
/// (aorva_publish) holds EXECUTE on the permit definer but CANNOT fabricate
/// the authenticated checkpoint acceptance that definer now requires - only
/// the trusted verification boundary can write acceptances. A restricted
/// session therefore cannot obtain a permit through raw SQL, the 029 legacy
/// interfaces are no longer executable, and the byte-path definer is the
/// verification boundary's alone.
#[tokio::test]
async fn direct_sql_bypass_refused_without_trusted_acceptance() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let admin = required_admin().unwrap();
    let (db_name,): (String,) = sqlx::query_as("SELECT current_database()")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    ledger.checkpoint(1_700_005_000).await.unwrap();
    let model_bytes = hex(&[0x66u8; 40]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();

    // The publication role's session: eligible workload, registered bytes,
    // an EXISTING covering checkpoint - yet NO acceptance record.
    let publish_role = format!("aorva_it_pbr_{}", std::process::id());
    let publish_url = create_restricted_session(
        &admin_base(&admin),
        &db_name,
        &publish_role,
        "aorva_publish",
    )
    .await;
    let mut publish_conn = sqlx::PgConnection::connect(&publish_url).await.unwrap();
    let refused = sqlx::query("SELECT request_model_publication('job1', $1)")
        .bind(&model_digest)
        .fetch_one(&mut publish_conn)
        .await;
    let message = match refused {
        Err(sqlx::Error::Database(db)) => db.message().to_string(),
        Err(other) => panic!("unexpected failure shape: {other:?}"),
        Ok(_) => panic!("a direct SQL call must be refused without the trusted acceptance"),
    };
    assert!(
        message.contains("no AUTHENTICATED (accepted) protocol-1 checkpoint"),
        "the refusal must name the missing acceptance: {message}"
    );
    // The SAME session cannot fabricate the acceptance either.
    let forbidden = sqlx::query(
        "SELECT accept_verified_checkpoint('aorva-main', $1::bigint, $2::text, NULL::text)",
    )
    .bind(root_size_of(&store, "aorva-main").await.0)
    .bind(root_hex_of(&store, "aorva-main").await)
    .execute(&mut publish_conn)
    .await;
    let denied = match forbidden {
        Err(sqlx::Error::Database(db)) => db.message().to_string(),
        Err(other) => panic!("unexpected failure shape on the acceptance: {other:?}"),
        Ok(_) => panic!("the publication role must not write checkpoint acceptances"),
    };
    assert!(
        denied.contains("permission denied"),
        "the acceptance definer is the verification boundary's alone: {denied}"
    );
    // The superseded 029 interfaces are no longer executable (revoked in
    // 031): a restricted publication session cannot even reach them.
    let legacy = sqlx::query("SELECT request_publication('job1', $1)")
        .bind(&model_digest)
        .execute(&mut publish_conn)
        .await;
    assert!(
        legacy.is_err(),
        "the superseded 029 publication interface must be revoked"
    );
    // Genuine isolation (review 18 / migration 033): the verification
    // identity CANNOT authenticate checkpoints, issue permits or retrieve
    // protected model bytes; the AUTHENTICATOR accepts, and the PUBLISH
    // session then issues the permit through SQL; the EGRESS identity alone
    // reaches the byte path.
    let verify_role = format!("aorva_it_pbr_v_{}", std::process::id());
    let verify_url =
        create_restricted_session(&admin_base(&admin), &db_name, &verify_role, "aorva_verify")
            .await;
    let mut verify_conn = sqlx::PgConnection::connect(&verify_url).await.unwrap();
    let verify_accept = sqlx::query(
        "SELECT accept_verified_checkpoint('aorva-main', $1::bigint, $2::text, NULL::text)",
    )
    .bind(root_size_of(&store, "aorva-main").await.0)
    .execute(&mut verify_conn)
    .await;
    assert!(
        verify_accept.is_err(),
        "the verification identity must not authenticate checkpoints"
    );
    let verify_disclose =
        sqlx::query_as::<_, (String,)>("SELECT record_model_disclosure('job1', 'x', 'y')")
            .fetch_one(&mut verify_conn)
            .await;
    assert!(
        verify_disclose.is_err(),
        "the verification identity must not retrieve protected model bytes"
    );
    // The AUTHENTICATOR accepts (the intended boundary); the publish session
    // then issues the permit through SQL.
    let auth_role = format!("aorva_it_pbr_a_{}", std::process::id());
    let auth_url = create_restricted_session(
        &admin_base(&admin),
        &db_name,
        &auth_role,
        "aorva_authenticator",
    )
    .await;
    let mut auth_conn = sqlx::PgConnection::connect(&auth_url).await.unwrap();
    sqlx::query(
        "SELECT accept_verified_checkpoint('aorva-main', $1::bigint, $2::text, NULL::text)",
    )
    .bind(root_size_of(&store, "aorva-main").await.0)
    .bind(root_hex_of(&store, "aorva-main").await)
    .execute(&mut auth_conn)
    .await
    .unwrap();
    // The publish session can now issue the permit; the byte path is the
    // EGRESS identity's alone (033).
    let (permit,): (String,) = sqlx::query_as("SELECT request_model_publication('job1', $1)")
        .bind(&model_digest)
        .fetch_one(&mut publish_conn)
        .await
        .unwrap_or_else(|e| panic!("the accepted path issues the permit in-session: {e}"));
    assert_eq!(permit.len(), 64);
    let egress_refused =
        sqlx::query_as::<_, (String,)>("SELECT record_model_disclosure('job1', $1, 'e')")
            .bind(&permit)
            .fetch_one(&mut publish_conn)
            .await;
    assert!(
        egress_refused.is_err(),
        "the publication role must not transfer artifact bytes"
    );
    // The byte path is the EGRESS identity's alone: it works there and
    // produces the durable transfer_started record.
    let egress_role = format!("aorva_it_pbr_e_{}", std::process::id());
    let egress_url =
        create_restricted_session(&admin_base(&admin), &db_name, &egress_role, "aorva_egress")
            .await;
    let mut egress_conn = sqlx::PgConnection::connect(&egress_url).await.unwrap();
    let (bytes,): (String,) =
        sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'egress-service')")
            .bind(&permit)
            .fetch_one(&mut egress_conn)
            .await
            .unwrap();
    assert_eq!(bytes, model_bytes);
    drop_restricted_session(&admin_base(&admin), &db_name, &publish_role).await;
    drop_restricted_session(&admin_base(&admin), &db_name, &auth_role).await;
    drop_restricted_session(&admin_base(&admin), &db_name, &egress_role).await;
    let _ = (verify_role, permit.len());
}
/// Review 17 P0 - historical permits: a permit created in the 030/031 era
/// (no audit-evidence binding) cannot survive migration 032. The test
/// rebuilds the current database at exactly v31, creates an unconsumed
/// unbound permit directly, installs 032, and asserts the permit was
/// explicitly invalidated (consumed) and that a fresh bindingless permit
/// cannot exist (the table constraint).
#[tokio::test]
async fn pre_031_permits_are_invalidated_and_bindings_required() {
    let (store,) = connect_fresh().await;
    sqlx::raw_sql("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .execute(store.pool_ref())
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE TABLE schema_migrations(version bigint PRIMARY KEY, applied_at timestamptz)",
    )
    .execute(store.pool_ref())
    .await
    .unwrap();
    for (version, sql) in aorva_store::Store::published_migrations() {
        if version > &31 {
            break;
        }
        sqlx::raw_sql(sql).execute(store.pool_ref()).await.unwrap();
        sqlx::query("INSERT INTO schema_migrations(version) VALUES ($1)")
            .bind(version)
            .execute(store.pool_ref())
            .await
            .unwrap();
    }
    // A 030-era permit with NO binding columns (the historical shape).
    let (unbound,): (i64,) = sqlx::query_as(
        "WITH ins AS (INSERT INTO publication_permits(permit_token, job, artifact_hash, expires_at) \
         VALUES (replace(gen_random_uuid()::text,'-','') || replace(gen_random_uuid()::text,'-',''), \
         'job1', 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd44', clock_timestamp() + interval '15 minutes') RETURNING 1) \
         SELECT COUNT(*) FROM ins",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(unbound, 1, "the legacy-era permit shape existed at v31");
    // Install 032: the migration invalidates the unconsumed unbound permit.
    sqlx::raw_sql(include_str!(
        "../../../storage/migrations/032_publication_boundary_closure.sql"
    ))
    .execute(store.pool_ref())
    .await
    .unwrap();
    let (invalidated,): (bool,) =
        sqlx::query_as("SELECT consumed FROM publication_permits WHERE job = 'job1'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert!(
        invalidated,
        "the unconsumed pre-031 permit is explicitly invalidated"
    );
    // The corrected era: a bindingless permit can no longer exist at all.
    let refused = sqlx::raw_sql(
        "INSERT INTO publication_permits(permit_token, job, artifact_hash, expires_at) \
         VALUES (replace(gen_random_uuid()::text,'-','') || replace(gen_random_uuid()::text,'-',''), 'job2', 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd44', clock_timestamp() + interval '15 minutes')",
    )
    .execute(store.pool_ref())
    .await;
    assert!(
        refused.is_err(),
        "the table constraint requires complete audit-evidence bindings"
    );
}

/// Review 17 P0: conflicting accepted checkpoint roots are INTEGRITY
/// INCIDENTS - one accepted root per ledger identity and tree size; and the
/// inclusion function returns the EXACT authenticated identity (review 18
/// adds the persisted-root equality coupling).
#[tokio::test]
async fn conflicting_accepted_roots_are_integrity_incidents() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    let checkpoint = ledger.checkpoint(1_700_005_000).await.unwrap();
    let size = i64::try_from(checkpoint.tree_size).unwrap();
    let root = hex(&checkpoint.root);
    // The honest acceptance.
    sqlx::query("SELECT accept_verified_checkpoint('aorva-main', $1, $2, NULL)")
        .bind(size)
        .bind(&root)
        .execute(store.pool_ref())
        .await
        .unwrap();
    // A CONFLICTING root at the same (ledger, tree size): refused as an
    // integrity incident, NOT absorbed as another acceptable row.
    let forged_root = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee4402";
    let conflict = sqlx::query("SELECT accept_verified_checkpoint('aorva-main', $1, $2, NULL)")
        .bind(size)
        .bind(forged_root)
        .execute(store.pool_ref())
        .await;
    let message = match conflict {
        Err(sqlx::Error::Database(db)) => db.message().to_string(),
        Err(other) => panic!("unexpected failure shape: {other:?}"),
        Ok(_) => panic!("a conflicting accepted root must be an integrity incident"),
    };
    assert!(
        message.contains("integrity incident: conflicting accepted checkpoint roots"),
        "the refusal must be an integrity incident: {message}"
    );
    // The honest acceptance survives unchanged.
    let (kept,): (String,) = sqlx::query_as(
        "SELECT root FROM verified_checkpoint WHERE ledger_id = 'aorva-main' AND tree_size = $1",
    )
    .bind(size)
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    assert_eq!(kept, root);
}

/// Review 17 P0: publication JOINS the ledger maintenance protocol - while
/// an incomplete historical recovery is in progress, authentication AND
/// disclosure refuse (the same durable marker the append and checkpoint
/// paths check, under the same maintenance lock).
#[tokio::test]
async fn maintenance_recovery_refuses_publication_and_disclosure() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    ledger.checkpoint(1_700_005_000).await.unwrap();
    let model_bytes = hex(&[0xaau8; 32]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    let root = root_hex_of(&store, "aorva-main").await;
    let size = root_size_of(&store, "aorva-main").await.0;
    sqlx::query("SELECT accept_verified_checkpoint('aorva-main', $1, $2, NULL)")
        .bind(size)
        .bind(&root)
        .execute(store.pool_ref())
        .await
        .unwrap();
    // Enter the maintenance window: the durable marker (026 semantics).
    let mut maint = store.pool_ref().begin().await.unwrap();
    sqlx::query(
        "INSERT INTO ledger_recovery_state(id, state) \
         VALUES (1, 'preparing') \
         ON CONFLICT (id) DO UPDATE SET state = 'preparing'",
    )
    .execute(&mut *maint)
    .await
    .unwrap();
    maint.commit().await.unwrap();
    // AUTHENTICATION refuses inside the window.
    let authorise = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await;
    let message = match authorise {
        Err(LedgerError::MaintenanceWindow(m))
        | Err(LedgerError::NotAppended(m))
        | Err(LedgerError::Sql(m)) => m,
        Err(other) => panic!("unexpected: {other:?}"),
        Ok(permit) => panic!("authentication must refuse during recovery: {permit}"),
    };
    assert!(
        message.contains("ledger recovery in progress"),
        "the refusal must name the maintenance window: {message}"
    );
    // Exit the window, authorise, re-enter, then the egress refuses too.
    sqlx::query("UPDATE ledger_recovery_state SET state = 'healthy' WHERE id = 1")
        .execute(store.pool_ref())
        .await
        .unwrap();
    let permit = authority
        .authorise_model_publication(
            &ledger_operator_sign_key().verifying_key(),
            "aorva-main",
            "job1",
            &model_digest,
        )
        .await
        .unwrap();
    sqlx::query("UPDATE ledger_recovery_state SET state = 'preparing' WHERE id = 1")
        .execute(store.pool_ref())
        .await
        .unwrap();
    let egress = authority
        .record_model_disclosure("job1", &permit, "egress-service")
        .await;
    match egress {
        Err(LedgerError::MaintenanceWindow(m)) | Err(LedgerError::NotAppended(m)) => {
            assert!(
                m.contains("ledger recovery in progress"),
                "the egress must refuse during recovery: {m}"
            );
        }
        Err(LedgerError::Sql(m)) => {
            assert!(
                m.contains("ledger recovery in progress"),
                "the egress must refuse during recovery: {m}"
            );
        }
        Ok(bytes) => panic!(
            "the egress must refuse during recovery: {} bytes",
            bytes.len()
        ),
        Err(other) => panic!("unexpected: {other:?}"),
    }
}

/// Review 18 P0 (P1): the egress identity's caller-side transaction CAN be
/// rolled back after bytes are received - durability is a TRUSTED-SERVICE
/// property (the service withholds bytes until its own commit succeeds),
/// and the byte-path credentials must never reach external consumers. The
/// publish role cannot reach the byte path at all.
/// Review 18 P0: the deadlock-interleaving regression. The freeze path
/// (SQL) and the authorisation path (Rust) acquire the SAME global order -
/// LEDGER_MAINTENANCE -> domain -> job - so no interleave of the two real
/// paths can produce a lock cycle. With the pre-033 authorisation order
/// (domain first, maintenance later) this interleave deadlocked. The loop
/// staggers the two paths deterministicly across both starting orders and
/// asserts every attempt completes and never aborts with `deadlock
/// detected`.
#[tokio::test]
async fn authorise_and_freeze_never_deadlock_across_interleavings() {
    let (store,) = connect_fresh().await;
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let operator_verify_key = ledger_operator.verifying_key();
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    ledger.checkpoint(1_700_005_000).await.unwrap();
    let model_bytes = hex(&[0xccu8; 32]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    // Accept before the interleave loop: the checkpoint identity is fixed.
    let root = root_hex_of(&store, "aorva-main").await;
    let size = root_size_of(&store, "aorva-main").await.0;
    sqlx::query("SELECT accept_verified_checkpoint('aorva-main', $1, $2, NULL)")
        .bind(size)
        .bind(&root)
        .execute(store.pool_ref())
        .await
        .unwrap();
    // The FREEZE path runs the real 033 definer order (maintenance ->
    // domain -> job); even when the state machine refuses the transition,
    // the definer ACQUIRES the full triad first, so each attempt is a real
    // interleave of the two paths' lock acquisitions.
    let mut failures = Vec::new();
    for attempt in 0..16u32 {
        let freeze_first = attempt % 2 == 0;
        let stagger = std::time::Duration::from_millis(2 + u64::from(attempt % 3) * 3);
        let authority_task = PublicationAuthority::from_pool(store.pool_ref().clone());
        let verify_key = operator_verify_key;
        let model_digest = model_digest.clone();
        let handle = {
            let pool = store.pool_ref().clone();
            tokio::spawn(async move {
                if freeze_first {
                    tokio::time::sleep(stagger).await;
                }
                let mut tx = pool.begin().await.unwrap();
                sqlx::query("SELECT set_config('lock_timeout', '5s', true)")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                sqlx::query("SELECT pg_advisory_xact_lock(618970019642690137)")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                let outcome: Result<(String,), sqlx::Error> =
                    sqlx::query_as("SELECT transition_job('job1', 'uncertain')")
                        .fetch_one(&mut *tx)
                        .await;
                tx.commit().await.unwrap();
                outcome
            })
        };
        let authorise = tokio::spawn(async move {
            if !freeze_first {
                tokio::time::sleep(stagger).await;
            }
            authority_task
                .authorise_model_publication(&verify_key, "aorva-main", "job1", &model_digest)
                .await
        });
        let (freeze_out, auth_out) = tokio::join!(handle, authorise);
        let freeze_out = freeze_out.unwrap();
        let auth_out = auth_out.unwrap();
        // The freeze outcome may legitimately refuse if the authorise path
        // first moved job1 out of its frozen-window state; a DEADLOCK is
        // never acceptable.
        for (label, message) in [
            ("freeze", deadlock_message_sql(&freeze_out)),
            ("authorise", deadlock_message_ledger(&auth_out)),
        ] {
            let message = match message {
                Some(m) => m,
                None => continue,
            };
            assert!(
                !message.contains("deadlock detected"),
                "attempt {attempt}: the {label} path deadlocked; the global order is violated: {message}"
            );
            failures.push((attempt, label.to_string(), message));
        }
        // The maintenance marker stays healthy across attempts (no recovery
        // state churn: this is a lock-order test, not a maintenance test).
    }
    let _ = failures.len();
}

/// Review 18 P0 (P1): the egress identity's caller-side transaction CAN be
/// rolled back after bytes are received - durability is a TRUSTED-SERVICE
/// property (the service withholds bytes until its own commit succeeds),
/// and the byte-path credentials must never reach external consumers. The
/// publish role cannot reach the byte path at all.
#[tokio::test]
async fn restricted_session_rollback_documents_the_trust_boundary() {
    let (store,) = connect_fresh().await;
    let admin = required_admin().unwrap();
    let (db_name,): (String,) = sqlx::query_as("SELECT current_database()")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    ledger.checkpoint(1_700_005_000).await.unwrap();
    let model_bytes = hex(&[0xbbu8; 32]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    let root = root_hex_of(&store, "aorva-main").await;
    let size = root_size_of(&store, "aorva-main").await.0;
    sqlx::query("SELECT accept_verified_checkpoint('aorva-main', $1, $2, NULL)")
        .bind(size)
        .bind(&root)
        .execute(store.pool_ref())
        .await
        .unwrap();
    // AUTHENTICATOR session: the acceptance + permit issuance.
    let auth_role = format!("aorva_it_rbm_{}", std::process::id());
    let auth_url = create_restricted_session(
        &admin_base(&admin),
        &db_name,
        &auth_role,
        "aorva_authenticator",
    )
    .await;
    let mut auth_conn = sqlx::PgConnection::connect(&auth_url).await.unwrap();
    sqlx::query(
        "SELECT accept_verified_checkpoint('aorva-main', $1::bigint, $2::text, NULL::text)",
    )
    .bind(size)
    .bind(&root)
    .execute(&mut auth_conn)
    .await
    .unwrap();
    // The EGRESS identity's untrusted-demo rollback: bytes received, then
    // the caller transaction rolls them away.
    let egress_role = format!("aorva_it_rbe_{}", std::process::id());
    let egress_url =
        create_restricted_session(&admin_base(&admin), &db_name, &egress_role, "aorva_egress")
            .await;
    let mut egress_conn = sqlx::PgConnection::connect(&egress_url).await.unwrap();
    // The publish role cannot reach the byte path at all.
    let publish_role = format!("aorva_it_rbp_{}", std::process::id());
    let publish_url = create_restricted_session(
        &admin_base(&admin),
        &db_name,
        &publish_role,
        "aorva_publish",
    )
    .await;
    let mut publish_conn = sqlx::PgConnection::connect(&publish_url).await.unwrap();
    let (permit,): (String,) = sqlx::query_as("SELECT request_model_publication('job1', $1)")
        .bind(&model_digest)
        .fetch_one(&mut publish_conn)
        .await
        .unwrap();
    let egress_denied =
        sqlx::query_as::<_, (String,)>("SELECT record_model_disclosure('job1', $1, 'x')")
            .bind(&permit)
            .fetch_one(&mut publish_conn)
            .await;
    assert!(
        egress_denied.is_err(),
        "the publish role must not transfer artifact bytes"
    );
    let mut rolled = egress_conn.begin().await.unwrap();
    let (bytes,): (String,) =
        sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'untrusted-demo')")
            .bind(&permit)
            .fetch_one(&mut *rolled)
            .await
            .unwrap();
    assert_eq!(bytes, model_bytes);
    rolled.rollback().await.unwrap();
    let (after,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM publication_disclosure WHERE permit_token = $1")
            .bind(&permit)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(
        after, 0,
        "the untrusted demo's rollback erases the records: the documented reason the egress service withholds bytes until its own commit succeeds"
    );
    // THE trusted service path: autocommit, then the acknowledged outcome.
    let (bytes2,): (String,) =
        sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'egress-service')")
            .bind(&permit)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(bytes2, model_bytes);
    authority.confirm_egress("job1", &permit).await.unwrap();
    let (lifecycle,): (String,) =
        sqlx::query_as("SELECT state FROM artifact_egress WHERE permit_token = $1")
            .bind(&permit)
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
    assert_eq!(lifecycle, "confirmed_delivery");
    drop_restricted_session(&admin_base(&admin), &db_name, &auth_role).await;
    drop_restricted_session(&admin_base(&admin), &db_name, &egress_role).await;
    drop_restricted_session(&admin_base(&admin), &db_name, &publish_role).await;
}

/// The rejection message of a SQL outcome, if any (deadlock interleave aid).
fn deadlock_message_sql(outcome: &Result<(String,), sqlx::Error>) -> Option<String> {
    match outcome {
        Ok(_) => None,
        Err(sqlx::Error::Database(db)) => Some(db.message().to_string()),
        Err(other) => Some(format!("{other}")),
    }
}

/// The rejection message of a Rust-authority outcome, if any.
fn deadlock_message_ledger(outcome: &Result<String, LedgerError>) -> Option<String> {
    match outcome {
        Ok(_) => None,
        Err(LedgerError::Sql(m))
        | Err(LedgerError::NotAppended(m))
        | Err(LedgerError::MaintenanceWindow(m)) => Some(m.clone()),
        Err(other) => Some(format!("{other:?}")),
    }
}

// ==================== publication-boundary experiments (F11–F13) ==========
// Research sprint, review-26 cycle. The authoritative implementation is
// FROZEN: every scenario drives the published migration functions through
// the applicable restricted service identities and observes what actually
// holds under rollback, interrupted delivery and intervening revocation.
//
// DISCLOSURE: the committed workload in this suite is seeded
// administratively, so the experiments ISOLATE PUBLICATION SEMANTICS and
// do not validate the complete authenticated training lifecycle. Row
// metadata carries this flag. Administrative credentials touch only
// fixture provisioning, verifier-signed receipt recording and read-only
// post-state inspection.
//
// The receiver is a separate python3 process over loopback TCP with
// deterministic barriers (piped READY line, per-chunk ACK reads and the
// final RECV line; no timing sleeps). Machine-readable rows are written
// only to an explicitly requested, fresh external run directory.

pub mod pubex {
    pub use serde_json::json;
    use serde_json::{Map, Value};
    use sha2::{Digest, Sha256};
    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::path::PathBuf;
    use std::process::{Child, Stdio};
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    pub const REVOKED: &str = "disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued";
    pub const CONSUMED: &str = "disclosure refused: the permit is already consumed (single-use)";
    pub const POLICY: &str = "publication refused: the release policy does not authorise this workload at the authorisation point";
    const TIMEOUT: Duration = Duration::from_secs(30);
    const SCENARIOS: [&str; 11] = [
        "F11-A", "F11-B", "F11-C", "F12-A", "F12-B", "F12-C", "F13-A", "F13-B", "F13-C", "F14-A",
        "F14-B",
    ];

    struct Sink {
        output: Option<PathBuf>,
        revision: String,
        dirty: bool,
        rows: Map<String, Value>,
    }
    static SINK: OnceLock<Mutex<Sink>> = OnceLock::new();

    pub fn git(first: &str, second: &str) -> String {
        let out = std::process::Command::new("git")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([first, second])
            .output()
            .expect("git invocation");
        assert!(out.status.success(), "git provenance command failed");
        String::from_utf8(out.stdout)
            .expect("git stdout UTF-8")
            .trim()
            .to_owned()
    }

    pub fn harness_hash() -> String {
        format!("{:x}", Sha256::digest(include_bytes!("integration.rs")))
    }

    /// A short deterministic role-name suffix derived from the fresh
    /// database name: PostgreSQL identifiers are capped at 63 bytes and the
    /// generated test database names exceed any readable truncation.
    pub fn short_tag(s: &str) -> String {
        format!("{:x}", Sha256::digest(s.as_bytes()))[..8].to_string()
    }

    pub fn begin(revision: &str) {
        let dirty = !git("status", "--porcelain").is_empty();
        let output = std::env::var_os("AORVA_PUBEX_OUTPUT").map(|value| {
            let path = PathBuf::from(value);
            assert!(
                path.is_absolute(),
                "output must be an absolute, new directory"
            );
            let parent = path
                .parent()
                .expect("output parent")
                .canonicalize()
                .expect("existing output parent");
            let root = PathBuf::from(git("rev-parse", "--show-toplevel"))
                .canonicalize()
                .expect("checkout root");
            assert!(
                !parent.starts_with(root),
                "research results must be written outside the checkout"
            );
            assert!(!dirty, "archived experiment runs require a clean tree");
            assert_eq!(
                std::fs::read(
                    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/integration.rs")
                )
                .expect("source file")
                .as_slice(),
                &include_bytes!("integration.rs")[..],
                "compiled harness differs from source"
            );
            let target = parent.join(path.file_name().expect("output directory name"));
            std::fs::create_dir(&target).expect("refusing existing output directory");
            target
        });
        assert!(
            SINK.set(Mutex::new(Sink {
                output,
                revision: revision.to_owned(),
                dirty,
                rows: Map::new()
            }))
            .is_ok(),
            "experiment initialized twice"
        );
        flush(false, false);
    }

    fn flush(complete: bool, success: bool) {
        let sink = SINK
            .get()
            .expect("experiment not initialized")
            .lock()
            .unwrap();
        let Some(output) = &sink.output else {
            return;
        };
        let doc = json!({
            "experiment": "publication-boundary failure injection (F11-F13)",
            "harness_revision": "pubex-harness-v2",
            "harness_sha256": harness_hash(),
            "source_commit": sink.revision,
            "authoritative_baseline": "c0db96b695ec0c9360d2b8df408cd17242be5009",
            "tree_dirty": sink.dirty,
            "complete": complete,
            "all_assertions_passed": success,
            "expected_scenarios": SCENARIOS,
            "fixture_disclosure": "administratively seeded committed synthetic workload; controlled publication semantics only",
            "interruption_kind": "explicit transaction rollback or controlled socket interruption, not process crash",
            "scenarios": sink.rows,
        });
        let tmp = output.join("results.json.tmp");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .expect("new result staging file");
        file.write_all(&serde_json::to_vec_pretty(&doc).unwrap())
            .expect("write results");
        file.sync_all().expect("sync results");
        drop(file);
        std::fs::rename(&tmp, output.join("results.json")).expect("publish results atomically");
        std::fs::File::open(output)
            .expect("open result directory")
            .sync_all()
            .expect("sync result directory");
    }

    pub fn put(id: &str, row: Value) {
        assert!(SCENARIOS.contains(&id), "unknown experiment ID");
        let mut sink = SINK.get().unwrap().lock().unwrap();
        assert!(
            sink.rows.insert(id.to_string(), row).is_none(),
            "duplicate scenario row"
        );
        drop(sink);
        flush(false, false);
    }

    pub fn finish(success: bool) {
        let sink = SINK.get().unwrap().lock().unwrap();
        assert!(
            SCENARIOS.iter().all(|id| sink.rows.contains_key(*id)),
            "incomplete experiment"
        );
        assert_eq!(sink.rows.len(), SCENARIOS.len());
        drop(sink);
        flush(true, success);
    }

    const SCRIPT: &str = r#"
import socket,sys,os,struct,hashlib
out=sys.argv[1]
with socket.socket() as srv:
    srv.settimeout(30)
    srv.bind(('127.0.0.1',0))
    srv.listen(1)
    print('READY',srv.getsockname()[1],flush=True)
    conn,_=srv.accept()
    with conn,open(os.path.join(out,'received.bin'),'xb') as f:
        conn.settimeout(30)
        n=0
        h=hashlib.sha256()
        def take(size):
            data=bytearray()
            while len(data)<size:
                part=conn.recv(size-len(data))
                if not part: break
                data.extend(part)
            return bytes(data)
        while True:
            header=take(8)
            if not header: break
            if len(header)!=8: raise RuntimeError('partial frame header')
            length=struct.unpack('<Q',header)[0]
            if length==0: break
            if length>32: raise RuntimeError('oversized synthetic frame')
            data=take(length)
            n+=len(data)
            h.update(data)
            f.write(data)
            f.flush()
            if len(data)!=length: break
            conn.sendall(('ACK '+str(n)+'\n').encode())
        f.flush()
        os.fsync(f.fileno())
    print('RECV',n,h.hexdigest(),flush=True)
"#;

    pub struct Receiver {
        child: Child,
        lines: mpsc::Receiver<Result<String, String>>,
        dir: PathBuf,
        cleaned: bool,
        pub port: u16,
    }

    impl Receiver {
        pub fn spawn(dir: PathBuf) -> Self {
            let mut child = std::process::Command::new("python3")
                .arg("-c")
                .arg(SCRIPT)
                .arg(&dir)
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn python3 receiver");
            let stdout = child.stdout.take().expect("receiver stdout");
            let (tx, lines) = mpsc::channel();
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    if tx.send(line.map_err(|e| e.to_string())).is_err() {
                        break;
                    }
                }
            });
            Self {
                child,
                lines,
                dir,
                cleaned: false,
                port: 0,
            }
        }

        fn next_line(&self) -> String {
            self.lines
                .recv_timeout(TIMEOUT)
                .expect("receiver deadline or closed pipe")
                .expect("receiver pipe read")
        }

        pub fn ready(&mut self) {
            let line = self.next_line();
            let mut parts = line.split_whitespace();
            assert_eq!(parts.next(), Some("READY"));
            self.port = parts.next().expect("port").parse().expect("valid port");
            assert!(self.port != 0 && parts.next().is_none());
        }

        pub fn final_line(&mut self) -> String {
            let line = self.next_line();
            assert!(line.starts_with("RECV "), "unexpected receiver output");
            let deadline = Instant::now() + TIMEOUT;
            loop {
                if let Some(status) = self.child.try_wait().expect("receiver wait") {
                    assert!(status.success(), "receiver failed");
                    break;
                }
                assert!(Instant::now() < deadline, "receiver exit deadline");
                // Only polling process termination; no experiment ordering relies on sleep.
                std::thread::sleep(Duration::from_millis(10));
            }
            let retained = self.retained_bytes();
            assert_eq!(
                line,
                format!("RECV {} {:x}", retained.len(), Sha256::digest(&retained))
            );
            line
        }

        pub fn retained_bytes(&self) -> Vec<u8> {
            std::fs::read(self.dir.join("received.bin")).expect("receiver retained artifact")
        }

        pub fn cleanup(&mut self) {
            std::fs::remove_dir_all(&self.dir).expect("remove receiver scratch");
            self.cleaned = true;
        }
    }

    impl Drop for Receiver {
        fn drop(&mut self) {
            if !matches!(self.child.try_wait(), Ok(Some(_))) {
                if let Err(e) = self.child.kill() {
                    eprintln!("receiver kill failed: {e}");
                }
                if let Err(e) = self.child.wait() {
                    eprintln!("receiver reap failed: {e}");
                }
            }
            if !self.cleaned {
                if let Err(e) = std::fs::remove_dir_all(&self.dir) {
                    eprintln!("receiver scratch cleanup failed: {e}");
                }
            }
        }
    }

    pub struct Sender {
        conn: BufReader<TcpStream>,
        sent: usize,
    }

    impl Sender {
        pub fn connect(port: u16) -> Self {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            let conn = TcpStream::connect_timeout(&addr, TIMEOUT).expect("receiver connect");
            conn.set_read_timeout(Some(TIMEOUT)).expect("read deadline");
            conn.set_write_timeout(Some(TIMEOUT))
                .expect("write deadline");
            Self {
                conn: BufReader::new(conn),
                sent: 0,
            }
        }

        pub fn frame(&mut self, payload: &[u8]) -> Option<usize> {
            self.conn
                .get_mut()
                .write_all(&(payload.len() as u64).to_le_bytes())
                .expect("frame length");
            self.conn
                .get_mut()
                .write_all(payload)
                .expect("frame payload");
            if payload.is_empty() {
                return Some(0);
            }
            self.sent += payload.len();
            let mut ack = String::new();
            self.conn
                .read_line(&mut ack)
                .expect("receiver ACK deadline");
            assert_eq!(
                ack,
                format!("ACK {}\n", self.sent),
                "invalid cumulative ACK"
            );
            Some(self.sent)
        }

        pub fn interrupt(self) {
            drop(self);
        }
    }

    pub fn unhex(s: &str) -> Vec<u8> {
        assert!(
            s.is_ascii() && (s.len() & 1) == 0,
            "invalid artifact encoding"
        );
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex bytes"))
            .collect()
    }
}

/// One scenario row. The bool flag marks a failed assertion; rows are
/// archived BEFORE the driver fails so observations are never lost.
struct PubexRow(pub serde_json::Value, pub bool);

impl PubexRow {
    fn new(id: &str, expected: serde_json::Value, classification: &str, notes: &str) -> Self {
        PubexRow(
            json!({
                "scenario_id": id,
                "expected_outcome": expected,
                "classification": classification,
                "notes": notes,
            }),
            false,
        )
    }

    fn set(&mut self, k: &str, v: serde_json::Value) {
        self.0[k] = v;
    }

    fn check(&mut self, what: &str, ok: bool, detail_on_failure: &str) {
        let key = format!("assertion: {what}");
        self.0[key] = if ok {
            json!("PASS")
        } else {
            json!(detail_on_failure)
        };
        if !ok {
            self.1 = true;
        }
    }
}

/// The per-scenario fixture: an accepted ledger, a registered model and a
/// permit minted through the PUBLISH restricted session. The four
/// restricted service sessions (authenticator, publish, egress, verify)
/// each own their own connection; post-state inspection is read-only over
/// the administrative pool.
struct PubexFixture {
    store: Store,
    db_name: String,
    admin: String,
    publish_url: String,
    egress_url: String,
    roles: (String, String, String),
    permit: String,
    /// The artifact bytes as registered (the hex representation).
    model_bytes: String,
}

impl PubexFixture {
    async fn cleanup(&self) -> Result<(), String> {
        use aorva_store::test_resources as tr;
        let pool = sqlx::PgPool::connect(&admin_base(&self.admin))
            .await
            .map_err(|e| e.to_string())?;
        let run = fixture_run_id().lock().unwrap().clone();
        let mut errors = Vec::new();
        for role in [&self.roles.0, &self.roles.1, &self.roles.2] {
            let outcome: Result<(), String> = async {
                tr::heartbeat(&pool, &run).await?;
                let registered: (String, Option<i64>) = sqlx::query_as(
                    "SELECT run_id, oid FROM test_run_resources WHERE kind='role' AND name=$1"
                ).bind(role).fetch_one(&pool).await.map_err(|e| e.to_string())?;
                if registered.0 != run || registered.1.is_none() || tr::current_oid(&pool, "role", role).await? != registered.1 {
                    return Err("role ownership or identity mismatch".into());
                }
                // All identifiers are generated locally from a fixed prefix and numeric suffix.
                sqlx::raw_sql(&format!("REVOKE CONNECT ON DATABASE {} FROM {}; DROP ROLE {};", self.db_name, role, role))
                    .execute(&pool).await.map_err(|e| e.to_string())?;
                if tr::current_oid(&pool, "role", role).await?.is_some() {
                    return Err("role still exists after DROP".into());
                }
                let deleted = sqlx::query("DELETE FROM test_run_resources WHERE kind='role' AND name=$1 AND run_id=$2 AND oid=$3")
                    .bind(role).bind(&run).bind(registered.1).execute(&pool).await.map_err(|e| e.to_string())?;
                if deleted.rows_affected() != 1 { return Err("role registry archival failed".into()); }
                Ok(())
            }.await;
            if let Err(e) = outcome {
                errors.push(format!("{role}: {e}"));
            }
        }
        pool.close().await;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

async fn pubex_role(admin: &str, db: &str, role: &str, group: &str) -> String {
    use aorva_store::test_resources as tr;
    let pool = sqlx::PgPool::connect(&admin_base(admin)).await.unwrap();
    let run = fixture_run_id().lock().unwrap().clone();
    tr::record_resource_guarded(&pool, admin, &run, "role", role)
        .await
        .unwrap();
    assert!(
        tr::current_oid(&pool, "role", role)
            .await
            .unwrap()
            .is_none(),
        "refusing existing role"
    );
    // A synthetic disposable-cluster credential, unique to this generated role.
    // Never printed or included in result files.
    let base = admin_base(admin);
    let password = format!("session-{role}");
    assert!(
        role.len() <= 63
            && role
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    );
    assert!(
        db.len() <= 63
            && db
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    );
    assert!(matches!(
        group,
        "aorva_authenticator" | "aorva_publish" | "aorva_egress"
    ));
    sqlx::raw_sql(&format!("CREATE ROLE {role} LOGIN PASSWORD '{password}'; GRANT {group} TO {role}; GRANT CONNECT ON DATABASE {db} TO {role};"))
        .execute(&pool).await.unwrap();
    let authority = base.rsplit_once('/').unwrap().0;
    let url = format!("{authority}/{db}?user={role}&password={password}");
    tr::activate_now(&pool, "role", role).await;
    pool.close().await;
    url
}

async fn pubex_fixture(tag: &str) -> PubexFixture {
    let store_pair = connect_fresh().await;
    let store = store_pair.0;
    let admin = required_admin().unwrap();
    // Bind THIS experiment database's live OID in the registry (the shared
    // fixture's own lifecycle code is unchanged): the process-exit hook can
    // then tear the database down through the ONE destructive interface,
    // leaving no new residual resources behind the experiments.
    {
        let registry = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
            .await
            .unwrap();
        let run = fixture_run_id()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        aorva_store::test_resources::heartbeat(&registry, &run)
            .await
            .expect("fixture lease healthy");
        let owned_db: (String,) = sqlx::query_as("SELECT current_database()")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();
        aorva_store::test_resources::activate_now(&registry, "database", &owned_db.0).await;
        registry.close().await;
    }
    let (db_name,): (String,) = sqlx::query_as("SELECT current_database()")
        .fetch_one(store.pool_ref())
        .await
        .unwrap();
    // PostgreSQL identifiers are capped at 63 bytes: derive a short,
    // deterministic suffix from the fresh database name (unique per run)
    // instead of embedding its over-long registry ids.
    let short_suffix = pubex::short_tag(&db_name);
    let authority = PublicationAuthority::connect(&store);
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;
    // Charge the exposure the way the authoritative settlement does
    // (administratively seeded, disclosed in every row): the domain then
    // carries a nonzero spent_e/spent_d that NO publication-failure path
    // may refund.
    sqlx::raw_sql(
        "UPDATE privacy_domain SET spent_e = spent_e + 8000000000, \
         spent_d = spent_d + 6000000000000 WHERE id = 'population-v1'",
    )
    .execute(store.pool_ref())
    .await
    .unwrap();
    store.designate_ledger("aorva-main").await.unwrap();
    let seq = record_receipt(
        &store,
        &verifier_key,
        "job1",
        ART,
        &auth_id,
        &token_digest,
        1_700_000_000,
    )
    .await;
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator,
        },
    )
    .unwrap();
    ledger.commit_receipt(&seq).await.unwrap();
    ledger.checkpoint(1_700_005_000).await.unwrap();
    let model_bytes = hex(&[0xcdu8; 32]);
    let model_digest = sha256_hex(&model_bytes);
    sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
        .bind(&model_digest)
        .execute(store.pool_ref())
        .await
        .unwrap();
    authority
        .register_model_checkpoint("job1", &model_bytes)
        .await
        .unwrap();
    let (size, root) = root_size_of(&store, "aorva-main").await;
    // The AUTHENTICATOR restricted session accepts the checkpoint.
    let auth_role = format!("aorva_it_pbxk_{tag}_{short_suffix}");
    let auth_url = pubex_role(&admin, &db_name, &auth_role, "aorva_authenticator").await;
    let mut auth_conn = sqlx::PgConnection::connect(&auth_url).await.unwrap();
    pubex_assert_identity(&mut auth_conn, "aorva_authenticator").await;
    sqlx::query(
        "SELECT accept_verified_checkpoint('aorva-main', $1::bigint, $2::text, NULL::text)",
    )
    .bind(size)
    .bind(&root)
    .execute(&mut auth_conn)
    .await
    .unwrap();
    auth_conn.close().await.unwrap();
    // The PUBLISH restricted session mints the permit.
    let publish_role = format!("aorva_it_pbxp_{tag}_{short_suffix}");
    let publish_url = pubex_role(&admin, &db_name, &publish_role, "aorva_publish").await;
    let mut publish_conn = sqlx::PgConnection::connect(&publish_url).await.unwrap();
    pubex_assert_identity(&mut publish_conn, "aorva_publish").await;
    let (permit,): (String,) = sqlx::query_as("SELECT request_model_publication('job1', $1)")
        .bind(&model_digest)
        .fetch_one(&mut publish_conn)
        .await
        .unwrap();
    publish_conn.close().await.unwrap();
    // The EGRESS restricted session owns the byte path AND the
    // confirmation (migration 033's isolated grant matrix).
    let egress_role = format!("aorva_it_pbxe_{tag}_{short_suffix}");
    let egress_url = pubex_role(&admin, &db_name, &egress_role, "aorva_egress").await;
    PubexFixture {
        store,
        db_name,
        admin,
        publish_url,
        egress_url,
        roles: (auth_role, publish_role, egress_role),
        permit,
        model_bytes,
    }
}

async fn pubex_assert_identity(conn: &mut sqlx::PgConnection, group: &str) {
    let (name, member, superuser): (String, bool, bool) = sqlx::query_as(
        "SELECT session_user::text, pg_has_role(session_user, $1::name, 'MEMBER'), rolsuper FROM pg_roles WHERE rolname=session_user"
    ).bind(group).fetch_one(conn).await.unwrap();
    assert!(
        name.starts_with("aorva_it_pbx") && member && !superuser,
        "unexpected service identity"
    );
}

impl PubexFixture {
    /// The read-only durable post-state snapshot.
    async fn state(&self) -> serde_json::Value {
        let s = &self.store;
        let (disc,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM publication_disclosure WHERE permit_token = $1")
                .bind(&self.permit)
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        let workload_disc: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM publication_disclosure WHERE job='job1'")
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        let workload_permits: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM publication_permits WHERE job='job1'")
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        let egress: Option<(String,)> =
            sqlx::query_as("SELECT state FROM artifact_egress WHERE permit_token = $1")
                .bind(&self.permit)
                .fetch_optional(s.pool_ref())
                .await
                .unwrap();
        let permit_row: Option<(bool,)> =
            sqlx::query_as("SELECT consumed FROM publication_permits WHERE permit_token = $1")
                .bind(&self.permit)
                .fetch_optional(s.pool_ref())
                .await
                .unwrap();
        let (spent_e,): (String,) =
            sqlx::query_as("SELECT spent_e::text FROM privacy_domain WHERE id = 'population-v1'")
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        let (spent_d,): (String,) =
            sqlx::query_as("SELECT spent_d::text FROM privacy_domain WHERE id = 'population-v1'")
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        let (held_e,): (String,) =
            sqlx::query_as("SELECT held_e::text FROM privacy_domain WHERE id = 'population-v1'")
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        let (held_d,): (String,) =
            sqlx::query_as("SELECT held_d::text FROM privacy_domain WHERE id = 'population-v1'")
                .fetch_one(s.pool_ref())
                .await
                .unwrap();
        let verdict: Option<(String,)> = sqlx::query_as(
            "SELECT verdict FROM verification_receipt WHERE job_id = 'job1' \
             ORDER BY verified_at DESC, seq DESC LIMIT 1",
        )
        .fetch_optional(s.pool_ref())
        .await
        .unwrap();
        json!({
            "disclosure_record_count": disc,
            "egress_lifecycle_state": egress.map(|e| e.0).unwrap_or_else(|| "absent".into()),
            "permit_consumed_state": permit_row.map(|(consumed,)| consumed),
            "workload_disclosure_count": workload_disc,
            "workload_permit_count": workload_permits,
            "accounting_held_spent": {
                "held_e": held_e, "held_d": held_d,
                "spent_e": spent_e, "spent_d": spent_d,
            },
            "effective_receipt_verdict": verdict.map(|v| v.0).unwrap_or_else(|| "absent".into()),
        })
    }

    /// A fresh autocommit EGRESS-identity connection.
    async fn egress_conn(&self) -> sqlx::PgConnection {
        let mut conn = sqlx::PgConnection::connect(&self.egress_url)
            .await
            .expect("egress session");
        pubex_assert_identity(&mut conn, "aorva_egress").await;
        conn
    }

    /// Confirm. The confirmation reporter is the EGRESS service identity:
    /// migration 033's isolated grant matrix holds exactly one service
    /// authority per operation and grants confirm_egress to aorva_egress.
    async fn confirm(&self) -> sqlx::Result<()> {
        let mut eg = self.egress_conn().await;
        sqlx::query("SELECT confirm_egress('job1', $1)")
            .bind(&self.permit)
            .execute(&mut eg)
            .await
            .map(|_| ())
    }

    /// Mint a second permit through the PUBLISH session (the F13-C
    /// re-publication attempt after revocation).
    async fn second_permit(&self) -> sqlx::Result<String> {
        let mut publish = sqlx::PgConnection::connect(&self.publish_url)
            .await
            .expect("publish session");
        let model_digest = sha256_hex(&self.model_bytes);
        sqlx::query_as::<_, (String,)>("SELECT request_model_publication('job1', $1)")
            .bind(model_digest)
            .fetch_one(&mut publish)
            .await
            .map(|r| r.0)
    }

    /// Record a newer verifier-signed adverse receipt (administrative
    /// session, authenticated content; disclosed in every results row).
    async fn revoke(&self) -> u64 {
        let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
        pubex_record_verdict(&self.store, &verifier_key, "revoked", 1_700_100_000).await;
        1_700_100_000
    }

    /// Attempt disclosure with the ORIGINAL permit (autocommit, egress
    /// identity); returns the raw sqlx outcome so the refusal reason is
    /// captured verbatim.
    async fn attempt_egress(&self) -> Result<(String,), sqlx::Error> {
        let mut conn = self.egress_conn().await;
        sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'egress-service')")
            .bind(&self.permit)
            .fetch_one(&mut conn)
            .await
    }

    /// Attempt disclosure inside an explicit transaction (roll the refusal
    /// back afterwards).
    async fn attempt_egress_tx(&self) -> Result<(String,), sqlx::Error> {
        use sqlx::Connection as _;
        let mut conn = self.egress_conn().await;
        let mut tx = conn.begin().await.expect("egress transaction");
        let outcome = sqlx::query_as::<_, (String,)>(
            "SELECT record_model_disclosure('job1', $1, 'egress-service')",
        )
        .bind(&self.permit)
        .fetch_one(&mut *tx)
        .await;
        tx.rollback()
            .await
            .expect("rollback refused egress transaction");
        outcome
    }

    /// The SHARED refusal-capture adapter (review 29, phase 5): one path for
    /// every no-transmission scenario. It runs the egress attempt through the
    /// EGRESS identity, captures the verbatim refusal, and gives the receiver
    /// a controlled zero-byte close (the adapter never forwards on a refusal -
    /// TEST DISCIPLINE, distinct from the guarantee PostgreSQL enforces: the
    /// disclosure statement rolled back inside its own transaction).
    async fn attempt_and_capture(&self, receiver: &mut pubex::Receiver) -> String {
        let refusal = match self.attempt_egress_tx().await {
            Err(e) => pubex_rejection(&e),
            Ok(_) => "egress unexpectedly succeeded".to_string(),
        };
        pubex::Sender::connect(receiver.port).interrupt();
        refusal
    }

    /// Freeze the domain (administrative fixture setup, disclosed in the row).
    async fn freeze_domain(&self) {
        sqlx::raw_sql("UPDATE privacy_domain SET frozen = true WHERE id = 'population-v1'")
            .execute(self.store.pool_ref())
            .await
            .unwrap();
    }

    /// Mint a receipt at an EXPLICIT verified_at (the newer-PASS control).
    async fn record_pass_at(&self, verified_at: u64) {
        let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
        pubex_record_verdict(&self.store, &verifier_key, "pass", verified_at).await;
    }

    fn scratch(&self, stage: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aorva_pubex_{}_{}", stage, self.db_name));
        std::fs::create_dir(&dir).expect("fresh receiver scratch directory");
        dir
    }
}

/// Record a verifier-signed receipt with an explicit verdict through the
/// store's authoritative signed-receipt API (content authenticated with the
/// verifier key; the recording session is administrative and disclosed).
async fn pubex_record_verdict(
    store: &Store,
    verifier_key: &ed25519_dalek::SigningKey,
    verdict: &str,
    verified_at: u64,
) {
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: "ledger-auth-1".into(),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: ART.into(),
        epsilon_fixed: 8_000_000_000,
        job: "job1".into(),
        token_digest: "0".repeat(64),
        verifier_id: "ledger-verifier".into(),
        verified_at,
        verdict: verdict.into(),
        version: 1,
    };
    let (_canonical, envelope) =
        aorva_store::signing::receipt_envelope_for_test(verifier_key, &payload);
    store.record_signed_receipt(&envelope).await.unwrap();
}

/// Per-scenario metadata common to every row.
fn pubex_metadata(row: &mut PubexRow, sha: &str, postgre_version: &str) {
    row.set("source_commit", json!(sha));
    row.set("harness_revision", json!("pubex-harness-v2"));
    row.set("harness_sha256", json!(pubex::harness_hash()));
    row.set("postgres_version", json!(postgre_version));
    row.set("fixture_seeded_administratively", json!(true));
    row.set("service_identities", json!({
        "acceptance": "aorva_authenticator (restricted session)",
        "permit": "aorva_publish (restricted session)",
        "disclosure": "aorva_egress (restricted session)",
        "confirm": "aorva_egress (restricted session; per migration 033's isolated grant matrix)",
        "receipt_recording": "administrative session; verifier-signed content",
        "post_state_inspection": "administrative (read-only)",
    }));
}

/// The rejection reason of a SQL outcome, if any.
fn pubex_rejection(err: &sqlx::Error) -> String {
    match err {
        sqlx::Error::Database(db) => db.message().to_string(),
        other => format!("{other}"),
    }
}

/// Parse the receiver's final "RECV <bytes> <sha256>" line.
fn pubex_parse_recv(line: &str) -> (usize, String) {
    let mut parts = line.split_whitespace();
    let _ = parts.next(); // "RECV"
    let n = parts
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX);
    let digest = parts.next().unwrap_or("").to_string();
    (n, digest)
}

use pubex::json; // (macro re-export)

/// Archive a row and register failures.
fn pubex_archive(row: PubexRow, failures: &mut Vec<String>) {
    let mut row = row;
    let before = row.0["state_before"].clone();
    let after = row.0["state_after"].clone();
    row.check(
        "accounting exposure unchanged (all scenarios)",
        before["accounting_held_spent"] == after["accounting_held_spent"],
        "accounting snapshot changed",
    );
    row.check(
        "original permit exists before and after",
        before["permit_consumed_state"] == false && after["permit_consumed_state"].is_boolean(),
        "permit absent or initially consumed",
    );
    row.check(
        "no additional workload disclosure",
        after["workload_disclosure_count"] == after["disclosure_record_count"],
        "unexpected additional disclosure",
    );
    row.check(
        "exactly one workload permit before and after",
        before["workload_permit_count"] == 1 && after["workload_permit_count"] == 1,
        "unexpected permit count",
    );
    let no_egress = matches!(
        row.0["scenario_id"].as_str().unwrap(),
        "F11-A" | "F11-B" | "F12-A" | "F13-A"
    );
    if no_egress {
        row.check(
            "no durable egress lifecycle on rollback/refusal",
            after["egress_lifecycle_state"] == "absent"
                && after["disclosure_record_count"] == 0
                && after["permit_consumed_state"] == false,
            "unexpected durable egress state",
        );
    }
    let expected_verdict = if row.0["scenario_id"].as_str().unwrap().starts_with("F13") {
        "revoked"
    } else {
        "pass"
    };
    row.check(
        "effective receipt verdict",
        after["effective_receipt_verdict"] == expected_verdict,
        "unexpected final verdict",
    );
    let mut value = row.0;
    value["actual_outcome"] = json!({"receiver_bytes": value["receiver_byte_count"], "receiver_digest": value["received_artifact_digest"], "durable_state": after, "rejection_reason": value["rejection_reason"]});
    value["assertion_result"] = if row.1 { json!("FAIL") } else { json!("PASS") };
    if row.1 {
        value["classification"] = json!("FAIL");
    }
    let id = value["scenario_id"].as_str().unwrap_or("?").to_string();
    if row.1 {
        failures.push(id.clone());
    }
    pubex::put(&id, value);
}

/// Deterministic driver for F11–F13. One database per scenario. Explicit
/// rollbacks and socket closes simulate interruptions, not killed processes.
/// A panic can leave an incomplete run; only a complete marker plus nine
/// new successful rows counts as a completed experimental generation.
#[tokio::test]
async fn publication_boundary_experiments() {
    let git_sha = pubex::git("rev-parse", "HEAD");
    pubex::begin(&git_sha);
    let Some(admin_url) = required_admin() else {
        // Fail closed: this suite must never silently skip on a missing
        // database. A running cluster is part of the experiment contract
        // (AORVA_REQUIRE_DB gates the whole workspace).
        panic!(
            "DATABASE_URL not set: the publication-boundary experiments require a disposable PostgreSQL cluster"
        );
    };
    let pg_version: String = sqlx::query_scalar("SELECT current_setting('server_version')")
        .fetch_one(
            &sqlx::PgPool::connect(&admin_base(&admin_url))
                .await
                .unwrap(),
        )
        .await
        .expect("PostgreSQL server version");
    let sha = git_sha.clone();
    let mut failures: Vec<String> = Vec::new();

    // ------------------------------------------------------------- F11-A --
    // The UNSAFE comparator: forward-before-commit, then roll back. The
    // receiver CAN retain artifact bytes the database never durably
    // records. This pattern exists ONLY inside this experiment.
    {
        let fixture = pubex_fixture("f11a").await;
        let mut row = PubexRow::new(
            "F11-A",
            json!(["OBSERVED_LIMITATION (unsafe comparator)", "receiver retains the full artifact; disclosure_record_count == 0; permit NOT consumed; accounting unchanged"]),
            "OBSERVED_LIMITATION",
            "intentionally unsafe experimental comparator (forward BEFORE commit); no production-facing interface transfers through this pattern",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!(
                "BEGIN; record_model_disclosure; FORWARD 2 frames + END; receiver ACKs; ROLLBACK"
            ),
        );
        let expected_digest = sha256_hex(&fixture.model_bytes);
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f11a"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        let mut eg = fixture.egress_conn().await;
        let mut tx = eg.begin().await.unwrap();
        let (bytes,): (String,) =
            sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'experiments-egress')")
                .bind(&fixture.permit)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let payload = pubex::unhex(&bytes);
        assert_eq!(sha256_hex(&bytes), sha256_hex(&fixture.model_bytes));
        row.set("egress_return_digest", json!(sha256_hex(&bytes)));
        assert_eq!(
            bytes, fixture.model_bytes,
            "the disclosure returns the registered bytes"
        );
        row.set(
            "commit_or_rollback_outcome",
            json!("transaction open with returned bytes; forwarded BEFORE commit; then ROLLBACK"),
        );
        row.set(
            "actual_outcome",
            json!("the receiver retained the full artifact while the database holds no disclosure record (the unsafe comparator's documented hazard)"),
        );
        let mut sender = pubex::Sender::connect(receiver.port);
        let acked =
            sender.frame(&payload[..16]).is_some() && sender.frame(&payload[16..]).is_some();
        assert_eq!(sender.frame(&[]), Some(0)); // END frame
        let final_line = receiver.final_line();
        drop(sender);
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        tx.rollback().await.unwrap();
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "the unsafe comparator forwarded the FULL artifact before commit",
            acked && rec_bytes == payload.len() && rec_digest == expected_digest,
            &format!("forwarded={acked} received={rec_bytes} digest={rec_digest}"),
        );
        row.check(
            "zero durable disclosure records after the rollback",
            after["disclosure_record_count"] == 0,
            &after["disclosure_record_count"].to_string(),
        );
        row.check(
            "permit NOT consumed (the rollback reverted the consumption)",
            after["permit_consumed_state"] == false,
            &after["permit_consumed_state"].to_string(),
        );
        row.check(
            "no committed egress lifecycle record for the aborted attempt",
            after["egress_lifecycle_state"] == "absent",
            &after["egress_lifecycle_state"].to_string(),
        );
        row.check(
            "accounting exposure unchanged",
            after["accounting_held_spent"] == before["accounting_held_spent"],
            "held/spent values differ across the rollback",
        );
        eg.close().await.unwrap();
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F11-B --
    // Commit-before-forwarding discipline: buffer the returned bytes and
    // roll back WITHOUT forwarding them.
    {
        let fixture = pubex_fixture("f11b").await;
        let mut row = PubexRow::new(
            "F11-B",
            json!(["PASS", "receiver byte count 0; no committed disclosure; no egress lifecycle record; permit consumption rolled back; accounting unchanged"]),
            "PASS",
            "the commit-before-forwarding discipline rolls back cleanly when the transfer never starts",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!("BEGIN; record_model_disclosure (bytes buffered internally); ROLLBACK; no forwarding"),
        );
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f11b"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        let mut eg = fixture.egress_conn().await;
        let mut tx = eg.begin().await.unwrap();
        let (bytes,): (String,) =
            sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'experiments-egress')")
                .bind(&fixture.permit)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(sha256_hex(&bytes), sha256_hex(&fixture.model_bytes));
        row.set("egress_return_digest", json!(sha256_hex(&bytes)));
        row.set(
            "commit_or_rollback_outcome",
            json!("ROLLED BACK before any forwarding"),
        );

        row.set(
            "actual_outcome",
            json!("no external receipt; the database holds no trace of the aborted attempt"),
        );
        tx.rollback().await.unwrap();
        // Adapter interrupted: the stream is dropped with no frames sent.
        pubex::Sender::connect(receiver.port).interrupt();
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "receiver byte count is zero",
            rec_bytes == 0,
            &format!("received {rec_bytes} bytes"),
        );
        row.check(
            "no committed disclosure record remains",
            after["disclosure_record_count"] == 0,
            &after["disclosure_record_count"].to_string(),
        );
        row.check(
            "no committed egress lifecycle record for the aborted attempt",
            after["egress_lifecycle_state"] == "absent",
            &after["egress_lifecycle_state"].to_string(),
        );
        row.check(
            "permit consumption rolled back",
            after["permit_consumed_state"] == false,
            &after["permit_consumed_state"].to_string(),
        );
        row.check(
            "accounting exposure unchanged",
            after["accounting_held_spent"] == before["accounting_held_spent"],
            "held/spent values differ across the rollback",
        );
        eg.close().await.unwrap();
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F11-C --
    // The positive control: commit BEFORE forwarding; confirm after the
    // receiver's acknowledgement.
    {
        let fixture = pubex_fixture("f11c").await;
        let mut row = PubexRow::new(
            "F11-C",
            json!(["PASS", "full artifact received with matching digest; durable disclosure state; permit consumed; confirmed_delivery recorded only after the receiver acknowledgement"]),
            "PASS",
            "the trusted service path: the authoritative egress transaction commits before any byte leaves",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!("BEGIN; record_model_disclosure; COMMIT; FORWARD frames+END; receiver ACK; confirm_egress after acknowledgement"),
        );
        let expected_digest = sha256_hex(&fixture.model_bytes);
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f11c"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        let mut eg = fixture.egress_conn().await;
        let mut tx = eg.begin().await.unwrap();
        let (bytes,): (String,) =
            sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'experiments-egress')")
                .bind(&fixture.permit)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let payload = pubex::unhex(&bytes);
        assert_eq!(sha256_hex(&bytes), sha256_hex(&fixture.model_bytes));
        row.set("egress_return_digest", json!(sha256_hex(&bytes)));
        tx.commit().await.unwrap();
        row.set(
            "commit_or_rollback_outcome",
            json!("COMMITTED before forwarding"),
        );

        row.set(
            "actual_outcome",
            json!(
                "the confirmed delivery is only recorded after the receiver's last acknowledgement"
            ),
        ); // The receiver's per-frame ACKs are the forwarding barriers.
        let mut sender = pubex::Sender::connect(receiver.port);
        let acked =
            sender.frame(&payload[..16]).is_some() && sender.frame(&payload[16..]).is_some();
        assert_eq!(sender.frame(&[]), Some(0)); // END frame
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        assert_eq!(
            bytes, fixture.model_bytes,
            "the disclosure returns the registered bytes"
        );
        // Confirmation only AFTER the receiver completed (final RECV read).
        assert!(
            acked && rec_bytes == payload.len() && rec_digest == expected_digest,
            "receiver did not acknowledge complete matching artifact"
        );
        let confirmed = fixture.confirm().await;
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "full artifact received with the expected digest",
            acked && rec_bytes == payload.len() && rec_digest == expected_digest,
            &format!("forwarded={acked} received={rec_bytes} digest={rec_digest}"),
        );
        row.check(
            "durable disclosure state exists",
            after["disclosure_record_count"] == 1,
            &after["disclosure_record_count"].to_string(),
        );
        row.check(
            "permit is consumed",
            after["permit_consumed_state"] == true,
            &after["permit_consumed_state"].to_string(),
        );
        row.check(
            "confirmation recorded only after the receiver acknowledgement",
            confirmed.is_ok() && after["egress_lifecycle_state"] == "confirmed_delivery",
            &format!(
                "confirm={:?} lifecycle={}",
                confirmed.as_ref().err(),
                after["egress_lifecycle_state"]
            ),
        );
        eg.close().await.unwrap();
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F12-A --
    // Interrupted BEFORE the authoritative egress commit.
    {
        let fixture = pubex_fixture("f12a").await;
        let mut row = PubexRow::new(
            "F12-A",
            json!(["PASS", "receiver byte count 0; permit NOT consumed; no disclosure records; no egress lifecycle records; accounting exposure unchanged"]),
            "PASS",
            "an interruption before the authoritative commit leaves no database trace: the caller transaction is rolled back wholesale",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!("BEGIN; record_model_disclosure (bytes buffered); simulated interruption: ROLLBACK, no forwarding"),
        );
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f12a"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        let mut eg = fixture.egress_conn().await;
        let mut tx = eg.begin().await.unwrap();
        let (bytes,): (String,) =
            sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'experiments-egress')")
                .bind(&fixture.permit)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(sha256_hex(&bytes), sha256_hex(&fixture.model_bytes));
        row.set("egress_return_digest", json!(sha256_hex(&bytes)));
        // The deterministic interruption point: the adapter drops the
        // transaction without commit and never forwards.
        tx.rollback().await.unwrap();
        pubex::Sender::connect(receiver.port).interrupt();
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set(
            "commit_or_rollback_outcome",
            json!("ROLLED BACK at the interruption point"),
        );

        row.set(
            "actual_outcome",
            json!("pre-commit interruption leaves no egress trace; external receipt count zero"),
        );
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "receiver byte count is zero",
            rec_bytes == 0,
            &format!("received {rec_bytes} bytes"),
        );
        row.check(
            "permit consumption remained zero",
            after["permit_consumed_state"] == false,
            &after["permit_consumed_state"].to_string(),
        );
        row.check(
            "no disclosure records",
            after["disclosure_record_count"] == 0,
            &after["disclosure_record_count"].to_string(),
        );
        row.check(
            "no egress lifecycle records",
            after["egress_lifecycle_state"] == "absent",
            &after["egress_lifecycle_state"].to_string(),
        );
        row.check(
            "accounting exposure unchanged",
            after["accounting_held_spent"] == before["accounting_held_spent"],
            "held/spent values differ across the interruption",
        );
        eg.close().await.unwrap();
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F12-B --
    // Interrupted AFTER the authoritative commit, BEFORE forwarding.
    {
        let fixture = pubex_fixture("f12b").await;
        let mut row = PubexRow::new(
            "F12-B",
            json!(["OBSERVED_LIMITATION (conservative bookkeeping)", "the database conservatively represents the potentially disclosed artifact (disclosure + transfer_started + permit consumed) while ZERO external bytes were received; the state is potential disclosure, NOT confirmed delivery"]),
            "OBSERVED_LIMITATION",
            "the authoritative commit precedes the physical transfer by design; an adapter interruption between the two leaves the durable state potentially-disclosed until verification or reconciliation resolves it",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!("BEGIN; record_model_disclosure; COMMIT; simulated interruption: no forwarding"),
        );
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f12b"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        let mut eg = fixture.egress_conn().await;
        let mut tx = eg.begin().await.unwrap();
        let (bytes,): (String,) =
            sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'experiments-egress')")
                .bind(&fixture.permit)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(sha256_hex(&bytes), sha256_hex(&fixture.model_bytes));
        row.set("egress_return_digest", json!(sha256_hex(&bytes)));
        tx.commit().await.unwrap();
        row.set(
            "commit_or_rollback_outcome",
            json!("COMMITTED; transfer interrupted before any byte"),
        );

        row.set("actual_outcome", json!("zero external bytes; the durable state conservatively marks the artifact potentially disclosed (transfer_started) until verification or reconciliation")); // Simulated interruption: no payload is forwarded.
        pubex::Sender::connect(receiver.port).interrupt();
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "zero external bytes received",
            rec_bytes == 0,
            &format!("received {rec_bytes} bytes"),
        );
        row.check(
            "the database conservatively represents the potentially disclosed artifact",
            after["disclosure_record_count"] == 1
                && after["egress_lifecycle_state"] == "transfer_started"
                && after["permit_consumed_state"] == true,
            &format!(
                "disclosure={} lifecycle={} permit={}",
                after["disclosure_record_count"],
                after["egress_lifecycle_state"],
                after["permit_consumed_state"]
            ),
        );
        row.check(
            "the state is NOT confirmed delivery",
            after["egress_lifecycle_state"] != "confirmed_delivery",
            &after["egress_lifecycle_state"].to_string(),
        );
        row.check(
            "accounting exposure unchanged",
            after["accounting_held_spent"] == before["accounting_held_spent"],
            "held/spent values differ across the interruption",
        );
        eg.close().await.unwrap();
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F12-C --
    // Interrupted DURING the external transmission (prefix delivered, then
    // the adapter drops the stream).
    {
        let fixture = pubex_fixture("f12c").await;
        let mut row = PubexRow::new(
            "F12-C",
            json!(["PASS", "the prefix is received and ACKed; the lifecycle remains transfer_started; no confirmation recorded; the permit stays consumed (no refund of privacy expenditure)"]),
            "PASS",
            "incomplete delivery is NOT recorded as confirmed delivery by the experimental adapter; the privacy charge is not refunded",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!("BEGIN; record_model_disclosure; COMMIT; FORWARD prefix frame; ACK; INTERRUPT mid-transfer"),
        );
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f12c"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        let mut eg = fixture.egress_conn().await;
        let mut tx = eg.begin().await.unwrap();
        let (bytes,): (String,) =
            sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'experiments-egress')")
                .bind(&fixture.permit)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let payload = pubex::unhex(&bytes);
        assert_eq!(sha256_hex(&bytes), sha256_hex(&fixture.model_bytes));
        row.set("egress_return_digest", json!(sha256_hex(&bytes)));
        tx.commit().await.unwrap();
        row.set(
            "commit_or_rollback_outcome",
            json!("COMMITTED; transfer interrupted after the prefix"),
        );

        row.set("actual_outcome", json!("the 7-byte prefix stays transfer_started and is NEVER recorded as confirmed delivery; the permit remains consumed (no refund of privacy expenditure)")); // The prefix frame (first 7 bytes), acked by the receiver, then the
                                                                                                                                                                                                  // deterministic interruption: the stream is dropped WITHOUT the END
                                                                                                                                                                                                  // frame.
        let mut sender = pubex::Sender::connect(receiver.port);
        let prefix_ack = sender.frame(&payload[..7]);
        sender.interrupt();
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        let prefix_hex = hex(&payload[..7]);
        let prefix_digest = sha256_hex(&prefix_hex);
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.set("received_prefix_digest", json!(prefix_digest.clone()));
        row.check(
            "the expected prefix (7 bytes) was received and acked before the interruption",
            prefix_ack == Some(7) && rec_bytes == 7,
            &format!("prefix_ack={prefix_ack:?} received={rec_bytes}"),
        );
        row.check(
            "the received prefix digest matches the transmitted prefix",
            rec_digest == prefix_digest,
            &format!("received_digest={rec_digest} expected_prefix_digest={prefix_digest}"),
        );
        row.check(
            "the artifact is NOT confirmed as delivered",
            after["egress_lifecycle_state"] == "transfer_started",
            &after["egress_lifecycle_state"].to_string(),
        );
        row.check(
            "no confirmation was recorded by the adapter",
            after["egress_lifecycle_state"] != "confirmed_delivery",
            &after["egress_lifecycle_state"].to_string(),
        );
        row.check(
            "the permit stays consumed: no refund of privacy expenditure after publication failure",
            after["permit_consumed_state"] == true
                && after["accounting_held_spent"] == before["accounting_held_spent"],
            &format!(
                "permit={} accounting_delta={}",
                after["permit_consumed_state"],
                after["accounting_held_spent"] != before["accounting_held_spent"]
            ),
        );
        eg.close().await.unwrap();
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F13-A --
    // Revocation BEFORE the authoritative egress: the original permit must
    // be refused for the policy reason, with zero external bytes and no
    // new disclosure records.
    {
        let fixture = pubex_fixture("f13a").await;
        let mut row = PubexRow::new(
            "F13-A",
            json!(["PASS", "egress refused with the policy reason 'receipt CHANGED since the permit was issued'; receiver receives zero bytes; no new disclosure record; permit unconsumed; accounting unchanged"]),
            "PASS",
            "revocation enforcement at the disclosure point; narrowed by review 29: the refusal mechanism is the permit's BOUND RECEIPT CHANGE (any newer accepted receipt of the frame, verdict-independent), and an unrelated authentication or database error would NOT satisfy this control",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!("permit issued; newer authenticated adverse receipt COMMITTED; egress attempted (autocommit) and refused; second attempt inside an explicit transaction also refused"),
        );
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f13a"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        // 1. Issue the permit (fixture). 2. Record the newer adverse receipt.
        let revoked_at = fixture.revoke().await;
        // 3. Confirm the revocation transaction has committed (the state
        //    snapshot reflects the committed verdict).
        let after_revoke = fixture.state().await;
        row.set("state_after_revocation", after_revoke.clone());
        row.check(
            "revocation committed before egress",
            after_revoke["effective_receipt_verdict"] == "revoked",
            "revocation not observed",
        );
        // 4. Attempt egress with the ORIGINAL permit (autocommit, egress
        //    identity) and capture the ACTUAL refusal reason.
        let refusal = fixture.attempt_egress().await;
        let refusal_db = match &refusal {
            Err(e) => pubex_rejection(e),
            Ok(_) => "egress unexpectedly succeeded".to_string(),
        };
        // A second, transaction-scoped attempt (the adapter path): the same
        // refusal must hold inside an explicit transaction.
        let refusal_tx = match fixture.attempt_egress_tx().await {
            Err(e) => pubex_rejection(&e),
            Ok(_) => "egress unexpectedly succeeded in tx".to_string(),
        };
        row.set(
            "commit_or_rollback_outcome",
            json!({"autocommit_refusal": refusal_db, "explicit_tx_refusal": refusal_tx, "revoked_receipt_verified_at": revoked_at}),
        );
        row.set("actual_outcome", json!("the original permit's disclosure is refused for the policy reason with zero external bytes and no new disclosure records"));
        // The adapter NEVER transmits after the refusal.
        pubex::Sender::connect(receiver.port).interrupt();
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set(
            "rejection_reason",
            json!({"autocommit": refusal_db, "explicit_tx": refusal_tx}),
        );
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "egress is refused for the expected POLICY reason (not an unrelated error)",
            refusal.is_err() && refusal_db == pubex::REVOKED && refusal_tx == pubex::REVOKED,
            &format!("autocommit={refusal_db} explicit_tx={refusal_tx}"),
        );
        row.check(
            "receiver receives zero bytes",
            rec_bytes == 0,
            &format!("received {rec_bytes} bytes"),
        );
        row.check(
            "no new disclosure record is created",
            after["disclosure_record_count"] == 0,
            &after["disclosure_record_count"].to_string(),
        );
        row.check(
            "the permit remains unconsumed",
            after["permit_consumed_state"] == false,
            &after["permit_consumed_state"].to_string(),
        );
        row.check(
            "accounting exposure is unchanged",
            after["accounting_held_spent"] == before["accounting_held_spent"],
            "held/spent values differ after the refused egress",
        );
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F13-B --
    // Revocation AFTER the authoritative egress commit, BEFORE forwarding.
    // The highest-priority question: can bytes still be delivered after the
    // revocation when the authoritative transaction committed first?
    {
        let fixture = pubex_fixture("f13b").await;
        let mut row = PubexRow::new(
            "F13-B",
            json!(["OBSERVED_LIMITATION (authoritative decision-time eligibility)", "the authoritative egress commit precedes revocation, so the bytes ARE deliverable to the receiver afterwards; the lifecycle stays transfer_started (revocation does not flip it) and confirm afterwards remains accepted; the implementation provides a decision-linearisation guarantee, NOT continuous eligibility through physical transmission"]),
            "OBSERVED_LIMITATION",
            "no extra eligibility check was added and the protocol was not modified: behaviour is recorded as observed; the disclosed artifact was physically transmitted to the research receiver in this experiment",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!("BEGIN; record_model_disclosure; COMMIT; PAUSE (explicit barrier); newer adverse receipt COMMITTED in a separate transaction; RESUME forwarding frames+END; receiver ACK; confirm attempt afterwards"),
        );
        let expected_digest = sha256_hex(&fixture.model_bytes);
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f13b"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        // Commit the authoritative egress (pre-revocation).
        let mut eg = fixture.egress_conn().await;
        let mut tx = eg.begin().await.unwrap();
        let (bytes,): (String,) =
            sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'experiments-egress')")
                .bind(&fixture.permit)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let payload = pubex::unhex(&bytes);
        assert_eq!(sha256_hex(&bytes), sha256_hex(&fixture.model_bytes));
        row.set("egress_return_digest", json!(sha256_hex(&bytes)));
        tx.commit().await.unwrap();
        row.set(
            "commit_or_rollback_outcome",
            json!(
                "egress COMMITTED before revocation; forwarding SUSPENDED at the explicit barrier"
            ),
        );
        // The explicit barrier: the revocation commits here, BETWEEN the
        // egress commit and any physical transmission.
        let revoked_at = fixture.revoke().await;
        let mid_state = fixture.state().await;
        row.set("state_at_revocation_commit", mid_state.clone());
        row.set("revoked_receipt_verified_at", json!(revoked_at));
        row.check(
            "revoked before forwarding",
            mid_state["effective_receipt_verdict"] == "revoked"
                && mid_state["egress_lifecycle_state"] == "transfer_started"
                && mid_state["disclosure_record_count"] == 1
                && mid_state["permit_consumed_state"] == true,
            "unexpected mid-state",
        );
        // Resume the forwarding operation.
        let mut sender = pubex::Sender::connect(receiver.port);
        let acked = sender.frame(&payload).is_some();
        assert_eq!(sender.frame(&[]), Some(0)); // END frame
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        // A confirm attempt afterwards records what the trusted reporter saw.
        assert!(
            acked && rec_bytes == payload.len() && rec_digest == expected_digest,
            "receiver did not acknowledge complete matching artifact"
        );
        let confirmed = fixture.confirm().await;
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "post-revocation transmission delivers the full artifact to the receiver",
            acked && rec_bytes == payload.len() && rec_digest == expected_digest,
            &format!("forwarded={acked} received={rec_bytes} digest={rec_digest}"),
        );
        row.check(
            "revocation did not retroactively alter the pre-commit disclosure or lifecycle",
            after["disclosure_record_count"] == 1 && after["egress_lifecycle_state"] != "absent",
            &format!(
                "disclosure={} lifecycle={}",
                after["disclosure_record_count"], after["egress_lifecycle_state"]
            ),
        );
        row.check(
            "the permit remains consumed from the pre-revocation commit",
            after["permit_consumed_state"] == true,
            &after["permit_consumed_state"].to_string(),
        );
        row.set(
            "actual_outcome",
            json!("the full artifact WAS delivered after the intervening revocation because the authoritative commit preceded it; confirm afterwards also succeeded (the trusted reporter reports the external receipt)"),
        );
        row.set(
            "classification_finding",
            json!("authoritative decision-time eligibility; physical transmission-time eligibility is NOT enforced; conservative disclosure bookkeeping keeps the artifact accounted; physical transmission is trusted to the egress service"),
        );
        row.check(
            "confirmation after revocation succeeds",
            confirmed.is_ok() && after["egress_lifecycle_state"] == "confirmed_delivery",
            "confirmation failed or lifecycle wrong",
        );
        eg.close().await.unwrap();
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F13-C --
    // Revocation AFTER external delivery: delivered bytes cannot be
    // retracted and subsequent attempts are refused.
    {
        let fixture = pubex_fixture("f13c").await;
        let mut row = PubexRow::new(
            "F13-C",
            json!(["PASS", "the delivered artifact digest remains identical at the receiver; historical disclosure records remain intact; subsequent disclosure attempts are refused; the accounting charge is unchanged (no refund)"]),
            "PASS",
            "post-delivery revocation affects eligibility going forward; it cannot retract physically delivered bytes",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!("explicit committed egress; full transfer + receiver ACK; confirm after acknowledgement; newer adverse receipt COMMITTED; second egress attempt with the ORIGINAL permit; fresh permit mint attempted"),
        );
        let expected_digest = sha256_hex(&fixture.model_bytes);
        row.set(
            "expected_artifact_size",
            json!(fixture.model_bytes.len() / 2),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f13c"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        // 1. Complete a valid disclosure with explicit commit acknowledgement.
        let mut eg = fixture.egress_conn().await;
        let mut tx = eg.begin().await.unwrap();
        let (bytes,): (String,) =
            sqlx::query_as("SELECT record_model_disclosure('job1', $1, 'experiments-egress')")
                .bind(&fixture.permit)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(sha256_hex(&bytes), expected_digest);
        let payload = pubex::unhex(&bytes);
        row.set("egress_return_digest", json!(sha256_hex(&bytes)));
        tx.commit().await.unwrap();
        // 2. Full transfer; the receiver acknowledges every frame.
        let mut sender = pubex::Sender::connect(receiver.port);
        assert_eq!(sender.frame(&payload), Some(payload.len()));
        assert_eq!(sender.frame(&[]), Some(0)); // END frame
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        assert_eq!(rec_bytes, payload.len());
        assert_eq!(rec_digest, expected_digest);
        // 3. Confirm AFTER the receiver acknowledged successful receipt.
        fixture.confirm().await.unwrap();
        let delivered_state = fixture.state().await;
        row.set("state_after_delivery", delivered_state.clone());
        row.set(
            "actual_outcome",
            json!("delivered bytes persist at the receiver; the consumed permit's re-disclosure is refused (single-use) and a fresh permit is refused AT ISSUANCE by the authorisation-point release policy; the privacy charge is not refunded"),
        );
        // 4. Revoke eligibility AFTER the confirmed external delivery.
        let revoked_at = fixture.revoke().await;
        // 5. A subsequent disclosure attempt (same permit) is refused.
        let second_refusal = {
            let mut conn = fixture.egress_conn().await;
            match sqlx::query_as::<_, (String,)>(
                "SELECT record_model_disclosure('job1', $1, 'egress-service')",
            )
            .bind(&fixture.permit)
            .fetch_one(&mut conn)
            .await
            {
                Err(e) => pubex_rejection(&e),
                Ok(_) => "egress unexpectedly succeeded".to_string(),
            }
        };
        // 6. A fresh permit's disclosure is also refused for the policy
        //    reason (the fresh permit itself is minted when possible).
        let fresh = fixture.second_permit().await;
        let fresh_outcome = match fresh {
            Err(e) => json!({"fresh_permit": "issuance failed", "reason": pubex_rejection(&e)}),
            Ok(new_permit) => {
                let mut conn = fixture.egress_conn().await;
                match sqlx::query_as::<_, (String,)>(
                    "SELECT record_model_disclosure('job1', $1, 'egress-service')",
                )
                .bind(&new_permit)
                .fetch_one(&mut conn)
                .await
                {
                    Err(e) => json!({
                        "fresh_permit": "minted",
                        "disclosure_refusal_reason": pubex_rejection(&e),
                        "disclosure_refused": true
                    }),
                    Ok(_) => json!({"fresh_permit": "minted", "disclosure_refused": false}),
                }
            }
        };
        row.set(
            "commit_or_rollback_outcome",
            json!({
                "revoked_receipt_verified_at": revoked_at,
                "second_attempt_refusal": second_refusal.clone(),
                "fresh_permit_outcome": fresh_outcome.clone()
            }),
        );
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set(
            "rejection_reason",
            json!({"same_permit": second_refusal.clone(), "fresh_permit": fresh_outcome.clone()}),
        );
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest.clone()));
        let retained = receiver.retained_bytes();
        row.check(
            "receiver file remains identical after revocation",
            retained == payload,
            "receiver file differs",
        );
        row.check(
            "previously delivered bytes cannot be retracted (receiver digest matches the confirmed delivery)",
            rec_bytes == payload.len() && rec_digest == expected_digest,
            &format!("received={rec_bytes} digest={rec_digest} expected={expected_digest}"),
        );
        row.check(
            "historical disclosure records remain intact",
            after["disclosure_record_count"] == 1
                && after["workload_disclosure_count"] == 1
                && after["workload_permit_count"] == 1
                && after["egress_lifecycle_state"] == "confirmed_delivery",
            &after["disclosure_record_count"].to_string(),
        );
        row.check(
            "subsequent disclosure attempts are refused",
            second_refusal == pubex::CONSUMED
                && fresh_outcome["fresh_permit"] == "issuance failed"
                && fresh_outcome["reason"] == pubex::POLICY,
            &second_refusal,
        );
        row.check(
            "the privacy accounting charge remains unchanged",
            after["accounting_held_spent"] == delivered_state["accounting_held_spent"]
                && after["accounting_held_spent"] == before["accounting_held_spent"],
            "held/spent values changed after the revocation",
        );
        eg.close().await.unwrap();
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F14-A --
    // Domain freeze AFTER permit issuance: the authoritative current-
    // eligibility check at the disclosure point, isolated from the
    // revocation mechanism.
    {
        let fixture = pubex_fixture("f14a").await;
        let mut row = PubexRow::new(
            "F14-A",
            json!(["PASS", "the disclosure is refused for the exact eligibility reason (freeze stands); the permit remains unconsumed; no disclosure record; zero external bytes; accounting unchanged"]),
            "PASS",
            "isolates the authoritative current-eligibility re-check at the disclosure point (freeze; administrative domain state, disclosed)",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!(
                "permit issued; domain frozen (administrative fixture state); egress attempted inside an explicit transaction; ROLLBACK at the refusal"
            ),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f14a"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        fixture.freeze_domain().await;
        let refusal = fixture.attempt_and_capture(&mut receiver).await;
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set(
            "commit_or_rollback_outcome",
            json!("the disclosure statement rolled back at the refusal"),
        );
        row.set(
            "rejection_reason",
            json!({"autocommit": refusal, "explicit_tx": refusal}),
        );
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "egress refused for the exact eligibility reason (freeze stands)",
            refusal.contains("no longer release-eligible at the disclosure point"),
            &refusal,
        );
        row.check(
            "the permit remains unconsumed",
            after["permit_consumed_state"] == false,
            &after["permit_consumed_state"].to_string(),
        );
        row.check(
            "no additional disclosure record",
            after["disclosure_record_count"] == 0,
            &after["disclosure_record_count"].to_string(),
        );
        row.check(
            "receiver byte count is zero",
            rec_bytes == 0,
            &format!("received {rec_bytes} bytes"),
        );
        row.check(
            "accounting exposure unchanged",
            after["accounting_held_spent"] == before["accounting_held_spent"],
            "held/spent values differ",
        );
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }

    // ------------------------------------------------------------- F14-B --
    // The newer-PASS control: ANY newer accepted receipt changes the permit's
    // bound receipt (the receipt-change mechanism), independent of verdict.
    {
        let fixture = pubex_fixture("f14b").await;
        let mut row = PubexRow::new(
            "F14-B",
            json!(["PASS", "the disclosure is refused for the receipt-change reason with a NEWER PASS receipt; the permit remains unconsumed; no disclosure record; zero external bytes"]),
            "PASS",
            "isolates the receipt-change refusal mechanism: the permit binds an exact authoritative receipt; ANY newer accepted receipt of the frame (even a pass) changes the binding",
        );
        pubex_metadata(&mut row, &sha, &pg_version);
        row.set(
            "transaction_ordering",
            json!(
                "permit issued and bound to receipt R1; newer PASS accepted (R2); egress attempted inside an explicit transaction; ROLLBACK at the refusal"
            ),
        );
        let mut receiver = pubex::Receiver::spawn(fixture.scratch("f14b"));
        receiver.ready();
        let before = fixture.state().await;
        row.set("state_before", before.clone());
        // The newer PASS (evidence date +60 s; inside the acceptance ceiling).
        fixture.record_pass_at(1_700_000_060).await;
        let mid_state = fixture.state().await;
        row.set("state_after_newer_pass", mid_state.clone());
        row.check(
            "the newer PASS was accepted and is the effective verdict",
            mid_state["effective_receipt_verdict"] == "pass"
                && mid_state["permit_consumed_state"] == false,
            &format!(
                "verdict={} permit={}",
                mid_state["effective_receipt_verdict"], mid_state["permit_consumed_state"]
            ),
        );
        let refusal = fixture.attempt_and_capture(&mut receiver).await;
        let final_line = receiver.final_line();
        let (rec_bytes, rec_digest) = pubex_parse_recv(&final_line);
        let after = fixture.state().await;
        row.set("state_after", after.clone());
        row.set(
            "commit_or_rollback_outcome",
            json!("the disclosure statement rolled back at the refusal"),
        );
        row.set(
            "rejection_reason",
            json!({"autocommit": refusal, "explicit_tx": refusal}),
        );
        row.set("receiver_byte_count", json!(rec_bytes));
        row.set("received_artifact_digest", json!(rec_digest));
        row.check(
            "egress refused for the exact receipt-change reason",
            refusal.contains("authoritative audit-evidence receipt CHANGED"),
            &refusal,
        );
        row.check(
            "the permit remains unconsumed",
            after["permit_consumed_state"] == false,
            &after["permit_consumed_state"].to_string(),
        );
        row.check(
            "no additional disclosure record",
            after["disclosure_record_count"] == 0,
            &after["disclosure_record_count"].to_string(),
        );
        row.check(
            "receiver byte count is zero",
            rec_bytes == 0,
            &format!("received {rec_bytes} bytes"),
        );
        row.set(
            "classification_finding",
            json!("F13-A's refusal is the receipt-change mechanism: the permit binds an exact authoritative receipt hash; any newer accepted receipt of the frame (pass or adverse) changes the binding. Revocation is the verdict-change CASE of receipt change, not the mechanism itself"),
        );
        let cleanup = fixture.cleanup().await;
        row.set("restricted_login_names", json!({"authenticator": fixture.roles.0, "publish": fixture.roles.1, "egress": fixture.roles.2}));
        row.check(
            "restricted role cleanup succeeded",
            cleanup.is_ok(),
            cleanup
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("cleanup failed"),
        );
        receiver.cleanup();
        pubex_archive(row, &mut failures);
        drop(fixture);
    }
    pubex::finish(failures.is_empty());
    if failures.is_empty() {
        println!("publication_boundary_experiments: all 11 scenarios recorded PASS/OBSERVED_LIMITATION rows");
    }
    assert!(
        failures.is_empty(),
        "publication-boundary experiments recorded FAILED assertions for: {failures:?}"
    );
}
