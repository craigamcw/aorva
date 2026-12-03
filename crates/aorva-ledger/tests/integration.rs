//! Integration: authenticated receipts recorded by the store enter the
//! ledger ONLY through the authoritative receipt-derived append; signed
//! checkpoints are persisted with enforced identity; an independent auditor
//! verifies inclusion and detects appended history.

use aorva_ledger::{verify_inclusion, Ledger, LedgerIdentity, MerkleTree};
use aorva_store::Store;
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

fn fresh_name() -> String {
    format!(
        "aorva_l_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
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

/// Record one signed receipt through the store's verified ingestion and
/// return its authoritative identity (the globally unique receipt hash).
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
    let mut conn = sqlx::PgConnection::connect(&admin_base(&admin))
        .await
        .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .unwrap();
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
#[tokio::test]
async fn receipts_flow_into_verifiable_ledger_checkpoint() {
    let (store,) = connect_fresh().await;
    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;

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
    // Each racing drain hands back its own view of the three obligations;
    // delivery is idempotent, so both return the same stable leaf per
    // receipt. The durable truth: exactly three events, one per receipt,
    // no obligations surviving.
    assert_eq!(da.len(), 3);
    assert_eq!(db.len(), 3);
    let mut leaves: Vec<u64> = da.iter().map(|(_, l)| *l).collect();
    leaves.extend(db.iter().map(|(_, l)| *l));
    leaves.sort_unstable();
    assert_eq!(
        leaves,
        vec![0, 0, 1, 1, 2, 2],
        "idempotent delivery returns stable leaf indices"
    );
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
