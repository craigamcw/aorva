//! Integration: authenticated receipts recorded by the store enter the
//! ledger as canonical events; signed checkpoints commit the tree; an
//! independent auditor verifies inclusion and detects appended history.

use aorva_ledger::{verify_inclusion, Ledger, LedgerEvent, LedgerIdentity, MerkleTree};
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

/// Minimal committed fixture: the store's accounting state that a receipt
/// binds to (admin stand-in for the reconcile chain, which the store suite
/// covers).
async fn seed_committed_fixture(s: &Store) -> (String, String) {
    sqlx::raw_sql(
        "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
         VALUES ('job1', 'population-v1', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'policy-a', 8000000000, 6000000000000, 'committed', 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'ledger-auth-1', '0000000000000000000000000000000000000000000000000000000000000000');
         INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
         VALUES ('job1', 'committed', 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 8000000000, 6000000000000);",
    )
    .execute(s.pool_ref())
    .await
    .expect("seed committed fixture");
    ("ledger-auth-1".to_string(), "0".repeat(64))
}

#[tokio::test]
async fn receipts_flow_into_verifiable_ledger_checkpoint() {
    let Some(admin) = required_admin() else {
        return;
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

    let ledger_operator = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let verifier_key = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);

    let store = Store::connect_with_config(
        &url,
        4,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(
                &ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]).verifying_key(),
            ),
            verifier_vk_hex: Some(aorva_store::signing::vk_hex(&verifier_key.verifying_key())),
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
    let (auth_id, token_digest) = seed_committed_fixture(&store).await;

    // 1. Store-side receipt: signed by the verifier key anchored in the
    //    store's configuration; the store persists the receipt and the hash
    //    of its exact canonical bytes.
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: auth_id.clone(),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
        epsilon_fixed: 8_000_000_000,
        job: "job1".into(),
        token_digest: token_digest.clone(),
        verifier_id: "ledger-verifier".into(),
        verified_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        verdict: "pass".into(),
        version: 1,
    };
    let (_canonical, envelope) =
        aorva_store::signing::receipt_envelope_for_test(&verifier_key, &payload);
    store.record_signed_receipt(&envelope).await.unwrap();
    let receipt_hash: String =
        sqlx::query_scalar("SELECT receipt_hash FROM verification_receipt WHERE job_id = 'job1'")
            .fetch_one(store.pool_ref())
            .await
            .unwrap();

    // 2. Ledger: commit the receipt-existence event; the leaf payload is the
    //    SHA-256 of the canonical event bytes.
    let ledger = Ledger::connect(
        &store,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator: ledger_operator.clone(),
        },
    )
    .unwrap();
    let event = LedgerEvent::new(
        "job1",
        &payload.evidence_digest,
        &receipt_hash,
        1,
        payload.verified_at,
        "receipt-recorded",
    )
    .unwrap();
    let idx = ledger.commit(&event).await.unwrap();
    assert_eq!(idx, 0);

    // 3. Signed checkpoint at size 1.
    let checkpoint = ledger.checkpoint(1_700_000_000).await.unwrap();
    assert!(checkpoint.verify(&ledger_operator.verifying_key()).is_ok());
    assert_eq!(checkpoint.tree_size, 1);

    // 4. Independent auditor: re-hash the presented event bytes and verify
    //    inclusion against the trusted checkpoint root.
    let (leaf_payload,): (String,) = sqlx::query_as(
        "SELECT leaf_payload FROM ledger_events WHERE ledger_id = 'aorva-main' \
         AND leaf_index = 0",
    )
    .fetch_one(store.pool_ref())
    .await
    .unwrap();
    let mut payload_bytes = [0u8; 32];
    for (i, chunk) in leaf_payload.as_bytes().chunks(2).enumerate() {
        payload_bytes[i] =
            u8::from_str_radix(std::str::from_utf8(chunk).expect("hex payload"), 16).unwrap();
    }
    // The path is recomputed from the events as the ledger presents them.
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
        &payload_bytes,
        0,
        1,
        &proof,
        &checkpoint.root
    ));
    assert_eq!(payload_bytes, payloads[0]);

    // 5. Append another receipt event; the old checkpoint remains anchored at
    //    size 1 and a NEW checkpoint for the appended history has a
    //    different root and size: history visibly extends.
    let event2 = LedgerEvent::new(
        "job2",
        &hex32(0x0b),
        &hex32(0x0c),
        2,
        payload.verified_at + 5,
        "receipt-recorded",
    )
    .unwrap();
    ledger.commit(&event2).await.unwrap();
    let later = ledger.checkpoint(1_700_000_010).await.unwrap();
    assert_ne!(later.tree_size, checkpoint.tree_size);
    assert_ne!(later.root, checkpoint.root);
    assert!(later.verify(&ledger_operator.verifying_key()).is_ok());

    // 6. Negative: an auditor holding the SIZE-1 checkpoint detects a
    //    tampered event at index 0 (re-presented history fails to hash to
    //    the old root's leaf).
    let tampered_payload = {
        let mut p = payload_bytes;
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
