//! The positive RR path is reachable only in this disposable synthetic
//! harness. The published execution-disabled constraint is never changed.
use super::*;
use aorva_ledger::{Ledger, LedgerEvent, LedgerIdentity};
use aorva_store::signing::{self, rr};
use aorva_store::AdmissionOutcome;
use ed25519_dalek::Signer;
use serde_json::{json, Value};

fn receipt(chain: &RrChain, verdict: &str, epoch: u64) -> Value {
    let mut v: Value = serde_json::from_slice(&chain.evidence).unwrap();
    v["evidence_digest"] = json!(signing::digest_hex(&chain.evidence));
    v["verdict"] = json!(verdict);
    v["verified_at"] = json!(epoch);
    v["verifier_id"] = json!("test-verifier");
    v
}

fn signed(v: &Value, verifier: &SigningKey) -> (Vec<u8>, [u8; 64]) {
    let domain = if v["verdict"] == "pass" {
        rr::receipt::RECEIPT_DOMAIN
    } else {
        rr::receipt::admission::ADVERSE_DOMAIN
    };
    let bytes = format!("{domain}{v}").into_bytes();
    let sig = verifier.sign(&bytes).to_bytes();
    (bytes, sig)
}

async fn counts(s: &Store) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM verification_receipt WHERE job_id='rr'),          (SELECT count(*) FROM verification_adverse_journal WHERE job_id='rr'),          (SELECT count(*) FROM ledger_outbox o JOIN verification_receipt r USING(receipt_hash) WHERE r.job_id='rr'),          (SELECT count(*) FROM ledger_events e JOIN verification_receipt r USING(receipt_hash) WHERE r.job_id='rr')",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap()
}

async fn sql_receipt(
    store: &Store,
    job: &str,
    receipt: &[u8],
    sig: &[u8],
    key: &str,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT public.admit_rr_v2_receipt($1,$2,$3,$4)")
        .bind(job)
        .bind(receipt)
        .bind(sig)
        .bind(key)
        .fetch_one(store.pool_ref())
        .await
}

fn assert_sql_error(error: sqlx::Error, reason: &str) {
    assert_eq!(error.as_database_error().unwrap().message(), reason);
}

async fn assert_publication_denied(s: &Store, artifact: &[u8]) {
    let digest = signing::digest_hex(artifact);
    let mut registration = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_publish")
        .execute(&mut *registration)
        .await
        .unwrap();
    let registered: String =
        sqlx::query_scalar("SELECT public.register_model_checkpoint('rr', encode($1, 'hex'))")
            .bind(artifact)
            .fetch_one(&mut *registration)
            .await
            .unwrap();
    assert_eq!(registered, digest);
    registration.commit().await.unwrap();

    let snapshot = "SELECT (SELECT count(*) FROM publication_permits WHERE job='rr'), \
                    (SELECT count(*) FROM publication_disclosure WHERE job='rr'), \
                    (SELECT count(*) FROM artifact_egress WHERE job='rr')";
    let before: (i64, i64, i64) = sqlx::query_as(snapshot)
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(before, (0, 0, 0));
    let mut request = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_authenticator")
        .execute(&mut *request)
        .await
        .unwrap();
    let result: Result<String, _> =
        sqlx::query_scalar("SELECT public.request_model_publication('rr', $1)")
            .bind(&digest)
            .fetch_one(&mut *request)
            .await;
    assert_sql_error(
        result.unwrap_err(),
        "publication refused: the release policy does not authorise this workload at the authorisation point",
    );
    request.rollback().await.unwrap();
    let after: (i64, i64, i64) = sqlx::query_as(snapshot)
        .fetch_one(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(after, before);
}

async fn exercise(admin: &str, upgrade: bool) {
    let cap = rr::EPSILON_FIXED + 1;
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let config = aorva_store::StoreConfig {
        operator_vk_hex: signing::vk_hex(&operator.verifying_key()),
        verifier_vk_hex: Some(signing::vk_hex(&verifier.verifying_key())),
    };
    let key = config.verifier_vk_hex.as_ref().unwrap();
    let (db, s) = if upgrade {
        let url = legacy_snapshot(admin, 41).await;
        let s = Store::connect_with_config(&url, 4, &config).await.unwrap();
        for (version, sql) in Store::published_migrations()
            .iter()
            .filter(|(v, _)| *v <= 41)
        {
            sqlx::query("UPDATE schema_migrations SET checksum=$1 WHERE version=$2")
                .bind(signing::digest_hex(sql.as_bytes()))
                .bind(version)
                .execute(s.pool_ref())
                .await
                .unwrap();
        }
        s.seed(cap + RES_E, RES_D, POLICY).await.unwrap();
        (url.rsplit_once('/').unwrap().1.to_owned(), s)
    } else {
        let (db, s, _, _) = fresh_db(admin, cap + RES_E, RES_D).await;
        (db, s)
    };
    // A real legacy accepted receipt, one pending obligation and a witnessed
    // checkpoint predate 042 in the upgrade variant.
    s.designate_ledger("mixed").await.unwrap();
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
        "SELECT w.auth_id,w.token_digest,a.evidence_digest FROM workload w JOIN accounting_event a          ON a.job_id=w.id AND a.event='committed' WHERE w.id='legacy'",
    ).fetch_one(s.pool_ref()).await.unwrap();
    let now = stdx_now();
    let old = signed_envelope_at(&verifier, "legacy", &ed, &auth, &td, "pass", now);
    assert_eq!(
        s.record_signed_receipt(&old).await.unwrap(),
        AdmissionOutcome::Accepted
    );
    let old_hash: String =
        sqlx::query_scalar("SELECT receipt_hash FROM verification_receipt WHERE job_id='legacy'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    let ledger = Ledger::connect(
        &s,
        LedgerIdentity {
            ledger_id: "mixed".into(),
            operator: operator.clone(),
        },
    )
    .unwrap();
    assert_eq!(ledger.commit_receipt(&old_hash).await.unwrap(), 0);
    let checkpoint = ledger.checkpoint(now).await.unwrap();
    let old_revoke = signed_envelope_at(&verifier, "legacy", &ed, &auth, &td, "revoked", now);
    assert_eq!(
        s.record_signed_receipt(&old_revoke).await.unwrap(),
        AdmissionOutcome::Accepted
    );

    if upgrade {
        let snapshot = "SELECT jsonb_build_object(
          'domains',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.id) FROM privacy_domain d),
          'workloads',(SELECT jsonb_agg(to_jsonb(w) ORDER BY w.id) FROM workload w),
          'accounting',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.seq) FROM accounting_event a),
          'receipts',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.receipt_hash) FROM verification_receipt r),
          'journal',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.receipt_hash) FROM verification_adverse_journal j),
          'outbox',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.receipt_hash) FROM ledger_outbox o),
          'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.leaf_index) FROM ledger_events e),
          'checkpoints',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.tree_size) FROM ledger_checkpoints c),
          'checksums',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.version) FROM schema_migrations m WHERE m.version<=41)
        )::text";
        let before: String = sqlx::query_scalar(snapshot)
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
        s.install_schema().await.unwrap();
        s.install_schema().await.unwrap();
        let after: String = sqlx::query_scalar(snapshot)
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
        assert_eq!(before, after);
        assert_eq!(ledger.checkpoint(now + 1).await.unwrap(), checkpoint);
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT max(version) FROM schema_migrations")
            .fetch_one(s.pool_ref())
            .await
            .unwrap(),
        44
    );
    let base = admin.rsplit_once('/').unwrap().0;
    let nonce = format!(
        "rra{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, verify_url) = provision_test_identities(base, &db, &nonce).await;
    let app = Store::connect_with_config(&app_url, 2, &config)
        .await
        .unwrap();
    let verify = Store::connect_with_config(&verify_url, 4, &config)
        .await
        .unwrap();
    let chain = RrChain::new(&operator, "rr", "rr-admission", cap);
    app.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
    let err = app.start_execution("rr", &chain.token).await.unwrap_err();
    assert!(matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")));
    let (premature, sig) = signed(&receipt(&chain, "pass", stdx_now()), &verifier);
    assert!(
        matches!(verify.record_rr_receipt("rr","test-verifier",&premature,&sig,Some(&chain.artifact)).await,
        Err(Error::Db(ref msg)) if msg == "RR receipt requires versioned settlement")
    );
    assert_eq!(counts(&s).await, (0, 0, 0, 0));

    // Harness-only removal after asserting the production guard.
    sqlx::query("ALTER TABLE public.workload DROP CONSTRAINT rr_v2_execution_disabled")
        .execute(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(
        app.start_execution("rr", &chain.token).await.unwrap(),
        "running"
    );
    assert_eq!(
        chain.settle(&verify, &chain.artifact).await.unwrap(),
        "committed"
    );
    let epoch: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM happened_at))::bigint FROM accounting_event WHERE job_id='rr' AND event='committed'")
        .fetch_one(s.pool_ref()).await.unwrap();
    let epoch = epoch as u64;
    // Ensure a strictly later, mature verifier timestamp without relying on
    // an artificial future date or changing authoritative event timestamps.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let later = epoch + 1;
    let pass = receipt(&chain, "pass", later);
    let (bytes, sig) = signed(&pass, &verifier);
    let err = sql_receipt(&app, "rr", &bytes, &sig, key)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().code().as_deref(),
        Some("42501")
    );
    assert!(err
        .to_string()
        .contains("permission denied for function admit_rr_v2_receipt"));
    let (wrong, sig_wrong) = signed(&receipt(&chain, "pass", epoch - 1), &verifier);
    assert_sql_error(
        sql_receipt(&verify, "rr", &wrong, &sig_wrong, key)
            .await
            .unwrap_err(),
        "RR receipt outside authoritative time window",
    );
    let mut wrong = pass.clone();
    wrong["epsilon_fixed"] = json!(rr::EPSILON_FIXED - 1);
    let (wrong, sig_wrong) = signed(&wrong, &verifier);
    assert_sql_error(
        sql_receipt(&verify, "rr", &wrong, &sig_wrong, key)
            .await
            .unwrap_err(),
        "RR receipt claims differ from pinned settlement",
    );
    assert!(matches!(
        verify
            .record_rr_receipt("rr", "test-verifier", &bytes, &sig, None)
            .await,
        Err(Error::RrReceipt(rr::receipt::ReceiptError::Chain(
            rr::VerificationError::ArtifactEnvelope
        )))
    ));
    let mut artifact = chain.artifact.clone();
    *artifact.last_mut().unwrap() = 0;
    assert!(matches!(
        verify
            .record_rr_receipt("rr", "test-verifier", &bytes, &sig, Some(&artifact))
            .await,
        Err(Error::RrReceipt(rr::receipt::ReceiptError::Chain(
            rr::VerificationError::ArtifactMismatch
        )))
    ));
    let mut bad_policy = pass.clone();
    bad_policy["policy"] = json!("other-policy");
    let (bad_policy, bad_sig) = signed(&bad_policy, &verifier);
    assert_sql_error(
        sql_receipt(&verify, "rr", &bad_policy, &bad_sig, key)
            .await
            .unwrap_err(),
        "RR receipt claims differ from pinned settlement",
    );
    let core = sqlx::query("SELECT public.admit_receipt_core('rr','x',repeat('a',64),0::numeric,0::numeric,'x','x','pass',1::bigint,repeat('b',64),repeat('c',64),repeat('d',128),repeat('e',64),'x',2::bigint,true)")
        .execute(verify.pool_ref()).await.unwrap_err();
    assert_eq!(
        core.as_database_error().unwrap().code().as_deref(),
        Some("42501")
    );
    assert!(core
        .to_string()
        .contains("permission denied for function admit_receipt_core"));
    let invalid_sig = SigningKey::from_bytes(&[0x55; 32]).sign(&bytes).to_bytes();
    assert!(matches!(
        verify
            .record_rr_receipt(
                "rr",
                "test-verifier",
                &bytes,
                &invalid_sig,
                Some(&chain.artifact)
            )
            .await,
        Err(Error::RrReceipt(rr::receipt::ReceiptError::Signature))
    ));
    assert_eq!(counts(&s).await, (0, 0, 0, 0));
    let (one, two) = tokio::join!(
        verify.record_rr_receipt("rr", "test-verifier", &bytes, &sig, Some(&chain.artifact)),
        verify.record_rr_receipt("rr", "test-verifier", &bytes, &sig, Some(&chain.artifact))
    );
    let (one, two) = (one.unwrap(), two.unwrap());
    assert!(matches!(
        (one, two),
        (AdmissionOutcome::Accepted, AdmissionOutcome::AcceptedReplay)
            | (AdmissionOutcome::AcceptedReplay, AdmissionOutcome::Accepted)
    ));
    assert_eq!(counts(&s).await, (1, 0, 1, 0));
    let hash = signing::digest_hex(&bytes);
    let row: (String,String,i64) = sqlx::query_as("SELECT receipt_canonical,receipt_sig,protocol_version FROM verification_receipt WHERE receipt_hash=$1")
        .bind(&hash).fetch_one(s.pool_ref()).await.unwrap();
    assert_eq!(
        row,
        (
            String::from_utf8(bytes.clone()).unwrap(),
            sig.iter().map(|b| format!("{b:02x}")).collect(),
            2
        )
    );

    let restricted = Ledger::connect(
        &verify,
        LedgerIdentity {
            ledger_id: "mixed".into(),
            operator: operator.clone(),
        },
    )
    .unwrap();
    let wrong = LedgerEvent::new(
        "other-job",
        &signing::digest_hex(&chain.evidence),
        &hash,
        1,
        later,
        "receipt-recorded",
    )
    .unwrap();
    let canonical = wrong.canonical_bytes();
    let hex: String = canonical.iter().map(|b| format!("{b:02x}")).collect();
    let err =
        sqlx::query_scalar::<_, i64>("SELECT public.append_receipt_ledger_event('mixed',$1,$2,$3)")
            .bind(&hash)
            .bind(signing::digest_hex(&canonical))
            .bind(hex)
            .fetch_one(verify.pool_ref())
            .await
            .unwrap_err();
    assert_sql_error(
        err,
        "ledger event does not exactly encode the authoritative receipt (structural mismatch)",
    );
    assert_eq!(counts(&s).await, (1, 0, 1, 0));
    let wrong_ledger = Ledger::connect(
        &verify,
        LedgerIdentity {
            ledger_id: "other".into(),
            operator: operator.clone(),
        },
    )
    .unwrap();
    let refusal = wrong_ledger.commit_receipt(&hash).await.unwrap_err();
    assert!(
        refusal.to_string().contains("not the designated ledger"),
        "{refusal:?}"
    );
    assert_eq!(counts(&s).await, (1, 0, 1, 0));
    let (one, two) = tokio::join!(
        restricted.commit_receipt(&hash),
        restricted.commit_receipt(&hash)
    );
    let index = one.unwrap();
    assert_eq!(index, two.unwrap());
    assert_eq!(counts(&s).await, (1, 0, 0, 1));
    let observed = restricted.events().await.unwrap();
    let mut tree = aorva_ledger::MerkleTree::new();
    for (_, payload) in observed {
        tree.push(hex32(&payload));
    }
    let checkpoint = restricted.checkpoint(stdx_now()).await.unwrap();
    let event = LedgerEvent::new(
        "rr",
        &signing::digest_hex(&chain.evidence),
        &hash,
        1,
        later,
        "receipt-recorded",
    )
    .unwrap();
    let authenticated = rr::receipt::verify_receipt(
        &rr::receipt::ReceiptTrust {
            operator_key: &operator.verifying_key(),
            verifier_key: &verifier.verifying_key(),
            verifier_id: "test-verifier",
            job: "rr",
            auth_id: "rr-admission",
            policy: POLICY,
            now: stdx_now(),
        },
        &rr::receipt::ReceiptBundle {
            token: rr::receipt::SignedBytes {
                bytes: &chain.token_bytes,
                signature: &chain.token_sig,
            },
            evidence: rr::receipt::SignedBytes {
                bytes: &chain.evidence,
                signature: &chain.evidence_sig,
            },
            receipt: rr::receipt::SignedBytes {
                bytes: &bytes,
                signature: &sig,
            },
            artifact: &chain.artifact,
        },
    )
    .unwrap();
    let path = tree
        .inclusion_path(index as usize, tree.size() as usize)
        .unwrap();
    aorva_ledger::rr_audit::verify_receipt_inclusion(
        &authenticated,
        "mixed",
        &operator.verifying_key(),
        &event,
        index,
        &checkpoint,
        &path,
    )
    .unwrap();
    // The effective receipt is a genuine passing v2 receipt with verified
    // ledger inclusion. The legacy release gate still refuses it.
    assert!(!verify
        .release_check(
            "rr",
            &signing::digest_hex(&chain.artifact),
            rr::PROFILE_DIGEST,
            POLICY
        )
        .await
        .unwrap());

    assert_publication_denied(&s, &chain.artifact).await;

    // A stale PASS is refused; a stale authenticated objection is retained,
    // not admitted and not dropped. Adverse statements do not require bytes.
    let (stale, stale_sig) = signed(&receipt(&chain, "pass", epoch), &verifier);
    assert!(
        matches!(verify.record_rr_receipt("rr","test-verifier",&stale,&stale_sig,Some(&chain.artifact)).await,
        Err(Error::Db(ref msg)) if msg == "error returned from database: stale receipt rejected: monotonic verification time required")
    );
    assert_sql_error(
        sql_receipt(&verify, "rr", &stale, &stale_sig, key)
            .await
            .unwrap_err(),
        "stale receipt rejected: monotonic verification time required",
    );
    assert_eq!(counts(&s).await, (1, 0, 0, 1));
    let mut failure = receipt(&chain, "fail", epoch);
    failure["committed_at"] = json!(epoch);
    let mut wrong_epoch = failure.clone();
    wrong_epoch["committed_at"] = json!(epoch + 1);
    let (wrong_epoch, wrong_epoch_sig) = signed(&wrong_epoch, &verifier);
    assert_sql_error(
        sql_receipt(&verify, "rr", &wrong_epoch, &wrong_epoch_sig, key)
            .await
            .unwrap_err(),
        "RR receipt claims differ from pinned settlement",
    );
    let wrong_domain = format!("{}{failure}", rr::receipt::RECEIPT_DOMAIN).into_bytes();
    let wrong_domain_sig = verifier.sign(&wrong_domain).to_bytes();
    assert_sql_error(
        sql_receipt(&verify, "rr", &wrong_domain, &wrong_domain_sig, key)
            .await
            .unwrap_err(),
        "RR receipt domain/verdict mismatch",
    );
    assert_eq!(counts(&s).await, (1, 0, 0, 1));
    let (stale, stale_sig) = signed(&failure, &verifier);
    assert_eq!(
        verify
            .record_rr_receipt("rr", "test-verifier", &stale, &stale_sig, None)
            .await
            .unwrap(),
        AdmissionOutcome::RetainedNew
    );
    assert_eq!(
        verify
            .record_rr_receipt("rr", "test-verifier", &stale, &stale_sig, None)
            .await
            .unwrap(),
        AdmissionOutcome::RetainedDuplicate
    );
    assert_eq!(counts(&s).await, (1, 1, 0, 1));
    let mut revocation = receipt(&chain, "revoked", later);
    revocation["committed_at"] = json!(epoch);
    let (revoked, revoked_sig) = signed(&revocation, &verifier);
    assert_eq!(
        verify
            .record_rr_receipt("rr", "test-verifier", &revoked, &revoked_sig, None)
            .await
            .unwrap(),
        AdmissionOutcome::Accepted
    );
    assert_eq!(counts(&s).await, (2, 1, 1, 1));
    let selected: (String, String) =
        sqlx::query_as("SELECT verdict,receipt_hash FROM public.authoritative_receipt('rr')")
            .fetch_one(verify.pool_ref())
            .await
            .unwrap();
    assert_eq!(selected, ("revoked".into(), signing::digest_hex(&revoked)));

    restricted.deliver_pending(20).await.unwrap();
    assert_eq!(counts(&s).await, (2, 1, 0, 2));
    assert_eq!(restricted.events().await.unwrap().len(), 4);
    assert_eq!(
        restricted.checkpoint(stdx_now()).await.unwrap().tree_size,
        4
    );
    // Old checkpoint leaves and all accounting stay unchanged; even a
    // passing receipt plus commitment cannot authorise RR publication.
    assert!(!verify
        .release_check(
            "rr",
            &signing::digest_hex(&chain.artifact),
            rr::PROFILE_DIGEST,
            POLICY
        )
        .await
        .unwrap());
    assert_eq!(s.totals().await.unwrap(), (cap + RES_E, RES_D, 0, 0));
    app.pool_ref().close().await;
    verify.pool_ref().close().await;
    s.pool_ref().close().await;
    cleanup(admin, &db).await;
    drop_test_identities(base, &nonce).await;
}

#[tokio::test]
async fn rr_v2_admission_fresh_mixed_ledger_and_restricted_roles() {
    let Some(admin) = required_admin() else {
        return;
    };
    exercise(&admin, false).await;
}

#[tokio::test]
async fn rr_v2_admission_populated_v41_upgrade() {
    let Some(admin) = required_admin() else {
        return;
    };
    exercise(&admin, true).await;
}

#[tokio::test]
async fn rr_v2_pass_expires_while_waiting_for_publication_lock() {
    let Some(admin) = required_admin() else {
        return;
    };
    let cap = rr::EPSILON_FIXED + 1; // full-cap charge, not the smaller report
    let (db, s, operator, verifier) = fresh_db(&admin, cap, 0).await;
    let base = admin.rsplit_once('/').unwrap().0;
    let nonce = format!(
        "rrwait{}",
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
    let expiry = stdx_now() + 10;
    let chain = RrChain::with_expiry(&operator, "rr", "rr-wait", cap, expiry);
    app.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
    let err = app.start_execution("rr", &chain.token).await.unwrap_err();
    assert!(matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")));
    // Harness-only removal after asserting the production guard.
    sqlx::query("ALTER TABLE public.workload DROP CONSTRAINT rr_v2_execution_disabled")
        .execute(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(
        app.start_execution("rr", &chain.token).await.unwrap(),
        "running"
    );
    assert_eq!(
        chain.settle(&verify, &chain.artifact).await.unwrap(),
        "committed"
    );
    let epoch: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM happened_at))::bigint FROM accounting_event WHERE job_id='rr' AND event='committed'")
        .fetch_one(s.pool_ref()).await.unwrap();
    let epoch = epoch as u64;
    assert!(epoch < expiry);
    let (bytes, sig) = signed(&receipt(&chain, "pass", epoch), &verifier);
    let mut holder = s.pool_ref().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('aorva_publication:rr', 0))")
        .execute(&mut *holder)
        .await
        .unwrap();

    let hold_until_expired = hold_for_waiter(holder, expiry);
    let artifact = Some(chain.artifact.as_slice());
    let pass = || verify.record_rr_receipt("rr", "test-verifier", &bytes, &sig, artifact);
    let (result, ()) = tokio::join!(pass(), hold_until_expired);
    assert!(
        matches!(result, Err(Error::Db(ref msg)) if msg == "error returned from database: RR receipt outside authoritative time window"),
        "{result:?}"
    );
    assert_eq!(counts(&s).await, (0, 0, 0, 0));
    let key = signing::vk_hex(&verifier.verifying_key());
    assert_sql_error(
        sql_receipt(&verify, "rr", &bytes, &sig, &key)
            .await
            .unwrap_err(),
        "RR receipt outside authoritative time window",
    );
    assert!(matches!(
        pass().await,
        Err(Error::RrReceipt(rr::receipt::ReceiptError::Time))
    ));
    assert_eq!(counts(&s).await, (0, 0, 0, 0));
    assert_rr_frame(&s, "committed", (cap, 0, 0, 0), 3, 1).await;

    // A post-expiry revocation can still be recorded without artifact bytes.
    let mut denial = receipt(&chain, "revoked", expiry);
    denial["committed_at"] = json!(epoch);
    let (revoked, signature) = signed(&denial, &verifier);
    let revoke = || verify.record_rr_receipt("rr", "test-verifier", &revoked, &signature, None);
    assert_eq!(revoke().await.unwrap(), AdmissionOutcome::Accepted);
    assert_eq!(revoke().await.unwrap(), AdmissionOutcome::AcceptedReplay);
    assert_eq!(counts(&s).await, (1, 0, 1, 0));
    assert_rr_frame(&s, "committed", (cap, 0, 0, 0), 3, 1).await;
    assert!(!verify
        .release_check(
            "rr",
            &signing::digest_hex(&chain.artifact),
            rr::PROFILE_DIGEST,
            POLICY
        )
        .await
        .unwrap());
    app.pool_ref().close().await;
    verify.pool_ref().close().await;
    s.pool_ref().close().await;
    cleanup(&admin, &db).await;
    drop_test_identities(base, &nonce).await;
}

#[tokio::test]
async fn rr_v2_locked_start_populated_v42_expiry_and_cancellation() {
    let Some(admin) = required_admin() else {
        return;
    };
    let cap = rr::EPSILON_FIXED;
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let config = aorva_store::StoreConfig {
        operator_vk_hex: signing::vk_hex(&operator.verifying_key()),
        verifier_vk_hex: Some(signing::vk_hex(&verifier.verifying_key())),
    };
    let url = legacy_snapshot(&admin, 42).await;
    let s = Store::connect_with_config(&url, 4, &config).await.unwrap();
    for (version, sql) in Store::published_migrations()
        .iter()
        .filter(|(v, _)| *v <= 42)
    {
        sqlx::query("UPDATE schema_migrations SET checksum=$1 WHERE version=$2")
            .bind(signing::digest_hex(sql.as_bytes()))
            .bind(version)
            .execute(s.pool_ref())
            .await
            .unwrap();
    }
    let db = url.rsplit_once('/').unwrap().1.to_owned();
    s.seed(cap, 0, POLICY).await.unwrap();
    s.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
    s.install_schema().await.unwrap();
    s.install_schema().await.unwrap();
    assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;
    let base = admin.rsplit_once('/').unwrap().0;
    let nonce = format!(
        "rrstart{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, _) = provision_test_identities(base, &db, &nonce).await;
    let app = Store::connect_with_config(&app_url, 2, &config)
        .await
        .unwrap();
    let expiry = stdx_now() + 10;
    let chain = RrChain::with_expiry(&operator, "rr", "rr-start", cap, expiry);
    let mut holder = s.pool_ref().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('aorva_publication:rr', 0))")
        .execute(&mut *holder)
        .await
        .unwrap();

    let hold_until_expired = hold_for_waiter(holder, expiry);
    let (result, ()) = tokio::join!(app.start_execution("rr", &chain.token), hold_until_expired);
    assert!(
        matches!(result, Err(Error::Db(ref msg)) if msg == "error returned from database: RR start outside authoritative time window"),
        "{result:?}"
    );
    assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;
    let unbound: bool = sqlx::query_scalar(
        "SELECT auth_id IS NULL AND token_digest IS NULL FROM workload WHERE id='rr'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(unbound);
    let live = RrChain::new(&operator, "rr", "rr-start", cap);
    let err = app.start_execution("rr", &live.token).await.unwrap_err();
    assert!(matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")));
    app.transition("rr", "cancel", None, None, None)
        .await
        .unwrap();
    let err = app.start_execution("rr", &live.token).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg == "error returned from database: authorisation binding requires reserved state")
    );
    assert_rr_frame(&s, "cancelled", (0, 0, 0, 0), 2, 0).await;
    app.pool_ref().close().await;
    s.pool_ref().close().await;
    cleanup(&admin, &db).await;
    drop_test_identities(base, &nonce).await;
}

// Observe an actual waiter on this transaction before expiry. A slow
// setup, unrelated database error or timeout must fail the control.
async fn hold_for_waiter(mut holder: sqlx::Transaction<'_, sqlx::Postgres>, expiry: u64) {
    observe_waiter(&mut holder, expiry).await;
    sqlx::query("SELECT pg_sleep_until(to_timestamp($1))")
        .bind(expiry as f64)
        .execute(&mut *holder)
        .await
        .unwrap();
    holder.rollback().await.unwrap();
}

async fn observe_waiter(holder: &mut sqlx::PgConnection, expiry: u64) {
    loop {
        let (blocked, now): (bool, i64) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM pg_locks \
             WHERE locktype='advisory' AND NOT granted \
             AND pg_backend_pid() = ANY(pg_blocking_pids(pid))), \
             floor(extract(epoch FROM clock_timestamp()))::bigint",
        )
        .fetch_one(&mut *holder)
        .await
        .unwrap();
        assert!(now < expiry as i64, "no waiter before deadline");
        if blocked {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn exercise_start_revocation(admin: &str, upgrade: bool) {
    let cap = rr::EPSILON_FIXED;
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let config = aorva_store::StoreConfig {
        operator_vk_hex: signing::vk_hex(&operator.verifying_key()),
        verifier_vk_hex: Some(signing::vk_hex(&verifier.verifying_key())),
    };
    let (db, s) = if upgrade {
        let url = legacy_snapshot(admin, 43).await;
        let s = Store::connect_with_config(&url, 4, &config).await.unwrap();
        for (version, sql) in Store::published_migrations()
            .iter()
            .filter(|(v, _)| *v <= 43)
        {
            sqlx::query("UPDATE schema_migrations SET checksum=$1 WHERE version=$2")
                .bind(signing::digest_hex(sql.as_bytes()))
                .bind(version)
                .execute(s.pool_ref())
                .await
                .unwrap();
        }
        let db = url.rsplit_once('/').unwrap().1.to_owned();
        s.seed(cap, 0, POLICY).await.unwrap();
        s.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
        (db, s)
    } else {
        let (db, s, _, _) = fresh_db(admin, cap, 0).await;
        s.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
        (db, s)
    };
    s.install_schema().await.unwrap();
    s.install_schema().await.unwrap();
    assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;
    let base = admin.rsplit_once('/').unwrap().0;
    let nonce = format!(
        "rrrev{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, _) = provision_test_identities(base, &db, &nonce).await;
    let app = Store::connect_with_config(&app_url, 2, &config)
        .await
        .unwrap();
    let chain = RrChain::new(&operator, "rr", "first", cap);
    let other = RrChain::new(&operator, "rr", "second", cap);
    let revoke = "SELECT public.revoke_rr_start($1,$2)";
    let denied = sqlx::query(revoke)
        .bind("auth_id")
        .bind("first")
        .execute(app.pool_ref())
        .await
        .unwrap_err();
    assert_sql_error(denied, "permission denied for function revoke_rr_start");
    let mut old = app.pool_ref().begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *old)
        .await
        .unwrap();
    sqlx::query("SELECT 1").execute(&mut *old).await.unwrap();

    let mut holder = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_rr_revoker")
        .execute(&mut *holder)
        .await
        .unwrap();
    for expected in [true, false] {
        let inserted: bool = sqlx::query_scalar(revoke)
            .bind("auth_id")
            .bind("first")
            .fetch_one(&mut *holder)
            .await
            .unwrap();
        assert_eq!(inserted, expected);
    }
    let commit = async {
        observe_waiter(&mut holder, stdx_now() + 10).await;
        holder.commit().await.unwrap();
    };
    let (result, ()) = tokio::join!(app.start_execution("rr", &chain.token), commit);
    assert!(
        matches!(result, Err(Error::Db(ref msg)) if msg == "error returned from database: RR start authorisation revoked"),
        "{result:?}"
    );
    let err = sqlx::query("SELECT public.bind_rr_v2_execution('rr', $1)")
        .bind(&chain.token_bytes)
        .execute(&mut *old)
        .await
        .unwrap_err();
    assert_sql_error(err, "RR start requires read committed isolation");
    old.rollback().await.unwrap();
    assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;

    // Revoking one authorisation leaves the other at the execution gate.
    let err = app.start_execution("rr", &other.token).await.unwrap_err();
    assert!(matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")));
    let mut tx = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_rr_revoker")
        .execute(&mut *tx)
        .await
        .unwrap();
    let inserted: bool = sqlx::query_scalar(revoke)
        .bind("worker_key")
        .bind(WK22)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(inserted);
    tx.commit().await.unwrap();
    let err = app.start_execution("rr", &other.token).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg == "error returned from database: RR start worker key revoked")
    );
    let denied = sqlx::query("DELETE FROM public.rr_start_revocation")
        .execute(app.pool_ref())
        .await
        .unwrap_err();
    assert_sql_error(denied, "permission denied for table rr_start_revocation");
    let state: (i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM rr_start_revocation), \
         auth_id IS NULL AND token_digest IS NULL FROM workload WHERE id='rr'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(state, (2, true));
    assert_rr_frame(&s, "reserved", (0, 0, cap, 0), 1, 0).await;
    app.pool_ref().close().await;
    s.pool_ref().close().await;
    cleanup(admin, &db).await;
    drop_test_identities(base, &nonce).await;
}

#[tokio::test]
async fn rr_start_revocation_fresh() {
    if let Some(admin) = required_admin() {
        exercise_start_revocation(&admin, false).await;
    }
}

#[tokio::test]
async fn rr_start_revocation_populated_v43() {
    if let Some(admin) = required_admin() {
        exercise_start_revocation(&admin, true).await;
    }
}
