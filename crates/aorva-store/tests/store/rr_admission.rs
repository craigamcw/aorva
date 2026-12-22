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
        46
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

// Issue 13: a real legacy permit survives a populated-v44 upgrade, but a
// synthetic RR uncertainty must close the shared domain before egress.
async fn exercise_rr_incident(admin: &str, upgrade: bool) {
    let cap = rr::EPSILON_FIXED + 1;
    let budget = RES_E + cap * 2 + 10;
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let config = aorva_store::StoreConfig {
        operator_vk_hex: signing::vk_hex(&operator.verifying_key()),
        verifier_vk_hex: Some(signing::vk_hex(&verifier.verifying_key())),
    };
    let (db, s) = if upgrade {
        let url = legacy_snapshot(admin, 44).await;
        let s = Store::connect_with_config(&url, 6, &config).await.unwrap();
        for (version, sql) in Store::published_migrations()
            .iter()
            .filter(|(v, _)| *v <= 44)
        {
            sqlx::query("UPDATE schema_migrations SET checksum=$1 WHERE version=$2")
                .bind(signing::digest_hex(sql.as_bytes()))
                .bind(version)
                .execute(s.pool_ref())
                .await
                .unwrap();
        }
        s.seed(budget, RES_D, POLICY).await.unwrap();
        (url.rsplit_once('/').unwrap().1.to_owned(), s)
    } else {
        let (db, s, _, _) = fresh_db(admin, budget, RES_D).await;
        (db, s)
    };

    // Genuine legacy evidence, a mature receipt, persisted and authenticated
    // checkpoint, matching bytes, and an issued permit. No owner-inserted
    // receipt, permit, accounting or disclosure rows.
    let artifact = b"public synthetic legacy checkpoint";
    let digest = signing::digest_hex(artifact);
    s.designate_ledger("incident").await.unwrap();
    s.reserve("legacy", CFG_A, RES_E, RES_D).await.unwrap();
    chain_reconcile(
        &s,
        operator.clone(),
        "legacy",
        CFG_A,
        POLICY,
        RES_E,
        RES_D,
        &digest,
    )
    .await
    .unwrap();
    let (auth, td, ed): (String, String, String) = sqlx::query_as(
        "SELECT w.auth_id,w.token_digest,a.evidence_digest FROM workload w JOIN accounting_event a \
         ON a.job_id=w.id AND a.event='committed' WHERE w.id='legacy'",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let now = stdx_now();
    let receipt = signed_envelope_at(&verifier, "legacy", &ed, &auth, &td, "pass", now - 1);
    assert_eq!(
        s.record_signed_receipt(&receipt).await.unwrap(),
        AdmissionOutcome::Accepted
    );
    let hash: String =
        sqlx::query_scalar("SELECT receipt_hash FROM verification_receipt WHERE job_id='legacy'")
            .fetch_one(s.pool_ref())
            .await
            .unwrap();
    let ledger = Ledger::connect(
        &s,
        LedgerIdentity {
            ledger_id: "incident".into(),
            operator: operator.clone(),
        },
    )
    .unwrap();
    assert_eq!(ledger.commit_receipt(&hash).await.unwrap(), 0);
    let checkpoint = ledger.checkpoint(now).await.unwrap();
    checkpoint.verify(&operator.verifying_key()).unwrap();
    let events = ledger.events().await.unwrap();
    assert_eq!(events.len(), 1);
    assert!(aorva_ledger::verify_inclusion(
        &hex32(&events[0].1),
        0,
        1,
        &[],
        &checkpoint.root
    ));
    let root: String = checkpoint.root.iter().map(|b| format!("{b:02x}")).collect();

    let mut registration = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_publish")
        .execute(&mut *registration)
        .await
        .unwrap();
    let registered: String =
        sqlx::query_scalar("SELECT public.register_model_checkpoint('legacy', encode($1, 'hex'))")
            .bind(artifact.as_slice())
            .fetch_one(&mut *registration)
            .await
            .unwrap();
    assert_eq!(registered, digest);
    registration.commit().await.unwrap();

    let mut issuer = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_authenticator")
        .execute(&mut *issuer)
        .await
        .unwrap();
    sqlx::query("SELECT public.accept_verified_checkpoint('incident', 1, $1, $2)")
        .bind(&root)
        .bind(&hash)
        .execute(&mut *issuer)
        .await
        .unwrap();
    let request = "SELECT public.request_model_publication('legacy',$1)";
    let permit: String = sqlx::query_scalar(request)
        .bind(&digest)
        .fetch_one(&mut *issuer)
        .await
        .unwrap();
    let positive: String = sqlx::query_scalar(request)
        .bind(&digest)
        .fetch_one(&mut *issuer)
        .await
        .unwrap();
    issuer.commit().await.unwrap();
    let disclose = "SELECT public.record_model_disclosure('legacy',$1,'synthetic-egress')";
    let mut egress = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_egress")
        .execute(&mut *egress)
        .await
        .unwrap();
    let bytes: String = sqlx::query_scalar(disclose)
        .bind(&positive)
        .fetch_one(&mut *egress)
        .await
        .unwrap();
    assert_eq!(
        bytes,
        artifact
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    egress.commit().await.unwrap();

    s.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
    s.reserve("next-rr", rr::PROFILE_DIGEST, cap, 0)
        .await
        .unwrap();
    s.reserve("next-legacy", CFG_A, 2, 0).await.unwrap();
    let snapshot = "SELECT jsonb_build_object( \
      'domain',(SELECT to_jsonb(d) FROM privacy_domain d), \
      'workloads',(SELECT jsonb_agg(to_jsonb(w) ORDER BY w.id) FROM workload w), \
      'events',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.seq) FROM accounting_event a), \
      'permits',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.permit_token) FROM publication_permits p), \
      'disclosures',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.permit_token) FROM publication_disclosure d), \
      'egress',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.permit_token) FROM artifact_egress e))::text";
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
    assert!(!s.frozen().await.unwrap());

    let base = admin.rsplit_once('/').unwrap().0;
    let nonce = format!(
        "rrinc{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, verify_url) = provision_test_identities(base, &db, &nonce).await;
    let app = Store::connect_with_config(&app_url, 3, &config)
        .await
        .unwrap();
    let verify = Store::connect_with_config(&verify_url, 2, &config)
        .await
        .unwrap();
    let chain = RrChain::new(&operator, "rr", "rr-incident", cap);
    let held = cap * 2 + 2;
    let err = app.start_execution("rr", &chain.token).await.unwrap_err();
    assert!(matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")));
    assert_rr_frame(&s, "reserved", (RES_E, RES_D, held, 0), 1, 0).await;

    // Harness only, after verifying the actual production prohibition.
    sqlx::query("ALTER TABLE public.workload DROP CONSTRAINT rr_v2_execution_disabled")
        .execute(s.pool_ref())
        .await
        .unwrap();
    assert_eq!(
        app.start_execution("rr", &chain.token).await.unwrap(),
        "running"
    );
    let err = sqlx::query("SELECT public.transition_job('rr','uncertain',1,0)")
        .execute(app.pool_ref())
        .await
        .unwrap_err();
    assert_sql_error(err, "RR recovery accepts no evidence claims");
    assert_rr_frame(&s, "running", (RES_E, RES_D, held, 0), 2, 0).await;
    assert!(!s.frozen().await.unwrap());

    // An uncommitted incident cannot strand a hold or freeze the domain.
    let mut rollback = app.pool_ref().begin().await.unwrap();
    let result: String = sqlx::query_scalar("SELECT public.transition_job('rr','uncertain')")
        .fetch_one(&mut *rollback)
        .await
        .unwrap();
    assert_eq!(result, "uncertain");
    rollback.rollback().await.unwrap();
    assert!(!s.frozen().await.unwrap());
    assert_rr_frame(&s, "running", (RES_E, RES_D, held, 0), 2, 0).await;

    // Establish an older snapshot BEFORE the freeze under the actual egress
    // role. Advisory locks cannot refresh a repeatable-read snapshot.
    let mut older = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *older)
        .await
        .unwrap();
    sqlx::query("SELECT 1").execute(&mut *older).await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_egress")
        .execute(&mut *older)
        .await
        .unwrap();

    let mut old_issuer = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
        .execute(&mut *old_issuer)
        .await
        .unwrap();
    sqlx::query("SELECT 1")
        .execute(&mut *old_issuer)
        .await
        .unwrap();
    sqlx::query("SET LOCAL ROLE aorva_authenticator")
        .execute(&mut *old_issuer)
        .await
        .unwrap();

    let mut incident = app.pool_ref().begin().await.unwrap();
    let result: String = sqlx::query_scalar("SELECT public.transition_job('rr','uncertain')")
        .fetch_one(&mut *incident)
        .await
        .unwrap();
    assert_eq!(result, "uncertain");
    let mut waiting = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_egress")
        .execute(&mut *waiting)
        .await
        .unwrap();
    let attempt = async {
        sqlx::query_scalar::<_, String>(disclose)
            .bind(&permit)
            .fetch_one(&mut *waiting)
            .await
    };
    let commit = async {
        observe_waiter(&mut incident, stdx_now() + 10).await;
        incident.commit().await.unwrap();
    };
    let (result, ()) = tokio::join!(attempt, commit);
    assert_sql_error(result.unwrap_err(), "disclosure refused: the workload is no longer release-eligible at the disclosure point (revocation or freeze stands; the artifact has NOT left controlled storage)");
    waiting.rollback().await.unwrap();
    let err = sqlx::query_scalar::<_, String>(disclose)
        .bind(&permit)
        .fetch_one(&mut *older)
        .await
        .unwrap_err();
    assert_sql_error(err, "publication requires read committed isolation");
    older.rollback().await.unwrap();
    let err = sqlx::query_scalar::<_, String>(request)
        .bind(&digest)
        .fetch_one(&mut *old_issuer)
        .await
        .unwrap_err();
    assert_sql_error(err, "publication requires read committed isolation");
    old_issuer.rollback().await.unwrap();

    let mut issuer = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_authenticator")
        .execute(&mut *issuer)
        .await
        .unwrap();
    let err = sqlx::query_scalar::<_, String>(request)
        .bind(&digest)
        .fetch_one(&mut *issuer)
        .await
        .unwrap_err();
    assert_sql_error(err, "publication refused: the release policy does not authorise this workload at the authorisation point");
    issuer.rollback().await.unwrap();
    let post: (i64, bool, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM publication_permits), \
         (SELECT NOT consumed AND consumed_at IS NULL FROM publication_permits WHERE permit_token=$1), \
         (SELECT count(*) FROM publication_disclosure), (SELECT count(*) FROM artifact_egress)",
    )
    .bind(&permit)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(post, (2, true, 1, 1));
    assert!(s.frozen().await.unwrap());
    assert_rr_frame(&s, "uncertain", (RES_E, RES_D, held, 0), 3, 0).await;
    assert!(!s
        .release_check("legacy", &digest, CFG_A, POLICY)
        .await
        .unwrap());

    let next = RrChain::new(&operator, "next-rr", "next-rr-auth", cap);
    let legacy = mint_token(
        &operator,
        "next-legacy",
        CFG_A,
        POLICY,
        WK22,
        "next-legacy-auth",
        2,
        0,
    )
    .await;
    for (job, token) in [("next-rr", next.token), ("next-legacy", legacy)] {
        let err = app.start_execution(job, &token).await.unwrap_err();
        assert!(
            matches!(err, Error::Db(ref msg) if msg == "error returned from database: domain frozen")
        );
    }
    let err = sqlx::query("SELECT public.reserve_job('new',$1,1,0)")
        .bind(CFG_A)
        .execute(app.pool_ref())
        .await
        .unwrap_err();
    assert_sql_error(err, "reservation denied");
    let pending: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM workload WHERE id IN ('next-rr','next-legacy') \
         AND state='reserved' AND auth_id IS NULL AND token_digest IS NULL), \
         (SELECT count(*) FROM workload WHERE id='new')",
    )
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert_eq!(pending, (2, 0));

    assert!(matches!(
        app.transition("rr", "cancel", None, None, None).await,
        Err(Error::Transition)
    ));
    let err = chain.settle(&verify, &chain.artifact).await.unwrap_err();
    assert!(
        matches!(err, Error::Db(ref msg) if msg == "error returned from database: RR settlement requires running state")
    );
    assert_rr_frame(&s, "uncertain", (RES_E, RES_D, held, 0), 3, 0).await;

    // Concurrent explicit decisions cannot double-charge or thaw.
    let charge = "SELECT public.transition_job('rr','charge_uncertain')";
    let (one, two) = tokio::join!(
        sqlx::query_scalar::<_, String>(charge).fetch_one(app.pool_ref()),
        sqlx::query_scalar::<_, String>(charge).fetch_one(verify.pool_ref())
    );
    match (one, two) {
        (Ok(state), Err(err)) | (Err(err), Ok(state)) => {
            assert_eq!(state, "charged_uncertain");
            assert_sql_error(err, "transition denied");
        }
        pair => panic!("expected exactly one charge: {pair:?}"),
    }
    assert_rr_frame(
        &s,
        "charged_uncertain",
        (RES_E + cap, RES_D, held - cap, 0),
        4,
        0,
    )
    .await;
    assert!(s.frozen().await.unwrap());
    let clean: bool = sqlx::query_scalar(
        "SELECT w.artifact_digest IS NULL AND w.auth_id='rr-incident' AND w.token_digest=$1 \
         AND NOT EXISTS (SELECT 1 FROM accounting_event WHERE job_id='rr' \
          AND event IN ('uncertain','charged_uncertain') \
          AND (evidence_digest IS NOT NULL OR reported_e IS NOT NULL OR reported_d IS NOT NULL)) \
         FROM workload w WHERE w.id='rr'",
    )
    .bind(signing::digest_hex(&chain.token_bytes))
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(clean);
    app.pool_ref().close().await;
    verify.pool_ref().close().await;
    s.pool_ref().close().await;
    cleanup(admin, &db).await;
    drop_test_identities(base, &nonce).await;
}

#[tokio::test]
async fn rr_incident_containment_fresh() {
    if let Some(admin) = required_admin() {
        exercise_rr_incident(&admin, false).await;
    }
}

#[tokio::test]
async fn rr_incident_containment_populated_v44() {
    if let Some(admin) = required_admin() {
        exercise_rr_incident(&admin, true).await;
    }
}

const RR_ISSUE_REFUSAL: &str = "publication refused: the release policy does not authorise this workload at the authorisation point";
const RR_DISCLOSE_REFUSAL: &str = "disclosure refused: the workload is no longer release-eligible at the disclosure point (revocation or freeze stands; the artifact has NOT left controlled storage)";
const RR_DISCLOSE_CHANGED: &str = "disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued";

async fn issue_rr_permit(s: &Store, job: &str, digest: &str) -> Result<String, sqlx::Error> {
    let mut tx = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_authenticator")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result = sqlx::query_scalar("SELECT public.request_model_publication($1,$2)")
        .bind(job)
        .bind(digest)
        .fetch_one(&mut *tx)
        .await;
    if result.is_ok() {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    result
}

async fn disclose_rr(s: &Store, job: &str, permit: &str) -> Result<String, sqlx::Error> {
    let mut tx = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_egress")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result = sqlx::query_scalar("SELECT public.record_model_disclosure($1,$2,'synthetic')")
        .bind(job)
        .bind(permit)
        .fetch_one(&mut *tx)
        .await;
    if result.is_ok() {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    result
}

async fn publication_counts(s: &Store, job: &str) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM publication_permits WHERE job=$1), \
         (SELECT count(*) FROM publication_permits WHERE job=$1 AND consumed), \
         (SELECT count(*) FROM publication_disclosure WHERE job=$1), \
         (SELECT count(*) FROM artifact_egress WHERE job=$1)",
    )
    .bind(job)
    .fetch_one(s.pool_ref())
    .await
    .unwrap()
}

async fn assert_rr_unused(s: &Store, permit: &str) {
    let unused: bool = sqlx::query_scalar(
        "SELECT NOT consumed AND consumed_at IS NULL FROM publication_permits WHERE permit_token=$1",
    )
    .bind(permit)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    assert!(unused);
}

async fn accept_rr_cover(s: &Store, ledger: &Ledger, operator: &SigningKey, receipt_hash: &str) {
    let index = ledger.commit_receipt(receipt_hash).await.unwrap();
    let checkpoint = ledger.checkpoint(stdx_now()).await.unwrap();
    checkpoint.verify(&operator.verifying_key()).unwrap();
    let events = ledger.events().await.unwrap();
    let mut tree = aorva_ledger::MerkleTree::new();
    for (_, payload) in &events {
        tree.push(hex32(payload));
    }
    let path = tree
        .inclusion_path(index as usize, tree.size() as usize)
        .unwrap();
    assert!(aorva_ledger::verify_inclusion(
        &hex32(&events[index as usize].1),
        index,
        checkpoint.tree_size,
        &path,
        &checkpoint.root
    ));
    let root: String = checkpoint.root.iter().map(|b| format!("{b:02x}")).collect();
    let mut tx = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_authenticator")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT public.accept_verified_checkpoint('rr-publication',$1,$2,$3)")
        .bind(checkpoint.tree_size as i64)
        .bind(root)
        .bind(receipt_hash)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn prepare_rr_publication(
    s: &Store,
    app: &Store,
    verify: &Store,
    operator: &SigningKey,
    verifier: &SigningKey,
    job: &str,
    cap: u64,
    expiry: u64,
    later: bool,
) -> (RrChain, String, String, u64, u64) {
    app.reserve(job, rr::PROFILE_DIGEST, cap, 0).await.unwrap();
    // Distinct deterministic synthetic nonces: the historical controlled
    // storage boundary intentionally rejects identical artifact digests
    // registered for different jobs.
    let nonce = hex32(&signing::digest_hex(job.as_bytes()));
    let chain =
        RrChain::with_expiry_and_nonce(operator, job, &format!("{job}-auth"), cap, expiry, nonce);
    assert_eq!(
        app.start_execution(job, &chain.token).await.unwrap(),
        "running"
    );
    assert_eq!(
        verify
            .reconcile_rr_v2(
                job,
                &chain.token_bytes,
                &chain.token_sig,
                &chain.evidence,
                &chain.evidence_sig,
                &chain.artifact,
            )
            .await
            .unwrap(),
        "committed"
    );
    let committed: i64 = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM happened_at))::bigint FROM accounting_event \
         WHERE job_id=$1 AND event='committed'",
    )
    .bind(job)
    .fetch_one(s.pool_ref())
    .await
    .unwrap();
    let committed = committed as u64;
    let verified = if later {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        committed + 1
    } else {
        committed
    };
    let (bytes, sig) = signed(&receipt(&chain, "pass", verified), verifier);
    assert_eq!(
        verify
            .record_rr_receipt(job, "test-verifier", &bytes, &sig, Some(&chain.artifact))
            .await
            .unwrap(),
        AdmissionOutcome::Accepted
    );
    let digest = signing::digest_hex(&chain.artifact);
    let mut tx = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_publish")
        .execute(&mut *tx)
        .await
        .unwrap();
    let registered: String =
        sqlx::query_scalar("SELECT public.register_model_checkpoint($1, encode($2,'hex'))")
            .bind(job)
            .bind(&chain.artifact)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(registered, digest);
    tx.commit().await.unwrap();
    (
        chain,
        digest,
        signing::digest_hex(&bytes),
        committed,
        verified,
    )
}

async fn exercise_rr_publication_policy(admin: &str, upgrade: bool) {
    let cap = rr::EPSILON_FIXED + 1;
    let budget = cap * 4 + RES_E;
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let verifier = SigningKey::from_bytes(&[0x33; 32]);
    let config = aorva_store::StoreConfig {
        operator_vk_hex: signing::vk_hex(&operator.verifying_key()),
        verifier_vk_hex: Some(signing::vk_hex(&verifier.verifying_key())),
    };
    let (db, s) = if upgrade {
        let url = legacy_snapshot(admin, 45).await;
        let s = Store::connect_with_config(&url, 6, &config).await.unwrap();
        for (version, sql) in Store::published_migrations()
            .iter()
            .filter(|(v, _)| *v <= 45)
        {
            sqlx::query("UPDATE schema_migrations SET checksum=$1 WHERE version=$2")
                .bind(signing::digest_hex(sql.as_bytes()))
                .bind(version)
                .execute(s.pool_ref())
                .await
                .unwrap();
        }
        s.seed(budget, RES_D, POLICY).await.unwrap();
        (url.rsplit_once('/').unwrap().1.to_owned(), s)
    } else {
        let (db, s, _, _) = fresh_db(admin, budget, RES_D).await;
        (db, s)
    };
    // Genuine legacy history and a reserved RR job before the v45 upgrade.
    s.designate_ledger("rr-publication").await.unwrap();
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
        "SELECT w.auth_id,w.token_digest,a.evidence_digest FROM workload w JOIN accounting_event a \
         ON a.job_id=w.id AND a.event='committed' WHERE w.id='legacy'",
    )
    .fetch_one(s.pool_ref()).await.unwrap();
    let envelope = signed_envelope_at(&verifier, "legacy", &ed, &auth, &td, "pass", stdx_now());
    assert_eq!(
        s.record_signed_receipt(&envelope).await.unwrap(),
        AdmissionOutcome::Accepted
    );
    s.reserve("rr", rr::PROFILE_DIGEST, cap, 0).await.unwrap();
    let snapshot = "SELECT jsonb_build_object( \
      'domain',(SELECT to_jsonb(d) FROM privacy_domain d), \
      'workloads',(SELECT jsonb_agg(to_jsonb(w) ORDER BY w.id) FROM workload w), \
      'events',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.seq) FROM accounting_event a), \
      'receipts',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.receipt_hash) FROM verification_receipt r), \
      'outbox',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.receipt_hash) FROM ledger_outbox o))::text";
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

    let base = admin.rsplit_once('/').unwrap().0;
    let nonce = format!(
        "rrpub{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (app_url, verify_url) = provision_test_identities(base, &db, &nonce).await;
    let app = Store::connect_with_config(&app_url, 3, &config)
        .await
        .unwrap();
    let verify = Store::connect_with_config(&verify_url, 3, &config)
        .await
        .unwrap();
    let ledger = Ledger::connect(
        &verify,
        LedgerIdentity {
            ledger_id: "rr-publication".into(),
            operator: operator.clone(),
        },
    )
    .unwrap();
    let gate = RrChain::new(&operator, "rr", "rr-auth", cap);
    let err = app.start_execution("rr", &gate.token).await.unwrap_err();
    assert!(matches!(err, Error::Db(ref msg) if msg.contains("rr_v2_execution_disabled")));
    assert_rr_frame(&s, "reserved", (RES_E, RES_D, cap, 0), 1, 0).await;
    // Test harness ONLY: enable a synthetic start, not production execution.
    sqlx::query("ALTER TABLE public.workload DROP CONSTRAINT rr_v2_execution_disabled")
        .execute(s.pool_ref())
        .await
        .unwrap();
    let (chain, digest, hash, committed, verified) = prepare_rr_publication(
        &s,
        &app,
        &verify,
        &operator,
        &verifier,
        "rr",
        cap,
        stdx_now() + 600,
        true,
    )
    .await;
    accept_rr_cover(&s, &ledger, &operator, &hash).await;
    // Even the complete current frame and accepted inclusion cannot issue
    // a permit in the published schema. The private policy is not callable
    // from runtime roles, and a substituted legacy digest cannot bypass it.
    assert_publication_denied(&s, &chain.artifact).await;
    for db in [&app, &verify] {
        let err = sqlx::query("SELECT public.release_policy_core('rr',$1,$2,$3)")
            .bind(&digest)
            .bind(rr::PROFILE_DIGEST)
            .bind(POLICY)
            .execute(db.pool_ref())
            .await
            .unwrap_err();
        assert_sql_error(err, "permission denied for function release_policy_core");
        let err = sqlx::query("SELECT public.rr_publication_frame_current('rr',$1,1)")
            .bind(&hash)
            .execute(db.pool_ref())
            .await
            .unwrap_err();
        assert_sql_error(
            err,
            "permission denied for function rr_publication_frame_current",
        );
    }
    for role in [
        "aorva_authenticator",
        "aorva_egress",
        "aorva_publish",
        "aorva_rr_revoker",
    ] {
        let mut tx = s.pool_ref().begin().await.unwrap();
        sqlx::query(&format!("SET LOCAL ROLE {role}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        let err = sqlx::query("SELECT public.release_policy_core('rr',$1,$2,$3)")
            .bind(&digest)
            .bind(rr::PROFILE_DIGEST)
            .bind(POLICY)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert_sql_error(err, "permission denied for function release_policy_core");
        tx.rollback().await.unwrap();
    }
    assert!(!verify
        .release_check("rr", &digest, CFG_A, POLICY)
        .await
        .unwrap());
    assert_eq!(publication_counts(&s, "rr").await, (0, 0, 0, 0));

    // HARNESS ONLY: replace the explicit production release refusal with
    // the candidate owner-only policy, using the SAME existing permit and
    // disclosure definers. This DDL is never installed in production.
    // This deliberately exercises a hypothetical future gated deployment.
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.release_check(job text, artifact text, cfg text, policy_version text)
         RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
         SELECT public.release_policy_core(job,artifact,cfg,policy_version) $$",
    ).execute(s.pool_ref()).await.unwrap();

    let positive = issue_rr_permit(&s, "rr", &digest).await.unwrap();
    let permit = issue_rr_permit(&s, "rr", &digest).await.unwrap();
    let bytes = disclose_rr(&s, "rr", &positive).await.unwrap();
    assert_eq!(
        bytes,
        chain
            .artifact
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert_sql_error(
        disclose_rr(&s, "rr", &positive).await.unwrap_err(),
        "disclosure refused: the permit is already consumed (single-use)",
    );
    assert_eq!(publication_counts(&s, "rr").await, (2, 1, 1, 1));

    // A signed stale objection is retained under the same lock. Force an
    // actual waiter; the earlier disclosure stands, the later one refuses.
    let mut adverse = receipt(&chain, "revoked", committed);
    adverse["committed_at"] = json!(committed);
    let (adverse_bytes, sig) = signed(&adverse, &verifier);
    let mut holder = verify.pool_ref().begin().await.unwrap();
    let result: String = sqlx::query_scalar("SELECT public.admit_rr_v2_receipt('rr',$1,$2,$3)")
        .bind(&adverse_bytes)
        .bind(sig.as_slice())
        .bind(config.verifier_vk_hex.as_ref().unwrap())
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    assert_eq!(result, "retained_new");
    let commit = async {
        observe_waiter(&mut holder, stdx_now() + 10).await;
        holder.commit().await.unwrap();
    };
    let (result, ()) = tokio::join!(disclose_rr(&s, "rr", &permit), commit);
    assert_sql_error(result.unwrap_err(), RR_DISCLOSE_REFUSAL);
    assert_sql_error(
        issue_rr_permit(&s, "rr", &digest).await.unwrap_err(),
        RR_ISSUE_REFUSAL,
    );
    assert_rr_unused(&s, &permit).await;
    assert_eq!(publication_counts(&s, "rr").await, (2, 1, 1, 1));
    assert_eq!(counts(&s).await, (1, 1, 0, 1));
    adverse["verified_at"] = json!(verified);
    let (bytes, sig) = signed(&adverse, &verifier);
    assert_eq!(
        verify
            .record_rr_receipt("rr", "test-verifier", &bytes, &sig, None)
            .await
            .unwrap(),
        AdmissionOutcome::Accepted
    );
    assert_sql_error(
        disclose_rr(&s, "rr", &permit).await.unwrap_err(),
        RR_DISCLOSE_CHANGED,
    );
    assert_rr_unused(&s, &permit).await;
    assert_eq!(publication_counts(&s, "rr").await, (2, 1, 1, 1));

    // Independent permanent authorisation denial on another committed job.
    let (_, auth_digest, auth_hash, _, _) = prepare_rr_publication(
        &s,
        &app,
        &verify,
        &operator,
        &verifier,
        "rr-denied",
        cap,
        stdx_now() + 600,
        false,
    )
    .await;
    // The candidate gate is active but a missing designated commitment must
    // still reach the inclusion refusal, not create an unaudited permit.
    assert_sql_error(issue_rr_permit(&s,"rr-denied",&auth_digest).await.unwrap_err(),
        "publication refused: the authoritative receipt has NOT been committed to the designated ledger (no inclusion)");
    assert_eq!(publication_counts(&s, "rr-denied").await, (0, 0, 0, 0));
    accept_rr_cover(&s, &ledger, &operator, &auth_hash).await;
    let auth_permit = issue_rr_permit(&s, "rr-denied", &auth_digest)
        .await
        .unwrap();
    assert_sql_error(
        disclose_rr(&s, "rr", &auth_permit).await.unwrap_err(),
        "disclosure refused: the permit does not belong to this workload",
    );
    assert_rr_unused(&s, &auth_permit).await;
    assert_eq!(publication_counts(&s, "rr-denied").await, (1, 0, 0, 0));
    revoke_rr_target(&s, "auth_id", "rr-denied-auth").await;
    assert_sql_error(
        disclose_rr(&s, "rr-denied", &auth_permit)
            .await
            .unwrap_err(),
        RR_DISCLOSE_REFUSAL,
    );
    assert_sql_error(
        issue_rr_permit(&s, "rr-denied", &auth_digest)
            .await
            .unwrap_err(),
        RR_ISSUE_REFUSAL,
    );
    assert_rr_unused(&s, &auth_permit).await;
    assert_eq!(publication_counts(&s, "rr-denied").await, (1, 0, 0, 0));

    // A permit lasts 15 minutes, but the signed token expires much earlier.
    // The real egress waiter crosses that deadline under the publication lock.
    let expiry = stdx_now() + 15;
    let (_, time_digest, time_hash, _, _) = prepare_rr_publication(
        &s, &app, &verify, &operator, &verifier, "rr-time", cap, expiry, false,
    )
    .await;
    accept_rr_cover(&s, &ledger, &operator, &time_hash).await;
    let time_permit = issue_rr_permit(&s, "rr-time", &time_digest).await.unwrap();
    let mut holder = s.pool_ref().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('aorva_publication:rr-time',0))")
        .execute(&mut *holder)
        .await
        .unwrap();
    let (result, ()) = tokio::join!(
        disclose_rr(&s, "rr-time", &time_permit),
        hold_for_waiter(holder, expiry)
    );
    assert_sql_error(result.unwrap_err(), RR_DISCLOSE_REFUSAL);
    assert_sql_error(
        issue_rr_permit(&s, "rr-time", &time_digest)
            .await
            .unwrap_err(),
        RR_ISSUE_REFUSAL,
    );
    assert_rr_unused(&s, &time_permit).await;
    assert_eq!(publication_counts(&s, "rr-time").await, (1, 0, 0, 0));

    // Worker-key denial is independent of authorisation denial and expiry.
    let (_, key_digest, key_hash, _, _) = prepare_rr_publication(
        &s,
        &app,
        &verify,
        &operator,
        &verifier,
        "rr-key",
        cap,
        stdx_now() + 600,
        false,
    )
    .await;
    accept_rr_cover(&s, &ledger, &operator, &key_hash).await;
    let key_permit = issue_rr_permit(&s, "rr-key", &key_digest).await.unwrap();
    revoke_rr_target(&s, "worker_key", WK22).await;
    assert_sql_error(
        disclose_rr(&s, "rr-key", &key_permit).await.unwrap_err(),
        RR_DISCLOSE_REFUSAL,
    );
    assert_sql_error(
        issue_rr_permit(&s, "rr-key", &key_digest)
            .await
            .unwrap_err(),
        RR_ISSUE_REFUSAL,
    );
    assert_rr_unused(&s, &key_permit).await;
    assert_eq!(publication_counts(&s, "rr-key").await, (1, 0, 0, 0));
    assert_eq!(s.totals().await.unwrap(), (budget, RES_D, 0, 0));
    assert!(!s.frozen().await.unwrap());

    app.pool_ref().close().await;
    verify.pool_ref().close().await;
    s.pool_ref().close().await;
    cleanup(admin, &db).await;
    drop_test_identities(base, &nonce).await;
}

async fn revoke_rr_target(s: &Store, kind: &str, target: &str) {
    let mut tx = s.pool_ref().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE aorva_rr_revoker")
        .execute(&mut *tx)
        .await
        .unwrap();
    let fresh: bool = sqlx::query_scalar("SELECT public.revoke_rr_start($1,$2)")
        .bind(kind)
        .bind(target)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(fresh);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn rr_publication_policy_fresh() {
    if let Some(admin) = required_admin() {
        exercise_rr_publication_policy(&admin, false).await;
    }
}

#[tokio::test]
async fn rr_publication_policy_populated_v45() {
    if let Some(admin) = required_admin() {
        exercise_rr_publication_policy(&admin, true).await;
    }
}
