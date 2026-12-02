//! Binding demo: mints an operator-signed start token, signs a canonical
//! evidence bundle with the worker key, and walks the store's verification
//! chain against a live database. Stage markers localise any failure.
//!
//! Usage: DATABASE_URL=postgres://postgres@127.0.0.1:54329/postgres \
//!        cargo run -p aorva-store --example binding_demo [-- out_file]
//! The JSON bundle written here feeds
//! examples/private-training/verify_evidence.py. The demo database is left
//! behind; its name is printed for cleanup on disposable clusters.

use aorva_store::signing::{
    digest_hex, evidence_canonical_bytes, mint_start_token, sign_evidence, verify_evidence,
    verify_start_token, vk_hex, StartTokenPayload,
};
use aorva_store::Store;
use ed25519_dalek::SigningKey;
use sqlx::Connection as _;

const CFG: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ART: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const POLICY: &str = "policy-a";
const RUN_ID: &str = "2026-12-01-baselines-noise0.8-seed42";
const AUTH_ID: &str = "demo-auth-0001";
// Demo tokens are long-lived fixtures; production mints short expiries. The
// store rejects exp==0, so the demo pins a far-future expiry.
const DEMO_EXP: u64 = 4_102_444_800; // 2100-01-01
                                     // Fixed-point magnitudes in 1e-9 epsilon / 1e-18 delta quanta: the reserve
                                     // carries 12 epsilon and the evidence reports 8.73182993236997 (ceil at 1e-9).
const RES_E: u64 = 12_000_000_000;
const RES_D: u64 = 12_000_000_000_000;

#[tokio::main]
async fn main() {
    let admin = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let out_path = std::env::args().nth(1);

    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let worker = SigningKey::from_bytes(&[0x22; 32]);
    let operator_vk = vk_hex(&operator.verifying_key());
    println!("[1] operator key: {operator_vk}");

    // isolated demo database
    let name = format!(
        "aorva_demo_{}_{:x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let mut conn = sqlx::PgConnection::connect_with(
        &admin
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("pg url"),
    )
    .await
    .unwrap();
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .unwrap();
    let url = format!("{}/{}", admin.rsplit_once('/').unwrap().0, name);
    let s = Store::connect_with_config(
        &url,
        4,
        &aorva_store::StoreConfig {
            operator_vk_hex: operator_vk.clone(),
            verifier_vk_hex: None,
        },
    )
    .await
    .unwrap();
    s.install_schema().await.unwrap();
    s.seed(1_000_000_000_000, 100_000_000_000_000, POLICY)
        .await
        .unwrap();
    println!("[2] schema installed in database {name}");

    s.reserve("ev", CFG, RES_E, RES_D).await.unwrap();
    println!("[2] reserved");

    let token = mint_start_token(
        &operator,
        &StartTokenPayload {
            job: "ev".into(),
            config_digest: CFG.into(),
            cap_e: RES_E,
            cap_d: RES_D,
            policy: POLICY.into(),
            worker_key: vk_hex(&worker.verifying_key()),
            iat: 0,
            exp: DEMO_EXP,
            auth_id: AUTH_ID.into(),
        },
    );
    let payload = verify_start_token(&token, &operator.verifying_key()).expect("token verify");
    println!(
        "[3] operator token verified: job={} worker={}",
        payload.job, payload.worker_key
    );
    // Execution START binds the authorisation atomically; reconciliation must
    // settle the SAME signed authorisation.
    let running = s.start_execution("ev", &token).await.expect("bind");
    assert_eq!(running, "running");
    println!("[4] execution authorisation bound (auth_id {AUTH_ID})");

    let evidence = aorva_store::signing::Evidence {
        auth_id: AUTH_ID.into(),
        job: "ev".into(),
        run_id: RUN_ID.into(),
        config_digest: CFG.into(),
        artifact: ART.into(),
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
    let canonical = evidence_canonical_bytes(&evidence);
    let sig = sign_evidence(&worker, &evidence);
    verify_evidence(&payload.worker_key, &evidence, &sig).expect("evidence verify");
    println!(
        "[5] worker evidence verified over canonical bytes ({}B)",
        canonical.len()
    );

    let state = s
        .reconcile_with_evidence("ev", &token, &canonical, &sig)
        .await
        .expect("reconcile");
    println!("[6] reconciled: state={state}");

    let bundle = serde_json::json!({
        "token": token,
        "operator_vk_hex": operator_vk,
        "worker_vk_hex": vk_hex(&worker.verifying_key()),
        "canonical_b64": {
            "note": "canonical bytes covered by the worker signature",
            "b64": b64(&canonical),
        },
        "worker_sig_hex": hex(&sig),
        "evidence_digest_hex": digest_hex(&canonical),
        "evidence": serde_json::from_slice::<serde_json::Value>(&canonical).unwrap(),
    });
    let text = serde_json::to_string_pretty(&bundle).unwrap();
    match out_path {
        Some(p) => {
            std::fs::write(&p, text).unwrap();
            println!("[7] bundle written to {p}");
        }
        None => println!("{text}"),
    }
    println!("[8] demo database left for inspection: {name}");
}

fn b64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
