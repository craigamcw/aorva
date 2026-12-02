//! Operator CLI for the aorva store: bootstrap, reserve, start, reconcile.
//!
//! The reconciliation subcommand walks the full verified execution-binding
//! chain (operator start token -> pinned worker key -> worker evidence) and
//! exists so language-agnostic worker pipelines (Python today) never touch raw
//! SQL: every path into the store runs through the same verified functions the
//! tests exercise.
//!
//! Subcommands:
//!   bootstrap <MAIN_URL> <CAP_E> <CAP_D> <POLICY>   create + schema + seed; prints DB=<URL>
//!   reserve   <DB_URL> <JOB> <CFG> <E> <D>
//!   start     <DB_URL> <JOB>
//!   reconcile <DB_URL> <JOB> <TOKEN> <OPERATOR_VK_HEX> <EVIDENCE_FILE> <SIG_HEX>
//!
//! Prints one line: aorva-<op> state=<...> on success; exits 1 with the error
//! on failure. Databases left behind are the caller's to drop (disposable
//! clusters only).

use aorva_store::signing::{verify_start_token, vk_from_hex};
use aorva_store::{Store, StoreConfig};
use sqlx::Connection as _;

fn db_url_of(main: &str, name: &str) -> String {
    format!("{}/{}", main.rsplit_once('/').unwrap_or((main, "")).0, name)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, main, cap_e, cap_d, policy] if cmd == "bootstrap" => {
            run_bootstrap(main, cap_e, cap_d, policy).await
        }
        [cmd, url, job, cfg, e, d] if cmd == "reserve" => run_reserve(url, job, cfg, e, d).await,
        [cmd, url, job, token] if cmd == "bind" => run_bind(url, job, token).await,
        [cmd, main, target] if cmd == "drop" => run_drop(main, target).await,
        [cmd, url, job, artifact, cfg, policy] if cmd == "release" => {
            run_release(url, job, artifact, cfg, policy).await
        }
        [cmd, url, receipt_file] if cmd == "receipt" => {
            run_signed_receipt(url, receipt_file).await
        }
        [cmd, url, job, token, evidence_file, sig_hex] if cmd == "reconcile" => {
            run_reconcile(url, job, token, evidence_file, sig_hex).await
        }
        _ => Err(
            "usage: aorva_cli bootstrap|reserve|start|reconcile|drop ... (reconcile reads the operator key from AORVA_OPERATOR_VK_HEX)"
                .to_string(),
        ),
    };
    match result {
        Ok(()) => {}
        Err(e) => {
            eprintln!("aorva_cli error: {e}");
            std::process::exit(1);
        }
    }
}

async fn run_bootstrap(main: &str, cap_e: &str, cap_d: &str, policy: &str) -> Result<(), String> {
    let cap_e: u64 = cap_e.parse().map_err(|_| "bad cap_e".to_string())?;
    let cap_d: u64 = cap_d.parse().map_err(|_| "bad cap_d".to_string())?;
    let name = format!(
        "aorva_e2e_{}_{:x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let mut conn = sqlx::PgConnection::connect_with(
        &main
            .parse::<sqlx::postgres::PgConnectOptions>()
            .map_err(|e| e.to_string())?,
    )
    .await
    .map_err(|e| e.to_string())?;
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    let url = db_url_of(main, &name);
    let s = Store::connect(&url, 4).await.map_err(|e| e.to_string())?;
    s.install_schema().await.map_err(|e| e.to_string())?;
    s.seed(cap_e, cap_d, policy)
        .await
        .map_err(|e| e.to_string())?;
    println!("DB={url}");
    Ok(())
}

async fn run_reserve(url: &str, job: &str, cfg: &str, e: &str, d: &str) -> Result<(), String> {
    let e: u64 = e.parse().map_err(|_| "bad e".to_string())?;
    let d: u64 = d.parse().map_err(|_| "bad d".to_string())?;
    let s = Store::connect(url, 4)
        .await
        .map_err(|err| err.to_string())?;
    let state = s
        .reserve(job, cfg, e, d)
        .await
        .map_err(|err| err.to_string())?;
    println!("aorva-reserve state={state}");
    Ok(())
}

async fn run_bind(url: &str, job: &str, token: &str) -> Result<(), String> {
    // The trust root comes from trusted configuration (environment of THIS
    // process), never from caller arguments; binding is the authorisation
    // event, so it verifies the token exactly as reconciliation does.
    let operator_vk = std::env::var("AORVA_OPERATOR_VK_HEX")
        .map_err(|_| "AORVA_OPERATOR_VK_HEX not set: operator trust root missing".to_string())?;
    let s = Store::connect_with_config(
        url,
        4,
        &StoreConfig {
            operator_vk_hex: operator_vk.clone(),
            verifier_vk_hex: None,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let state = s
        .start_execution(job, token)
        .await
        .map_err(|e| e.to_string())?;
    println!("aorva-start state={state}");
    Ok(())
}

async fn run_reconcile(
    url: &str,
    job: &str,
    token: &str,
    evidence_file: &str,
    sig_hex: &str,
) -> Result<(), String> {
    // The trust root comes from trusted configuration (environment of THIS
    // process), never from the reconciliation request.
    let operator_vk = std::env::var("AORVA_OPERATOR_VK_HEX")
        .map_err(|_| "AORVA_OPERATOR_VK_HEX not set: operator trust root missing".to_string())?;
    let s = Store::connect_with_config(
        url,
        4,
        &StoreConfig {
            operator_vk_hex: operator_vk.clone(),
            verifier_vk_hex: None,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    // chain pre-check to surface a human-readable failure before reconcile
    let _ = verify_start_token(
        token,
        &vk_from_hex(&operator_vk).map_err(|e| e.to_string())?,
    )
    .map_err(|_| "start token failed operator verification".to_string())?;
    let evidence_bytes =
        std::fs::read(evidence_file).map_err(|_| format!("cannot read {evidence_file}"))?;
    let state = s
        .reconcile_with_evidence(job, token, &evidence_bytes, &hex_dec(sig_hex)?)
        .await
        .map_err(|e| e.to_string())?;
    println!("aorva-reconcile state={state}");
    Ok(())
}

async fn run_drop(main: &str, target_url: &str) -> Result<(), String> {
    let name = target_url
        .rsplit_once('/')
        .map(|x| x.1.to_string())
        .unwrap_or_else(|| target_url.to_string());
    validate_db_name(&name)?;
    // Cleanup may only drop databases Aorva explicitly created.
    if !name.starts_with("aorva_") && !name.starts_with("aorva-e2e") {
        return Err(format!(
            "refusing to drop {name:?}: only aorva_-prefixed databases are managed"
        ));
    }
    let mut conn = sqlx::PgConnection::connect_with(
        &main
            .parse::<sqlx::postgres::PgConnectOptions>()
            .map_err(|e| e.to_string())?,
    )
    .await
    .map_err(|e| e.to_string())?;
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1")
        .bind(&name)
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::raw_sql(&format!("DROP DATABASE IF EXISTS {name}"))
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    println!("aorva-drop database={name}");
    Ok(())
}

fn validate_db_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!("unsafe database name: {name:?}"))
    }
}

fn hex_dec(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("bad hex signature".to_string());
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

// Mirrors the store/SQL receipt signature.
#[allow(clippy::too_many_arguments)]
async fn run_signed_receipt(url: &str, receipt_file: &str) -> Result<(), String> {
    // Consuming boundary: the verifier's key is trusted configuration; the
    // envelope is verified before anything touches the store.
    let verifier_vk = std::env::var("AORVA_VERIFIER_VK_HEX")
        .map_err(|_| "AORVA_VERIFIER_VK_HEX not set: verifier trust root missing".to_string())?;
    let envelope =
        std::fs::read_to_string(receipt_file).map_err(|_| format!("cannot read {receipt_file}"))?;
    let s = Store::connect_with_config(
        url,
        4,
        &StoreConfig {
            operator_vk_hex: std::env::var("AORVA_OPERATOR_VK_HEX").map_err(|_| {
                "AORVA_OPERATOR_VK_HEX not set: operator trust root missing".to_string()
            })?,
            verifier_vk_hex: Some(verifier_vk),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    s.record_signed_receipt(&envelope)
        .await
        .map_err(|e| e.to_string())?;
    println!("aorva-receipt recorded (authenticated)");
    Ok(())
}

async fn run_release(
    url: &str,
    job: &str,
    artifact: &str,
    cfg: &str,
    policy: &str,
) -> Result<(), String> {
    let Some(operator_vk) = std::env::var("AORVA_OPERATOR_VK_HEX").ok() else {
        return Err(
            "AORVA_OPERATOR_VK_HEX not set: release is a controlled operator action".into(),
        );
    };
    Store::connect_with_config(
        url,
        4,
        &StoreConfig {
            operator_vk_hex: operator_vk,
            verifier_vk_hex: None,
        },
    )
    .await
    .map_err(|e| e.to_string())?
    .release_check(job, artifact, cfg, policy)
    .await
    .map(|ok| {
        println!("aorva-release eligible={ok}");
    })
    .map_err(|e| e.to_string())
}
