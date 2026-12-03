//! Ledger operator CLI for the Aorva transparency ledger: designation,
//! receipt commit and signed checkpoint.
//!
//! The transparency ledger checkpoint is SUPPORTING AUDIT EVIDENCE; the
//! protected publication artifact is the trained model checkpoint. These
//! commands exist so the language-agnostic worker pipeline can drive the
//! same authoritative ledger paths the Rust tests exercise (the ledger
//! crate depends on the store, not the other way round, so the ledger
//! operator surface lives here).
//!
//! Subcommands:
//!   ledger-designate  <ADMIN_URL>       designate the default ledger (trusted admin)
//!   ledger-commit     <DB_URL> <JOB>    commit the latest verification receipt
//!   ledger-checkpoint <DB_URL> <EPOCH>  create the signed checkpoint
//!
//! The ledger operator's signing key is trusted configuration of THIS
//! process (AORVA_LEDGER_OPERATOR_SK_HEX); it is never read from the
//! database or the reconciliation request.

use aorva_ledger::{Ledger, LedgerIdentity};
use aorva_store::{Store, StoreConfig};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, url] if cmd == "ledger-designate" => run_ledger_designate(url).await,
        [cmd, url, job] if cmd == "ledger-commit" => run_ledger_commit(url, job).await,
        [cmd, url, epoch] if cmd == "ledger-checkpoint" => run_ledger_checkpoint(url, epoch).await,
        _ => Err(
            "usage: aorva_ledger_cli ledger-designate|ledger-commit|ledger-checkpoint ... \
                  (the ledger operator key is read from AORVA_LEDGER_OPERATOR_SK_HEX)"
                .to_string(),
        ),
    };
    match result {
        Ok(()) => {}
        Err(e) => {
            eprintln!("aorva_ledger_cli error: {e}");
            std::process::exit(1);
        }
    }
}

async fn store_config(url: &str) -> Result<Store, String> {
    // The designation and ledger paths never verify start tokens; the store
    // config's key fields must still carry trusted-configuration SHAPE. A
    // well-formed all-zero digest satisfies the format gate without being a
    // usable trust root for token verification.
    Store::connect_with_config(
        url,
        4,
        &StoreConfig {
            operator_vk_hex: "0000000000000000000000000000000000000000000000000000000000000000"
                .into(),
            verifier_vk_hex: None,
        },
    )
    .await
    .map_err(|e| e.to_string())
}

async fn run_ledger_designate(url: &str) -> Result<(), String> {
    let s = store_config(url).await?;
    s.designate_ledger("aorva-main")
        .await
        .map_err(|e| e.to_string())?;
    println!("aorva-ledger-designate ledger=aorva-main");
    Ok(())
}

async fn ledger_for(url: &str) -> Result<(Store, Ledger), String> {
    let sk_hex = std::env::var("AORVA_LEDGER_OPERATOR_SK_HEX").map_err(|_| {
        "AORVA_LEDGER_OPERATOR_SK_HEX not set: ledger operator key missing".to_string()
    })?;
    let sk_bytes = hex_to_32(&sk_hex)?;
    let operator = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
    let s = store_config(url).await?;
    let ledger = Ledger::connect(
        &s,
        LedgerIdentity {
            ledger_id: "aorva-main".into(),
            operator,
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok((s, ledger))
}

async fn run_ledger_commit(url: &str, job: &str) -> Result<(), String> {
    let (s, ledger) = ledger_for(url).await?;
    let seq: String = sqlx::query_scalar(
        "SELECT receipt_hash FROM verification_receipt WHERE job_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(job)
    .fetch_one(s.pool_ref())
    .await
    .map_err(|e| format!("no verification receipt for {job}: {e}"))?;
    let leaf = ledger
        .commit_receipt(&seq)
        .await
        .map_err(|e| format!("{e:?}"))?;
    println!("aorva-ledger-commit job={job} leaf={leaf}");
    Ok(())
}

async fn run_ledger_checkpoint(url: &str, epoch: &str) -> Result<(), String> {
    let (_s, ledger) = ledger_for(url).await?;
    let epoch_i: i64 = epoch.parse().map_err(|_| "bad epoch".to_string())?;
    let checkpoint = ledger
        .checkpoint(u64::try_from(epoch_i).map_err(|_| "bad epoch".to_string())?)
        .await
        .map_err(|e| format!("{e:?}"))?;
    println!(
        "aorva-ledger-checkpoint size={} root={}",
        checkpoint.tree_size,
        hex_view(&checkpoint.root)
    );
    Ok(())
}

fn hex_to_32(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(s)?;
    bytes
        .try_into()
        .map_err(|_| "the key must decode to exactly 32 bytes".to_string())
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    (0..bytes.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn hex_view(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
