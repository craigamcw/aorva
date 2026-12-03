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
        [cmd, url, job, artifact] if cmd == "model-authorise" => {
            run_model_authorise(url, job, artifact).await
        }
        [cmd, url, job, permit] if cmd == "model-egress" => run_model_egress(url, job, permit).await,
        [cmd, url, job, permit] if cmd == "model-confirm" => {
            run_model_confirm(url, job, permit).await
        }
        [cmd, url] if cmd == "model-reconcile-egress" => run_model_reconcile_egress(url).await,
        _ => Err(
            "usage: aorva_ledger_cli ledger-designate|ledger-commit|ledger-checkpoint|model-authorise|model-egress|model-confirm|model-reconcile-egress ... \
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

/// The AUTHENTICATED authorisation point for the actual ML model checkpoint:
/// signature and Merkle verification under the trusted operator key inside a
/// serialised transaction, the written acceptance record, and the expiring
/// single-use permit bound to the receipt hash, accepted checkpoint identity
/// and artifact digest.
/// A store connection with NO key material at all: the publication
/// operations never sign. The checkpoint signer's private key must not be
/// required by - or reach through the environment of - the authenticator,
/// egress or reconciliation operations (review 19 P0).
async fn store_session(url: &str) -> Result<Store, String> {
    store_config(url).await
}

async fn run_model_authorise(url: &str, job: &str, artifact: &str) -> Result<(), String> {
    let store = store_session(url).await?;
    let authority = aorva_ledger::PublicationAuthority::connect(&store);
    // Review 17: the authenticator holds only the operator's PUBLIC
    // verification key from trusted configuration; the private signing key
    // lives with the checkpoint signer alone.
    let vk_hex = std::env::var("AORVA_CHECKPOINT_VK_HEX").map_err(|_| {
        "AORVA_CHECKPOINT_VK_HEX not set: checkpoint verification key missing".to_string()
    })?;
    let vk_bytes = hex_to_32(&vk_hex)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&vk_bytes).map_err(|_| {
        "the checkpoint verification key is not a valid Ed25519 public key".to_string()
    })?;
    let permit = authority
        .authorise_model_publication(&vk, "aorva-main", job, artifact)
        .await
        .map_err(|e| format!("{e:?}"))?;
    println!("aorva-model-authorise job={job} permit={permit}");
    Ok(())
}

/// The durable egress: the trusted service commits the disclosure
/// authorisation (disclosure row, consumed permit, transfer_started record)
/// in its own autocommit statement BEFORE the bytes cross the boundary; the
/// result line carries the artifact bytes to the consumer.
async fn run_model_egress(url: &str, job: &str, permit: &str) -> Result<(), String> {
    let store = store_session(url).await?;
    let authority = aorva_ledger::PublicationAuthority::connect(&store);
    let bytes = authority
        .record_model_disclosure(job, permit, "aorva_egress_service")
        .await
        .map_err(|e| format!("{e:?}"))?;
    println!("aorva-model-egress job={job} bytes_hex={bytes}");
    Ok(())
}

/// The externally acknowledged outcome (a separate audited record).
async fn run_model_confirm(url: &str, job: &str, permit: &str) -> Result<(), String> {
    let store = store_session(url).await?;
    let authority = aorva_ledger::PublicationAuthority::connect(&store);
    authority
        .confirm_egress(job, permit)
        .await
        .map_err(|e| format!("{e:?}"))?;
    println!("aorva-model-confirm job={job} confirmed=true");
    Ok(())
}

/// Conservative reconciliation of unresolved transfers.
async fn run_model_reconcile_egress(url: &str) -> Result<(), String> {
    let store = store_session(url).await?;
    let authority = aorva_ledger::PublicationAuthority::connect(&store);
    let moved = authority
        .reconcile_egress()
        .await
        .map_err(|e| format!("{e:?}"))?;
    println!("aorva-model-reconcile-egress resolved={moved}");
    Ok(())
}
