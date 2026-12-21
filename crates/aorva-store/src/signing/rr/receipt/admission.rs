//! Pure checks before a future locked admission transaction. No write authority.
use super::{
    digest_hex, parse_start_token_payload, verify, verify_receipt, ReceiptBundle, ReceiptError,
    ReceiptTrust, Signature, SignedBytes, VerifiedReceipt, EPSILON_FIXED, MECHANISM, PROFILE_DIGEST,
    RECEIPT_VERSION,
};
use serde_json::{json, Value};

pub const ADVERSE_DOMAIN: &str = "AORVA-RR-ADVERSE-v2\n";

/// Expected active settlement from trusted storage, never from the receipt.
/// Epochs are whole seconds. The caller supplies database time in ReceiptTrust.
pub struct Settlement<'a> {
    pub evidence_digest: &'a str,
    pub committed_at: u64,
}

/// An old pass remains auditable but cannot be newly submitted after expiry.
/// Neither success here nor an offline audit confers release authority.
pub fn check_pass(
    trust: &ReceiptTrust<'_>,
    settled: &Settlement<'_>,
    bundle: &ReceiptBundle<'_>,
) -> Result<VerifiedReceipt, ReceiptError> {
    let pass = verify_receipt(trust, bundle)?;
    if pass.evidence_digest() != settled.evidence_digest {
        return Err(ReceiptError::Binding);
    }
    let token = parse_start_token_payload(bundle.token.bytes).map_err(|_| ReceiptError::Shape)?;
    if settled.committed_at < token.iat
        || pass.verified_at() < settled.committed_at
        || trust.now >= token.exp
    {
        return Err(ReceiptError::Time);
    }
    Ok(pass)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adverse {
    Fail,
    Revoked,
}

/// Separate from VerifiedReceipt so a denial cannot enter the pass auditor.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedAdverse {
    verdict: Adverse,
    verified_at: u64,
    receipt_hash: String,
    evidence_digest: String,
}

impl VerifiedAdverse {
    pub fn verdict(&self) -> Adverse {
        self.verdict
    }

    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }

    pub fn receipt_hash(&self) -> &str {
        &self.receipt_hash
    }

    pub fn evidence_digest(&self) -> &str {
        &self.evidence_digest
    }
}

/// Authenticate a denial even if the artifact is missing or the token expired.
/// The evidence commits the artifact digest. No claim of artifact possession
/// or live token validity follows. Do not discard older authenticated denials.
pub fn check_adverse(
    trust: &ReceiptTrust<'_>,
    settled: &Settlement<'_>,
    token: &SignedBytes<'_>,
    evidence: &SignedBytes<'_>,
    receipt: &SignedBytes<'_>,
) -> Result<VerifiedAdverse, ReceiptError> {
    let sig = Signature::from_slice(receipt.signature).map_err(|_| ReceiptError::Signature)?;
    trust
        .verifier_key
        .verify_strict(receipt.bytes, &sig)
        .map_err(|_| ReceiptError::Signature)?;
    let body = receipt
        .bytes
        .strip_prefix(ADVERSE_DOMAIN.as_bytes())
        .ok_or(ReceiptError::Shape)?;
    let value: Value = serde_json::from_slice(body).map_err(|_| ReceiptError::Shape)?;
    let (verdict, label) = match value["verdict"].as_str() {
        Some("fail") => (Adverse::Fail, "fail"),
        Some("revoked") => (Adverse::Revoked, "revoked"),
        _ => return Err(ReceiptError::Verdict),
    };
    let epoch = value["verified_at"].as_u64().ok_or(ReceiptError::Shape)?;
    if epoch < settled.committed_at || epoch > trust.now || epoch > i64::MAX as u64 {
        return Err(ReceiptError::Time);
    }
    if trust.verifier_id.is_empty() || value["verifier_id"].as_str() != Some(trust.verifier_id) {
        return Err(ReceiptError::Verifier);
    }
    let digest = digest_hex(evidence.bytes);
    if digest != settled.evidence_digest {
        return Err(ReceiptError::Binding);
    }
    // Check the historical chain at issuance solely to authenticate its
    // contents. Settlement may have completed after token expiry.
    let payload = parse_start_token_payload(token.bytes).map_err(|_| ReceiptError::Shape)?;
    let report = verify(
        trust.operator_key,
        token.bytes,
        token.signature,
        evidence.bytes,
        evidence.signature,
        payload.iat,
    )
    .map_err(ReceiptError::Chain)?;
    if settled.committed_at < payload.iat {
        return Err(ReceiptError::Time);
    }
    if report.job != trust.job || report.auth_id != trust.auth_id || report.policy != trust.policy {
        return Err(ReceiptError::Binding);
    }
    let expected = json!({
        "artifact_digest": report.artifact_digest,
        "auth_id": report.auth_id,
        "committed_at": settled.committed_at,
        "config_digest": PROFILE_DIGEST,
        "delta_fixed": 0,
        "epsilon_fixed": EPSILON_FIXED,
        "evidence_digest": digest,
        "job": report.job,
        "mechanism": MECHANISM,
        "policy": report.policy,
        "token_digest": report.token_digest,
        "verdict": label,
        "verified_at": epoch,
        "verifier_id": trust.verifier_id,
        "version": RECEIPT_VERSION,
    });
    if value != expected {
        return Err(ReceiptError::Binding);
    }
    if body != expected.to_string().as_bytes() {
        return Err(ReceiptError::Canonical);
    }
    Ok(VerifiedAdverse {
        verdict,
        verified_at: epoch,
        receipt_hash: digest_hex(receipt.bytes),
        evidence_digest: digest,
    })
}
