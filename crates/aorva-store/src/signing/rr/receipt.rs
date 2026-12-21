//! Offline verification of a passing RR v2 receipt and its signed evidence.
//!
//! This is a NEW receipt domain, not an extension of the legacy envelope.
//! Success authenticates claims as of a verifier-asserted time. It is NOT
//! receipt admission, proof of settlement, currency, or permission to release.

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};

use super::{verify, verify_artifact, VerificationError, EPSILON_FIXED, MECHANISM, PROFILE_DIGEST};
use crate::signing::{digest_hex, parse_start_token_payload};

pub const RECEIPT_DOMAIN: &str = "AORVA-RR-RECEIPT-v2\n";
pub const RECEIPT_VERSION: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptError {
    Signature,
    Shape,
    Version,
    Profile,
    Budget,
    Verdict,
    Verifier,
    Policy,
    Binding,
    Time,
    Canonical,
    Chain(VerificationError),
}

/// All values are selected by the auditor from trusted context, not the
/// submitted receipt, token, evidence, or ledger. In particular the verifier
/// identity is bound to the independently configured verification key.
pub struct ReceiptTrust<'a> {
    pub operator_key: &'a VerifyingKey,
    pub verifier_key: &'a VerifyingKey,
    pub verifier_id: &'a str,
    pub job: &'a str,
    pub auth_id: &'a str,
    pub policy: &'a str,
    pub now: u64,
}

pub struct SignedBytes<'a> {
    pub bytes: &'a [u8],
    pub signature: &'a [u8],
}

pub struct ReceiptBundle<'a> {
    pub token: SignedBytes<'a>,
    pub evidence: SignedBytes<'a>,
    pub receipt: SignedBytes<'a>,
    pub artifact: &'a [u8],
}

/// Opaque authenticated claims. No public constructor or mutable fields.
/// The ledger auditor receives this result, not caller-asserted digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReceipt {
    job: String,
    auth_id: String,
    policy: String,
    evidence_digest: String,
    artifact_digest: String,
    token_digest: String,
    receipt_hash: String,
    verified_at: u64,
    audited_at: u64,
}

impl VerifiedReceipt {
    pub fn job(&self) -> &str {
        &self.job
    }

    pub fn auth_id(&self) -> &str {
        &self.auth_id
    }

    pub fn policy(&self) -> &str {
        &self.policy
    }

    pub fn evidence_digest(&self) -> &str {
        &self.evidence_digest
    }

    pub fn artifact_digest(&self) -> &str {
        &self.artifact_digest
    }

    pub fn token_digest(&self) -> &str {
        &self.token_digest
    }

    pub fn receipt_hash(&self) -> &str {
        &self.receipt_hash
    }

    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }

    pub fn audited_at(&self) -> u64 {
        self.audited_at
    }
}

/// Verify an exact, domain-separated signed receipt against the fixed RR v2
/// profile, independently authenticated token and worker report, and exact
/// artifact envelope. A historical audit rechecks the token window at the
/// *signed verifier time*, not the audit clock (a genuinely old receipt must
/// remain auditable). The trusted audit clock bounds that claim from above;
/// it does not independently witness when verification occurred.
pub fn verify_receipt(
    trust: &ReceiptTrust<'_>,
    bundle: &ReceiptBundle<'_>,
) -> Result<VerifiedReceipt, ReceiptError> {
    verify_receipt_inner(trust, bundle, false)
}

/// Internal admission only. Adverse statements bind the authenticated
/// settled report, but do not assert that artifact bytes are available or
/// that the token is still live. They cannot produce a public pass credential.
pub(crate) fn verify_for_admission(
    trust: &ReceiptTrust<'_>,
    bundle: &ReceiptBundle<'_>,
) -> Result<(), ReceiptError> {
    verify_receipt_inner(trust, bundle, true).map(|_| ())
}

fn verify_receipt_inner(
    trust: &ReceiptTrust<'_>,
    bundle: &ReceiptBundle<'_>,
    allow_adverse: bool,
) -> Result<VerifiedReceipt, ReceiptError> {
    let signature =
        Signature::from_slice(bundle.receipt.signature).map_err(|_| ReceiptError::Signature)?;
    trust
        .verifier_key
        .verify_strict(bundle.receipt.bytes, &signature)
        .map_err(|_| ReceiptError::Signature)?;
    let body = bundle
        .receipt
        .bytes
        .strip_prefix(RECEIPT_DOMAIN.as_bytes())
        .ok_or(ReceiptError::Shape)?;
    let value: Value = serde_json::from_slice(body).map_err(|_| ReceiptError::Shape)?;
    let s = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .ok_or(ReceiptError::Shape)
    };
    let n = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_u64)
            .ok_or(ReceiptError::Shape)
    };

    if n("version")? != RECEIPT_VERSION {
        return Err(ReceiptError::Version);
    }
    if s("config_digest")? != PROFILE_DIGEST || s("mechanism")? != MECHANISM {
        return Err(ReceiptError::Profile);
    }
    if n("epsilon_fixed")? != EPSILON_FIXED || n("delta_fixed")? != 0 {
        return Err(ReceiptError::Budget);
    }
    let verdict = s("verdict")?;
    if verdict != "pass" && !(allow_adverse && matches!(verdict, "fail" | "revoked")) {
        return Err(ReceiptError::Verdict);
    }
    if trust.verifier_id.is_empty() || s("verifier_id")? != trust.verifier_id {
        return Err(ReceiptError::Verifier);
    }
    if trust.policy.is_empty() || s("policy")? != trust.policy {
        return Err(ReceiptError::Policy);
    }
    if trust.job.is_empty()
        || trust.auth_id.is_empty()
        || s("job")? != trust.job
        || s("auth_id")? != trust.auth_id
    {
        return Err(ReceiptError::Binding);
    }
    let verified_at = n("verified_at")?;
    if verified_at > trust.now || verified_at > i64::MAX as u64 {
        return Err(ReceiptError::Time);
    }
    // The adverse path re-authenticates the immutable token/report at
    // issuance, not at the adverse statement's possibly post-expiry time.
    // The issuance claim is only used to choose a verification epoch;
    // verify() still authenticates the exact token before trusting it.
    let chain_time = if verdict == "pass" {
        verified_at
    } else {
        parse_start_token_payload(bundle.token.bytes)
            .map_err(|_| ReceiptError::Chain(VerificationError::TokenShape))?
            .iat
    };
    let evidence = verify(
        trust.operator_key,
        bundle.token.bytes,
        bundle.token.signature,
        bundle.evidence.bytes,
        bundle.evidence.signature,
        chain_time,
    )
    .map_err(ReceiptError::Chain)?;
    // The preceding verification authenticated these exact token bytes.
    // Unlike the live skew allowance, a passing receipt must not claim to
    // have verified the token before its signed issuance timestamp.
    let token = parse_start_token_payload(bundle.token.bytes)
        .map_err(|_| ReceiptError::Chain(VerificationError::TokenShape))?;
    if verified_at < token.iat {
        return Err(ReceiptError::Time);
    }
    if evidence.policy != trust.policy {
        return Err(ReceiptError::Policy);
    }
    let evidence_digest = digest_hex(bundle.evidence.bytes);
    if evidence.job != trust.job
        || evidence.auth_id != trust.auth_id
        || s("token_digest")? != evidence.token_digest
        || s("evidence_digest")? != evidence_digest
        || s("artifact_digest")? != evidence.artifact_digest
    {
        return Err(ReceiptError::Binding);
    }
    if verdict == "pass" {
        verify_artifact(&evidence, bundle.artifact).map_err(ReceiptError::Chain)?;
    }

    // Construct the only valid representation from authenticated claims and
    // trusted context. Exact comparison refuses extra/duplicate fields,
    // reordered keys, alternate escapes, whitespace and numeric encodings.
    let canonical = json!({
        "artifact_digest": evidence.artifact_digest,
        "auth_id": evidence.auth_id,
        "config_digest": PROFILE_DIGEST,
        "delta_fixed": 0,
        "epsilon_fixed": EPSILON_FIXED,
        "evidence_digest": evidence_digest,
        "job": evidence.job,
        "mechanism": MECHANISM,
        "policy": evidence.policy,
        "token_digest": evidence.token_digest,
        "verdict": verdict,
        "verified_at": verified_at,
        "verifier_id": trust.verifier_id,
        "version": RECEIPT_VERSION,
    })
    .to_string();
    if body != canonical.as_bytes() {
        return Err(ReceiptError::Canonical);
    }
    Ok(VerifiedReceipt {
        job: evidence.job,
        auth_id: evidence.auth_id,
        policy: evidence.policy,
        evidence_digest,
        artifact_digest: evidence.artifact_digest,
        token_digest: evidence.token_digest,
        receipt_hash: digest_hex(bundle.receipt.bytes),
        verified_at,
        audited_at: trust.now,
    })
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn adverse_receipt_after_expiry_authenticates_without_artifact_but_is_not_a_pass() {
        let chain: Value = serde_json::from_str(include_str!(
            "../../../../../examples/randomised-response/canonical_vectors_v2.json"
        ))
        .unwrap();
        let vector: Value = serde_json::from_str(include_str!(
            "../../../../../examples/randomised-response/receipt_vectors_v2.json"
        ))
        .unwrap();
        let operator = SigningKey::from_bytes(&[0x11; 32]).verifying_key();
        let verifier = SigningKey::from_bytes(&[0x33; 32]);
        let token = chain["token_ascii"].as_str().unwrap().as_bytes();
        let evidence = chain["evidence_ascii"].as_str().unwrap().as_bytes();
        let unhex = |value: &Value| {
            let s = value.as_str().unwrap();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let token_sig = unhex(&chain["token_signature_hex"]);
        let evidence_sig = unhex(&chain["evidence_signature_hex"]);
        let mut claims: Value = serde_json::from_str(
            vector["receipt_ascii"]
                .as_str()
                .unwrap()
                .strip_prefix(RECEIPT_DOMAIN)
                .unwrap(),
        )
        .unwrap();
        claims["verdict"] = json!("revoked");
        claims["verified_at"] = json!(30); // token exp=20, audit time=40
        let key = verifier.verifying_key();
        let trust = ReceiptTrust {
            operator_key: &operator,
            verifier_key: &key,
            verifier_id: "vector-verifier",
            job: "vector-job",
            auth_id: "vector-auth",
            policy: "vector-policy",
            now: 40,
        };
        let check = |claims: &Value, expected| {
            let bytes = format!("{RECEIPT_DOMAIN}{claims}");
            let sig = verifier.sign(bytes.as_bytes()).to_bytes();
            let bundle = ReceiptBundle {
                token: SignedBytes {
                    bytes: token,
                    signature: &token_sig,
                },
                evidence: SignedBytes {
                    bytes: evidence,
                    signature: &evidence_sig,
                },
                receipt: SignedBytes {
                    bytes: bytes.as_bytes(),
                    signature: &sig,
                },
                artifact: &[],
            };
            assert_eq!(verify_for_admission(&trust, &bundle), expected);
            assert_eq!(verify_receipt(&trust, &bundle), Err(ReceiptError::Verdict));
        };
        check(&claims, Ok(()));
        claims["verified_at"] = json!(9);
        check(&claims, Err(ReceiptError::Time));
        claims["verified_at"] = json!(30);
        claims["artifact_digest"] = json!("a".repeat(64));
        check(&claims, Err(ReceiptError::Binding));
    }
}
