//! Offline verifier for the fixed randomised-response v2 profile.
//!
//! This checks authenticated claims, not the execution of a mechanism. It
//! performs no database mutation, issues no receipt, verifies no artifact
//! bytes and cannot authorise publication. RR execution remains disabled.

pub mod receipt;

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use super::{digest_hex, json_str, parse_start_token_payload, token_canonical, vk_from_hex};
use crate::{valid_digest, TOKEN_CLOCK_SKEW_SECS};

/// Pinned by migration 034 and the cross-language reference fixture.
pub const PROFILE_DIGEST: &str = "a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a";
pub const MECHANISM: &str = "aorva-rr-001";
pub const EPSILON_FIXED: u64 = 1_098_612_289;
pub const VERSION: u64 = 2;

/// Distinct refusal reasons for the offline boundary. No caller-supplied
/// content is embedded in errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationError {
    TokenSignature,
    TokenShape,
    TokenCanonical,
    TokenWindow,
    EvidenceSignature,
    EvidenceShape,
    EvidenceCanonical,
    Version,
    Profile,
    Budget,
    Binding,
    ArtifactDigest,
    ArtifactEnvelope,
    ArtifactMismatch,
}

/// Claims authenticated by the offline verifier, not a settlement credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub artifact_digest: String,
    pub auth_id: String,
    pub config_digest: String,
    pub delta_fixed: u64,
    pub epsilon_fixed: u64,
    pub job: String,
    pub mechanism: String,
    pub policy: String,
    pub token_digest: String,
    pub version: u64,
}

fn canonical(e: &Evidence) -> String {
    format!(
        concat!(
            "{{\"artifact_digest\":{},\"auth_id\":{},\"config_digest\":{},\"delta_fixed\":{},",
            "\"epsilon_fixed\":{},\"job\":{},\"mechanism\":{},\"policy\":{},",
            "\"token_digest\":{},\"version\":{}}}"
        ),
        json_str(&e.artifact_digest),
        json_str(&e.auth_id),
        json_str(&e.config_digest),
        e.delta_fixed,
        e.epsilon_fixed,
        json_str(&e.job),
        json_str(&e.mechanism),
        json_str(&e.policy),
        json_str(&e.token_digest),
        e.version
    )
}

fn parse_evidence(bytes: &[u8]) -> Result<Evidence, VerificationError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| VerificationError::EvidenceShape)?;
    let s = |name: &str| {
        v.get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(VerificationError::EvidenceShape)
    };
    let n = |name: &str| {
        v.get(name)
            .and_then(Value::as_u64)
            .ok_or(VerificationError::EvidenceShape)
    };
    let evidence = Evidence {
        artifact_digest: s("artifact_digest")?,
        auth_id: s("auth_id")?,
        config_digest: s("config_digest")?,
        delta_fixed: n("delta_fixed")?,
        epsilon_fixed: n("epsilon_fixed")?,
        job: s("job")?,
        mechanism: s("mechanism")?,
        policy: s("policy")?,
        token_digest: s("token_digest")?,
        version: n("version")?,
    };
    // Exact re-rendering rejects duplicates, extra fields, alternate escapes,
    // noncanonical numeric representations and reordered or padded JSON.
    if bytes != canonical(&evidence).as_bytes() {
        return Err(VerificationError::EvidenceCanonical);
    }
    Ok(evidence)
}

/// Shared checks on authenticated RR token bytes. Only the live start path
/// additionally requires issuance to have occurred without clock allowance.
pub(crate) fn validate_token(
    token: &super::StartTokenPayload,
    token_bytes: &[u8],
    now: u64,
) -> Result<VerifyingKey, VerificationError> {
    if token_bytes != token_canonical(token).as_bytes() {
        return Err(VerificationError::TokenCanonical);
    }
    if token.job.is_empty() || token.auth_id.is_empty() || token.policy.is_empty() {
        return Err(VerificationError::TokenShape);
    }
    if token.exp <= token.iat
        || now >= token.exp
        || token.iat > now.saturating_add(TOKEN_CLOCK_SKEW_SECS)
    {
        return Err(VerificationError::TokenWindow);
    }
    if token.config_digest != PROFILE_DIGEST {
        return Err(VerificationError::Profile);
    }
    // The fixed profile has delta zero. Caps may conservatively over-reserve
    // epsilon, but must fit the store's signed integer representation.
    if token.cap_e < EPSILON_FIXED || token.cap_e > i64::MAX as u64 || token.cap_d != 0 {
        return Err(VerificationError::Budget);
    }
    let worker_vk = vk_from_hex(&token.worker_key).map_err(|_| VerificationError::TokenShape)?;
    if worker_vk.is_weak() {
        return Err(VerificationError::TokenShape);
    }
    Ok(worker_vk)
}

/// Verify the exact signed token payload and RR v2 evidence bytes. The
/// operator key and verification time must come from trusted context, never
/// the submitted report. The token signature is detached from its aorva1
/// transport envelope; the digest commits the signed payload, not transport.
/// The window is checked at verification time, not retrospectively at an
/// asserted execution time. Reservation matching and current eligibility
/// belong to the future authoritative settlement boundary.
pub fn verify(
    operator_vk: &VerifyingKey,
    token_bytes: &[u8],
    token_sig: &[u8],
    evidence_bytes: &[u8],
    evidence_sig: &[u8],
    now: u64,
) -> Result<Evidence, VerificationError> {
    let sig = Signature::from_slice(token_sig).map_err(|_| VerificationError::TokenSignature)?;
    operator_vk
        .verify_strict(token_bytes, &sig)
        .map_err(|_| VerificationError::TokenSignature)?;
    let token =
        parse_start_token_payload(token_bytes).map_err(|_| VerificationError::TokenShape)?;
    let worker_vk = validate_token(&token, token_bytes, now)?;
    let sig =
        Signature::from_slice(evidence_sig).map_err(|_| VerificationError::EvidenceSignature)?;
    worker_vk
        .verify_strict(evidence_bytes, &sig)
        .map_err(|_| VerificationError::EvidenceSignature)?;
    let evidence = parse_evidence(evidence_bytes)?;
    if evidence.version != VERSION {
        return Err(VerificationError::Version);
    }
    if evidence.config_digest != PROFILE_DIGEST || evidence.mechanism != MECHANISM {
        return Err(VerificationError::Profile);
    }
    // Only the fixed single-draw claim is defined by this version. Do not
    // accept a smaller claim, or infer a different profile from a larger one.
    if evidence.epsilon_fixed != EPSILON_FIXED || evidence.delta_fixed != 0 {
        return Err(VerificationError::Budget);
    }
    if evidence.auth_id != token.auth_id
        || evidence.job != token.job
        || evidence.policy != token.policy
        || evidence.token_digest != digest_hex(token_bytes)
    {
        return Err(VerificationError::Binding);
    }
    valid_digest(&evidence.artifact_digest).map_err(|_| VerificationError::ArtifactDigest)?;
    Ok(evidence)
}

/// The fixed output envelope is the domain separator, 32-byte nonce, and
/// one randomised bit (0 or 1). Check shape and the exact SHA-256 commitment;
/// this cannot establish nonce entropy or the truth of the randomised bit.
pub fn verify_artifact(evidence: &Evidence, artifact: &[u8]) -> Result<(), VerificationError> {
    const PREFIX: &[u8] = b"AORVA-RR-V2\0";
    if artifact.len() != PREFIX.len() + 32 + 1
        || !artifact.starts_with(PREFIX)
        || !matches!(artifact.last().copied(), Some(0 | 1))
    {
        return Err(VerificationError::ArtifactEnvelope);
    }
    if digest_hex(artifact) != evidence.artifact_digest {
        return Err(VerificationError::ArtifactMismatch);
    }
    Ok(())
}
