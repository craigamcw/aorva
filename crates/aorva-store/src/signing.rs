//! Ed25519 signing for the execution-binding chain.
//!
//! The operator signs a start token that binds job, reservation caps, config
//! digest, policy version and the worker's verifying key: a run may only be
//! produced while such a token is presented (assumption A3 of
//! specifications/ACCOUNTING_COMPLETENESS.md, mechanised here). The worker signs
//! a canonical evidence bundle; the store verifies the chain
//! (operator token -> token-pinned worker key -> worker signature) before
//! reconciliation. Signatures authenticate the recorded report; independent
//! recomputation of the accountant estimate from the evidence parameters is a
//! separate verifier step (examples/private-training/verify_evidence.py).
//!
//! Canonicalisation: field order is fixed (alphabetical), numbers are plain
//! decimal digits, strings are JSON-escaped minimally. Both the signer and the
//! verifier build the same canonical bytes; signers MUST NOT send a private
//! rendering of the payload.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::Error;

pub mod rr;

const TOKEN_PREFIX: &str = "aorva1.";

fn b64u(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn b64u_dec(data: &str) -> Result<Vec<u8>, Error> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(data)
        .map_err(|_| Error::Invalid)
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_dec(s: &str) -> Result<Vec<u8>, Error> {
    if !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Invalid);
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| Error::Invalid))
        .collect()
}

pub fn vk_hex(vk: &VerifyingKey) -> String {
    hex(vk.as_bytes())
}

/// Decode a hex-encoded Ed25519 verifying key.
pub fn vk_from_hex(s: &str) -> Result<VerifyingKey, Error> {
    let bytes = hex_dec(s)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| Error::Invalid)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| Error::Invalid)
}

/// JSON string escaping for the canonical renderer (control chars and quotes
/// only; inputs are digests, ids and decimal strings and contain neither).
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < '\u{20}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Start token payload: what the operator vouches for when start is authorised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartTokenPayload {
    pub job: String,
    pub config_digest: String,
    pub cap_e: u64,
    pub cap_d: u64,
    pub policy: String,
    pub worker_key: String,
    pub iat: u64,
    /// Expiry (unix seconds, inclusive-pass before). Required: exp must be
    /// greater than iat; the store rejects zero-expiry tokens.
    pub exp: u64,
    /// Unique execution authorisation id, minted once by the operator and
    /// present in the evidence bundle: binds token, run identity and evidence.
    pub auth_id: String,
}

pub fn token_canonical(p: &StartTokenPayload) -> String {
    format!(
        concat!(
            "{{\"auth_id\":{},\"cap_d\":{},\"cap_e\":{},\"config_digest\":{},\"exp\":{},",
            "\"iat\":{},\"job\":{},\"policy\":{},\"worker_key\":{}}}"
        ),
        json_str(&p.auth_id),
        p.cap_d,
        p.cap_e,
        json_str(&p.config_digest),
        p.exp,
        p.iat,
        json_str(&p.job),
        json_str(&p.policy),
        json_str(&p.worker_key)
    )
}

/// Canonical evidence rendering and parser. Field order is alphabetical and
/// fixed; numbers arrive as plain decimal-digit strings with explicit
/// quantisation fields (epsilon_fixed, delta_fixed) so no float
/// canonicalisation happens on the wire.
#[derive(Debug, Clone)]
pub struct Evidence {
    /// Same unique authorisation id as the operator start token.
    pub auth_id: String,
    pub job: String,
    pub run_id: String,
    pub config_digest: String,
    pub artifact: String,
    pub started_at: String,
    pub finished_at: String,
    pub steps: u64,
    pub noise_multiplier: String,
    pub sample_rate: String,
    pub seed: u64,
    pub accountant: String,
    pub epsilon_estimate: String,
    pub epsilon_fixed: u64,
    pub delta_fixed: u64,
}

pub fn evidence_canonical(e: &Evidence) -> String {
    format!(
        concat!(
            "{{\"accountant\":{},\"artifact\":{},\"auth_id\":{},\"config_digest\":{},\"delta_fixed\":{},",
            "\"epsilon_estimate\":{},\"epsilon_fixed\":{},\"finished_at\":{},\"job\":{},",
            "\"noise_multiplier\":{},\"run_id\":{},\"sample_rate\":{},\"seed\":{},",
            "\"started_at\":{},\"steps\":{}}}"
        ),
        json_str(&e.accountant),
        json_str(&e.artifact),
        json_str(&e.auth_id),
        json_str(&e.config_digest),
        e.delta_fixed,
        json_str(&e.epsilon_estimate),
        e.epsilon_fixed,
        json_str(&e.finished_at),
        json_str(&e.job),
        json_str(&e.noise_multiplier),
        json_str(&e.run_id),
        json_str(&e.sample_rate),
        e.seed,
        json_str(&e.started_at),
        e.steps
    )
}

/// Sign the canonical evidence bundle with the worker key. Ed25519 message
/// semantics: the signature covers the canonical bytes themselves, so plain
/// Ed25519 verifiers ( cryptography, age, openssl) can check them directly.
pub fn sign_evidence(worker: &SigningKey, e: &Evidence) -> [u8; 64] {
    worker.sign(evidence_canonical(e).as_bytes()).to_bytes()
}

/// Verify a worker signature over the canonical evidence and parse the bundle.
pub fn verify_evidence(worker_vk_hex: &str, e: &Evidence, sig: &[u8]) -> Result<(), Error> {
    let vk = vk_from_hex(worker_vk_hex)?;
    let sig = Signature::from_slice(sig).map_err(|_| Error::Invalid)?;
    vk.verify(evidence_canonical(e).as_bytes(), &sig)
        .map_err(|_| Error::Invalid)
}

/// Mint an operator-signed start token: "aorva1.<payload>.<signature>".
pub fn mint_start_token(operator: &SigningKey, p: &StartTokenPayload) -> String {
    let sig = operator.sign(token_canonical(p).as_bytes()).to_bytes();
    format!(
        "{}{}.{}",
        TOKEN_PREFIX,
        b64u(token_canonical(p).as_bytes()),
        b64u(&sig)
    )
}

/// Verify the operator's signature and decode the payload.
pub fn verify_start_token(
    token: &str,
    operator_vk: &VerifyingKey,
) -> Result<StartTokenPayload, Error> {
    verify_start_token_full(token, operator_vk).map(|(p, _)| p)
}

/// Verify an operator start token, returning the payload AND the exact signed
/// bytes for digest binding (the persisted authorisation token digest).
pub fn verify_start_token_full(
    token: &str,
    operator_vk: &VerifyingKey,
) -> Result<(StartTokenPayload, Vec<u8>), Error> {
    let rest = token.strip_prefix(TOKEN_PREFIX).ok_or(Error::Invalid)?;
    let (payload_b64, sig_b64) = rest.split_once('.').ok_or(Error::Invalid)?;
    let payload_bytes = b64u_dec(payload_b64)?;
    let sig = Signature::from_slice(&b64u_dec(sig_b64)?).map_err(|_| Error::Invalid)?;
    operator_vk
        .verify(&payload_bytes, &sig)
        .map_err(|_| Error::Invalid)?;
    let payload = parse_start_token_payload(&payload_bytes)?;
    if payload.config_digest == rr::PROFILE_DIGEST {
        // Match the detached RR verifier before trusting these bytes at start.
        operator_vk
            .verify_strict(&payload_bytes, &sig)
            .map_err(|_| Error::RrVerification(rr::VerificationError::TokenSignature))?;
    }
    Ok((payload, payload_bytes))
}

fn parse_start_token_payload(bytes: &[u8]) -> Result<StartTokenPayload, Error> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    let s = |k: &str| -> Result<String, Error> {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .ok_or(Error::Invalid)
    };
    let n =
        |k: &str| -> Result<u64, Error> { v.get(k).and_then(|x| x.as_u64()).ok_or(Error::Invalid) };
    Ok(StartTokenPayload {
        job: s("job")?,
        config_digest: s("config_digest")?,
        cap_e: n("cap_e")?,
        cap_d: n("cap_d")?,
        policy: s("policy")?,
        worker_key: s("worker_key")?,
        iat: n("iat")?,
        exp: n("exp")?,
        auth_id: s("auth_id")?,
    })
}

/// Parse an evidence bundle from canonical JSON bytes (used by the store after
/// the worker signature is verified over exactly these bytes).
pub fn parse_evidence(bytes: &[u8]) -> Result<Evidence, Error> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    // A versioned report or the pinned RR profile must never fall through to
    // the legacy training parser, even if all legacy fields are also present.
    if v.get("version").is_some()
        || v.get("mechanism").is_some()
        || v.get("config_digest").and_then(|x| x.as_str()) == Some(rr::PROFILE_DIGEST)
    {
        return Err(Error::UnsupportedEvidenceProtocol);
    }
    let s = |k: &str| -> Result<String, Error> {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .ok_or(Error::Invalid)
    };
    let n =
        |k: &str| -> Result<u64, Error> { v.get(k).and_then(|x| x.as_u64()).ok_or(Error::Invalid) };
    Ok(Evidence {
        auth_id: s("auth_id")?,
        job: s("job")?,
        run_id: s("run_id")?,
        config_digest: s("config_digest")?,
        artifact: s("artifact")?,
        started_at: s("started_at")?,
        finished_at: s("finished_at")?,
        steps: n("steps")?,
        noise_multiplier: s("noise_multiplier")?,
        sample_rate: s("sample_rate")?,
        seed: n("seed")?,
        accountant: s("accountant")?,
        epsilon_estimate: s("epsilon_estimate")?,
        epsilon_fixed: n("epsilon_fixed")?,
        delta_fixed: n("delta_fixed")?,
    })
}

/// Recompute the canonical bytes for an evidence bundle (used by third-party
/// verifiers and tests to cross-check a signature over these bytes).
pub fn evidence_canonical_bytes(e: &Evidence) -> Vec<u8> {
    evidence_canonical(e).into_bytes()
}

/// sha256 of arbitrary evidence bytes, hex-encoded (stored with the receipt).
pub fn digest_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Structured compliance receipt from the independent verifier (version 1).
/// Canonical encoding follows the same serde-compatible rules as the token
/// and evidence material; the verifier signs the canonical bytes with its own
/// key and the consuming boundary verifies against the trusted verifier key.
#[derive(Debug, Clone)]
pub struct ReceiptPayload {
    pub accountant: String,
    pub auth_id: String,
    pub delta_fixed: u64,
    pub evidence_digest: String,
    pub epsilon_fixed: u64,
    pub job: String,
    pub token_digest: String,
    pub verifier_id: String,
    pub verified_at: u64,
    pub verdict: String,
    pub version: u64,
}

pub fn receipt_canonical(r: &ReceiptPayload) -> String {
    // Field order is ascending Python sort order matching the verifier:
    // accountant, auth_id, delta_fixed, epsilon_fixed, evidence_digest, job,
    // token_digest, verdict, verified_at, verifier_id, version.
    format!(
        concat!(
            "{{\"accountant\":{},\"auth_id\":{},\"delta_fixed\":{},\"epsilon_fixed\":{},",
            "\"evidence_digest\":{},\"job\":{},\"token_digest\":{},\"verdict\":{},",
            "\"verified_at\":{},\"verifier_id\":{},\"version\":{}}}"
        ),
        json_str(&r.accountant),
        json_str(&r.auth_id),
        r.delta_fixed,
        r.epsilon_fixed,
        json_str(&r.evidence_digest),
        json_str(&r.job),
        json_str(&r.token_digest),
        json_str(&r.verdict),
        r.verified_at,
        json_str(&r.verifier_id),
        r.version
    )
}

/// Parse and fully verify a signed receipt envelope against the trusted
/// verifier key: the envelope must match the canonical payload exactly and
/// the signature must verify over those bytes.
pub fn parse_signed_receipt(
    envelope_json: &str,
    verifier_vk_hex: &str,
) -> Result<(ReceiptPayload, String), Error> {
    use serde_json::Value;
    let env: Value = serde_json::from_str(envelope_json).map_err(|_| Error::Invalid)?;
    let payload = env
        .get("receipt")
        .and_then(|x| x.as_object())
        .ok_or(Error::Invalid)?;
    let s = |k: &str| -> Result<String, Error> {
        payload
            .get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.to_string())
            .ok_or(Error::Invalid)
    };
    let n = |k: &str| -> Result<u64, Error> {
        payload
            .get(k)
            .and_then(|x| x.as_u64())
            .ok_or(Error::Invalid)
    };
    let canonical_b64 = env
        .get("receipt_canonical")
        .and_then(|x| x.get("b64"))
        .and_then(|x| x.as_str())
        .ok_or(Error::Invalid)?;
    let canonical = b64u_dec(canonical_b64)?;
    let sig_hex = env
        .get("receipt_sig_hex")
        .and_then(|x| x.as_str())
        .ok_or(Error::Invalid)?;
    // The envelope must carry the canonical bytes of exactly this payload.
    let payload_obj = ReceiptPayload {
        accountant: s("accountant")?,
        auth_id: s("auth_id")?,
        delta_fixed: n("delta_fixed")?,
        evidence_digest: s("evidence_digest")?,
        epsilon_fixed: n("epsilon_fixed")?,
        job: s("job")?,
        token_digest: s("token_digest")?,
        verifier_id: s("verifier_id")?,
        verified_at: n("verified_at")?,
        verdict: s("verdict")?,
        version: n("version")?,
    };
    if canonical.as_slice() != receipt_canonical(&payload_obj).as_bytes() {
        return Err(Error::Invalid);
    }
    verify_bytes(verifier_vk_hex, &canonical, sig_hex)?;
    Ok((
        payload_obj,
        String::from_utf8_lossy(&canonical).into_owned(),
    ))
}

/// Ed25519 verification of arbitrary signed bytes under a hex public key.
pub fn verify_bytes(vk_hex: &str, message: &[u8], sig_hex: &str) -> Result<(), Error> {
    let vk = vk_from_hex(vk_hex)?;
    let bytes = hex_dec_bytes(sig_hex).ok_or(Error::Invalid)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| Error::Invalid)?;
    vk.verify(message, &sig).map_err(|_| Error::Invalid)
}

fn hex_dec_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Build and sign a receipt envelope for tests and tooling: returns the
/// canonical payload bytes and the Ed25519 signature over them.
pub fn receipt_envelope_for_test(
    verifier: &ed25519_dalek::SigningKey,
    payload: &ReceiptPayload,
) -> (String, String) {
    let canonical = receipt_canonical(payload);
    let sig = verifier.sign(canonical.as_bytes()).to_bytes();
    let envelope = serde_json::json!({
        "receipt": {
            "accountant": payload.accountant,
            "auth_id": payload.auth_id,
            "delta_fixed": payload.delta_fixed,
            "evidence_digest": payload.evidence_digest,
            "epsilon_fixed": payload.epsilon_fixed,
            "job": payload.job,
            "token_digest": payload.token_digest,
            "verifier_id": payload.verifier_id,
            "verified_at": payload.verified_at,
            "verdict": payload.verdict,
            "version": payload.version,
        },
        "receipt_canonical": {
            "b64": b64u(canonical.as_bytes()),
        },
        "receipt_sig_hex": hex(&sig),
    });
    (canonical, envelope.to_string())
}
