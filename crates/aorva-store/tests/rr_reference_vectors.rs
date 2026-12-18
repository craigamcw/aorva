//! Offline interoperability only: these fixtures carry no settlement authority.
use aorva_store::signing::{digest_hex, parse_evidence, rr, verify_bytes, vk_from_hex, vk_hex};
use aorva_store::Error;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../examples/randomised-response/canonical_vectors_v2.json"
    ))
    .expect("RR fixture JSON")
}

fn field<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().expect("fixture string")
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("fixture hex"))
        .collect()
}

#[test]
fn rr_fixture_signatures_and_digests() {
    let v = fixture();
    let token = field(&v, "token_ascii").as_bytes();
    let evidence = field(&v, "evidence_ascii").as_bytes();
    verify_bytes(
        field(&v, "operator_public_hex"),
        token,
        field(&v, "token_signature_hex"),
    )
    .expect("operator signature");
    verify_bytes(
        field(&v, "worker_public_hex"),
        evidence,
        field(&v, "evidence_signature_hex"),
    )
    .expect("worker signature");
    let t: Value = serde_json::from_slice(token).expect("token JSON");
    let e: Value = serde_json::from_slice(evidence).expect("evidence JSON");
    let artifact = unhex(field(&v, "artifact_hex"));
    assert_eq!(digest_hex(token), field(&e, "token_digest"));
    assert_eq!(digest_hex(&artifact), field(&e, "artifact_digest"));
    assert_eq!(digest_hex(&artifact), field(&v, "artifact_sha256"));
    let profile = field(&v, "profile_ascii").as_bytes();
    assert_eq!(digest_hex(profile), field(&v, "profile_sha256"));
    assert_eq!(digest_hex(profile), field(&t, "config_digest"));
    assert_eq!(field(&t, "worker_key"), field(&v, "worker_public_hex"));
    assert_eq!(e["epsilon_fixed"].as_u64(), Some(1_098_612_289));
    assert_eq!(e["delta_fixed"].as_u64(), Some(0));
}

#[test]
fn rr_fixture_rejects_tampering_and_legacy_parser() {
    let v = fixture();
    let evidence = field(&v, "evidence_ascii").as_bytes();
    let mut changed = evidence.to_vec();
    changed.push(b' ');
    assert!(verify_bytes(
        field(&v, "worker_public_hex"),
        &changed,
        field(&v, "evidence_signature_hex"),
    )
    .is_err());
    assert!(verify_bytes(
        field(&v, "operator_public_hex"),
        evidence,
        field(&v, "evidence_signature_hex"),
    )
    .is_err());
    assert!(parse_evidence(evidence).is_err());
}

#[test]
fn rr_v2_verifies_committed_cross_language_fixture() {
    let v = fixture();
    let verified = rr::verify(
        &vk_from_hex(field(&v, "operator_public_hex")).expect("operator key"),
        field(&v, "token_ascii").as_bytes(),
        &unhex(field(&v, "token_signature_hex")),
        field(&v, "evidence_ascii").as_bytes(),
        &unhex(field(&v, "evidence_signature_hex")),
        v["now"].as_u64().expect("fixture clock"),
    )
    .expect("valid authenticated RR report");
    assert_eq!(verified.version, rr::VERSION);
    assert_eq!(verified.config_digest, rr::PROFILE_DIGEST);
    assert_eq!(verified.mechanism, rr::MECHANISM);
    assert_eq!(verified.epsilon_fixed, rr::EPSILON_FIXED);
    assert_eq!(verified.delta_fixed, 0);
    assert_eq!(verified.artifact_digest, field(&v, "artifact_sha256"));
    assert_eq!(
        digest_hex(field(&v, "profile_ascii").as_bytes()),
        rr::PROFILE_DIGEST
    );
}

// Deterministic synthetic keys only. Re-sign changed claims rather than
// accidentally testing only the signature failure path.
struct Chain {
    operator: SigningKey,
    worker: SigningKey,
    token: Value,
    evidence: Value,
}

impl Chain {
    fn new() -> Self {
        let v = fixture();
        let operator = SigningKey::from_bytes(&[3; 32]);
        let worker = SigningKey::from_bytes(&[4; 32]);
        let mut token: Value = serde_json::from_str(field(&v, "token_ascii")).unwrap();
        token["worker_key"] = vk_hex(&worker.verifying_key()).into();
        let mut evidence: Value = serde_json::from_str(field(&v, "evidence_ascii")).unwrap();
        evidence["token_digest"] = digest_hex(&serde_json::to_vec(&token).unwrap()).into();
        Self {
            operator,
            worker,
            token,
            evidence,
        }
    }

    fn signed(
        &self,
        token: &[u8],
        evidence: &[u8],
        now: u64,
    ) -> Result<rr::Evidence, rr::VerificationError> {
        rr::verify(
            &self.operator.verifying_key(),
            token,
            &self.operator.sign(token).to_bytes(),
            evidence,
            &self.worker.sign(evidence).to_bytes(),
            now,
        )
    }

    fn verify(&self, now: u64) -> Result<rr::Evidence, rr::VerificationError> {
        self.signed(
            &serde_json::to_vec(&self.token).unwrap(),
            &serde_json::to_vec(&self.evidence).unwrap(),
            now,
        )
    }

    fn refresh_binding(&mut self) {
        let token = serde_json::to_vec(&self.token).unwrap();
        self.evidence["token_digest"] = digest_hex(&token).into();
    }
}

#[test]
fn rr_v2_rejects_resigned_noncanonical_or_malformed_inputs() {
    use rr::VerificationError as Reject;
    let chain = Chain::new();
    assert!(chain.verify(15).is_ok());
    let token = serde_json::to_vec(&chain.token).unwrap();
    let evidence = serde_json::to_vec(&chain.evidence).unwrap();
    let mut padded = token.clone();
    padded.push(b' ');
    assert_eq!(
        chain.signed(&padded, &evidence, 15),
        Err(Reject::TokenCanonical)
    );
    let token_text = std::str::from_utf8(&token).unwrap();
    let token_extra = format!("{{\"unknown\":0,{}", &token_text[1..]);
    assert_eq!(
        chain.signed(token_extra.as_bytes(), &evidence, 15),
        Err(Reject::TokenCanonical)
    );

    let text = String::from_utf8(evidence).unwrap();
    for invalid in [
        format!("{text} "),
        format!("{{\"version\":2,{}", &text[1..]),
        format!("{{\"seed\":0,{}", &text[1..]),
        text.replace("vector-job", "vector-jo\\u0062"),
    ] {
        assert_eq!(
            chain.signed(&token, invalid.as_bytes(), 15),
            Err(Reject::EvidenceCanonical),
            "{invalid}"
        );
    }
    for invalid in [
        text.replace("\"version\":2", "\"version\":\"2\""),
        text.replace("\"version\":2", "\"version\":2.0"),
        text.replace(",\"version\":2", ""),
        "{".to_string(),
    ] {
        assert_eq!(
            chain.signed(&token, invalid.as_bytes(), 15),
            Err(Reject::EvidenceShape),
            "{invalid}"
        );
    }
}

#[test]
fn rr_v2_rejects_foreign_or_tampered_signatures() {
    use rr::VerificationError as Reject;
    let chain = Chain::new();
    let token = serde_json::to_vec(&chain.token).unwrap();
    let evidence = serde_json::to_vec(&chain.evidence).unwrap();
    let operator_sig = chain.operator.sign(&token).to_bytes();
    let worker_sig = chain.worker.sign(&evidence).to_bytes();
    let foreign = SigningKey::from_bytes(&[5; 32]);
    assert_eq!(
        rr::verify(
            &foreign.verifying_key(),
            &token,
            &operator_sig,
            &evidence,
            &worker_sig,
            15,
        ),
        Err(Reject::TokenSignature)
    );
    assert_eq!(
        rr::verify(
            &chain.operator.verifying_key(),
            &token,
            &operator_sig,
            &evidence,
            &foreign.sign(&evidence).to_bytes(),
            15,
        ),
        Err(Reject::EvidenceSignature)
    );
    let mut tampered = evidence.clone();
    tampered.push(b' ');
    assert_eq!(
        rr::verify(
            &chain.operator.verifying_key(),
            &token,
            &operator_sig,
            &tampered,
            &worker_sig,
            15,
        ),
        Err(Reject::EvidenceSignature)
    );
}

#[test]
fn rr_v2_checks_resigned_profile_budget_and_bindings() {
    use rr::VerificationError as Reject;
    use serde_json::json;
    for (name, value, reason) in [
        ("version", json!(1), Reject::Version),
        ("mechanism", json!("opacus-rdp"), Reject::Profile),
        ("config_digest", json!("a".repeat(64)), Reject::Profile),
        (
            "epsilon_fixed",
            json!(rr::EPSILON_FIXED - 1),
            Reject::Budget,
        ),
        (
            "epsilon_fixed",
            json!(rr::EPSILON_FIXED + 1),
            Reject::Budget,
        ),
        ("delta_fixed", json!(1), Reject::Budget),
        ("auth_id", json!("other-auth"), Reject::Binding),
        ("job", json!("other-job"), Reject::Binding),
        ("policy", json!("other-policy"), Reject::Binding),
        ("token_digest", json!("a".repeat(64)), Reject::Binding),
        (
            "artifact_digest",
            json!("A".repeat(64)),
            Reject::ArtifactDigest,
        ),
        ("artifact_digest", json!("abc"), Reject::ArtifactDigest),
    ] {
        let mut chain = Chain::new();
        assert!(chain.verify(15).is_ok());
        chain.evidence[name] = value;
        assert_eq!(chain.verify(15), Err(reason), "{name}");
    }
    for (name, value, reason) in [
        ("config_digest", json!("a".repeat(64)), Reject::Profile),
        ("cap_e", json!(rr::EPSILON_FIXED - 1), Reject::Budget),
        ("cap_e", json!(u64::MAX), Reject::Budget),
        ("cap_d", json!(1), Reject::Budget),
        ("auth_id", json!(""), Reject::TokenShape),
        ("worker_key", json!("bad-key"), Reject::TokenShape),
        ("exp", json!(10), Reject::TokenWindow),
    ] {
        let mut chain = Chain::new();
        chain.token[name] = value;
        chain.refresh_binding();
        assert_eq!(chain.verify(15), Err(reason), "{name}");
    }
    let mut chain = Chain::new();
    assert_eq!(chain.verify(20), Err(Reject::TokenWindow));
    chain.token["iat"] = json!(316);
    chain.token["exp"] = json!(400);
    chain.refresh_binding();
    assert_eq!(chain.verify(15), Err(Reject::TokenWindow));
    let mut chain = Chain::new();
    chain.token["cap_e"] = json!(rr::EPSILON_FIXED + 1);
    chain.refresh_binding();
    assert!(chain.verify(15).is_ok());
}

#[test]
fn legacy_parser_rejects_rr_disguise_and_versioned_reports() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../examples/private-training/canonical_vectors.json"
    ))
    .unwrap();
    let legacy = &cases["cases"][0]["evidence"];
    assert!(parse_evidence(&serde_json::to_vec(legacy).unwrap()).is_ok());
    // A complete legacy-shaped report must still be refused if explicitly
    // versioned, tagged with a mechanism, or bound to the RR profile.
    for (name, value) in [
        ("version", serde_json::json!(2)),
        ("mechanism", serde_json::json!(rr::MECHANISM)),
        ("config_digest", serde_json::json!(rr::PROFILE_DIGEST)),
    ] {
        let mut report = legacy.clone();
        report[name] = value;
        assert!(matches!(
            parse_evidence(&serde_json::to_vec(&report).unwrap()),
            Err(Error::UnsupportedEvidenceProtocol)
        ));
    }
}

#[path = "rr_reference_vectors/receipt_v2.rs"]
mod receipt_v2;
