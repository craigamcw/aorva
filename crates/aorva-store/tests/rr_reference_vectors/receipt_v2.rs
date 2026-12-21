use super::{field, fixture, unhex};
use aorva_store::signing::rr::receipt::{
    verify_receipt, ReceiptBundle, ReceiptError, ReceiptTrust, SignedBytes, VerifiedReceipt,
    RECEIPT_DOMAIN,
};
use aorva_store::signing::{parse_signed_receipt, receipt_envelope_for_test, rr, vk_from_hex};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};

struct Fixture {
    operator: VerifyingKey,
    verifier: VerifyingKey,
    token: Vec<u8>,
    token_sig: Vec<u8>,
    evidence: Vec<u8>,
    evidence_sig: Vec<u8>,
    receipt: Vec<u8>,
    receipt_sig: Vec<u8>,
    artifact: Vec<u8>,
    expected_hash: String,
    now: u64,
}

impl Fixture {
    fn new() -> Self {
        let chain = fixture();
        let vector: Value = serde_json::from_str(include_str!(
            "../../../../examples/randomised-response/receipt_vectors_v2.json"
        ))
        .unwrap();
        Self {
            operator: vk_from_hex(field(&chain, "operator_public_hex")).unwrap(),
            verifier: vk_from_hex(field(&vector, "verifier_public_hex")).unwrap(),
            token: field(&chain, "token_ascii").as_bytes().to_vec(),
            token_sig: unhex(field(&chain, "token_signature_hex")),
            evidence: field(&chain, "evidence_ascii").as_bytes().to_vec(),
            evidence_sig: unhex(field(&chain, "evidence_signature_hex")),
            receipt: field(&vector, "receipt_ascii").as_bytes().to_vec(),
            receipt_sig: unhex(field(&vector, "receipt_signature_hex")),
            artifact: unhex(field(&chain, "artifact_hex")),
            expected_hash: field(&vector, "receipt_sha256").to_owned(),
            now: vector["audit_now"].as_u64().unwrap(),
        }
    }

    fn trust(&self) -> ReceiptTrust<'_> {
        ReceiptTrust {
            operator_key: &self.operator,
            verifier_key: &self.verifier,
            verifier_id: "vector-verifier",
            job: "vector-job",
            auth_id: "vector-auth",
            policy: "vector-policy",
            now: self.now,
        }
    }

    fn bundle(&self) -> ReceiptBundle<'_> {
        ReceiptBundle {
            token: SignedBytes {
                bytes: &self.token,
                signature: &self.token_sig,
            },
            evidence: SignedBytes {
                bytes: &self.evidence,
                signature: &self.evidence_sig,
            },
            receipt: SignedBytes {
                bytes: &self.receipt,
                signature: &self.receipt_sig,
            },
            artifact: &self.artifact,
        }
    }

    fn verify(&self) -> Result<VerifiedReceipt, ReceiptError> {
        verify_receipt(&self.trust(), &self.bundle())
    }

    fn body(&self) -> Value {
        serde_json::from_slice(&self.receipt[RECEIPT_DOMAIN.len()..]).unwrap()
    }

    fn check_resigned(&self, bytes: &[u8], reason: ReceiptError) {
        // Sign with the configured fixture key, so negatives exercise the
        // intended semantic/canonical boundary rather than bad signatures.
        let verifier = SigningKey::from_bytes(&[0x33; 32]);
        assert_eq!(verifier.verifying_key(), self.verifier);
        let sig = verifier.sign(bytes).to_bytes();
        let mut bundle = self.bundle();
        bundle.receipt = SignedBytes {
            bytes,
            signature: &sig,
        };
        let before = self.verify().unwrap();
        assert_eq!(verify_receipt(&self.trust(), &bundle), Err(reason));
        // Pure verification has no state mutation or credential issuance.
        assert_eq!(self.verify().unwrap(), before);
    }
}

#[test]
fn rr_receipt_v2_python_vector_and_historical_audit() {
    let f = Fixture::new();
    let verified = f.verify().unwrap();
    assert_eq!(verified.receipt_hash(), f.expected_hash);
    assert_eq!(verified.job(), "vector-job");
    assert_eq!(verified.auth_id(), "vector-auth");
    assert_eq!(verified.policy(), "vector-policy");
    assert_eq!(verified.verified_at(), 15);
    assert_eq!(verified.audited_at(), 40);
    assert_eq!(
        verified.artifact_digest(),
        aorva_store::signing::digest_hex(&f.artifact)
    );
    assert_eq!(
        verified.evidence_digest(),
        aorva_store::signing::digest_hex(&f.evidence)
    );
    assert_eq!(
        verified.token_digest(),
        aorva_store::signing::digest_hex(&f.token)
    );
    // At audit time the token is genuinely expired, but a receipt signed at
    // 15 remains historically auditable; no current admission is implied.
    assert_eq!(
        rr::verify(
            &f.operator,
            &f.token,
            &f.token_sig,
            &f.evidence,
            &f.evidence_sig,
            f.now,
        ),
        Err(rr::VerificationError::TokenWindow)
    );
}

#[test]
fn rr_receipt_v2_resigned_claim_substitutions() {
    let f = Fixture::new();
    for (key, value, reason) in [
        ("version", json!(1), ReceiptError::Version),
        ("version", json!(3), ReceiptError::Version),
        ("mechanism", json!("opacus-rdp"), ReceiptError::Profile),
        (
            "config_digest",
            json!("a".repeat(64)),
            ReceiptError::Profile,
        ),
        (
            "epsilon_fixed",
            json!(rr::EPSILON_FIXED - 1),
            ReceiptError::Budget,
        ),
        (
            "epsilon_fixed",
            json!(rr::EPSILON_FIXED + 1),
            ReceiptError::Budget,
        ),
        ("delta_fixed", json!(1), ReceiptError::Budget),
        ("verdict", json!("fail"), ReceiptError::Verdict),
        ("verdict", json!("revoked"), ReceiptError::Verdict),
        (
            "verifier_id",
            json!("other-verifier"),
            ReceiptError::Verifier,
        ),
        ("policy", json!("other-policy"), ReceiptError::Policy),
        ("job", json!("other-job"), ReceiptError::Binding),
        ("auth_id", json!("other-auth"), ReceiptError::Binding),
        (
            "evidence_digest",
            json!("a".repeat(64)),
            ReceiptError::Binding,
        ),
        ("token_digest", json!("a".repeat(64)), ReceiptError::Binding),
        (
            "artifact_digest",
            json!("a".repeat(64)),
            ReceiptError::Binding,
        ),
        ("verified_at", json!(41), ReceiptError::Time),
        ("verified_at", json!(9), ReceiptError::Time),
        (
            "verified_at",
            json!(20),
            ReceiptError::Chain(rr::VerificationError::TokenWindow),
        ),
    ] {
        let mut value_body = f.body();
        value_body[key] = value;
        let bytes = format!("{RECEIPT_DOMAIN}{value_body}");
        f.check_resigned(bytes.as_bytes(), reason);
    }
}

#[test]
fn rr_receipt_v2_resigned_wrong_encodings() {
    let f = Fixture::new();
    let body = String::from_utf8(f.receipt[RECEIPT_DOMAIN.len()..].to_vec()).unwrap();
    for invalid in [
        format!("{body} "),
        format!("{{\"version\":2,{}", &body[1..]),
        format!("{{\"private_predicate\":0,{}", &body[1..]),
        body.replace("vector-job", "vector-jo\\u0062"),
    ] {
        f.check_resigned(
            format!("{RECEIPT_DOMAIN}{invalid}").as_bytes(),
            ReceiptError::Canonical,
        );
    }
    for invalid in [
        body.replace("\"version\":2", "\"version\":2.0"),
        body.replace("\"version\":2", "\"version\":\"2\""),
        body.replace(",\"version\":2", ""),
    ] {
        f.check_resigned(
            format!("{RECEIPT_DOMAIN}{invalid}").as_bytes(),
            ReceiptError::Shape,
        );
    }
    f.check_resigned(body.as_bytes(), ReceiptError::Shape);
}

#[test]
fn rr_receipt_v2_checks_trust_context_and_chain() {
    let f = Fixture::new();
    let before = f.verify().unwrap();
    let wrong = SigningKey::from_bytes(&[0x55; 32]).verifying_key();
    let mut trust = f.trust();
    trust.verifier_key = &wrong;
    assert_eq!(
        verify_receipt(&trust, &f.bundle()),
        Err(ReceiptError::Signature)
    );
    let mut trust = f.trust();
    trust.operator_key = &wrong;
    assert_eq!(
        verify_receipt(&trust, &f.bundle()),
        Err(ReceiptError::Chain(rr::VerificationError::TokenSignature))
    );
    let mut trust = f.trust();
    trust.verifier_id = "wrong";
    assert_eq!(
        verify_receipt(&trust, &f.bundle()),
        Err(ReceiptError::Verifier)
    );
    let mut trust = f.trust();
    trust.policy = "wrong";
    assert_eq!(
        verify_receipt(&trust, &f.bundle()),
        Err(ReceiptError::Policy)
    );
    let mut trust = f.trust();
    trust.auth_id = "wrong";
    assert_eq!(
        verify_receipt(&trust, &f.bundle()),
        Err(ReceiptError::Binding)
    );

    let mut receipt_sig = f.receipt_sig.clone();
    receipt_sig[0] ^= 1;
    let mut bundle = f.bundle();
    bundle.receipt.signature = &receipt_sig;
    assert_eq!(
        verify_receipt(&f.trust(), &bundle),
        Err(ReceiptError::Signature)
    );

    let mut evidence_sig = f.evidence_sig.clone();
    evidence_sig[0] ^= 1;
    let mut bundle = f.bundle();
    bundle.evidence.signature = &evidence_sig;
    assert_eq!(
        verify_receipt(&f.trust(), &bundle),
        Err(ReceiptError::Chain(
            rr::VerificationError::EvidenceSignature
        ))
    );
    let mut artifact = f.artifact.clone();
    artifact[13] ^= 1;
    let mut bundle = f.bundle();
    bundle.artifact = &artifact;
    assert_eq!(
        verify_receipt(&f.trust(), &bundle),
        Err(ReceiptError::Chain(rr::VerificationError::ArtifactMismatch))
    );
    assert_eq!(f.verify().unwrap(), before);
}

#[test]
fn rr_receipt_v2_and_legacy_receipt_domains_do_not_interoperate() {
    let f = Fixture::new();
    let signer = SigningKey::from_bytes(&[0x33; 32]);
    let payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: "vector-auth".into(),
        delta_fixed: 0,
        evidence_digest: "a".repeat(64),
        epsilon_fixed: rr::EPSILON_FIXED,
        job: "vector-job".into(),
        token_digest: "b".repeat(64),
        verifier_id: "vector-verifier".into(),
        verified_at: 15,
        verdict: "pass".into(),
        version: 1,
    };
    let (legacy, envelope) = receipt_envelope_for_test(&signer, &payload);
    let key = aorva_store::signing::vk_hex(&f.verifier);
    assert!(parse_signed_receipt(&envelope, &key).is_ok());
    f.check_resigned(legacy.as_bytes(), ReceiptError::Shape);

    // Even with the same trusted verifier key and an intact v2 signature,
    // a legacy envelope cannot turn these bytes into a v1 receipt.
    let mut disguised: Value = serde_json::from_str(&envelope).unwrap();
    disguised["receipt_canonical"]["b64"] = json!(URL_SAFE_NO_PAD.encode(&f.receipt));
    disguised["receipt_sig_hex"] = json!(f
        .receipt_sig
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>());
    assert!(matches!(
        parse_signed_receipt(&disguised.to_string(), &key),
        Err(aorva_store::Error::Invalid)
    ));
    assert!(f.verify().is_ok());
}

#[test]
fn rr_receipt_v2_rejects_an_alternate_valid_signed_chain() {
    let f = Fixture::new();
    let before = f.verify().unwrap();
    let operator = SigningKey::from_bytes(&[0x11; 32]);
    let worker = SigningKey::from_bytes(&[0x22; 32]);
    assert_eq!(operator.verifying_key(), f.operator);

    let mut token: Value = serde_json::from_slice(&f.token).unwrap();
    assert_eq!(
        token["worker_key"],
        json!(aorva_store::signing::vk_hex(&worker.verifying_key()))
    );
    token["cap_e"] = json!(rr::EPSILON_FIXED + 1);
    let token_bytes = serde_json::to_vec(&token).unwrap();
    let token_sig = operator.sign(&token_bytes).to_bytes();
    let mut evidence: Value = serde_json::from_slice(&f.evidence).unwrap();
    evidence["token_digest"] = json!(aorva_store::signing::digest_hex(&token_bytes));
    let evidence_bytes = serde_json::to_vec(&evidence).unwrap();
    let evidence_sig = worker.sign(&evidence_bytes).to_bytes();

    assert!(rr::verify(
        &f.operator,
        &token_bytes,
        &token_sig,
        &evidence_bytes,
        &evidence_sig,
        15
    )
    .is_ok());
    let mut bundle = f.bundle();
    bundle.token = SignedBytes {
        bytes: &token_bytes,
        signature: &token_sig,
    };
    bundle.evidence = SignedBytes {
        bytes: &evidence_bytes,
        signature: &evidence_sig,
    };
    assert_eq!(
        verify_receipt(&f.trust(), &bundle),
        Err(ReceiptError::Binding)
    );
    assert_eq!(f.verify().unwrap(), before);
}

use aorva_store::signing::rr::receipt::admission::{
    check_adverse, check_pass, Adverse, Settlement, VerifiedAdverse, ADVERSE_DOMAIN,
};

#[test]
fn rr_pass_preflight_checks_active_settlement_and_expiry() {
    let mut f = Fixture::new();
    let historical = f.verify().unwrap();
    let mut frame = Settlement {
        evidence_digest: historical.evidence_digest(),
        committed_at: 15,
    };
    f.now = 19;
    assert!(check_pass(&f.trust(), &frame, &f.bundle()).is_ok());
    f.now = 20;
    let check = |s: &Settlement<'_>| check_pass(&f.trust(), s, &f.bundle());
    assert_eq!(check(&frame), Err(ReceiptError::Time));
    assert!(f.verify().is_ok());
    f.now = 19;
    let check = |s: &Settlement<'_>| check_pass(&f.trust(), s, &f.bundle());
    frame.committed_at = 16;
    assert_eq!(check(&frame), Err(ReceiptError::Time));
    frame.committed_at = 9;
    assert_eq!(check(&frame), Err(ReceiptError::Time));
    frame.committed_at = 15;
    frame.evidence_digest = historical.artifact_digest();
    assert_eq!(check(&frame), Err(ReceiptError::Binding));
    frame.evidence_digest = historical.evidence_digest();
    assert_eq!(check(&frame).unwrap().receipt_hash(), f.expected_hash);
}

#[test]
fn rr_adverse_survives_missing_artifact_and_expiry_but_refuses_substitution() {
    let mut f = Fixture::new();
    let pass = f.verify().unwrap();
    let frame = Settlement {
        evidence_digest: pass.evidence_digest(),
        committed_at: 14,
    };
    f.artifact.clear();
    let bundle = f.bundle();
    let signer = SigningKey::from_bytes(&[0x33; 32]);
    assert_eq!(signer.verifying_key(), f.verifier);
    let check = |bytes: &[u8], key: &SigningKey| -> Result<VerifiedAdverse, ReceiptError> {
        let signature = key.sign(bytes).to_bytes();
        let receipt = SignedBytes {
            bytes,
            signature: &signature,
        };
        check_adverse(
            &f.trust(),
            &frame,
            &bundle.token,
            &bundle.evidence,
            &receipt,
        )
    };
    let mut body = f.body();
    body["committed_at"] = json!(14);
    body["verified_at"] = json!(35);
    let encode = |v: &Value| format!("{ADVERSE_DOMAIN}{v}").into_bytes();
    assert_eq!(check(&encode(&body), &signer), Err(ReceiptError::Verdict));
    assert_eq!(check(&f.receipt, &signer), Err(ReceiptError::Shape));
    body["verdict"] = json!("revoked");
    let bytes = encode(&body);
    let revoked = check(&bytes, &signer).unwrap();
    // Python cryptography, sorted compact JSON and the public fixture key.
    assert_eq!(
        revoked.receipt_hash(),
        "6ee2a32b462182c84d8958df9ae2ef0b87dfb8826305c6b26684686c53e68c20"
    );
    assert_eq!(revoked.verdict(), Adverse::Revoked);
    assert_eq!(revoked.verified_at(), 35);
    assert_eq!(revoked.evidence_digest(), pass.evidence_digest());
    let signature = signer.sign(&bytes).to_bytes();
    let receipt = SignedBytes {
        bytes: &bytes,
        signature: &signature,
    };
    let other = Settlement {
        evidence_digest: pass.artifact_digest(),
        committed_at: frame.committed_at,
    };
    let verify = |context: &Settlement<'_>, evidence: &SignedBytes<'_>| {
        check_adverse(&f.trust(), context, &bundle.token, evidence, &receipt)
    };
    assert_eq!(verify(&other, &bundle.evidence), Err(ReceiptError::Binding));
    let wrong_signature = SignedBytes {
        bytes: bundle.evidence.bytes,
        signature: &signature,
    };
    assert_eq!(
        verify(&frame, &wrong_signature),
        Err(ReceiptError::Chain(
            rr::VerificationError::EvidenceSignature
        ))
    );
    Fixture::new().check_resigned(&bytes, ReceiptError::Shape);
    let foreign = SigningKey::from_bytes(&[0x55; 32]);
    assert_eq!(check(&bytes, &foreign), Err(ReceiptError::Signature));
    let mut padded = bytes.clone();
    padded.push(b' ');
    assert_eq!(check(&padded, &signer), Err(ReceiptError::Canonical));
    for (key, replacement, error) in [
        ("committed_at", json!(13), ReceiptError::Binding),
        ("verified_at", json!(13), ReceiptError::Time),
        ("verified_at", json!(41), ReceiptError::Time),
        ("verifier_id", json!("other"), ReceiptError::Verifier),
        ("verdict", json!("unknown"), ReceiptError::Verdict),
        ("version", json!(1), ReceiptError::Binding),
        ("epsilon_fixed", json!(0), ReceiptError::Binding),
        ("delta_fixed", json!(1), ReceiptError::Binding),
        (
            "artifact_digest",
            json!("a".repeat(64)),
            ReceiptError::Binding,
        ),
        (
            "evidence_digest",
            json!("b".repeat(64)),
            ReceiptError::Binding,
        ),
        ("token_digest", json!("c".repeat(64)), ReceiptError::Binding),
        (
            "config_digest",
            json!("d".repeat(64)),
            ReceiptError::Binding,
        ),
        ("policy", json!("other"), ReceiptError::Binding),
        ("job", json!("other"), ReceiptError::Binding),
        ("auth_id", json!("other"), ReceiptError::Binding),
    ] {
        let mut bad = body.clone();
        bad[key] = replacement;
        assert_eq!(check(&encode(&bad), &signer), Err(error), "{key}");
    }
    body["verdict"] = json!("fail");
    body["verified_at"] = json!(14);
    let failure = check(&encode(&body), &signer).unwrap();
    assert_eq!(failure.verdict(), Adverse::Fail);
    assert_ne!(failure.receipt_hash(), revoked.receipt_hash());
    assert_eq!(check(&bytes, &signer).unwrap(), revoked);
    assert!(f.artifact.is_empty());
}
