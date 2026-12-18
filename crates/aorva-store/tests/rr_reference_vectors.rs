//! Offline interoperability only: these fixtures carry no settlement authority.
use aorva_store::signing::{digest_hex, parse_evidence, verify_bytes};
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
