//! Cross-language canonicalisation: the Rust canonicaliser must produce
//! byte-identical output to the Python `json.dumps(obj, sort_keys=True,
//! ensure_ascii=False, separators=(",", ":"))` encoding for the committed
//! vectors (unicode, quotes, backslashes and control characters).
use aorva_store::signing::{evidence_canonical_bytes, Evidence};
use serde_json::Value;

fn evidence_from(v: &Value) -> Evidence {
    let s = |k: &str| -> String {
        v.get(k)
            .and_then(|x| x.as_str())
            .expect("string field")
            .to_string()
    };
    let n = |k: &str| -> u64 { v.get(k).and_then(|x| x.as_u64()).expect("number field") };
    Evidence {
        auth_id: s("auth_id"),
        job: s("job"),
        run_id: s("run_id"),
        config_digest: s("config_digest"),
        artifact: s("artifact"),
        started_at: s("started_at"),
        finished_at: s("finished_at"),
        steps: n("steps"),
        noise_multiplier: s("noise_multiplier"),
        sample_rate: s("sample_rate"),
        seed: n("seed"),
        accountant: s("accountant"),
        epsilon_estimate: s("epsilon_estimate"),
        epsilon_fixed: n("epsilon_fixed"),
        delta_fixed: n("delta_fixed"),
    }
}

#[test]
fn canonicaliser_matches_python_across_vectors() {
    let raw = include_str!("../../../examples/private-training/canonical_vectors.json");
    let doc: Value = serde_json::from_str(raw).expect("vectors json");
    for case in doc["cases"].as_array().expect("cases") {
        let evidence = evidence_from(&case["evidence"]);
        let got = evidence_canonical_bytes(&evidence);
        let want = case["expected_canonical"].as_str().expect("canonical");
        assert_eq!(
            String::from_utf8_lossy(&got),
            want,
            "case {}",
            case["name"].as_str().unwrap_or("?")
        );
    }
}

#[test]
fn receipt_canonical_dump() {
    let r = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: "a".into(),
        delta_fixed: 1,
        evidence_digest: "dddd".into(),
        epsilon_fixed: 2,
        job: "j".into(),
        token_digest: "tttt".into(),
        verifier_id: "v".into(),
        verified_at: 5,
        verdict: "pass".into(),
        version: 1,
    };
    println!("RENDER={}", aorva_store::signing::receipt_canonical(&r));
}
