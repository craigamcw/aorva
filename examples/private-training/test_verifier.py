"""Adversarial tests for the independent verifier (run in CI).

Covers the trust-root invariant: the verifier must refuse to authenticate a
bundle without an independently provisioned operator key, and must reject
bundles signed by any other operator key. Exit 0 = all adversarial cases
behave as required.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from decimal import Decimal, ROUND_CEILING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verify_evidence import recompute_epsilon

HERE = os.path.dirname(os.path.abspath(__file__))


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b64d_for_test(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def make_bundle(operator: Ed25519PrivateKey, worker: Ed25519PrivateKey):
    vk_op = operator.public_key().public_bytes_raw().hex()
    vk_worker = worker.public_key().public_bytes_raw().hex()
    now = int(time.time())
    payload = {
        "auth_id": "test-auth-1",
        "cap_d": 1000,
        "cap_e": 1000,
        "config_digest": "a" * 64,
        "exp": now + 600,
        "iat": now,
        "job": "test-job",
        "policy": "policy-a",
        "worker_key": vk_worker,
    }
    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    sig_op = operator.sign(payload_bytes)
    token = f"aorva1.{b64u(payload_bytes)}.{b64u(sig_op)}"
    evidence = {
        "accountant": "opacus-rdp",
        "artifact": "c" * 64,
        "auth_id": "test-auth-1",
        "config_digest": "a" * 64,
        "delta_fixed": 1000,
        "epsilon_estimate": "1.0",
        "epsilon_fixed": 1000,  # will not match recompute; 5 must fail for tampering cases only
        "finished_at": "2026-12-02T00:01:00Z",
        "job": "test-job",
        "noise_multiplier": "1.0",
        "run_id": "test-run",
        "sample_rate": "1.0",
        "seed": 0,
        "started_at": "2026-12-02T00:00:00Z",
        "steps": 0,
    }
    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
    sig_worker = worker.sign(canonical)
    return {
        "token": token,
        "operator_vk_hex": vk_op,
        "worker_vk_hex": vk_worker,
        "canonical_b64": {"b64": b64u(canonical)},
        "worker_sig_hex": sig_worker.hex(),
        "evidence_digest_hex": hashlib.sha256(canonical).hexdigest(),
        "evidence": evidence,
    }



def serde_canonical(obj) -> str:
    r"""Byte-compatible with the Rust (serde_json) escape rules for aorva's
    canonical material: every control char < 0x20 as \uXXXX; unicode raw."""
    if isinstance(obj, str):
        out = []
        for ch in obj:
            o = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == '\\':
                out.append('\\\\')
            elif o < 0x20:
                out.append('\\u%04x' % o)
            else:
                out.append(ch)
        return '"' + ''.join(out) + '"'
    if isinstance(obj, bool):
        return 'true' if obj else 'false'
    if obj is None:
        return 'null'
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, dict):
        return '{' + ','.join(
            '"' + serde_canonical(k)[1:-1] + '":' + serde_canonical(obj[k])
            for k in sorted(obj)
        ) + '}'
    raise TypeError(repr(type(obj)))


def run_verifier(bundle, *extra_args, receipt_key=None):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(bundle, f)
        path = f.name
    try:
        env = {k: v for k, v in os.environ.items() if k != "AORVA_OPERATOR_VK_HEX"}
        if receipt_key is not None:
            env["AORVA_VERIFIER_SK_HEX"] = receipt_key
        return subprocess.run(
            [sys.executable, os.path.join(HERE, "verify_evidence.py"), path, *extra_args],
            capture_output=True, text=True, env=env,
        )
    finally:
        os.unlink(path)


def main() -> int:
    ok = True
    honest_op = Ed25519PrivateKey.generate()
    attacker_op = Ed25519PrivateKey.generate()
    worker = Ed25519PrivateKey.generate()
    bundle = make_bundle(honest_op, worker)

    # A1: no trusted key at all -> the verifier must refuse (exit 2), never
    # fall back to the bundle-supplied key.
    r = run_verifier(bundle)
    a1 = r.returncode == 2
    print(("PASS" if a1 else "FAIL"), "A1 missing trusted key refused, not bundle-derived")
    ok &= a1

    # A2: trusted key that is NOT the signing key -> bundle must FAIL
    # (signature check under the true trusted root).
    r = run_verifier(bundle, "--operator-key", attacker_op.public_key().public_bytes_raw().hex())
    a2 = r.returncode != 0 and "FAIL  1" in r.stdout
    print(("PASS" if a2 else "FAIL"), "A2 bundle from a different operator key rejected")
    ok &= a2

    # A3: the correct trusted operator key accepts the signatures (steps 1-3):
    # checks 5/6 may legitimately fail for this synthetic accountant; the
    # invariant under test is trust-root handling, so we require PASS on 1-4.
    r = run_verifier(bundle, "--operator-key", honest_op.public_key().public_bytes_raw().hex())
    a3 = "PASS  1" in r.stdout and "PASS  4" in r.stdout
    print(("PASS" if a3 else "FAIL"), "A3 honest bundle passes trust-root checks")
    ok &= a3

    # A4 (audit mode): a token dated AFTER the recorded run must be rejected
    # as post-hoc authorisation, while an expired-but-contemporary token must
    # still verify historically.
    post_op = honest_op
    now = int(time.time())
    payload = {
        "auth_id": "post-hoc",
        "cap_d": 1000,
        "cap_e": 1000,
        "config_digest": "a" * 64,
        "exp": now + 600,  # valid NOW, but dated after the run ended
        "iat": now - 10,
        "job": "test-job",
        "policy": "policy-a",
        "worker_key": worker.public_key().public_bytes_raw().hex(),
    }
    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    sig_op = post_op.sign(payload_bytes)
    post_bundle = json.loads(json.dumps(bundle))
    post_bundle["token"] = f"aorva1.{b64u(payload_bytes)}.{b64u(sig_op)}"
    post_bundle["operator_vk_hex"] = post_op.public_key().public_bytes_raw().hex()
    # evidence finished_at is in the past (2026-12-02), token iat = now:
    # audit must reject this re-signed authorisation.
    r = run_verifier(post_bundle, "--mode", "audit", "--operator-key",
                     post_op.public_key().public_bytes_raw().hex())
    a4 = r.returncode != 0 and "FAIL  6" in r.stdout
    print(("PASS" if a4 else "FAIL"), "A4 audit rejects post-hoc (after-the-run) authorisation")
    ok &= a4

    # A5: tampered canonical bytes flip the worker signature to FAIL.
    tam = make_bundle(honest_op, worker)
    import base64 as _b
    canonical = _b.urlsafe_b64decode(tam["canonical_b64"]["b64"] + "===")
    tampered = canonical.replace(b"opacus", b"opacusX", 1)
    tam["canonical_b64"]["b64"] = _b.urlsafe_b64encode(tampered).decode().rstrip("=")
    tam["evidence_digest_hex"] = __import__("hashlib").sha256(tampered).hexdigest()
    r = run_verifier(tam, "--operator-key", honest_op.public_key().public_bytes_raw().hex())
    a5 = r.returncode != 0 and "FAIL  3" in r.stdout
    print(("PASS" if a5 else "FAIL"), "A5 tampered canonical evidence rejected (signature + record equality)")
    ok &= a5

    # A6: an adjusted evidence digest fails the digest recomputation.
    tam = make_bundle(honest_op, worker)
    tam["evidence_digest_hex"] = "e" * 64
    r = run_verifier(tam, "--operator-key", honest_op.public_key().public_bytes_raw().hex())
    a6 = r.returncode != 0 and "FAIL  3" in r.stdout
    print(("PASS" if a6 else "FAIL"), "A6 tampered evidence digest rejected")
    ok &= a6

    # A7: a spoofed bundle worker key (different from the token-pinned key)
    # fails the identity binding.
    other = Ed25519PrivateKey.generate()
    tam = make_bundle(honest_op, worker)
    tam["worker_vk_hex"] = other.public_key().public_bytes_raw().hex()
    r = run_verifier(tam, "--operator-key", honest_op.public_key().public_bytes_raw().hex())
    a7 = r.returncode != 0 and "FAIL  2" in r.stdout
    print(("PASS" if a7 else "FAIL"), "A7 foreign bundle worker key rejected by token binding")
    ok &= a7

    # A8: cross-language canonicalisation vectors - the Python canonicaliser
    # must byte-match the committed (Rust-produced) vectors.
    vec_path = os.path.join(HERE, "canonical_vectors.json")
    vectors = json.load(open(vec_path))
    for case in vectors["cases"]:
        py = serde_canonical(case["evidence"])
        a8 = py == case["expected_canonical"]
        print(
            ("PASS" if a8 else "FAIL"),
            f"A8 canonicalisation agrees with Rust ({case['name']})",
        )
        ok &= a8

    # A9 (audit, interval): evidence whose recorded execution STARTS before
    # the token's issuance must be rejected as post-hoc authorisation, and
    # timestamps without a timezone are refused outright.
    tam = make_bundle(honest_op, worker)
    tam["evidence"]["started_at"] = "2020-01-01T00:00:00Z"
    tam["evidence"]["finished_at"] = "2020-01-01T00:05:00Z"
    r = run_verifier(tam, "--mode", "audit", "--operator-key",
                     honest_op.public_key().public_bytes_raw().hex())
    a9a = r.returncode != 0 and "FAIL  6" in r.stdout
    print(("PASS" if a9a else "FAIL"), "A9 audit rejects a run predating its authorisation")
    ok &= a9a

    tz_bundle = make_bundle(honest_op, worker)
    tz_bundle["evidence"]["started_at"] = "2026-12-02T00:00:00"
    tz_bundle["evidence"]["finished_at"] = "2026-12-02T01:00:00"
    r = run_verifier(tz_bundle, "--mode", "audit", "--operator-key",
                     honest_op.public_key().public_bytes_raw().hex())
    a9b = r.returncode != 0 and "FAIL  6" in r.stdout
    print(("PASS" if a9b else "FAIL"), "A9 audit refuses timezone-less timestamps")
    ok &= a9b

    # A10: first demonstrate that a correctly signed legacy-shaped bundle
    # can produce a receipt. Then change only the protocol/profile and re-sign
    # with the same trusted keys. A failure unrelated to protocol refusal
    # (including a missing receipt key) is not a successful negative control.
    rr_profile = "a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a"
    base = make_bundle(honest_op, worker)
    base_token = json.loads(b64d_for_test(base["token"].split(".")[1]))
    eps = recompute_epsilon(1.5, 0.01, 1, 1e-6)
    fixed = int((Decimal(repr(eps)) * Decimal(1000000000)).to_integral_value(rounding=ROUND_CEILING))
    base["evidence"].update(
        noise_multiplier="1.5", sample_rate="0.01", steps=1,
        epsilon_estimate=repr(eps), epsilon_fixed=fixed, delta_fixed=10**12,
    )
    base_token.update(cap_e=fixed, cap_d=10**12)
    receipt_key = Ed25519PrivateKey.generate().private_bytes_raw().hex()
    for tag, value in [
        (None, None),
        ("version", 2),
        ("mechanism", "aorva-rr-001"),
        ("config_digest", rr_profile),
    ]:
        tam = json.loads(json.dumps(base))
        token = dict(base_token)
        if tag is not None:
            tam["evidence"][tag] = value
        if tag == "config_digest":
            token["config_digest"] = rr_profile
        token_bytes = serde_canonical(token).encode()
        tam["token"] = f"aorva1.{b64u(token_bytes)}.{b64u(honest_op.sign(token_bytes))}"
        canonical = serde_canonical(tam["evidence"]).encode()
        tam["canonical_b64"]["b64"] = b64u(canonical)
        tam["worker_sig_hex"] = worker.sign(canonical).hex()
        tam["evidence_digest_hex"] = hashlib.sha256(canonical).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = os.path.join(tmp, "receipt.json")
            r = run_verifier(
                tam, "--operator-key", honest_op.public_key().public_bytes_raw().hex(),
                "--emit-receipt", receipt_path, receipt_key=receipt_key,
            )
            if tag is None:
                a10 = r.returncode == 0 and "VERDICT: PASS" in r.stdout and os.path.isfile(receipt_path)
                if a10:
                    with open(receipt_path) as f:
                        receipt = json.load(f)["receipt"]
                    a10 = receipt["version"] == 1 and receipt["evidence_digest"] == tam["evidence_digest_hex"]
            else:
                a10 = (
                    r.returncode == 1
                    and "PASS  1 operator signature" in r.stdout
                    and "PASS  3 worker signature" in r.stdout
                    and "PASS  3 evidence digest" in r.stdout
                    and "FAIL  legacy evidence protocol: versioned or RR-profile report refused" in r.stdout
                    and not os.path.exists(receipt_path)
                )
        print(("PASS" if a10 else "FAIL"), f"A10 legacy receipt control ({tag or 'baseline'})")
        ok &= a10

    print("VERDICT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
