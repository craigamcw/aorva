"""Independent verifier for a signed aorva evidence bundle.

Trust roots: the operator public key (configured out-of-band) and the installed
Opacus. Everything else is DERIVED:

  1. the start-token payload is decoded and parsed from the signed bytes; the
     operator signature is checked over those bytes;
  2. the worker identity is the token's pinned worker_key: the evidence
     signature must verify under THAT key (and the verifier refuses any other
     key supplied in the bundle);
  3. the evidence object is parsed from the authenticated canonical bytes; the
     bundle's own "evidence" object, if present, must equal it field by field
     so claims can never diverge from the signed record; the digest is
     recomputed over the authenticated bytes;
  4. token claims are checked against the authenticated evidence: job, config
     digest, auth_id, and coverage (token caps >= reported bound);
  5. the accountant estimate is recomputed from the evidence parameters alone
     (noise, sample rate, steps) with the installed opacus, and the
     ceil-at-1e-9 quantisation is checked against epsilon_fixed;
  6. token expiry is checked against wall-clock time.

Exit 0 with PASS lines on success; nonzero on any failure.
"""
import base64
import hashlib
import os
import json
import sys
import time
from decimal import Decimal, ROUND_CEILING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from opacus.accountants import RDPAccountant


RR_PROFILE_DIGEST = "a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a"


def ed25519_verify(pubkey_hex: str, message: bytes, sig_hex: str) -> bool:
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
    try:
        pub.verify(bytes.fromhex(sig_hex), message)
        return True
    except InvalidSignature:
        return False


def b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def recompute_epsilon(noise: float, sample_rate: float, steps: int, delta: float) -> float:
    acc = RDPAccountant()
    acc.history = [(noise, sample_rate, steps)]
    return acc.get_epsilon(delta)


def check(passed: bool, label: str, detail: str = "") -> bool:
    print(f"{'PASS' if passed else 'FAIL'}  {label}" + (f" ({detail})" if detail else ""))
    return passed



def serde_canonical(obj) -> str:
    r"""Byte-compatible with the Rust (serde_json) escape rules for aorva's
    canonical material: every control char < 0x20 as \uXXXX; unicode raw."""
    if isinstance(obj, str):
        out = []
        for ch in obj:
            o = ord(ch)
            if ch == '"':
                out.append(r'\"')
            elif ch == '\\':
                out.append(r'\\')
            elif o < 0x20:
                out.append("\\u%04x" % o)
            else:
                out.append(ch)
        return '"' + "".join(out) + '"'
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if obj is None:
        return "null"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, dict):
        return "{" + ",".join(
            '"' + serde_canonical(k)[1:-1] + '":' + serde_canonical(obj[k])
            for k in sorted(obj)
        ) + "}"
    raise TypeError(repr(type(obj)))


def main() -> int:
    # 0. TRUST ROOT: the operator key comes from the verifier invocation
    # (--operator-key HEX) or the environment (AORVA_OPERATOR_VK_HEX). It is
    # NEVER taken from the bundle: a third party cannot authenticate a document
    # with a key the document itself supplies.
    args = sys.argv[1:]
    operator_vk = None
    if "--operator-key" in args:
        i = args.index("--operator-key")
        try:
            operator_vk = args[i + 1]
        except IndexError:
            print("USAGE: --operator-key requires a hex argument")
            return 2
        del args[i : i + 2]
    if operator_vk is None:
        operator_vk = os.environ.get("AORVA_OPERATOR_VK_HEX")
    if not operator_vk:
        print("USAGE: verify_evidence.py <bundle> --operator-key <hex>")
        print("  or set AORVA_OPERATOR_VK_HEX. The trusted key is REQUIRED;")
        print("  bundle-supplied keys are never trusted.")
        return 2
    if len(operator_vk) != 64 or any(c not in "0123456789abcdef" for c in operator_vk):
        print(f"INVALID trusted operator key format: {operator_vk[:16]}...")
        return 2
    mode = "execution"
    if "--mode" in args:
        i = args.index("--mode")
        mode = args[i + 1]
        del args[i : i + 2]
    if mode not in ("execution", "audit"):
        print(f"UNKNOWN mode {mode!r}: execution | audit")
        return 2
    paths = [a for a in args if not a.startswith("--")]
    if not paths:
        print("USAGE: verify_evidence.py <bundle.json> --operator-key <hex>")
        return 2
    bundle = json.load(open(paths[0]))
    ok = True

    # 1. decode + parse the token payload from the signed material. The
    # bundle's operator_vk_hex (if any) is informational only.
    parts = bundle["token"].split(".")
    payload_bytes = b64d(parts[1])
    payload = json.loads(payload_bytes)
    ok = check(
        ed25519_verify(operator_vk, payload_bytes, b64d(parts[2]).hex()),
        "1 operator signature over token payload (key: verifier argument)",
    ) and ok

    # 2. worker identity: pinned by the token, not by the bundle.
    worker_key = payload.get("worker_key", "")
    bundle_key = bundle.get("worker_vk_hex", "")
    ok = check(
        bool(worker_key) and worker_key == bundle_key and len(worker_key) == 64,
        "2 worker identity pinned inside the signed token",
    ) and ok
    if not worker_key or len(worker_key) != 64:
        print("VERDICT: FAIL")
        return 1

    # 3. evidence parsed from the authenticated bytes only; the worker's
    # Ed25519 signature MUST verify over exactly these bytes under the
    # token-pinned key (the store checks the same thing independently).
    canonical = b64d(bundle["canonical_b64"]["b64"])
    ev = json.loads(canonical)
    ok = check(
        ed25519_verify(worker_key, canonical, bundle["worker_sig_hex"]),
        "3 worker signature over the authenticated canonical bytes",
    ) and ok
    if "evidence" in bundle:
        ok = check(ev == bundle["evidence"], "3 bundle evidence object equals the authenticated record") and ok
    digest = hashlib.sha256(canonical).hexdigest()
    ok = check(digest == bundle["evidence_digest_hex"], "3 evidence digest over authenticated bytes") and ok

    # This verifier implements only the legacy training evidence contract.
    # Never mint a v1 receipt for a versioned report or the pinned RR profile,
    # even when all of the legacy accountant fields are also present.
    if (
        "version" in ev
        or "mechanism" in ev
        or ev.get("config_digest") == RR_PROFILE_DIGEST
        or payload.get("config_digest") == RR_PROFILE_DIGEST
    ):
        print("FAIL  legacy evidence protocol: versioned or RR-profile report refused")
        print("VERDICT: FAIL")
        return 1

    # 4. signed token claims against the authenticated evidence.
    claims = (
        payload.get("job") == ev.get("job")
        and payload.get("config_digest") == ev.get("config_digest")
        and payload.get("auth_id", "") == ev.get("auth_id", "")
        and int(payload.get("cap_e", 0)) >= int(ev.get("epsilon_fixed", 0))
        and int(payload.get("cap_d", 0)) >= int(ev.get("delta_fixed", 0))
    )
    ok = check(claims, "4 token claims cover the authenticated evidence") and ok

    # 5. independent accountant recomputation from evidence parameters alone.
    eps = recompute_epsilon(
        float(ev["noise_multiplier"]),
        float(ev["sample_rate"]),
        int(ev["steps"]),
        float(ev["delta_fixed"]) / 1e18,
    )
    recorded = float(ev["epsilon_estimate"])
    ok = check(
        abs(eps - recorded) < 1e-9,
        f"5 epsilon recomputed: {eps!r} == recorded {recorded!r}",
    ) and ok
    fixed = int(
        (Decimal(repr(eps)) * Decimal(1000000000)).to_integral_value(rounding=ROUND_CEILING)
    )
    ok = check(fixed == int(ev["epsilon_fixed"]), f"5 quantisation == epsilon_fixed {fixed}") and ok

    # 6. validity window, mode-dependent.
    # execution: the token must be valid right now (this is what the store
    # enforces; a verifier checking a live pipeline runs this mode).
    # audit: RETROSPECTIVE validity at the recorded execution time: the token
    # must have covered the interval in which the run finished. A long-expired
    # token may still be valid evidence for an audit of a completed run; a
    # valid-looking token dated AFTER the run must be rejected (post-hoc
    # authorisation forgery).
    now = int(time.time())
    exp, iat = int(payload.get("exp", 0)), int(payload.get("iat", 0))
    if mode == "audit":
        import datetime  # noqa: PLC0415

        def audit_epoch(ts: str, label: str) -> int:
            # Timezone requirement: only RFC3339 UTC instants are accepted;
            # naive timestamps are refused rather than resolved against the
            # verifying machine's local clock.
            if not isinstance(ts, str) or not ts.endswith("Z") and ts[-3:].isalpha():
                raise ValueError(f"{label} lacks an explicit timezone suffix")
            if not (len(ts) >= 20):
                raise ValueError(f"{label} is not an RFC3339 timestamp")
            dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None or dt.utcoffset() != datetime.timedelta(0):
                raise ValueError(f"{label} is not a UTC instant")
            return int(dt.timestamp())

        try:
            started = audit_epoch(ev.get("started_at"), "started_at")
            finished = audit_epoch(ev.get("finished_at"), "finished_at")
        except (KeyError, TypeError, ValueError) as exc:
            print(f"FAIL  6 audit interval unusable: {exc}")
            return 1
        # Interval ordering, then the token must COVER the whole execution:
        # issued before the recorded start (skew-allowed) and unexpired at the
        # recorded finish. A run starting before its authorisation is post-hoc.
        interval_ok = started <= finished and iat <= started + 300 and exp > finished
        ok = check(
            interval_ok,
            f"6 token covers the recorded interval "
            f"(token=[{iat},{exp}] execution=[{started},{finished}])",
        ) and ok
    else:
        ok = check(
            exp > iat and now < exp and iat <= now + 300,
            f"6 token within execution-time validity window (exp={exp}, now={now})",
        ) and ok

    # Structured authenticated receipt: emitted ONLY for a full PASS. The
    # receipt is signed by the verifier's own Ed25519 key (independently
    # provisioned through --receipt-key / AORVA_VERIFIER_SK_HEX); the
    # consuming boundary verifies it against the verifier's public key. The
    # receipt binds evidence digest, authorisation id, recomputed bounds,
    # accountant and verifier identity, and the token payload digest.
    receipt_payload = {
        "accountant": ev.get("accountant", ""),
        "auth_id": ev.get("auth_id", ""),
        "delta_fixed": int(ev.get("delta_fixed", 0)),
        "evidence_digest": digest,
        "epsilon_fixed": fixed,  # the RECOMPUTED bound, not the worker claim
        "job": ev.get("job", ""),
        "token_digest": hashlib.sha256(payload_bytes).hexdigest(),
        "verifier_id": "verify_evidence.py",
        "verified_at": int(time.time()),
        "verdict": "pass",
        "version": 1,
    }
    receipt_key_hex = os.environ.get("AORVA_VERIFIER_SK_HEX")
    if ok and "--emit-receipt" in args:
        i = args.index("--emit-receipt")
        receipt_path = args[i + 1] if i + 1 < len(args) else None
        if not receipt_key_hex:
            print("FAIL: --emit-receipt requires AORVA_VERIFIER_SK_HEX in the environment")
            return 2
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _K
        rkey = _K.from_private_bytes(bytes.fromhex(receipt_key_hex))
        receipt_bytes = serde_canonical(receipt_payload)
        receipt_sig = rkey.sign(receipt_bytes.encode())
        envelope = {
            "receipt": receipt_payload,
            "receipt_canonical": {"b64": base64.urlsafe_b64encode(receipt_bytes.encode()).decode().rstrip("=")},
            "receipt_sig_hex": receipt_sig.hex(),
            "verifier_vk_hex": rkey.public_key().public_bytes_raw().hex(),
        }
        with open(receipt_path, "w") as f:
            json.dump(envelope, f, indent=2)
        print(f"RECIPT emitted: {receipt_path}")
    print("VERDICT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
