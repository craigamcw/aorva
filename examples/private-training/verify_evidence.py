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
        try:
            finished = int(
                datetime.datetime.fromisoformat(
                    ev["finished_at"].replace("Z", "+00:00")
                ).timestamp()
            )
        except (KeyError, ValueError):
            print("FAIL  6 audit requires a parseable finished_at in the authenticated evidence")
            return 1
        ok = check(
            exp > iat and iat <= finished + 300 and exp > finished,
            f"6 token historically valid at recorded finish (exp={exp}, finish={finished})",
        ) and ok
    else:
        ok = check(
            exp > iat and now < exp and iat <= now + 300,
            f"6 token within execution-time validity window (exp={exp}, now={now})",
        ) and ok

    print("VERDICT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
