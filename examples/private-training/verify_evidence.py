"""Independent verifier for a signed aorva evidence bundle.

Checks, as a third party who trusts only the operator public key and Opacus:
  1. the operator signature on the start token payload,
  2. the worker signature over the canonical evidence bytes,
  3. the sha256 evidence digest,
  4. the reported epsilon estimate by RECOMPUTING the RDP accountant from the
     evidence parameters alone (noise, sample rate, steps) with the installed
     opacus, and the ceil-at-1e-9 quantisation of that recomputation.

Usage: <venv with opacus> python verify_evidence.py <binding-bundle.json>
Exit 0 with PASS lines on success; nonzero on any failure.

The canonical byte rendering is taken from the bundle (produced by the store
crate); a pure-Python re-rendering of the canonical form is a future step, so
this verifier still trusts the store crate for canonicalisation and Ed25519.
"""
import base64
import hashlib
import json
import sys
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


def main() -> int:
    bundle = json.load(open(sys.argv[1]))
    ev = bundle["evidence"]
    ok = True

    # 1. operator signature: covers the canonical payload bytes (between the
    #    b64 markers), exactly as signing.rs signs them.
    parts = bundle["token"].split(".")
    payload_bytes = b64d(parts[1])
    if ed25519_verify(bundle["operator_vk_hex"], payload_bytes, b64d(parts[2]).hex()):
        print("PASS  1 operator token signature")
    else:
        print("FAIL  1 operator token signature")
        ok = False

    # 2. worker signature over the canonical evidence bytes.
    canonical = b64d(bundle["canonical_b64"]["b64"])
    if ed25519_verify(bundle["worker_vk_hex"], canonical, bundle["worker_sig_hex"]):
        print("PASS  2 worker evidence signature")
    else:
        print("FAIL  2 worker evidence signature")
        ok = False

    # 3. digest recomputation.
    digest = hashlib.sha256(canonical).hexdigest()
    if digest == bundle["evidence_digest_hex"]:
        print("PASS  3 evidence digest recomputed")
    else:
        print(f"FAIL  3 digest {digest} != recorded {bundle['evidence_digest_hex']}")
        ok = False

    # 4. independent accountant recomputation from evidence parameters alone.
    eps = recompute_epsilon(
        float(ev["noise_multiplier"]),
        float(ev["sample_rate"]),
        int(ev["steps"]),
        float(ev["delta_fixed"]) / 1e18,
    )
    recorded = float(ev["epsilon_estimate"])
    if abs(eps - recorded) < 1e-9:
        print(f"PASS  4 epsilon recomputed: {eps!r} == recorded {recorded!r}")
    else:
        print(f"FAIL  4 recomputed {eps!r} != recorded {recorded!r}")
        ok = False

    fixed = int(
        (Decimal(repr(eps)) * Decimal(1000000000)).to_integral_value(rounding=ROUND_CEILING)
    )
    if fixed == int(ev["epsilon_fixed"]):
        print(f"PASS  5 quantisation ceil(eps*1e9) == epsilon_fixed {fixed}")
    else:
        print(f"FAIL  5 quantisation {fixed} != recorded {int(ev['epsilon_fixed'])}")
        ok = False

    print("VERDICT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
