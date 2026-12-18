"""Regenerate synthetic receipt/ledger vectors; requires Python cryptography.

Keys and nonces here are publicly known fixture constants, never real keys.
The existing RR evidence vector is the input; no private records are used.
"""
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


ROOT = Path(__file__).resolve().parent


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(value):
    return hashlib.sha256(value).digest()


def event(job, evidence, receipt, seq, epoch):
    return b"AORVA-LEDGER-EVENT-v1\n" + encode({
        "committed_at": str(epoch),
        "evidence_digest": evidence,
        "job_id": job,
        "kind": "receipt-recorded",
        "receipt_hash": receipt,
        "seq": str(seq),
        "version": "1",
    })


def leaf(event_bytes):
    return sha(b"\x00" + sha(event_bytes))


def node(left, right):
    return sha(b"\x01" + left + right)


def generate():
    chain = json.loads((ROOT / "canonical_vectors_v2.json").read_text())
    evidence = json.loads(chain["evidence_ascii"])
    verifier = Ed25519PrivateKey.from_private_bytes(bytes([0x33]) * 32)
    ledger = Ed25519PrivateKey.from_private_bytes(bytes([0x44]) * 32)
    verified_at = chain["now"]
    receipt = b"AORVA-RR-RECEIPT-v2\n" + encode({
        **evidence,
        "evidence_digest": sha(chain["evidence_ascii"].encode()).hex(),
        "verdict": "pass",
        "verified_at": verified_at,
        "verifier_id": "vector-verifier",
    })
    receipt_hash = sha(receipt).hex()
    rr_event = event(evidence["job"], sha(chain["evidence_ascii"].encode()).hex(),
                     receipt_hash, 2, verified_at)
    # Mixed synthetic v1-framed events. Neighboring commitments are arbitrary
    # test hashes; these are not assertions of any real receipt acceptance.
    before = event("legacy-before", "a" * 64, "b" * 64, 1, verified_at - 1)
    after = event("legacy-after", "c" * 64, "d" * 64, 3, verified_at + 1)
    root = node(node(leaf(before), leaf(rr_event)), leaf(after))
    checkpoint = b"AORVA-LEDGER-CHECKPOINT-v1\n" + encode({
        "ledger_id": "vector-ledger",
        "root": root.hex(),
        "signed_at": "25",
        "tree_size": "3",
        "version": "1",
    })
    public = lambda key: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return {
        "audit_now": 40,
        "checkpoint_ascii": checkpoint.decode(),
        "checkpoint_signature_hex": ledger.sign(checkpoint).hex(),
        "event_ascii": rr_event.decode(),
        "event_leaf_payload": sha(rr_event).hex(),
        "inclusion_index": 1,
        "inclusion_path": [leaf(before).hex(), leaf(after).hex()],
        "ledger_public_hex": public(ledger),
        "neighbor_events_ascii": [before.decode(), after.decode()],
        "receipt_ascii": receipt.decode(),
        "receipt_sha256": receipt_hash,
        "receipt_signature_hex": verifier.sign(receipt).hex(),
        "verifier_public_hex": public(verifier),
    }


if __name__ == "__main__":
    print(json.dumps(generate(), indent=2, sort_keys=True))
