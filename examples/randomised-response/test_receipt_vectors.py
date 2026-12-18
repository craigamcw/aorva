"""Check canonical byte and Merkle fixture structure without external packages.

Ed25519 verification of the same exact vector is performed by Rust tests.
"""
import hashlib
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).digest()


def canonical(prefix, body):
    return prefix + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


class ReceiptVectorTests(unittest.TestCase):
    def setUp(self):
        self.vector = json.loads((ROOT / "receipt_vectors_v2.json").read_text())
        self.chain = json.loads((ROOT / "canonical_vectors_v2.json").read_text())

    def test_receipt_byte_identity_and_chain(self):
        data = self.vector["receipt_ascii"].encode()
        prefix = b"AORVA-RR-RECEIPT-v2\n"
        self.assertTrue(data.startswith(prefix))
        body = json.loads(data[len(prefix):])
        expected = {
            **json.loads(self.chain["evidence_ascii"]),
            "evidence_digest": sha(self.chain["evidence_ascii"].encode()).hex(),
            "verdict": "pass",
            "verified_at": self.chain["now"],
            "verifier_id": "vector-verifier",
        }
        self.assertEqual(body, expected)
        self.assertEqual(data, canonical(prefix, expected))
        self.assertEqual(sha(data).hex(), self.vector["receipt_sha256"])
        token = json.loads(self.chain["token_ascii"])
        self.assertLessEqual(token["iat"], body["verified_at"])
        self.assertLess(body["verified_at"], token["exp"])
        self.assertGreater(self.vector["audit_now"], token["exp"])

    def test_mixed_tree_inclusion_and_checkpoint_bytes(self):
        vector = self.vector
        event = vector["event_ascii"].encode()
        prefix = b"AORVA-LEDGER-EVENT-v1\n"
        expected = {
            "committed_at": str(self.chain["now"]),
            "evidence_digest": sha(self.chain["evidence_ascii"].encode()).hex(),
            "job_id": "vector-job",
            "kind": "receipt-recorded",
            "receipt_hash": vector["receipt_sha256"],
            "seq": "2",
            "version": "1",
        }
        self.assertEqual(event, canonical(prefix, expected))
        self.assertEqual(sha(event).hex(), vector["event_leaf_payload"])
        # Recompute the 3-leaf tree and proof exactly (no Rust calls).
        before, after = (s.encode() for s in vector["neighbor_events_ascii"])
        left, middle, right = [sha(b"\x00" + sha(e)) for e in [before, event, after]]
        self.assertEqual(vector["inclusion_index"], 1)
        self.assertEqual(vector["inclusion_path"], [left.hex(), right.hex()])
        root = sha(b"\x01" + sha(b"\x01" + left + middle) + right).hex()
        self.assertEqual(
            vector["checkpoint_ascii"].encode(),
            canonical(b"AORVA-LEDGER-CHECKPOINT-v1\n", {
                "ledger_id": "vector-ledger",
                "root": root,
                "signed_at": "25",
                "tree_size": "3",
                "version": "1",
            }),
        )


if __name__ == "__main__":
    unittest.main()
