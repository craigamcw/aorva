# Transparency ledger

Aorva's transparency ledger: an append-only, RFC 6962-style Merkle tree of
authenticated receipt events with signed tree checkpoints and independently
verifiable inclusion and consistency proofs.

Status: research prototype (alpha). Nothing in this document claims
production readiness, execution provenance or an end-to-end differential
privacy guarantee.

## What the ledger proves

1. **Inclusion**: a given authenticated receipt event exists in the tree at a
   given size, with a signed checkpoint binding the tree root.
2. **Consistency**: the ledger was only ever extended — any two snapshots
   (smaller m, larger n) can be proven consistent, so history cannot be
   silently rewritten between two observed points.

## What it does NOT prove

- **Tamper prevention.** The ledger is tamper-*evident*, not tamper-proof.
  Anyone with database access can delete or modify rows. Tampering is only
  ever detected when an auditor holds a prior signed checkpoint (or gossip)
  and compares it with the present tree. An unobserved ledger can be
  rewritten wholesale: an attacker who controls the ledger service may
  reproduce a complete, internally consistent history from any point it
  chooses, present different views to different auditors, or simply delete
  the ledger. Prevention requires that checkpoints are witnessed outside the
  ledger's own service boundary (published elsewhere, countersigned, or
  verified regularly by multiple parties) — witnessing is future work.
- **Execution provenance.** The ledger commits the *existence* of receipts.
  It cannot establish that an authorised execution actually happened, nor
  that physical training runs are bounded by what the accounting recorded
  (see specifications/ACCOUNTING_COMPLETENESS.md, A3.1 execution provenance).
- **Differential privacy guarantees.** The epsilon values carried by receipts
  are estimates computed from untrusted inputs (specifications/PRIVACY_MODEL.md).
  Nothing in the tree strengthens those estimates.

## Event format (version 1)

Domain separation via a versioned prefix, canonical JSON (alphabetical keys,
compact separators, UTF-8):

```
AORVA-LEDGER-EVENT-v1\n{"committed_at":1,"evidence_digest":"...","job_id":"...","kind":"receipt-recorded","receipt_hash":"...","seq":1,"version":1}
```

leaf hash = SHA-256(0x00 || SHA-256(event bytes))  (RFC 6962 leaf node)
node hash = SHA-256(0x01 || left || right)         (RFC 6962 subtree node)

Unsupported event versions are rejected at parse time (fail closed, as with
receipt protocol versions).

## Checkpoints (tree heads)

```
AORVA-LEDGER-CHECKPOINT-v1\n{"ledger_id":"...","root":"...","signed_at":1,"tree_size":1,"version":1}
```

Checkpoints are Ed25519-signed by the ledger operator; the verifying key is
trusted configuration delivered out-of-band to auditors, never read from the
ledger itself. The signed-at timestamp is not a consensus timestamp.

## Audit workflow

1. Auditor obtains a signed checkpoint S_m (from gossip, publication, or a
   second ledger service) and later a checkpoint S_n plus a consistency
   proof from the live ledger: the live tree provably extends to n.
2. For any receipt of interest the auditor obtains the ledger event bytes
   and an inclusion proof against a checkpoint it already trusts.

## Trust model

- The ledger operator signs checkpoints; a malicious operator can sign
  whatever view it fabricates. Detection requires cross-checks against
  externally witnessed checkpoints.
- The database is not trusted for integrity, only for availability while
  observed.
- Receipt authenticity is established upstream (see docs/INTERFACE_MATRIX.md):
  the ledger commits receipt hashes and does not re-verify signatures.
