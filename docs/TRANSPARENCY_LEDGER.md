# Transparency ledger

Aorva's transparency ledger: an append-only, RFC 6962-style Merkle tree of
authenticated receipt events with signed tree checkpoints and independently
verifiable inclusion and consistency proofs.

Status: research prototype (alpha). Nothing in this document claims
production readiness, execution provenance or an end-to-end differential
privacy guarantee.

## The five properties (keep them separate)

Conflating these five is the quickest way to overclaim. Each has its own
guarantee and its own trust assumptions:

1. **Receipt authenticity** — was this receipt signed by an authorised
   verifier?
   *Guarantee*: the store verifies the receipt's Ed25519 signature against
   the verifier key anchored in trusted configuration before the receipt
   persists; release eligibility requires authenticated metadata.
   *Assumption*: the verification service and its database credentials are
   in the trusted computing base (receipt ingestion carries assertions, it
   does not re-verify signatures inside PostgreSQL — documented residual).
2. **Receipt existence** — was a receipt for this job/evidence committed to
   the ledger?
   *Guarantee*: ledger events derive from authoritative persisted receipt
   rows in the same database transaction; an event cannot be created for a
   receipt the store does not hold, and the event's committed receipt hash
   equals the referenced row's hash.
   *Assumption*: the ledger service is honest at append time; existence in
   an unobserved ledger says nothing about what happened outside it.
3. **Ledger consistency** — has an observed history been extended without
   modification?
   *Guarantee*: RFC 9162 section 2.1.4.2 verification over the ledger's
   tree; one walk reconstructs BOTH the trusted old root and the claimed
   new root from the same proof elements; the auditor additionally re-hashes
   the presented history against the trusted old checkpoint before applying
   the proof.
   *Assumption*: the auditor has witnessed the old checkpoint outside the
   ledger service; the operator's signing key was not misused at witness
   time.
4. **Accounting completeness** — have all relevant privacy-consuming
   executions been accounted for?
   *Status*: NOT established. The reserve -> execution -> receipt chain
   covers only reserved runs (specifications/ACCOUNTING_COMPLETENESS.md,
   A3.1). A ledger of receipts proves receipts that EXIST, not receipts
   that SHOULD exist: the gap between "every receipt in the ledger" and
   "every privacy-consuming execution has a receipt" is the central open
   research problem, not a property this tree confers.
5. **Execution provenance** — did the actual computation obey the authorised
   privacy mechanism?
   *Status*: NOT established. The ledger commits receipt existence only. It
   cannot establish that an authorised execution actually happened, nor
   that physical training runs are bounded by what the accounting recorded.

A Merkle tree is conventional engineering. A formally justified connection
between privacy-accounting completeness, authenticated execution evidence
and externally witnessed transparency would be the distinctive research
contribution; it is not implemented here.

## What the ledger proves

1. **Inclusion**: a given authenticated receipt event exists in the tree at
   a given size, with a signed checkpoint binding the tree root.
2. **Consistency**: the ledger was only ever extended — any two snapshots
   (smaller m, larger n) can be proven consistent, so history cannot be
   silently rewritten between two observed points.
3. **Authoritative binding**: every event names the authoritative receipt
   hash it commits; one receipt commits at most once per ledger; the event
   fields are read from the persisted receipt row inside the commit
   transaction, so a caller-supplied commitment cannot enter the tree.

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
  This limitation is not fixable by more cryptography inside the service:
  it is a structural property of self-reported append-only logs.
- **Execution provenance** (property 5 above) and **accounting
  completeness** (property 4 above).
- **Differential privacy guarantees.** The epsilon values carried by receipts
  are estimates computed from untrusted inputs (specifications/PRIVACY_MODEL.md).
  Nothing in the tree strengthens those estimates.

## Verification algorithm (RFC 9162 section 2.1.4.2, verbatim)

Consistency verification is the STANDARD algorithm, not a custom
construction: the iterative fn/sn walk consumes the proof front-first,
accumulating `fr` (the reconstructed OLD root) and `sr` (the reconstructed
NEW root) from the same consumed elements, so the same proof establishes
both the trusted old checkpoint and the claimed new checkpoint. When the
old size is an exact power of two the walk prepends the trusted old root as
the first element, per step 2 of the RFC. Aorva additionally re-hashes the
presented old history against the trusted old checkpoint before applying
the proof (a strengthening over a pure-RFC auditor that holds only root
values).

Cross-validation, so internal round-trips are not the only evidence:

- Published worked examples: RFC 9162 section 2.1.5's seven-leaf tree; our
  constructor's emitted proofs match the RFC letter sequences exactly
  (PROOF(3, D[7]) = [c, d, g, l], PROOF(4, D[7]) = [l], PROOF(6, D[7]) =
  [i, j, k]) and the inclusion proofs for d0, d3, d4, d6 match [b, h, l],
  [c, g, l], [f, j, k], [i, k].
- An independent second implementation (a recursive RFC 6962 SUBPROOF
  mirror, structurally unlike the library's iterative walk) must agree with
  the library on every (m, n) prefix pair up to n = 24, including
  truncated, extended and byte-flipped negative inputs.
- Property-based tests (proptest) drive random tree sizes, hashes and
  mutations: honest proofs verify, every truncation/extension/flip rejects,
  and arbitrary malformed proofs are pure panic-safety verdicts.

Remaining verification-residual honesty: RFC 9162 publishes no numeric
hash vectors (the worked examples are symbolic), so the strongest available
published cross-check is the structural shape of the section 2.1.5 tree;
numeric cross-checks would need a third-party RFC-compatible implementation
in the loop. Reviewer note honoured: no additional cryptographic protocols
are layered on until an external adversarial review has checked THIS
implementation.

## Malformed-input policy

Both verifiers are panic-free on arbitrary input: proof elements are read
by checked index (never `remove(0)`/`pop()` on a `Vec`), degenerate sizes
(zero, inverted ranges, oversized depth bounds) fail closed, and any proof
shorter than the tree structure demands, longer than a one-sibling-per-
level depth bound, or with unconsumed trailing elements is rejected as a
padded or foreign proof. The negative battery (empty, every truncation,
oversized, padded, degenerate-size cases) is pinned by a test that was
written red-first against the panicking predecessor.

## Event format (version 1)

Domain separation via a versioned prefix, canonical JSON (alphabetical keys,
compact separators, UTF-8). The canonical bytes are what the leaf commits;
all numeric values are encoded as DECIMAL STRINGS (not JSON numbers) so the
encoding is unambiguous across languages and future schema versions:

```
AORVA-LEDGER-EVENT-v1\n{"committed_at":"1700000000","evidence_digest":"...64-hex...","job_id":"job1","kind":"receipt-recorded","receipt_hash":"...64-hex...","seq":"1","version":"1"}
```

leaf hash = SHA-256(0x00 || SHA-256(event bytes))  (RFC 6962 leaf node)
node hash = SHA-256(0x01 || left || right)         (RFC 6962 subtree node)

Event validation happens at EVERY ingestion boundary: `LedgerEvent::new`
accepts only version 1, the supported kinds, and 64-hex lowercase digests;
the struct's fields are private, so unvalidated construction or
post-construction mutation cannot produce events; the authoritative append
re-derives events from the persisted receipt row. Unsupported event
versions fail closed, as with receipt protocol versions.

## Appends are authoritative (review 8, P1)

`Ledger::commit_receipt(receipt_hash)` is the ONLY ledger append:

1. a transaction-scoped advisory lock keyed on the ledger id serialises
   concurrent appends (same pattern as receipt ingestion in migration 014);
2. inside the same transaction the persisted receipt row is re-read, so the
   event provably derives from a committed receipt — receipt persistence
   and ledger commitment are atomic while both live in one database, and
   the durable-outbox alternative is documented as unnecessary for this
   deployment shape (single PostgreSQL, receipts and ledger co-located):
   completeness holds because the commitment commits when the transaction
   commits;
3. the leaf index is allocated under the lock;
4. the event is inserted bound to the receipt hash with a
   UNIQUE (ledger_id, receipt_hash) index: idempotent re-commit returns the
   existing leaf;
5. receipts with an unsupported protocol version fail closed at this
   boundary (version 1 only, matching receipt ingestion and release).

A receipt that was never persisted has no ledger event, by construction.

## Checkpoints (tree heads)

```
AORVA-LEDGER-CHECKPOINT-v1\n{"ledger_id":"aorva-main","root":"...64-hex...","signed_at":"1700000100","tree_size":"1","version":"1"}
```

Checkpoints are Ed25519-signed by the ledger operator; the verifying key is
trusted configuration delivered out-of-band to auditors, never read from
the ledger itself. Checkpoints are PERSISTED (migration 019's
ledger_checkpoints) with enforced identity: the (ledger_id, tree_size)
primary key pins one checkpoint per size, an idempotent re-checkpoint
returns the canonical persisted row, and a different root at the same size
is a hard integrity error. The signed-at timestamp is not a consensus
timestamp.

## Audit workflow

1. Auditor obtains a signed checkpoint S_m (from gossip, publication, or a
   second ledger service) and later a checkpoint S_n plus a consistency
   proof from the live ledger: the live tree provably extends to n.
2. For any receipt of interest the auditor obtains the ledger event bytes
   and an inclusion proof against a checkpoint it already trusts.
3. The auditor re-hashes the presented history for the first m events and
   requires MTH(re-presented nodes) == S_m.root BEFORE applying any proof.

## Trust model

- The ledger operator signs checkpoints; a malicious operator can sign
  whatever view it fabricates. Detection requires cross-checks against
  externally witnessed checkpoints.
- The database is not trusted for integrity, only for availability while
  observed.
- Receipt authenticity is established upstream (see docs/INTERFACE_MATRIX.md):
  the ledger commits receipt hashes and does not re-verify signatures.
- Concurrency: appends serialise per ledger id; the leaf index allocation
  and the receipt re-read share one transaction, so no append can interleave
  a stale index (the pre-020 unchecked COALESCE(MAX)+1 could collide).
