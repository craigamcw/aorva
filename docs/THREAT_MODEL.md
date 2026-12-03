# Threat model — initial draft

Assets: protected data, checkpoints, gradients, accounting state, policy, credentials and evidence. Adversaries: unauthorized API clients, buggy adapters, competing jobs, replay, crashes and malicious external consumers. Trusted: operator, database, worker environment, accountant, release storage and identity provider. Compromised trusted components and host side channels are not solved by MVP.

| Threat | Required control | Residual risk |
|---|---|---|
| Concurrent overspend | Atomic domain transaction | DB compromise or incorrect isolation |
| Duplicate start | Token-carried unique execution authorisation (auth_id), expired tokens rejected, one-way state machine, idempotency | Worker violates contract |
| False domain separation | Single shared population; reject unknown overlap | Operator misclassification |
| Forged accountant evidence | Config-anchored operator trust root, operator-signed start token, token-pinned worker signature over canonical evidence, signed claims enforced against the reservation, SQL evidence-digest gate, independent recompute before reconcile | Adapter bug or malicious worker; truth of executed parameters remains unproven (A3.1) |
| Intermediate leakage | Restricted storage, network and logging; no raw gradients outside boundary | Host compromise, side channels |
| Checkpoint substitution | Digest binding, immutable object reference, controlled export | External storage bypass |
| Crash after publish | Charge before export; never refund on ambiguous state | Availability loss |
| Numerical understatement | Checked fixed point and conservative validated conversion | Upstream numerical error |
| Sensitive telemetry | Public metadata only; separately account data-derived outputs | Accidental disclosure |
| Forged verifier receipts | The verifier's Ed25519 key is anchored in the store's trusted configuration (StoreConfig); ingestion verifies the envelope over canonical bytes and persists verdict, signature, verifier key, canonical-hash, the exact canonical payload and protocol version atomically in one locked definer INSERT; the unsigned record_receipt path is removed | The SQL ingestion function does NOT independently verify Ed25519 signatures: it carries the caller's assertions, so the verification service and its database credentials are part of the trusted computing base. The same trust shape applies to bind_execution (authenticity at the Rust boundary, claim consistency in SQL). A compromised database owner remains out of scope until the transparency-ledger milestone |
| Receipt replay undoing revocation | Receipts are append-only with a unique canonical-hash; verified_at monotonicity across verifiers; release reads the LATEST row per evidence and any newer failure or revocation dominates | Ledger history is preserved, but a still-later genuine failure after a pass keeps the artifact blocked as designed |
| Schema-provisioned test credentials | Migrations create NOLOGIN roles only; migration 011 drops or disables accounts left by earlier schemas; test identities come exclusively from the harness with fresh random credentials | A superuser on the cluster remains able to create roles (trusted database) |
| Privileged-function shadowing (pg_temp, schema pollution) | SECURITY DEFINER functions pin search_path = pg_catalog, public, pg_temp explicitly last; authoritative relations and function calls are schema-qualified; runtime roles hold no CREATE on public | Trusted database owner can still replace DDL (trusted component) |

Duplicate settlement and execution replay are distinct enforced invariants: a
committed job cannot reconcile again, and a bound authorisation cannot be
consumed twice, so repeated execution requires a fresh reservation inside the
accounting caps. A prototype that lacks controlled storage must describe its release gate as advisory only. No sensitive real data until independent review and deployment validation.

## Ledger threat surface (reviews 8 and 9)

- A malicious ledger service remains the primary threat: it holds append
  authority. Consistency proofs bind a trusted old checkpoint to a claimed
  new one (RFC 9162 walk reconstructs both roots from the same proof), and
  the auditor re-hashes presented history, but an UNWITNESSED ledger can be
  rewritten wholesale: the ledger stays tamper-evident, never
  tamper-preventing (docs/TRANSPARENCY_LEDGER.md).
- Event commitments cannot be caller-forged: the append reads the persisted
  receipt row in the commit transaction (migration 020 binding); an event
  for a nonexistent receipt is refused.
- Concurrent appends serialise on a ledger-scoped advisory transaction lock;
  a stale leaf index cannot interleave.
- Signed checkpoints are persisted at write time; a divergent root at the
  same (ledger, size) is a hard error, so a rewriting ledger must also
  rewrite checkpoint history in its own tables - detectable by an auditor
  holding any externally witnessed checkpoint.
- Receipt-to-ledger atomicity is RELATIONAL, not cryptographic: the outbox
  obligation plus recoverable delivery (migration 022) guarantees every
  accepted receipt is durably represented, but the guarantee belongs to the
  PostgreSQL instance - a hostile or lossy database defeats it exactly as it
  defeats the append-only property itself. Migration windows: between 022
  and 023 on a pre-existing deployment, receipt ingestion fails closed until
  the definer lands (no silent gap, a bounded ingestion outage).
- The checkpoint write path (INSERT on ledger_checkpoints held by the
  verification identity per migration 019) is an operator-signed runtime
  write anchored in trusted configuration, not a receipt-derived append; it
  remains direct by design, and its persisted canonical bytes make any
  later tampering with stored checkpoints detectable against the operator
  key.
- Proof verification rejects untrusted tree sizes that cannot be addressed
  by the target (checked narrowing, no truncation) and bounds proof lengths
  before allocating, so the verifier is not an amplifier for
  resource-exhaustion by an untrusted peer.
- The designated-ledger binding (migration 024) closes the scope gap: an
  obligation can only ever be discharged in the ledger it was designated
  for, and only that ledger may append at all. The designation is trusted
  configuration IN the database; a hostile database administrator can still
  rewrite it - the same honesty boundary the rest of the ledger carries.
- Historical commitments are policy-protected: pre-021 checkpoints are
  retrieval-refused, never re-signed; populated v20 upgrades move through
  an explicitly validating repair procedure that refuses divergent
  reconstructions rather than regenerating them. Both are named residuals,
  not silent operations.
