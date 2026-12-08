# Review 35 — authoritative admission consolidation (closure record)

Reviewed HEAD at receipt: `316a132b2f321cc69cb5268d9407aed7b0511fc7`
(Actions #65 green; the reviewer's Review 34 = conditional approval).
Directive: ONE authoritative admission consolidation — no automatic
commits or pushes; migration 038 forward-only if necessary.

## R34-H01 — the savepoint released the publication lock

REPRODUCED structurally by the reviewer (the Rust source's comment says
so) and accepted: the two-call flow serialised only per transaction; the
advisory locks were released by `ROLLBACK TO SAVEPOINT` between the
stale detection and the retention.

CORRECTION (migration 038): `admit_signed_receipt` — ONE definer that
takes the shared publication lock then the frame lock BEFORE any check,
validates everything, and returns a structured outcome WITHOUT raising
on the stale path:

| outcome               | meaning |
|-----------------------|---------|
| `accepted`            | the accepted-receipt obligation was created |
| `accepted_replay`     | the receipt hash is already an accepted receipt (replay identity, idempotent) |
| `retained_new`        | a verified stale adverse receipt was retained (new journal row) |
| `retained_duplicate`  | the identical refusal was already retained (replay resistance) |

The old savepoint machinery is gone from both Rust APIs: locks are held
CONTINUOUSLY from before the first check to the transaction's commit.
The definer comment and the policy carry the reviewer's required caveat:
the durability and linearisation guarantee begins at successful COMMIT;
an uncommitted operation creates no obligation, retains nothing durable
and prevents no egress.

## R34-H02 — incomplete journal validation

CORRECTED by building 038's validation chain (both branches, under the
same locks): actual staleness (strictly earlier than the frame's max
accepted verified_at, the acceptance path's exact condition), protocol
version MUST be 1, shape guards incl. NON-NEGATIVE exposure, the
acceptance ceiling, the committed accounting frame binding, workload
authorisation and token bindings, reservation bounds, adverse-only
retention, and replay identity. Independently callable journal insertion
is REMOVED: `REVOKE EXECUTE ON FUNCTION retain_refused_receipt FROM
aorva_verify` (the definer remains, internal-only). The Rust
signature-verification boundary is retained unchanged.

## R34-F4 — unified Rust interfaces

Both `record_signed_receipt` and `record_signed_receipt_in` call the
SAME 038 definer (one round trip; no savepoint). The public
`AdmissionOutcome` enum distinguishes admitted / replayed / newly
retained / duplicate retention: a successfully retained objection is NOT
an error and NOT an ordinary database failure. IN-path semantics are
documented on the function: the outcome is PROVISIONAL — the caller's
commit decides durability and a caller rollback cancels both admission
and retention.

## R34-M01 — temporal model transition counting

`explore()` now reports THREE metrics separately and the main asserts
they nest (discovery <= state-changing <= attempted):
attempted explored labelled transitions, state-changing transitions, and
discovery edges. Recorded: 86,728 states; 366,207 attempted (135,675
state-changing); 86,727 discovery edges.

## R34-M02 — remaining temporal model limitations

- Beyond-ceiling refusal vs stale-adverse retention: the model's
  admission now has the TWO refusal classes with different side effects
  — beyond-ceiling retains NOTHING (asserted: no state change at all);
  only the STALE class retains a verified adverse. (This also shrinks
  the state space: the old model journaled beyond-ceiling submissions
  the implementation does not retain.)
- The journal is asserted APPEND-ONLY across every admission attempt
  (T6, review 35): entries never disappear.
- TA7 (journal deletion) added: an admitted receipt deletes a retained
  objection — caught by T6. TA1-TA6 are preserved unchanged.
- The docstring states the model verifies complete, committed
  operations and does not prove SQL transaction atomicity or lock
  serialisation (the deployment layer's guarantees, exercised by the
  store-suite interruptions and the savepoint regressions).

## Deterministic regressions (store suite, all DB-date-derived)

- `retention_before_egress_prevents_disclosure` — retention commits
  first; the gate refuses; the journal row carries the envelope's ACTUAL
  receipt hash; the accepted-obligation count and permit consumption
  (0) are asserted.
- `egress_before_retention_decision_time_semantics` — the committed
  disclosure record is a decision-time fact and is not retracted by the
  later retention; the gate still closes for future decisions.
- `interruption_before_commit_retains_nothing` — a PRIVATE connection's
  provisional retention dies with the connection (no durable journal
  row; the uncommitted objection prevents no egress).
- `recovery_and_duplicate_replay_after_supersession` — same-key recovery
  re-opens the gate; the duplicate replay answers RetainedDuplicate with
  the journal unchanged and the accepted-obligation count stable.
- `sql_admission_refuses_invalid_versions_bounds_and_nonstale_journal_requests`
  — the SQL layer refuses version 2, negative exposure, and oversized
  bounds; a NON-STALE adverse receipt is admitted as evidence (journal
  count 0).
- Updated outcome assertions preserve the original guarantees:
  `replay_cannot_undo_revocation`, `historical_replay_cannot_restore_
  revoked_eligibility`, `release_requires_independent_verification_
  receipt` (a foreign-digest receipt is now refused authoritatively),
  `outdated_revocation_retained_not_discarded`, `transactional_path_
  retains_stale_adverse`, `release_gate_refuses_future_dated_governing_
  receipt`, `stale_adverse_revocation_retained_and_blocks_release`.

## Validation evidence (this round)

- `cargo fmt --all --check` clean; `cargo clippy --workspace
  --all-targets -- -D warnings` clean.
- `cargo test --workspace` (DB-backed): 38 ledger + 11 publication
  scenarios + 59 store + 2 canonical + 5 verifier-adjacent = green suite
  (110 prior + the 5 new review-35 regressions).
- `proofs/check_model.py`: 18/18 mutants at 1,363,376 / 7,885,536 /
  408,256 (UNCHANGED by review 35 — no main-model expansion).
- `proofs/check_temporal_model.py`: 7/7 mutants at 86,728 states;
  366,207 attempted (135,675 state-changing); 86,727 discovery edges.
- `test_verifier.py` VERDICT PASS; `run_binding_pipeline.py`
  `PIPELINE PASS`.
- Migration 038 exercised live by every fresh_db fixture; schema.sql
  mirrors 037's corrected retention definer and 038's unified definer
  (three stale mirror defects found while mirroring and fixed: owner
  clauses in CREATE FUNCTION mirrors, the superseded pre-030
  release_check definition).

## Notes for the reviewer

- The reviewer's CI count (110) and my local count (107) differ because
  CI aggregates doc-tests/suites differently; both referred to the same
  tree; this round's workspace total is 115 suite tests (110 + the
  five new review-35 regressions).
- No historical evidence touched: tracked results.json unchanged, all
  archives intact; the runner write set now authorises 038 and
  research/review35/**.
