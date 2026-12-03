# Formal refinement: the abstract model and its implementation

`proofs/check_model.py` exhaustively checks a finite abstract model of the
combined accounting, receipt and ledger protocol. This document maps every
abstract transition to the authoritative implementation operation, lists the
implementation behaviours the model does NOT represent, and states exactly
what kind of evidence the model provides.

## Bounded model checking is not a proof of implementation correctness

The model is exhaustive over a FINITE abstraction with bounded constants
(three workloads, two budget dimensions, at most two accepted receipts per
run, one designated ledger). A green run establishes that the abstract
transition relation preserves the stated properties over that abstraction -
it does not verify the Rust or SQL code, and it cannot rule out defects
below the abstraction level: SQL injection surfaces, signature handling,
concurrency inside a single transaction, timezone and numeric parsing,
schema migrations themselves, or any behaviour not listed in the model.
Implementation-level properties are established by the integration and
adversarial test suites referenced in each mapping row; the two layers are
complementary.

## Refinement mapping: abstract transition -> authoritative implementation

| Abstract transition (label) | Authoritative implementation | Verification (implementation level) |
| --- | --- | --- |
| `reserve(i)`, precondition headroom in both dimensions | `Store::reserve` -> `reserve_job(...)` SECURITY DEFINER | store suite `reserve_idempotent_conflict_overcap_and_lifecycle` |
| `start(i)` | `bind_execution` + `transition_job('start')` with signed start tokens | binding-e2e; adversarial verifier A1-A9 |
| `commit(i)` (settlement only - no receipt implied) | `transition_job('committed')` bounded by the verified chain | store suite reconcile-chain tests |
| `overcap(i)` (uncertain + freeze) | `transition_job` over-cap incident path setting the domain freeze flag | store suite over-cap and freeze tests |
| `charge_uncertain(i)` | `transition_job('charge_uncertain')` | store suite |
| `cancel(i)` | `transition_job('cancel')` refunds the reservation | store suite |
| `accept(job, verdict)` - THE fused transition: receipt row + durable obligation row in one transaction | verifier signs (`ReceiptPayload`); `Store::record_signed_receipt` verifies the Ed25519 signature against the configured verifier key, then `store_authenticated_receipt` (014/015/022) inserts the receipt AND the `ledger_outbox` obligation in one transaction | store suite receipt tests; ledger integration `accepted_receipt_leaves_durable_commitment_obligation`, `rejected_receipt_leaves_no_obligation`; adversarial verifier |
| `deliver_begin(r)` -> `in_flight` | `Ledger::commit_receipt` opens the transaction, takes the maintenance + ledger advisory locks (025), re-reads the receipt | ledger integration concurrency battery |
| `deliver_commit(r)` -> `committed`, consuming the obligation | `append_receipt_ledger_event` (023/025) validates the designated ledger, byte-exact structural event match (SQL-reconstructed expected canonical payload), SHA-256 binding, allocates the leaf index, inserts the event and consumes the obligation - one transaction; Rust computes the canonical bytes | ledger integration (wrong-ledger, mismatched-fields, canonical-bytes re-hash); store suite catalog invariants |
| `deliver_abort(r)` -> `pending` | a crash or session kill inside the append transaction aborts server-side; the obligation persists (durable outbox) | store suite `transaction_abort_and_persistence_after_session_kill`; ledger recovery battery |
| `retry(i)` -> no-op | the idempotent (ledger_id, receipt_hash) fast path returns the existing leaf | ledger integration `accepted_receipt_leaves_durable_commitment_obligation` step 3 |
| `wrong_ledger(i)` -> refused, no-op | the definer compares `p_ledger` with `ledger_designation` before anything else | ledger integration `wrong_ledger_cannot_consume_the_obligation`; store suite privilege assertions |
| migration backfill (024, corrected by 025) | obligations for eligible accepted receipts at upgrade time | ledger `historical_receipts_gain_backfilled_obligations` incl. invariant sweep |
| `prepare/complete_populated_v20_upgrade` | the documented populated-database procedure (validated reconstruction, vacate, restore with original indices) | store suite `populated_v20_upgrades_via_documented_repair`; multi-ledger variant in ledger integration |

## Behaviours intentionally NOT represented in the model

- The release predicate: `release_check` eligibility, later failure
  receipts, revocations, reinstatement and the equal-timestamp fail-closed
  rule. Receipt verdicts are carried in the model (pass / fail / revoked
  accepted independently); their effect on RELEASE is not modelled - that is
  the reviewer-recommended next formal expansion.
- Timestamp monotonicity validation and equal-timestamp dominance inside
  receipt ingestion.
- Token semantics (claims `>=` cover, one-time `auth_id` binding, clock
  skew), start-token minting and the full reconcile chain internals.
- Ed25519 signature verification itself (modeled as "acceptance happens
  only for authenticated receipts" by construction of the accept label).
- Checkpoint signing, checkpoint persistence and consistency proofs (a
  separate subsystem; proofs.rs carries its own exhaustive + differential
  test suites).
- Domain freeze beyond the binary flag (per-dimension incident detail).
- Multiple designated ledgers (the implementation enforces exactly one).
- Actual execution provenance and privacy-mechanism assurance: out of scope
  by design; the model says nothing about what happened outside the
  accounting database.

## Mutation battery (the non-vacuity evidence)

Main output line reports the reachable space; the battery then runs four
broken variants of `apply()` and requires each to be caught by the named
property:

| Mutant | Broken behaviour | Detected by |
| --- | --- | --- |
| P5a | receipt accepted with NO obligation write | `accept` postcondition: "acceptance did not atomically create the durable obligation" |
| P5b | event persisted, obligation NOT consumed (`committed_unconsumed`) | delivery postcondition and/or the P5 invariant E+O = 2 |
| P6 | wrong-ledger attempt discharges the obligation | `wrong_ledger` postcondition: "a wrong-ledger attempt changed the state" |
| P7 | retry re-creates the obligation | `retry` postcondition: "a retry must be a no-op" |

A clean run reports `4/4`; any escape fails the model gate in CI.
