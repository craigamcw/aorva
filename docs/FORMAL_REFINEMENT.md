# Formal refinement: the abstract model and its implementation

`proofs/check_model.py` exhaustively checks a finite abstract model of the
combined accounting, receipt, ledger and release protocol. This document
maps every abstract transition to the authoritative implementation
operation, lists the implementation behaviours the model does NOT
represent, and states exactly what kind of evidence the model provides.
Operation names are the authoritative SQL/Rust entry points, verified
against the published migrations (review 12's corrections).

## Bounded model checking is not a proof of implementation correctness

The model is exhaustive over a FINITE abstraction with bounded constants
(three workloads, two budget dimensions, at most two accepted receipts per
run, one designated ledger, two submission timestamps). A green run
establishes that the abstract transition relation preserves the stated
properties over that abstraction - it does not verify the Rust or SQL
code, and it cannot rule out defects below the abstraction level: SQL
injection surfaces, signature handling, concurrency inside a single
transaction, timezone and numeric parsing, schema migrations themselves, or
any behaviour not listed in the model. Implementation-level properties are
established by the integration and adversarial test suites referenced in
each mapping row; the two layers are complementary.

## Refinement mapping: abstract transition -> authoritative implementation

| Abstract transition (label) | Authoritative implementation | Verification (implementation level) |
| --- | --- | --- |
| `reserve(i)`, precondition headroom in both dimensions | `Store::reserve` -> `reserve_job(...)` SECURITY DEFINER | store suite `reserve_idempotent_conflict_overcap_and_lifecycle` |
| `start(i)` (authorisation and artifact binding) | `bind_execution()` with the auth-gated start transition (migration 007) and signed start tokens | binding-e2e; adversarial verifier A1-A9 |
| `commit(i)` (settlement within budget, no receipt implied) | `reconcile` SQL action (`transition_job(action => 'reconcile')`, migration 005) bounded by the verified chain | store suite reconcile-chain tests |
| `overcap(i)` (uncertain + freeze) | `reconcile` exceeding the reservation, which sets `privacy_domain.frozen` | store suite over-cap and freeze tests |
| `timeout(i)` (the ordinary non-freezing uncertain) | `transition_job(action => 'uncertain')`: running -> uncertain with NO freeze change | store suite lifecycle tests |
| `charge_uncertain(i)` | `transition_job(action => 'charge_uncertain')` | store suite |
| `cancel(i)` | `transition_job(action => 'cancel')` refunds the reservation | store suite |
| `accept(job, verdict, ts)` - THE fused transition: receipt row + durable obligation row in one transaction; accepted for any post-start workload (running, uncertain, committed or charged-uncertain) whose authorisation and token digest match, with bounds inside the reservation | verifier signs (`ReceiptPayload`); `Store::record_signed_receipt` verifies the Ed25519 signature against the configured verifier key, then `store_authenticated_receipt` (012/013/022) inserts the receipt AND the `ledger_outbox` obligation in one transaction | store suite receipt tests; ledger integration `accepted_receipt_leaves_durable_commitment_obligation`, `rejected_receipt_leaves_no_obligation`, `append_refuses_mismatched_event_fields_despite_valid_hash`; adversarial verifier |
| `deliver_begin(r)` -> `in_flight` | `Ledger::commit_receipt` opens the transaction, checks the durable recovery marker (026), takes the maintenance + ledger advisory locks, re-reads the receipt | ledger integration `runtime_operations_refused_during_recovery` |
| `deliver_commit(r)` -> `committed`, consuming the obligation | `append_receipt_ledger_event` (026, superseding 023/025) validates the recovery state, the designated ledger, byte-exact structural event match (SQL-reconstructed expected canonical payload), the SHA-256 binding, allocates the leaf index, inserts the event and consumes the obligation - one transaction; Rust computes the canonical bytes | ledger integration (wrong-ledger, mismatched-fields, canonical-bytes re-hash, `canonicalisation_vectors_across_languages`); store suite catalog invariants |
| `deliver_abort(r)` -> `pending` | a crash or session kill inside the append transaction aborts server-side; the obligation persists (durable outbox) | store suite `transaction_abort_and_persistence_after_session_kill`; ledger recovery battery |
| `retry(i)` -> no-op, consuming any redundant obligation | the idempotent (ledger_id, receipt_hash) fast path returns the existing leaf and consumes a surviving obligation in the same transaction | ledger integration `idempotent_delivery_consumes_surviving_obligation` |
| `wrong_ledger(i)` -> refused, no-op | the definer compares `p_ledger` with `ledger_designation` before anything else | ledger integration `wrong_ledger_cannot_consume_the_obligation`; store suite privilege assertions |
| `release(job)` attempt -> released only when eligible | `release_check(job, artifact, cfg, policy_version)` (migration 004): committed, matching digests, a passing receipt, unfrozen domain; refused otherwise | store suite release tests; the model's P8 checks eligibility AT the attempt moment |
| designation (trusted admin only) | `designate_ledger(ledger)` definer (026, superseding 024's bare INSERT): reconciles the obligation set transactionally at first configuration; migration 027 revokes aorva_app/aorva_verify and restricts EXECUTE to the dedicated NOLOGIN group aorva_admin (trust root from trusted configuration, never from the reconciliation request) | ledger integration `designation_reconciliation_settles_historical_obligations`, `unauthorised_designation_refused_for_application_roles` |
| migration backfill (024, corrected by 025) | obligations for eligible accepted receipts at upgrade time | ledger `historical_receipts_gain_backfilled_obligations` incl. invariant sweep |
| historical recovery (prepare / install / complete) | the documented populated-database procedure with a DURABLE maintenance-state marker (026): runtime appends and checkpoints refused across the ENTIRE window; restoration with original indices | store suite `populated_v20_upgrades_via_documented_repair` incl. the multi-ledger variant; ledger integration `runtime_operations_refused_during_recovery` |

## Behaviours intentionally NOT represented in the model

- The release predicate's A component (artifact/config/policy digest
  matching): enforced at `release_check` and verified by the store release
  tests; the model carries C, V and the freeze flag explicitly and treats A
  as upstream ingestion-verified.
- Equal-timestamp dominance is the model's EFFECTIVE-VERDICT rule; the
  implementation's full receipt ordering (verified_at extraction, replay
  rejection by receipt hash) is exercised at store level, not in the model.
- Timestamp monotonicity validation at ingestion.
- Token semantics (claims `>=` cover, one-time `auth_id` binding, clock
  skew), start-token minting and the full reconcile chain internals.
- Ed25519 signature verification itself (modelled as: acceptance happens
  only for authenticated receipts, by construction of the accept label).
- Checkpoint signing, checkpoint persistence and consistency proofs (a
  separate subsystem; proofs.rs carries its own exhaustive + differential
  test suites). Checkpoint REFUSAL during recovery is verified at the
  implementation level (`runtime_operations_refused_during_recovery`), not
  in the abstract state machine.
- Domain freeze beyond the binary flag (per-dimension incident detail).
- Multiple designated ledgers (the implementation enforces exactly one).
- Actual execution provenance and privacy-mechanism assurance: out of scope
  by design; the model says nothing about what happened outside the
  accounting database.

## Mutation battery (the non-vacuity evidence)

Main output line reports the reachable space; the battery then runs TEN
broken variants of `apply()` and requires each to be caught by the named
property:

| Mutant | Broken behaviour | Detected by |
| --- | --- | --- |
| P5a | receipt accepted with NO obligation write | `accept` postcondition: "acceptance did not atomically create the durable obligation" |
| P5b | event persisted, obligation NOT consumed (`committed_unconsumed`) | delivery postcondition and/or the P5 invariant E+O = 2 |
| P6 | wrong-ledger attempt discharges the obligation | `wrong_ledger` postcondition: "a wrong-ledger attempt changed the state" |
| P7 | retry re-creates the obligation | `retry` postcondition: "a retry must be a no-op" |
| P8a | unauthorised release (eligibility ignored) | release outcome/moment checks: "unauthorised release" or "recorded allowed without current eligibility" |
| P8b | stale-pass reinstatement (arrival-order gate) | stale-pass moment-check or the review-14 denial check ("a denial must not hide an authorisation") |
| P8c | missing binding check (A ignored) | binding moment-check ("mismatched release request") or the outcome check ("recorded allowed without current eligibility") |
| P8d | incorrect repeated release decision after a revocation (arrival-order gate ignoring revocations, publishing the artifact) | release postcondition: "a release decision cannot publish the artifact" |
| P8e | publication after revocation (publish gate drops current eligibility) | publish postcondition: "publication requires current eligibility" |
| P8f | incorrectly authorised repeated release request (outcome recorded allowed while ineligible) | release moment-postcondition: "a release attempt is recorded allowed without current eligibility" |

A clean run reports the state space and `10/10` detected; any escape fails
the model gate in CI.

## The publication-safety property (P9, review 14)

Published(j) holds only if, at the moment the artifact left controlled
storage, the workload satisfied the FULL release predicate CURRENTLY - C,
the abstract binding match, an effective passing receipt, an unfrozen
domain - on the exact recorded artifact. Two consequences, both modelled
and implemented: historical authorisation alone is NOT an indefinitely
reusable publication capability (a revocation blocks any not-yet-published
artifact), and a revocation cannot undo a disclosure that already happened
(publication is irreversible). Every release and publication attempt's
allowed/denied outcome is recorded and checked independently of the
historical decision, so a refused repeat and a wrongly-authorised repeat
can no longer leave the same state.

The implementation enforces the same semantics in the migration-029
definers: the permit is single-use, eligibility is re-checked at the
disclosure point, and concurrent publication requests serialise per job
with one shared permitted decision.
