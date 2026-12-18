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
| `publish_authorise(job)` attempt -> the AUTHORISATION POINT | `request_model_publication(job, artifact_hash)` (migration 030): three-way digest binding (requested == authoritative == registered), stored-bytes re-hash, release_check AT the point, explicit receipt inclusion under a covering protocol-1 checkpoint, single-use expiring permit | ledger integration `controlled_model_publication_egress_and_binding`, `requested_digest_must_equal_authoritative_artifact_digest`, `permits_expire_and_rotate`, `forged_checkpoint_signature_refused_at_authorisation` |
| `publish_egress(job)` -> the ACTUAL EGRESS (bytes leave) | `record_model_disclosure(job, permit, by)` (migration 030): permits consumed single-use + expiry enforced, CURRENT eligibility re-checked under the shared publication lock, RETURNS the registered model bytes; a parallel Rust `authorise_model_publication` verifies covering checkpoint signatures against the trusted operator key | ledger integration `controlled_model_publication_egress_and_binding` (byte equality), `revoked_artifact_blocked_at_disclosure`, `revocation_and_disclosure_share_one_concurrency_boundary`; example pipeline negative control (revoked artifact refused) |
| `publish_abort(job)` -> PRE-EGRESS abort (authorised -> none) | a crash between the authorisation point and the byte transfer; the permit is abandoned and the artifact never left; NO committed disclosure (review 30 R30-H03 split) | the model's `publish_abort` postcondition (must resolve to none, provenance stays False); SQL analogues: the publication attempt's refused path (release_check false at `record_model_disclosure`) |
| `publish_interrupt` (egress -> potentially_disclosed) | a crash AFTER the durable committed-egress record: CONSERVATIVELY disclosed-for-safety (absence of an acknowledgement never implies absence of disclosure; the 030 abort-to-none defect named by the sixteenth review), now scoped to committed egresses only | the model's `publish_interrupt` postcondition (follows a committed egress; provenance preserved); ledger integration `revocation_and_disclosure_share_one_concurrency_boundary` + `permits_expire_and_rotate` (permit lifecycle) |
| `confirm_delivery(job)` -> external acknowledgement record | `confirm_egress(job, permit)` (migration 031): the audited lifecycle record resolves to confirmed_delivery only after the durable transfer_started fact; `reconcile_egress()` resolves unanswered transfers conservatively to potentially_disclosed past the horizon | ledger integration `restricted_session_idempotent_delivery_routes_through_definer`; the F13-C scenario rows (both re-disclosure refusals recorded) |
| authoritative receipt identity (ONE selection) | `authoritative_receipt(job)` (migration 031): the exact effective authenticated receipt associated with the workload's authoritative committed evidence digest (migration 018's selection), reused verbatim by the release gate (031 supersession of 018's final definer), by `model_inclusion_check` and by the permit binding | ledger integration `controlled_model_publication_egress_and_binding` (permit-binding pins), `revoked_artifact_blocked_at_disclosure` (release and inclusion agree post-revocation) |
| authenticated checkpoint acceptance | Rust (signature verification against the trusted operator key + Merkle: the committed event prefix recomputed and compared with the SIGNED root) writes `accept_verified_checkpoint(...)` in the SAME serialised transaction as the permit; the SQL definer refuses without the acceptance record, so a direct SQL call cannot bypass checkpoint authentication (acceptance is granted to the trusted verification boundary alone) | ledger integration `direct_sql_bypass_refused_without_trusted_acceptance` (restricted publish/verify sessions), `forged_checkpoint_signature_refused_at_authorisation` |
| domain/job lock order | `aorva_domain:<domain>` FIRST, then `aorva_publication:<job>` - taken on the freeze path (031 supersession of transition_job) and on both publication definers, so a domain-wide freeze serialises with publication of DIFFERENT workloads | the lock ORDER is asserted by the frozen-domain fixture assertions (`overcap` freeze in the model's overcap postcondition); SQL coverage: `revocation_and_disclosure_share_one_concurrency_boundary` (the shared per-job boundary under lock_timeout) - a two-workload freeze-lock interleave test was previously cited under a name that does not exist in the source (review 30 correction) |
| publication joins the MAINTENANCE protocol (review 17) | migration 032's `ensure_publication_healthy()`: the LEDGER_MAINTENANCE lock (the same lock appends and checkpoint creation hold) plus the durable recovery-state refusal, taken FIRST in the fixed global order maintenance -> domain -> job on BOTH publication definers | ledger integration `maintenance_recovery_refuses_publication_and_disclosure` |
| one accepted root per (ledger, tree size), exact-identity returns (review 17) | 032: `verified_checkpoint` PK `{"ledger_id", "tree_size"}` with conflicting re-acceptance raised as an INTEGRITY INCIDENT; `model_inclusion_check` RETURNS the complete identity (leaf, tree size, root) and the permit binds it directly (no root reselection) | ledger integration `conflicting_accepted_roots_are_integrity_incidents` |
| historical permit invalidation + null-safe bindings (review 17) | 032: unconsumed bindingless permits explicitly consumed and backfilled with the all-zero sentinel (refused by null-safe audit-evidence comparisons), a table CHECK requires complete non-null bindings on every permit | ledger integration `pre_031_permits_are_invalidated_and_bindings_required` |
| authenticator identity (review 17) | the publication authority verifies with the operator's PUBLIC verification key only (trusted configuration `AORVA_CHECKPOINT_VK_HEX`); dedicated NOLOGIN roles separate verification (`aorva_verify`), authentication (`aorva_authenticator`) and the egress service (`aorva_egress`) | ledger integration `restricted_session_rollback_documents_the_trust_boundary`; the bench harness drives the VK-only authenticator CLI |
| measured evaluation (review 17) | `benchmarks/run_evaluation.py`: accounting overhead, receipt verification, ledger growth (bytes per committed receipt and checkpoint), publication latency (authorise/egress/confirm) and adversarial refusals, writing `results.json` + `summary.md` with the fixed configuration recorded | the harness's own execution; timings are MEASURED, distinct from the formal properties |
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
| P8e | egress after revocation (the delivery gate drops the current-eligibility re-check; review 15 P1 object correction) | publish_egress postcondition: "publication requires current eligibility" |
| P8f | incorrectly authorised repeated release request (outcome recorded allowed while ineligible) | release moment-postcondition: "a release attempt is recorded allowed without current eligibility" |

A clean run reports the state space and the per-mutant detection count;
any escape fails the model gate in CI. Historical runs: review-16's
10-mutant battery with 752,768 states / 4,277,352 transitions / 227,952
frozen. Review 29's first corrected model recorded 670,148 states /
3,819,540 transitions / 202,032 frozen with a 13-mutant battery; the
review-29 evidence-reproduction sprint then re-derived the constants (the
reviewer's finding 2 showed the delta cap masking the epsilon cap) and
recorded 1,363,376 states / 7,731,360 transitions / 408,256 frozen with a
16-mutant battery (adds P12a epsilon guard, P12b delta guard, P14a freeze
irreversibility; the reviewer's M2 and M5 fault classes map to P10a and
P14a). These are historical records, not assumptions: each generation's
counts are recorded with the generation that produced them.

## The publication-safety property (P9, review 14, remapped review 15)

The fifteenth review corrected the P9 SUBJECT: publication safety applies
to the ACTUAL ARTIFACT EGRESS - the trained ML model weights leaving
controlled storage - not to the existence of a disclosure database row.
Review 14 had correctly established the POLICY (a revocation prevents a
future disclosure without pretending to undo one that already happened);
review 15 added the object correction (a model checkpoint is the serialised
trained weights; the Merkle ledger checkpoint is supporting audit
evidence), the authorisation point, the interrupted delivery and the
confirmed delivery.

The model's publication dimension is now `none / authorised / egress /
delivered` per workload:

- `publish_authorise` is the AUTHORISATION POINT: an allowed attempt
  requires a prior authorised release decision AND current eligibility and
  issues a single-use permit; the permit itself does NOT move the artifact
  (the authorisation record, the committed disclosure record and the
  confirmed external delivery are three distinct things).
- `publish_egress` is the ACTUAL EGRESS: the bytes leave controlled storage
  only with a CURRENT-eligibility re-check at the egress moment (a
  revocation landing between authorisation and delivery blocks the bytes);
  egress is irreversible.
- `publish_abort` is interrupted delivery: a crash between authorisation
  and transfer aborts to `none` with the bytes still sealed, records NO
  attempt outcome, and never constructs egress without the transfer (the
  delivery analogue of P7).
- `confirm_delivery` records the external acknowledgement only after a real
  egress.

P9 (as stated in check_post): the bytes may leave only at an egress moment
when the workload is CURRENTLY release-eligible after a prior authorised
decision. Review 28's correction (P8e diverted the EGRESS gate) is preserved;
review 29 added the specification-oracle properties P10-P13 and three new
mutants (documented at the battery's EXPECTED_CATCH rows), all detected.

The implementation enforces the same semantics in the migration-030
definers (the corrected boundary; 029 is superseded with its documented
historical limitation): the digest three-way binding (requested ==
authoritative == registered), explicit receipt inclusion, a single-use
expiring permit from the core CSPRNG, eligibility re-checked at the
disclosure point under the shared publication lock, and an actual byte
transfer as the controlled disclosure return value. The Rust publication
authority verifies covering checkpoint signatures against the trusted
ledger operator key where checkpoint authenticity is required.

## Review 29: model-to-SQL alignment after migration 034

Migration 034 implements the evidence-ordering policy in the SQL boundary
(acceptance ceiling; conservative effective-verdict ordering shared by
admission and eligibility; deterministic committed-frame choice). The model
changes in the same sprint:

- Acceptance alignment: the model's acceptance is no longer
  verdict-independent at the boundary — stale submissions (ts earlier than
  the frame's maximum) and beyond-ceiling submissions (ts beyond the model
  clock) are REFUSED by the implementation path as a no-op, exactly as
  `store_authenticated_receipt` refuses them.
- Oracle separation: `spec_effective_verdict`, `spec_can_accept`,
  `spec_epsilon_ok`, `spec_delta_ok`, `spec_egress_requires_lifecycle` and
  `spec_confirm_requires_egress` are the independently evaluated
  specification layer; the mechanism's ordering and both cap predicates are
  asserted equal to the oracle in EVERY reachable state (P10/P12), the
  acceptance result is asserted to agree with the oracle in BOTH directions
  (P11), and the publication lifecycle predicates are oracle-checked (P13).
- Single-use permits and single-publication artifacts (policy decision, S1
  of the review-29 ordering policy): repeat publication of IDENTICAL
  artifact bytes through newly issued permits is INTENDED — each egress is
  its own disclosure decision bound to a fresh permit and to the then-current
  authoritative receipt; the artifact digest binding prevents identity
  substitution, and no documented security requirement adds a
  one-per-artifact restriction. Receipt-to-ledger obligation conservation is
  unchanged: one accepted receipt still yields exactly one outbox obligation
  and one ledger event regardless of the pick.

Reproduction record (review-29 evidence sprint): the reviewer's SQL
probes S0-S11 and model mutants M1-M5 were reproduced against the pinned
historical implementation (core c0db96b, unmodified migrations) with
adapted copies (disposable fixtures, explicit timeouts, exact assertions,
checked cleanup); all expected before-outcomes matched, then the same
probes ran against the corrected implementation (migration 034) with
each finding's fixed semantics asserted and the documented residuals
(cross-digest scoping, lock retention, repeat publication) explicitly
recorded as intended. The model's cap constants were re-derived on the
reviewer's own suggestion (both caps must bind first for distinct
reachable states) and the freeze-irreversibility and cap-guard mutants
were added (16/16).

Residual abstractions (unchanged): single frame per job (digest rotation is
out of scope and documented in the review-29 ordering policy S1/S5); receipt
payload shapes are bounded by the frame tuples; publication remains a
per-workload single artifact dimension.

## Review 30: model corrections (R30-H03/H04)

- Lifecycle split: `publish_abort` (a pre-egress abort, authorised to none)
  and `publish_interrupt` (a post-commit interruption, egress to
  potentially_disclosed) are separate transitions; confirmation requires the
  committed-egress provenance flag, set EXACTLY at the authoritative egress
  commit. The provenance flag is a second, independently tracked state
  component; the predicates assert its COINCIDENCE with the published
  lifecycle (spec_egress_committed_provenance) instead of restating the
  checked value.
- Oracle independence: the admission mechanism computes frame monotonicity
  and the ceiling directly (no spec_can_accept call inside apply);
  `spec_eligible` derives release eligibility independently and is asserted
  equal to the mechanism's eligible() for every workload (range(JOBS));
  every lifecycle/pick assertion covers all four workloads.
- Mutation additions: P15a (a pre-egress abort that claims disclosure) and
  P16a (confirmation without committed egress provenance - the broken
  variant offers the transition, the implementation's own provenance guard
  refuses it, and the record-level properties route the detection). Battery:
  18/18 at 1,363,376 / 7,885,536 / 408,256.
- Correspondence scope (explicit; no refinement claim beyond it): one
  publication lifecycle per workload - the model does not represent bounded
  repeat permit issuance (the S11 SQL property) or the permit's receipt-hash
  binding (F14-B newer-PASS invalidation); both are implemented and tested
  at the SQL boundary and documented in benchmarks/publication_boundary.
  Review 32 adds the temporal-scope statement: the main model verifies at a
  single logical instant; admission skew, evidence maturity, time
  progression and retained-refusal semantics are NOT claimable from it and
  are verified by the SEPARATE focused temporal model
  proofs/check_temporal_model.py (an independent oracle and a 5/5 mutant
  battery over maturity, retention, replay resistance, verifier-key
  supersession and the foreign-verifier rule).

## Review 32: temporal revocation (policy S7) and the focused temporal model

The R31-H01 gap: a verifier's stale-dated adverse receipt was discarded by
frame monotonicity, so a future-dated pass matured into releasability and a
mature pass outranked an older-dated adverse. The policy decision (S7,
written before the protocol change): immediate adverse-evidence enforcement
WITHOUT changing the signed receipt wire protocol, via retained refusals -
the Rust admission boundary durably journals the verbatim authenticated
envelope of any signature-verified adverse receipt refused for the stale
reason (append-only; keyed by receipt hash; replay-resistant; written after
signature verification, so third parties cannot poison it), and
release_check (migration 036) refuses while an UNSUPERSEDED retained refusal
by an ESTABLISHED frame verifier stands. Supersession: the verifier's own
later-accepted receipt (same key, higher frame sequence) - the supported
recovery interface. Trade-offs recorded in S7 (habitually-stale verifiers
block their own frames until they resubmit; verifier-key rotation needs a
closing receipt; multi-verifier frames govern through their established
verifier set).

Formal verification: the temporal dimension (skew, maturity, retention,
supersession, foreign-verifier rule, replay resistance) is covered by the
SEPARATE focused model (86728 states after review 35; 7/7 mutants: TA1 journal-blind gate, TA2
maturity-blind gate, TA3 discarded refusal, TA4 key-blind supersession,
TA5 foreign blocking, TA6 replay resurrection, TA7 journal deletion);
three distinct transition metrics (attempted/state-changing/discovery)
are reported separately with a nesting assertion; the main model's verified scope explicitly excludes
temporal maturity. Legacy frames (R31-M03): the regression
legacy_frame_quarantined_then_recovered_via_supported_interfaces
demonstrates the 033-upgrade quarantine (nothing deleted) and the
supported recovery (a fresh run through the full service chain); the
lifecycle has NO supported re-settlement of a committed job, and the
original legacy frame remains quarantined.

## Review 33: retained-refusal architecture and temporal-model extensions

The temporal model's docstring now maps each mechanism clause to its
implementation clause - the governing pick to 035's class-aware pick, the
maturity test to 035's evidence-maturity clause, the retained-refusal
consult to 036's journal clause, the retention to 037's
savepoint/definer flow, the established-verifier scope to 036's binding -
and states which authority predicates live OUTSIDE the temporal slice
(the 037 committed-event and workload-binding predicates on the retention
definer; the Rust boundary's trust-root signature verification). The
mutant battery grows to 6/6: the TA5 duplex fault (foreign blocking plus
duplicate-reset) is split into the foreign-gate fault alone (TA5) and
replay resurrection (TA6 - a duplicate retention resetting the stored
frame maximum to the CURRENT acceptance count), detected through refusal
decided by the admission predicates rather than by state equality, with
MAX_ACCEPTED raised to 3 so a duplicate can reach the definer after
further acceptances (523344 states / 523343 transitions). The temporal
model now runs as an explicit step in the CI model job. The retained
refusal itself is architecturally hardened by migration 037: shared
publication-lock serialisation, authoritative journal admission, and
atomic admission-plus-retention in the Rust wrapper (one savepoint
transaction; the transactional API retains inside the caller's
transaction).

## Review 35: the single authoritative admission decision

Review 34's conditional approval confirmed that the 037 savepoint flow
released the publication/frame locks between the stale detection and
the retention. 038 replaces the two-call flow with ONE structured
definer (admit_signed_receipt): both locks are acquired before any
check and held to commit; the definer validates the complete admission
chain (staleness, protocol version, exposure bounds, ceiling, frame
binding, workload binding, replay identity) and either creates the
accepted-receipt obligation or retains the verified stale-adverse
objection - returning 'accepted' / 'accepted_replay' / 'retained_new'
/ 'retained_duplicate' without raising on the retention path. The
durability and linearisation guarantee begins at commit; uncommitted
operations create no obligation and prevent no egress
(document on the wrapper and in policy S7). The temporal model's
refusal classes now mirror this exactly (beyond-ceiling retains
nothing; staleness retains verified adverses), the journal is asserted
append-only across every attempt (T6), the TA7 journal-deletion mutant
extends the battery to 7/7 (86728 states), and the transition
accounting reports attempted / state-changing / discovery-edge counts
separately with a nesting assertion. The model's docstring states the
committed-operations scope: it does not prove SQL transaction
atomicity, lock serialisation or crash recovery.
