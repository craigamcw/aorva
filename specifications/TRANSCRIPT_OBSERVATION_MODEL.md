# Complete-observation transcript model (research specification)

Status: proposed specification; not an implementation claim. This document narrows the next G1/G2 assurance work. It does not enable RR execution or release.

## 1. Assurance question

For neighbouring datasets D ~ D' under the approved add/remove-one-record relation, does the distribution of everything observable through an authorised AORVA operation satisfy a stated (epsilon, delta) bound, conditional on the prior public transcript and the declared trust assumptions?

A proof about the RR output alone is insufficient if any additional observable is data-dependent and not included in the mechanism's bound. Authentication of a report establishes who signed the report, not that the reported computation occurred.

## 2. Observer-specific transcript

A transcript is a sequence of timestamped observations, not merely the final artifact:

`T_o = (o_0, o_1, \ldots, o_n)`

where each observation is visible to observer class `o`. The assurance case MUST define the observer and its view. At minimum, assess these separate views:

- **Requester / tenant:** request acceptance or refusal, response bodies and status classes, returned identifiers, polling results, retry outcomes, artifact bytes and download metadata.
- **Worker / execution adapter:** start authorisation, token contents, cancellation, timeout, retry and recovery responses, and any data-dependent control flow exposed to the worker.
- **Verifier / operator:** evidence and receipt contents, verification and settlement outcomes, timestamps, revocation decisions, checkpoint and ledger responses, and administrative error distinctions.
- **External artifact recipient:** artifact bytes, names, sizes, digests, publication time, availability, revocation and subsequent fetch behaviour.
- **Public ledger observer:** event order, sequence numbers, checkpoint sizes, inclusion proofs, receipt metadata and checkpoint timing.

These are candidate channels to inventory, not a claim that every channel is currently exposed by every interface. For each channel, record whether it is public, authenticated, role-restricted, withheld, or not yet established.

## 3. Observation schema

For each operation, record the following abstract observation fields (use explicit `absent` when a field is not observable):

1. operation class and public request correlation identifier;
2. response class and externally distinguishable refusal reason;
3. output/artifact bytes or a cryptographic commitment to them;
4. receipt, evidence-frame and checkpoint version/digest/sequence references;
5. state transition visible to the observer (including pending, uncertain, committed, revoked and unavailable);
6. retry/replay response and whether an earlier result is returned;
7. timestamps and ordering, including start, completion, publication and revocation;
8. response size, artifact size and other observable resource/timing metadata;
9. partial-delivery and confirmation outcomes.

Do not collapse distinct values merely because the current UI does not display them: network clients, logs, ledger readers and service operators may have different views. Conversely, do not assume a field is observable without identifying an interface or trust boundary that exposes it.

## 4. Conditional composition obligation

Let `H_i` be the complete observable history before step `i`, and let `O_i` be the next observation. A valid adaptive composition argument must establish, for every reachable history `h` and every measurable event `S`:

`Pr[O_i(D) in S | H_i=h] <= exp(epsilon_i) Pr[O_i(D') in S | H_i=h] + delta_i`

under the same approved adjacency and conditioning semantics. If each conditional claim is justified, basic composition gives the sum of the per-step epsilon and delta bounds. A predeclared filter can enforce a global cap only if every disclosure is mediated and its cost is conservatively bounded before it occurs. A privacy odometer is a different claim and is not implied by the fixed reservation ledger.

The fixed RR profile's ideal single-draw bound (ln(3), 0), quantised upward to 1098612289 epsilon units, applies only to its specified randomised output under the reference mechanism's assumptions. It does not automatically cover status, timing, retries, publication, metadata, or any other transcript field. A deterministic data-dependent side channel can invalidate the whole-transcript claim even when the sampled output is correct.

## 5. Failure, retry and lifecycle cases

The following cases MUST be evaluated for each observer class, including whether the observation distribution differs between adjacent datasets:

| Case | Candidate observation | Required assurance question |
|---|---|---|
| Adaptive stop / abort | stop response, partial output, duration, state | Can the stop decision or partial output depend on private data outside the declared mechanism? |
| Timeout | timeout class, elapsed time, retry eligibility | Is timeout behaviour data-independent or included in a conditional bound? |
| Failure | error class, message, response size, state | Do distinct failures reveal data-dependent validation or execution outcomes? |
| Retry / replay | same or changed response, identifiers, timing | Is replay observationally idempotent, and can retry count or timing reveal a private predicate? |
| Crash recovery | pending/uncertain/committed state and recovery time | Does recovery expose whether private-data-dependent work reached a stage? |
| Revocation | refusal, status change, permit state, timing | Is revocation triggered by public policy/evidence only, or can private-data-dependent facts affect the observable result? |
| Receipt / checkpoint | receipt fields, sequence, inclusion and checkpoint time | Are fields and event cadence independent of private data, or included in the mechanism's output bound? |
| Artifact publication | bytes, name, size, availability, confirmation | Is every published byte covered by the mechanism and the settled evidence, with no alternate egress path? |
| Partial delivery | bytes delivered before failure, confirmation | Can a retry or failed confirmation disclose a prefix or duplicate output? |

A refusal test is meaningful only if it reaches the intended enforcement boundary, checks the specific expected rejection, and verifies the post-state (no unauthorised bytes, no disclosure row, and no unintended permit consumption). A connection failure or missing configuration is not a successful security refusal.

## 6. Negative-test design

Use synthetic adjacent datasets and public fixtures only. For each observer class and each row in Section 5:

- define the exact observer-visible projection before running the experiment;
- execute paired trials over the adjacent input pair with controlled public configuration and independently recorded randomness;
- compare the complete projected transcript, not just the artifact;
- assert expected invariants for no-data-access, no partial egress, idempotent replay, durable uncertainty, and revocation where applicable;
- include a deliberately data-dependent mutant (for example, a private predicate changes an error class, stop point, response size or publication timing) and require the test to detect the changed observation;
- distinguish an observed counterexample from a statistical non-detection. Finite tests do not prove a DP inequality for an unbounded timing or output distribution.

For exact finite mechanisms, enumerate the full support and calculate the likelihood-ratio bound for each observable outcome. For continuous timing/resource channels, a finite sample or coarse histogram is exploratory only; a proof requires an explicit channel model, calibrated bound, or an enforced data-independent response policy. Do not infer a timing guarantee from ordinary functional tests.

## 7. Evidence and reporting requirements

The evidence record for each channel MUST include: observer, interface, observable fields, data-dependence argument, conditional mechanism bound (or explicit absence), test name, exact expected refusal/positive result, post-state assertions, CI run and commit, and residual trust assumptions.

Until this inventory and the relevant conditional bounds are established, report only the scoped mechanism and database invariants already tested. Do not claim complete-transcript DP, platform-wide DP, execution provenance, external witnessing, or independent review. RR execution and release remain disabled.

## 8. Explicitly out of scope

This specification does not introduce a new privacy mechanism, timing-noise scheme, error-normalisation behaviour, migration, API, or release path. It does not prescribe weakening refusal distinctions where those distinctions are required for security. Any proposed mitigation must be reviewed against the existing fail-closed and least-privilege boundaries, and must be implemented with negative regression tests before its effect is claimed.


## 9. Confirmed interface observations (main 47752ba)

This section records only observations tied to inspected code paths. It is
not a complete endpoint inventory and does not assign a DP bound to these
metadata channels.

| Observer / boundary | Reachable interface | Confirmed observation | Existing evidence and limit |
|---|---|---|---|
| Store caller (Rust) | `Store::record_signed_receipt` in `crates/aorva-store/src/lib.rs` | Four structured outcomes are distinguishable: accepted, accepted replay, newly retained adverse receipt, duplicate retention. Errors are separately typed. The pool-owned method commits the admission decision before returning. | The signature is checked against the configured verifier key in Rust; PostgreSQL performs the locked authoritative decision. This authenticates a receipt, not execution. |
| Store caller (Rust) | `Store::release_check` | Returns a boolean eligibility decision; mismatch dimensions are intentionally collapsed to false at this advisory predicate. | This is not the byte-egress operation and does not prove that no alternate egress path exists. |
| Authenticator process caller | `aorva_ledger_cli model-authorise` | Prints job and permit identifier on success; errors are emitted on stderr with a non-zero process exit. | Permit identity is observable to the invoking service. No requester-facing HTTP response is established by this CLI. |
| Egress process caller | `aorva_ledger_cli model-egress` | On success, prints job and `bytes_hex` containing the exact artifact bytes. The disclosure/permit/transfer-start transaction commits before this output is returned. A refusal is surfaced as a process error. | This is an intentional trusted egress boundary. Captured stdout must be treated as protected artifact material, not routine log text. |
| Egress process caller | `aorva_ledger_cli model-confirm` and `model-reconcile-egress` | Confirmation prints a boolean success marker; reconciliation prints a resolved count. | Confirmation is a separate service-reported acknowledgement, not independent witnessing of delivery. |
| Synthetic binding pipeline | `_publish_stage` and `_revocation_stage` in `examples/private-training/run_binding_pipeline.py` | The positive path compares returned bytes with the registered bytes and checks durable confirmation. The revoked path expects a specific release-policy refusal. | The revoked-path negative control now also requires zero disclosure rows, zero consumed permits and zero transfer rows after that specific refusal. This is an end-to-end regression in the binding pipeline, not a general transcript-DP proof. |

The existing store regression `retention_before_egress_prevents_disclosure`
also verifies a committed adverse retention blocks the release predicate and
leaves the permit unconsumed. The binding pipeline's revoked-artifact control
reaches the actual egress CLI and must observe the policy-specific refusal
before its post-state assertions count as evidence.

No bound is currently established for process exit timing, stderr detail,
permit identifiers, reconciliation counts, or ledger/checkpoint cadence.
These remain candidate metadata channels. Do not normalise security refusal
reasons or infer that they are private-independent without a separate
observer-specific argument and tests. No HTTP API exposure is asserted here.
