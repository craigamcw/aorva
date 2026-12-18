# Review-29 reproduction record — before and after

Reviewer archive: `~/Downloads/review-evidence.zip`
(SHA-256 `d730e68bdf7055ce693de302a939078f2c742705cd61a54185e17c0042ad9b95`,
preserved unchanged). Probes: `probes/sql_probes.py` (S0-S10),
`probes/sql_probes2.py` (S11), `probes/model_probes.py` (M1-M5 and the
counterexample reachability walk), plus the reviewer's recorded logs.

Method: the supplied scripts are pinned to `/home/claude/review` paths and a
reviewer-built cluster, so ADAPTED COPIES run here:
`sql_probes_before.py`, `sql_probes2_before.py`, `model_probes_before.py`
(pinned historical implementation: worktree checkout of core `c0db96b`,
migrations 001-033 applied unmodified into a disposable fixture database on a
local disposable PostgreSQL 16), then `sql_probes_after.py` and
`model_probes_after.py` against the corrected implementation (migration 034,
this branch). Adaptations per the review directive: portable paths
(environment configuration), disposable infrastructure (per-scenario template
databases, dropped and verified), explicit deadlines (30 s statement timeout,
bounded child processes; the S9 lock probe keeps its 2 s lock timeout),
EXACT assertions (per-probe expected outcomes; exit non-zero on a mismatch;
nothing silently swallowed) and CHECKED CLEANUP (all seeded roles and
databases dropped and verified empty). Historical evidence and this archive
were not overwritten; new outcomes live in the research record and the
external `~/archive/aorva-review29/probe-runs-before/` logs.

## Before (pinned historical implementation) — all reproduced

| Probe | Reviewer's recorded outcome | Reproduced here |
|---|---|---|
| S0 | positive control; single-use refusal | PASS / PASS |
| S1 | newer refused receipt -> egress refused via receipt-CHANGED | PASS |
| S2 | newer PASS -> the SAME refusal as revocation | PASS |
| S3 | freeze refusal `no longer release-eligible...`, permit unconsumed | PASS |
| S4 | revocation at pass-1 REFUSED; egress ALLOWED | PASS / PASS |
| S5 | 2100-dated pass accepted; now-dated revocation REFUSED; egress ALLOWED | PASS / PASS |
| S6 | cross-digest revocation accepted, inert | PASS |
| S7 | bytes readable in-transaction, three rollbacks, no record | PASS |
| S8 | confirm_egress with the receiver untouched | PASS |
| S9 | revocation and unrelated cancel both hit the 2 s lock timeout | PASS / PASS |
| S10 | the service-role grant map (identical to the reviewer's) | PASS |
| S11 | three permits, three disclosures, only `PRIMARY KEY (permit_token)` | PASS |
| M1 eligibility ignores freeze | detected | detected |
| M2 equal-time pass beats revocation | NOT detected (791,648 states) | NOT detected (791,648) |
| M3 revocation never counts | NOT detected (811,088 states) | NOT detected (811,088) |
| M4 reserve ignores epsilon cap | NOT detected (752,768 states) | NOT detected (752,768) |
| M5 cancel unfreezes | detected | detected |
| confirm/abort counterexample | trace ends delivered, verdict fail, all postconditions held | reproduced exactly |

## After (corrected implementation, migration 034)

| Probe | Corrected outcome asserted |
|---|---|
| S0/S1/S2 | unchanged single-use and receipt-CHANGED refusals |
| S3 | unchanged exact freeze refusal (now also F14-A's scenario assertion) |
| S4 | stale revocation refused inside the locked boundary; no row; surface outcome unchanged for refused late receipts (policy S3: the verifier stamp is authoritative) |
| S5 | the 2100-dated receipt refused `receipt dated beyond the acceptance ceiling`; a NOW-dated revocation accepted and effective (the frame no longer bricks) |
| S6 | unchanged, DOCUMENTED INTENDED (per-frame digest scoping, policy S4) |
| S9 | unchanged, DOCUMENTED limitation (availability, not revocation safety) |
| S11 | unchanged, DOCUMENTED INTENDED decision (S1: single-use permits) |
| S4-S6 service path | real ed25519-signed envelopes through `record_signed_receipt`: `acceptance_ceiling_refuses_future_dated_receipts`, `sql_boundary_rejects_stale_receipt` (boundary ordering), `effective_verdict_is_conservative_and_shared`, `historical_replay_cannot_restore_revoked_eligibility`, `equal_timestamp_revocation_dominates`, `receipt_scope_sequence_is_verifier_agnostic` — store suite 46/46 PASS |

## Model after-run

Reviewer fault classes against the corrected model: M1 detected
(`unauthorised release of a frozen domain`); M2 detected (the mechanism's
effective verdict diverged from the specification oracle: pass vs fail);
M3 detected (None vs fail); M4 detected (`held + spent exceeded the
epsilon cap`); M5 detected (`the domain freeze was lifted`). The
cap-binding constants were re-derived on the reviewer's own suggestion
(both caps bind first for distinct reachable states), adding the P12a
(epsilon guard), P12b (delta guard) and P14a (freeze irreversibility)
mutants: battery 16/16, counts 1,363,376 / 7,731,360 / 408,256.

The abort-to-confirmation counterexample: `confirm_delivery` is refused
wherever no committed egress lifecycle exists (the reviewer's trace
end-state is structurally unreachable); the documented F13-B semantics
(an interrupt after a durable transfer_started record) remain modelled as
`potentially_disclosed`, and at the delivered-with-adverse-verdict state
every further release/authorisation attempt is recorded DENIED with
`published` and `released` frozen (no new authorisation is possible).

Run logs (raw): `~/archive/aorva-review29/probe-runs-before/`
(`run-2026-12-08-before.log`, `...-before-S11.log`, `...-before-model.log`,
`...-after.log`, `...-after-model.log`).
