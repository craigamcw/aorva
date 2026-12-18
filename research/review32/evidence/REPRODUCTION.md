# Review-32 closure record — before and after

Directive: "Temporal revocation closure" on
`research/review-29-formal-revocation-corrections`; reviewed HEAD `d19b55d`.
Policy FIRST (`research/review29/REVOCATION_POLICY.md` S7, with the
trade-offs recorded before implementation), then the reproduction, then
migration 036, then the tests, the focused temporal model and the gates.

## R31-H01 — temporal revocation gap

- Reproduced (before, SQL-boundary sequence at `d19b55d`):
  `research/review32/evidence/sql_probes_repro.py` — seq A: PASS at
  db_now+3 admitted; a now-5 adverse refused stale (exact reason);
  after the margin, `release_check` is TRUE (the frame matures into
  releasability with the adverse intent discarded). seq B: a mature PASS
  plus an older-dated legitimately-issued adverse → refused stale;
  release already eligible. Log:
  `~/archive/aorva-review32/probe-runs/run-before.log`.
- Policy (S7, decided BEFORE the protocol change): immediate adverse-
  evidence enforcement WITHOUT changing the signed receipt wire protocol,
  via RETAINED REFUSALS — the Rust admission boundary (after verifying the
  envelope signature against the trusted verifier key) journals the
  verbatim authenticated envelope of any verify-failed-because-stale
  ADVERSE receipt through a forward-only definer into
  `verification_adverse_journal` (append-only; keyed by receipt hash;
  replay-resistant). `release_check` (migration 036) refuses while an
  UNSUPERSEDED retained refusal by an ESTABLISHED frame verifier stands;
  supersession = the verifier's own LATER-ACCEPTED receipt (same key,
  higher frame sequence) — the supported recovery interface. Trade-offs
  stated in S7 (habitually-stale verifiers block their own frames until
  they resubmit; verifier key rotation needs a closing receipt;
  multi-verifier frames govern through their established verifier set).
- After-side: the RED test
  (`stale_adverse_revocation_retained_and_blocks_release`) failed at the
  journal table (42P01) before the fix and then passed the full policy
  loop after 036: admit (within ceiling) → stale refusal (exact reason,
  durable retention asserted) → mature after the bounded wait → release
  STILL refused → the verifier's re-issued adverse (same key, higher
  sequence) accepted → the pick becomes revoked, the gate stays closed.
- The mature-pass case: `outdated_revocation_retained_not_discarded`
  (mature eligibility asserted first, the older-dated adverse refused +
  journaled, the gate blocks, the newer accepted adverse then governs and
  prevents subsequent eligibility; durable post-state: journal count 1,
  accepted revocations 1).
- Preserved: accepted receipt histories and ledger obligations (the
  journal is append-only; nothing deleted by design; the acceptance
  definer untouched except the new gate clause).

## R31-M01 — model scope

`proofs/check_temporal_model.py`: a separate focused temporal model
(31,728 states / 31,727 transitions; 5/5 mutants — TA1 journal-blind gate,
TA2 maturity-blind gate, TA3 discarded refusal, TA4 key-blind supersession,
TA5 foreign-verifier blocking) with an independently-evaluated
specification oracle. The main model's docstring and
`docs/FORMAL_REFINEMENT.md` now explicitly EXCLUDE temporal maturity from
the abstract model's verified scope. The main model's state space is
unchanged (1,363,376 / 7,885,536 / 408,256).

## R31-M02 — deterministic maturity regression

Dates are DATABASE-derived (`SELECT extract(epoch from
clock_timestamp())`); the only wait is a bounded 5 s maturity margin
against a 3 s skew (deterministic in both directions); the ordering
recovery test's `now+1` receipt became `now+120` (its margin cannot be
outlived by the test). Exact refusal reasons and durable post-state are
asserted at every step (the stale reason text, the journal row, the gate
results, the pick).

## R31-M03 — legacy recovery through supported interfaces

`legacy_frame_quarantined_then_recovered_via_supported_interfaces`: a
migration-033 snapshot carries a far-future PASS accepted by the THEN-
supported interface (033's definer, pre-ceiling); after the upgrade the
frame is QUARANTINED (release refused; the accepted receipt preserved);
the demonstrated recovery is a FRESH RUN through the full supported chain
(reserve → verified reconcile → authenticated receipt) that CAN publish,
while the legacy frame stays quarantined with its history intact. No
administrative manipulation is used as recovery; the lifecycle has no
supported re-settlement of a committed job, so the ORIGINAL legacy frame
is documented as quarantined with no supported automatic recovery (policy
S6/S7).

## Documentation (R31-L01/L02)

- The policy's S5/S6/S7 wording harmonised (the legacy residual superseded
  by S6's quarantine + S7's recovery statement; the contradictory
  "eventual deterministic recovery" phrasing annotated).
- FORMAL_REFINEMENT: the correspondence scope now includes the temporal
  exclusion and the review-32 model section; the release-eligibility
  oracle comparison covers EVERY supported binding variant (the
  `BINDINGS` loop), and its comment now says so (R31-L02).

## Gates

fmt ✓ · clippy `-D warnings` ✓ · workspace 14 suites ✓ · main model 18/18 ✓
· temporal model 5/5 ✓ · verifier PASS ✓ · binding pipeline PASS ✓ ·
publication suite 11/11 ✓ · the archival generation is produced by the
runner AFTER this commit (generation-v5), with before/after inventories.

Commits on the branch (local): the reproduction+036+tests commit, the
model+docs commit, the runner write-set commit, this record. NOT pushed.
