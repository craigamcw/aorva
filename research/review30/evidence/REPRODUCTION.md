# Review-30 closure record — before and after

Directive: "Correct incomplete Review 29 fixes" on
`research/review-29-formal-revocation-corrections`; reviewed HEAD
`6f85ced`. Policy first (`research/review29/REVOCATION_POLICY.md` S6),
then migration 035, then the model, then the tests, then the gates.

## R30-H01 — authoritative receipt selection

- Reproduced (before, 034 tree):
  `research/review30/evidence/sql_probes_repro.py` —
  `SELECT verdict FROM authoritative_receipt` returned **pass** for
  REVOKED@T(seq1) + PASS@T(seq2) (both at the same epoch).
- Fixed by `storage/migrations/035_review30_receipt_selection_and_currency.sql`
  (forward-only; 034 untouched): the row choice at the chosen epoch is
  class-aware — `ORDER BY (adverse-first) DESC, seq DESC`.
- Signed-path regressions
  (`crates/aorva-store/tests/store.rs`):
  `authoritative_receipt_pick_prefers_adverse_within_epoch` asserts the
  pick's verdict AND receipt hash in BOTH acceptance orders plus the
  strictly-newer recovery; store suite **46/46**.

## R30-H02 — stale adverse evidence, legacy upgrade, maturity

- Reproduced (before): pass@now+120 admitted; a legitimate now-dated
  revocation refused stale; egress ALLOWED; a legacy 001-033 database with
  a far-future PASS still authorising egress after the 034 upgrade.
- Policy S6 written BEFORE the protocol change: evidence maturity
  (`release_check` refuses release while the governing receipt is still
  future-dated), explicit stale-adverse / replay / recovery / legacy
  semantics, the legacy frame is release-blocked with NO deletion and the
  documented recovery is re-settlement under a fresh evidence digest,
  and revocation is re-stated as LATENT (bounded by the future receipt's
  headroom), never "immediate".
- Fixed in 035 (`l.verified_at <= clock_timestamp()`); signed-path
  regression `release_gate_refuses_future_dated_governing_receipt`;
  after-side reproduction
  (`sql_probes_review30_after.py`): skew window fail-closed, legacy frame
  release-blocked after the upgrade with the accepted receipt, outbox
  obligation and ledger event preserved verbatim.

## R30-H03 — publication state machine

- The model now separates: pre-egress abort (authorised -> none), the
  authoritative egress commit (current-eligibility gated; provenance set
  exactly there), the post-commit interruption (egress ->
  potentially_disclosed) and confirmation (requires committed-egress
  provenance, enforced in the implementation too).
- `research/review30/evidence/model_probes_review30_after.py` replays the
  ORIGINAL counterexample and asserts the prevention at each layer (label
  absence, check_pre False asserted — never ignored, apply no-op,
  provenance invariant); prints COUNTEREXAMPLE PREVENTED only after all
  hold. The dedicated P15a mutant reintroduces the conflation and is
  detected by the abort postcondition; P16a (confirmation without
  committed egress) by the provenance properties.

## R30-H04 — independent specification oracle

- `spec_can_accept` is no longer called inside the transition
  implementation (admission computes monotonicity + ceiling directly;
  P11 verifies agreement in both directions via check_post).
- `spec_eligible` independently specifies release eligibility; asserted
  equal to the mechanism's `eligible()` for every workload.
- Lifecycle predicates replaced by
  `spec_egress_committed_provenance` (coincidence of two independently
  tracked components — the published value and the history flag).
- All job loops use `range(JOBS)` (R30-M02). Mutation additions:
  P15a, P16a (with 9/9 of the directive's fault classes covered: stale
  acceptance = P11b, beyond-ceiling = P11a, adverse ignored = the M3
  source edit, equal-timestamp precedence = P10a, epsilon =
  P12a, delta = P12b, confirmation without committed egress = P16a,
  pre-egress abort = P15a, freeze bypass = M1). Battery **18/18**; counts
  **1,363,376 / 7,885,536 / 408,256**.

## Correspondence + evidence quality (M03/M04) and documentation

- The model's claimed scope is explicit in the docstring and
  `docs/FORMAL_REFINEMENT.md`: ONE publication lifecycle per workload;
  bounded repeat permit issuance (S11) and the permit's receipt-hash
  binding (F14-B) are NOT modelled (implemented and tested at the SQL
  boundary); no refinement claim beyond the stated scope.
- The archival runner's authorised write set extended for the review-30
  corrections (migration 035, research/review30, README, the evidence
  matrix, the pipeline) with the review-30 baseline pinned.
- Stale references corrected: FORMAL_REFINEMENT's two non-existent test
  citations replaced with real ones; RESEARCH_EVIDENCE_MATRIX values
  (4.34/14.88/19.06; 1,086 receipts; 18-mutant battery; the maturity
  residual; the 38-test suite); README status line; the
  "EIGHT broken implementations" battery comment.

## Gates (all on the disposable PostgreSQL instance, with inventories)

fmt ✓ · clippy `-D warnings` ✓ · workspace 14 suites ✓ · model 18/18 ✓ ·
verifier PASS ✓ · binding pipeline PASS (the pre-revocation pass now dated
at creation time for maturity compliance) ✓ · publication suite 11/11 ✓ ·
archival generation **generation-v4** at
`~/archive/aorva-review30/generation-v4` (complete, clean tree, empty
new-residuals, inventories identical, SHA256SUMS 8/8, source commit
`ca1f670`).

Commits: `1e74eba` (migration 035 + tests), `82802f4` (model + docs),
the runner write-set commit, then this record. Historical artifacts
preserved; the measured benchmark campaign was not rerun. NOT pushed
(push remains the maintainer's explicit gate).
