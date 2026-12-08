# Review 33 — reproduction and correction record

Reviewed HEAD at receipt: `9bc1ff52575d3136042ba47b5c44a93b3b3b3c74`
(Actions #64 green). Directive: fix the five outstanding Review 32
architectural findings; forward-only migration 037 if necessary; preserve
every passing regression and all historical evidence; no scope expansion;
no automatic commits or pushes.

## Findings, reproduction, corrections

### F1 — atomic stale-adverse admission and retention

STRUCTURAL REPRODUCTION (wrapper code at 9bc1ff5): the admission definer
and the journal retention ran as two separate definer calls on separate
implicit transactions; a crash between them loses the observed refusal -
the exact lossiness the reviewer flagged. No in-process crash injection
was attempted (fail-safe choice: the savepoint redesign removes the
window by construction).

CORRECTION (crates/aorva-store/src/lib.rs + 037): ONE pool transaction
with `SAVEPOINT receipt_admission`; on a stale-adverse refusal ->
`ROLLBACK TO SAVEPOINT` (releasing the definer's advisory locks) ->
`retain_refused_receipt` -> commit (both effects or neither; the caller
still sees the original refusal verbatim; a retention failure propagates
as its own error, never silently swallowed).

### F2 — shared publication-lock serialisation

Reproduced by `research/review33/evidence/sql_probes_repro.py` (BEFORE
mode, against the 036-era definer): a transaction holding
`aorva_publication:<job>` did NOT block a concurrent retention with a
1 s lock timeout - "retention runs while the publication lock is HELD:
PASS". CORRECTION (037): the definer takes the SHARED publication lock
FIRST, then the frame lock - the acceptance path's exact order. AFTER
mode: the retention now BLOCKS ("canceling statement due to lock
timeout") and proceeds after release. Regression in the store suite:
`retention_refused_while_publication_boundary_holds_the_shared_lock`
(separate-contender lock-timeout assertion + post-release
proceed-and-persist).

### F3 — authoritative validation of journal admission

Reproduced by the same probe (BEFORE mode): a retained envelope for a
NON-EXISTENT frame was journaled ("a receipt for a NON-EXISTENT frame is
journaled: PASS"; "the bogus row landed in the journal: PASS" - one row).
CORRECTION (037): the definer requires the committed accounting event for
(job, digest) and the acceptance path's workload-binding predicates
(auth id, token digest, reservation bounds) before any INSERT; foreign
envelopes are refused with
"journal admission refused: not an authoritative frame". AFTER mode: both
gap checks refuse; zero journal rows. Regression:
`journal_admission_requires_authoritative_frame` (foreign refusal +
binding-mismatch refusal + the correct frame admitted + nothing bogus
kept).

### F4 — consistent transactional and non-transactional receipt APIs

STRUCTURAL REPRODUCTION: `record_signed_receipt_in` (the transactional
path the ledger integration suite exercises through restricted sessions)
had no retention hook. CORRECTION: it performs the same
`retain_refused_receipt` call on the CALLER's transaction, with a
savepoint created BEFORE the definer call (PostgreSQL refuses SAVEPOINT
inside an aborted transaction; ROLLBACK TO SAVEPOINT is the only
rescue). Documented semantics: the retention is atomic with the caller's
commit; a caller that rolls back both loses the retention; the
non-transactional API retains unconditionally in its own atomic
transaction. Regression:
`transactional_path_retains_stale_adverse` (committed call retains; the
stale refusal surfaces verbatim; a rolled-back call does not retain).

### F5 — temporal model correspondence and mutation improvements

The temporal model's docstring now carries the clause-by-clause
correspondence map (governing pick = 035's class-aware pick; maturity =
035's evidence-maturity clause; journal consult = 036's journal clause
with supersession via frame_max_seq_at_retention; retention = 037's
savepoint/definer flow; established-verifier scope = 036's binding) and
names what stays OUTSIDE the temporal slice (digest authority via 037's
committed-event/binding predicates; the Rust trust-root signature
verification). MUTATION: the previously conflated TA5 duplex fault is
split into the foreign-gate fault (TA5, unchanged) and NEW TA6 (replay
resurrection: a duplicate retention resets the supersession window).
TA6 required two model changes: MAX_ACCEPTED 2->3 (a duplicate can now
arrive after further acceptances) and refusal decided by the ADMISSION
PREDICATES instead of state equality (a duplicate retention mutates the
journal under TA6, so after == before would hide it). Battery: 6/6 at
523,344 states / 523,343 transitions (was 31,728 / 31,727, 5/5).

### F6 — explicit temporal-model execution in CI

`.github/workflows/checks.yml` model job: `python3
proofs/check_temporal_model.py` added as an explicit step after the main
model (the mutant battery must stay fully detected on every push).

## Evidence rules

- The before-run log (probe output) is archived under
  ~/archive/aorva-review33/probe-runs/ (both runs; the review-33
  reproduction script supports BEFORE/AFTER modes and is committed).
- No historical evidence was overwritten: tracked results.json untouched;
  earlier archives intact; the runner write set now authorises
  `storage/migrations/037_review33_retained_refusal_architecture.sql`,
  `research/review33/**`, and `.github/workflows/checks.yml`.
- Every correction is an automated regression; none relies on a
  hand-witnessed claim.
