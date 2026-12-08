# Review 36 — final admission-boundary closure (record)

Reviewed HEAD at receipt: `62e337e973db281a43861c4d94f5aea18d29ed91`
(Actions #66 green). Directive: legacy admission authority, model
correspondence, final archive. No redesign; one forward-only migration
if required.

## Item 1 — legacy admission authority (R35-M01)

LIVE-CONFIRMED (a migrations-001-038 database): after 038 the ACLs were
`store_authenticated_receipt -> aorva_verify + owner`,
`retain_refused_receipt -> owner only`,
`admit_signed_receipt -> aorva_verify + owner`. The reviewer's finding
was exact: the legacy admission definer stayed callable by the
restricted verifier boundary with PRE-038 semantics (stale-adverse
rejection WITHOUT retention).

CORRECTION (migration 039, forward-only): `REVOKE EXECUTE ON FUNCTION
store_authenticated_receipt(...) FROM aorva_verify`. The definer itself
is retained (upgrade paths, e.g. the pre-033 populated-state repair,
resolve against migration history); the REVOKE closes the last
independently callable receipt-admission path with old semantics.

RESTRICTED-ROLE REGRESSION (`restricted_role_cannot_reach_legacy_
admission`, the restricted `aorva_verify` role inside its own
transaction, each denied probe on its own transaction because a denial
aborts it):
- `store_authenticated_receipt` -> `permission denied for function ...
  store_authenticated_receipt`;
- `retain_refused_receipt` -> `permission denied for function ...
  retain_refused_receipt` (unchanged from 038);
- the ONLY restricted-callable entry point, `admit_signed_receipt`,
  RETAINS a stale-adverse receipt as the restricted role
  (`retained_new`) — legacy retention-bypass is structurally
  unreachable — with the journal row carrying the envelope's actual
  receipt hash and the release gate refusing afterwards.

## Item 2 — model correspondence

- MAIN MODEL: 038 requires the COMMITTED evidence frame, while the
  model's receipt dimension keeps the pre-038 post-start allowance
  (dimension 2). RESOLVED BY NARROWED SCOPE (no model redesign): the
  model's docstring now states explicitly that it deliberately does NOT
  represent 038's committed-frame requirement, the ordering properties
  it verifies (caps, ceiling, monotonicity, lifecycle) are unaffected,
  and no full SQL refinement is claimed. Main model unchanged:
  1,363,376 / 7,885,536 / 408,256, 18/18.
- TEMPORAL MODEL: the correspondence map's retention line now names
  038's consolidated `admit_signed_receipt` (the retired 037
  savepoint-flow text is corrected).
- The remaining BOUNDED ABSTRACTIONS are documented in the model's
  docstring: replay identity is keyed on (verdict, ts, verifier key) —
  the implementation's journal keys by the verbatim receipt hash with
  structured duplicate outcomes; hash identity is outside the temporal
  slice; both histories are bounded (MAX_ACCEPTED = 3, MAX_JOURNAL = 2)
  and the retention assertion is censored at the journal bound; the
  committed-operations scope assumption stands (no
  SQL-transaction-atomicity claim). Recorded: 86,728 states; 366,207
  attempted (135,675 state-changing); 86,727 discovery edges; 7/7.

## Item 3 — final validation (this round)

- `cargo fmt --all --check`: clean.
- `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo test --workspace` (DB-backed): 60 store tests (59 + the new
  restricted-role regression), 38 ledger + 11 publication scenarios,
  canonical 2, verifier-adjacent 5 — all green; total suite 116.
- `proofs/check_model.py`: 18/18 (counts unchanged).
- `proofs/check_temporal_model.py`: 7/7.
- `test_verifier.py`: VERDICT PASS.
- `run_binding_pipeline.py`: PIPELINE PASS.
- Disposable cluster swept (0 aorva roles, 0 test databases).

## Final archival generation

`generation-v8` produced by the runner from the clean committed
revision `bd40e9d973db281a43861c4d94f5aea18d29ed91`'s successor HEAD:
recorded at `~/archive/aorva-review36/generation-v8` —
complete: true, all_assertions_passed: true, tree_dirty: false,
source_commit matches the committed revision, eleven fresh scenarios
ALL PASS, zero new residual resources. The archive's provenance record
is committed in the follow-up documentation commit below. Previous
archives (v2-v7) and the tracked historical results.json are untouched.

## Remaining documented limitations (as of this closure)

1. The temporal model abstracts replay identity on (verdict, ts, key),
   bounds both histories (MAX_ACCEPTED 3, MAX_JOURNAL 2), and assumes
   committed operations — it does not prove SQL transaction atomicity,
   lock serialisation or crash recovery.
2. The main model deliberately does not represent 038's
   committed-frame admission requirement (documented narrowing; SQL
   enforcement covered by regressions).
3. The legacy `store_authenticated_receipt` definer remains DEFINED
   (migration history + upgrade paths); it is unexecutable by the
   restricted boundary since 039 and unused by the wrapper.
4. F13-A/F12-B/F13-B OBSERVED_LIMITATION classifications stand
   (post-delivery revocation cannot retract delivered bytes; external
   receipt coexisting with absent disclosure records).
5. Research integrity: the reviewer's live verification of gen-v6/v7
   contents is pending on their side; gen-v8 provenance is recorded in
   the commit message.
