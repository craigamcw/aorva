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
revision, recorded at `~/archive/aorva-review36/generation-v8`. The
archive's OWN source-revision record (`source-commit.txt`) is
`bd40e9d1e19074f6778624e0a52497ab10fa5058` (the review-35 closure
commit; verified against the archive before zipping). Recorded results:
complete: true, all_assertions_passed: true, tree_dirty: false, eleven
fresh scenarios ALL PASS, zero new residual resources, harness
fingerprint `crates/aorva-ledger/tests/integration.rs` =
`9076d73a99c0b142360c3b42a59bbd23b8fb0728196a866b41e9b99cb6244d22`,
SHA256SUMS `ef9919d3c2eb515ef10b8e43ab38f90b19e544da2bd873929294ae53f3b
9416c` (all eight rows re-verified at packaging time, no mismatches).
Previous archives (v2-v7) and the tracked historical results.json are
untouched.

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
4. The historical OBSERVED_LIMITATION rows stand exactly as classified
   in the archived generations: F11-A (an external receipt can coexist
   with absent durable disclosure records), F12-B (a transfer started
   under a subsequently-revoked permit is observed as transfer_started),
   and F13-B (a revocation delivered before a later pass cannot retract
   already-delivered bytes).
5. Research integrity: the reviewer's live verification of gen-v6/v7
   contents is pending on their side; gen-v8 provenance is recorded in
   the commit message.

## Review 36 items (final closure additions)

- R36-L01 corrected as above: the archive source revision is now
  stated from the archive's own `source-commit.txt` (no successor-HEAD
  confusion).
- R36-L02 corrected as above: F11-A / F12-B / F13-B.
- R36-L03 scope clarification: the
  `restricted_role_cannot_reach_legacy_admission` regression tests SQL
  PERMISSIONS and the definer's ADMISSION/JOURNAL behaviour; the
  stale-adverse envelope is submitted to the SQL layer with a
  PLACEHOLDER signature and canonical payload (the real signed
  envelope's receipt hash is used for identity, but no Ed25519
  verification is exercised inside that SQL call). Independent
  cryptographic verification is NOT what this regression establishes -
  it is the documented trusted-verifier-service assumption, exercised
  end-to-end elsewhere (the canonicalisation vectors, the verifier A1-A9
  adversarial cases, the authenticated binding pipeline).
- GENERATION-V8 EVIDENCE ARCHIVE (for independent verification):
  `~/archive/aorva-review36/generation-v8.zip` - complete archive
  (SHA256SUMS, source revision, harness fingerprint, exit code,
  execution log, before/after inventories, residual list,
  observations/results.json with all eleven scenario rows), 8,352
  bytes, SHA-256
  `bd2801df40a1247ba3665c6a298f45e03d476a6e176d1f5b39d6f24db6cdfb9c`
  (sidecar `.zip.sha256` alongside; the zip is read-only over the
  archive and the archive's internal checksums were re-verified
  immediately before packaging).
