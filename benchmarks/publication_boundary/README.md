# Publication-boundary experiments — Review 27/29 corrected harness

The authoritative implementation remains frozen at
`c0db96b695ec0c9360d2b8df408cd17242be5009`; review 29 adds migration 034
(receipt-ordering and acceptance-ceiling corrections) and this directory's
research harness documents both generations. Reviews 30-33 and 35 extend the
authorised write set (migrations 035/036/037/038; records under
`research/review33/` and `research/review35/`) without touching the
frozen implementation or the historical evidence. The historical `results.json`
is the v1 record; the review-27 v2 generation (nine scenarios) and the
review-29 v3 generation (eleven scenarios: F14-A/B added) are archived
OUTSIDE the repository by the runner below. `results.json` is the **historical v1 observation artifact**; it is not written by the v2 harness and does not establish corrected experimental outcomes.

## Ordinary test (does not write research observations)

Use a disposable PostgreSQL 16 instance with `DATABASE_URL` set, Python 3 available and `AORVA_REQUIRE_DB=1`.

```sh
cargo test -p aorva-ledger --test integration publication_boundary_experiments -- --nocapture
```

## Archival run

Commit the reviewed harness locally first. Run from a clean checkout with a fresh absolute output directory outside the repository. The script records scoped cluster inventory before and after the targeted run, captures stdout/stderr, and never invokes destructive cleanup. Do not use a shared or production cluster.

```sh
export AORVA_CONFIRM_DISPOSABLE=YES
export AORVA_REQUIRE_DB=1
# DATABASE_URL must already be set securely.
bash benchmarks/publication_boundary/run_review27.sh /absolute/new/output-dir
```

A successful research generation requires ELEVEN fresh rows (F11-F13 x A/B/C plus F14-A/B), `complete=true`, all assertions passed, matching source commit and harness fingerprint, and a successful targeted test. `results.json` in the new output directory is separate from the historical file. An interrupted run has `complete=false` or no result file; never treat it as a successful reproduction. The runner also verifies that its own role/database inventory has no new residual resources; use an otherwise idle disposable cluster so other users cannot confuse this check.

## Scope

Nine deterministic sub-scenarios F11-A/B/C, F12-A/B/C and F13-A/B/C retain the original research questions. Fixture setup is administrative (including receipt recording and ledger checkpoint creation); the restricted authenticator accepts a fixture checkpoint, restricted publication identity requests the permit, and restricted egress retrieves and confirms disclosure. The experiment does not validate the full authenticated training lifecycle or cryptographic checkpoint verification path. It uses explicit rollback and controlled TCP disconnection, not actual process crashes. The receiver obtains only decoded bytes returned from the restricted egress function in all sending scenarios. The fixture is an independent expected-digest oracle, not a transmission source.

Confirmation is service-reported. Partial delivery remains unconfirmed because the test adapter withholds confirmation; the database does not independently witness receiver completeness. The `transfer_started` state with zero bytes sent is conservative by design. The revocation-after-commit ordering investigates decision-time rather than continuous physical-transmission eligibility.

No corrected experimental results are claimed until the new targeted run is executed and reviewed. No full benchmark campaign is required.
