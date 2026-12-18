# Aorva comparative failure-resilience evaluation

A controlled, research-only ablation study on the frozen revision
`da957f997765e32a163a5f7b95a5fa00a6159468` (branch
`research/comparative-failure-resilience`). Each ablation removes exactly
ONE architectural mechanism, applied only to disposable, registry-tracked
experimental databases; the matched failure scenarios then measure what
each mechanism actually contributes.

- The design, hypotheses and threat model: PROTOCOL.md, HYPOTHESES.md,
  THREAT_MODEL.md.
- The ablations and their exact SQL overlays: ABLATIONS.md and
  ablations/A{1,2,3,4}.sql.
- The independent outcome oracle: EXPECTED_OUTCOMES.json and
  verify_results.py.
- The runner (fail-closed): run_comparative.sh.

## Running the pilot (one run per configuration/scenario pair)

```sh
mkdir -p /abs/new/output/dir            # must NOT exist
AORVA_CONFIRM_DISPOSABLE=YES \
DATABASE_URL='postgres://<disposable-cluster>' \
bash research/comparative/run_comparative.sh /abs/new/output/dir pilot
```

The runner refuses to run on anything but a clean committed checkout, with
anything other than an explicitly confirmed disposable cluster, and against
an existing output directory. It records PostgreSQL version, the pinned
sources (oracle, applied expectations, overlays, harness, runner - L01),
provenance, per-run logs and exit codes, post-teardown per-pair evidence,
cluster inventories BEFORE and AFTER the pilot (outside fixture lifetime),
a new-residual diff that FAILS the run when non-empty (H01), SHA256SUMS
built from RELATIVE paths with provenance written first, and the oracle's
verification report. The oracle's own negative suite (oracle_tests.py) runs
before the matrix (M05): missing pairs, duplicated pairs, mismatches,
unexpected errors, incorrect digests, inconsistent state, residual
resources and wrong refusal classes must all be caught.

After packaging, verify the archive from a DIFFERENT directory:

```sh
zip -qr /tmp/archive.zip /path/to/pilot-out && cd /tmp && unzip -t archive.zip
(cd /tmp/extracted && sha256sum -c SHA256SUMS)
```

## Interpretation rules (summary)

An expected violation in an ablation is NOT a successful security outcome:
it is the demonstration that removing the mechanism removes the
corresponding guarantee. Unexpected outcomes are never omitted; the oracle
classifies every pair and fails the report on surprise.
