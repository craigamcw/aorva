# Historical pilot evidence (commit cc810fd, 3 December 2026)

These are the FIRST measured evaluation runs, preserved unmodified as
historical pilot evidence.

**Validity caveat (review 19):** both runs' `revoked receipt blocks egress`
negative control is INVALID. The recorded refusal was a configuration
failure (`AORVA_LEDGER_OPERATOR_SK_HEX not set`), not the publication
boundary rejecting a revoked receipt: the harness counted a generic CLI
error as an adversarial refusal. Warm-up samples were also pooled into the
aggregates, the warm-up artifact size was 1 KiB rather than 1 MB, and the
raw timing observations were not persisted.

The corrected experiments supersede these results: see
`benchmarks/results/smoke` and `benchmarks/results/research`, whose
negative controls assert the specific rejection reason and the post-state.
The substitution control in the pilots (refused, asserted) and the
accounting-chain figures remain directionally useful pilot evidence.

Superseded interpretations, labelled explicitly (review 20):

- The pilot-era "overhead ratio" compared additional pipeline time against
  training time, not the complete protected training time against the
  baseline; the corrected experiment reports `overhead_ratio_warm_median`
  over the full protected lifecycle.
- The pilot's p99 values were computed from as few as 8 observations and are
  maxima, not tail estimates; the corrected harness reports percentiles
  only where the observation count supports them.
