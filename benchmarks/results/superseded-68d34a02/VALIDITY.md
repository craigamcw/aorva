# Superseded measurement generation (commit 68d34a0, review 21 baseline)

These measured results were produced by the review-20 era harness. The
review-21 fidelity corrections replaced the matched-training experiment:

- the protected run now derives its signed accounting evidence from the
  ACTUAL Opacus training result (verified by the independent verifier);
  the superseded evidence used fixed accounting constants
- the training reservation was not sized from a recomputed epsilon

The resource measurements (concurrency, publication, storage, negative
controls) remain valid protocol microbenchmarks and are retained as the
provenance baseline of the review-21 rerun.
