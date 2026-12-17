# Randomised response — reference privacy mechanism

Research milestone linked to #13. AI-assisted research; synthetic inputs only.

For an arbitrary total binary predicate of a dataset, return the predicate with
probability 3/4 and its complement with probability 1/4 using two independent
uniform random bits per invocation. For every pair of datasets (including
add/remove-one-record neighbours), each output likelihood ratio is at most 3.
Summation over output events proves (ln(3), 0)-DP for the ideal single-output
mechanism. The exact rational series bound in the tests establishes that
1098612289 epsilon units (1e-9 each) conservatively cover ln(3).

For k independent draws the ratio is at most 3^k. Repeating an identical
output a fixed public number of times is post-processing; fresh randomisation
is not a free retry. Neither original predicates nor random draws may appear
in observable evidence.

Run from the repository root:
    python -m unittest discover -s examples/randomised-response -v

The 15 tests cover exact probabilities, all binary output events, conservative
quantisation, invalid inputs, injected entropy failure, negative controls,
and finite composition for k=1..4. These are mechanism-model tests, not a
statistical validation of operating-system randomness or deployed privacy.

The Python reference uses secrets.randbits(2); its bound depends on independent
uniform randomness and observation only of the randomised output. Timing,
failure behaviour, predicate evaluation, metadata, execution provenance and
complete mediation are not established. Do not use on sensitive data.

No authoritative PostgreSQL integration, signed receipt or release permit is
implemented here. The function is deliberately not a production release API.
The existing accounting and publication boundaries are unchanged. Before
integration, enforce the mechanism minimum reservation at start, dispatch by
trusted configuration, retain authoritative transaction lock ordering, and
validate restricted identities and fresh/upgrade installations. Resolve
existing frozen-domain settlement semantics explicitly rather than changing
them as a side effect. See specifications/PRIVACY_MODEL.md and
docs/THREAT_MODEL.md.

## Continuous conformance and interoperability

The proposed CI job `rr-conformance` runs the 15 finite-model tests and
the Rust fixture tests. The version-2 vectors contain only synthetic public
test values, including a deterministic fixture nonce (never use this nonce
in real execution). The Rust tests exercise existing Ed25519 and SHA-256
helpers, verify cross-language digests, and demonstrate that modified or
foreign-signed evidence and RR evidence passed to the legacy parser are
refused. They do not implement the RR verifier or authorise settlement.
CI execution must be checked before claiming Rust validation.
