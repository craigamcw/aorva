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

Migration 034 pins the profile digest and rejects reservations below the
minimum epsilon or with nonzero delta; it deliberately prohibits RR execution.
Migration 041 adds a settlement foundation and explicitly refuses RR
receipt admission and release; the execution gate remains unchanged. This
is not a production release API. Before enabling execution, validate a
profile-aware start boundary, RR receipt/ledger/publication policy,
restricted service identities, fresh/populated upgrades and incident
semantics. See specifications/PRIVACY_MODEL.md and docs/THREAT_MODEL.md.

## Continuous conformance and interoperability

The CI job `rr-conformance` runs the 15 finite-model tests and Rust fixture
tests. At main commit `43eeec0`, [CI run #109](https://github.com/craigamcw/aorva/actions/runs/50277525303)
verified 15 Python and two Rust fixture tests, alongside the complete
workspace and binding jobs. The version-2 vectors contain only synthetic
public test values, including a deterministic fixture nonce (never use this
nonce in real execution).

## Offline v2 verification contract

`aorva_store::signing::rr::verify` accepts detached signatures over the exact
signed token payload and evidence JSON bytes. The operator verification key
and current time MUST come from trusted context. The worker key is extracted
from the signed token; a report cannot supply its own trust root. Both
signatures use strict Ed25519 verification. Exact canonical re-rendering
rejects additional or duplicate fields and alternate encodings.

The fixed profile requires evidence version 2, mechanism `aorva-rr-001`, the
pinned profile digest, exactly 1098612289 reported epsilon units and zero
delta. The token must grant at least this epsilon (and zero delta), satisfy the
existing live verification-time window, and bind the report's job,
authorisation, policy and exact token-payload digest. Artifact digest syntax
is checked here; the settlement boundary additionally checks envelope bytes.
A larger reservation may conservatively
over-reserve; a different mechanism bound needs a different reviewed profile.

The Rust tests include the committed interoperability fixture and correctly
re-signed malformed, downgraded, under-budget and substituted claims with
specific refusal reasons. The legacy Rust parser and Opacus receipt verifier
refuse explicitly versioned evidence and the RR profile, including reports
shaped like legacy training evidence. The Python regression checks that a
valid legacy report can mint a receipt but the re-signed downgrade cases
cannot. See the PR/issue CI record for the tested revision.

This is a stateless authentication and claim-consistency check. It neither
validates a live reservation nor proves execution, artifact contents, honest
randomness, replay exclusion, full observable-transcript privacy or release
eligibility. It does not itself change SQL or enable RR execution. Unknown legacy
configuration digests are still legacy; this is not a global mechanism
allowlist.

## Versioned settlement foundation (migration 041)

`Store::reconcile_rr_v2` authenticates the detached signed token payload and
worker report against the configured trust root and trusted current clock.
It also verifies the exact output envelope: the 12-byte domain separator
`AORVA-RR-V2\\0`, 32-byte nonce, and one byte equal to 0 or 1, whose SHA-256
must equal the signed artifact digest. This validates the envelope and
commitment, not the execution or entropy.

The authoritative `settle_rr_v2` definer is restricted to the verification
identity, checks the stored profile, running state, reservation, bound token
digest, policy, job, authorisation, exact fixed claim and live window while
holding maintenance -> domain -> publication locks. It derives both digests
from the submitted bytes. It uses the same owner-only charge implementation
as the legacy wrapper and atomically persists the exact signed token/report
bytes, signatures, operator key, version and committed event reference.
Runtime roles cannot mutate the evidence record directly. A retry after
commit is refused; only the original full cap moves from held to spent.

The SQL boundary does not perform Ed25519 or byte-exact canonicalisation or
validate the artifact bytes themselves; these are properties of the
configured trusted verification process, whose database credentials remain
in the TCB. Legacy SQL settlement and legacy receipt admission refuse RR;
the release predicate also excludes RR even if a legacy receipt exists. No
new receipt protocol is admitted and no publication capability is granted.

The execution-disabled CHECK from migration 034 is deliberately retained.
The positive settlement test exercises a synthetic running frame by
removing only that CHECK **in its exclusively provisioned disposable test
database**, after asserting the unchanged production guard; the database
is destroyed at teardown. That test does not establish production start or
publication eligibility. A populated v40 migration test retains prior
workload/event/receipt/journal/outbox rows and checksums. See the issue/PR CI
record for actual results.
