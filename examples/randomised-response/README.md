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

## Offline passing-receipt and inclusion contract (v2)

`signing::rr::receipt::verify_receipt` authenticates a detached Ed25519
signature over the domain-separated bytes `AORVA-RR-RECEIPT-v2\n` followed by
compact alphabetical-key JSON. Fields bind version 2, fixed profile and
mechanism, exact fixed budget (zero delta), job, authorisation, policy, token,
worker-evidence and artifact digests, verifier identity, verdict and verified
at. Receipt identity is SHA-256 of the exact domain-prefixed bytes. An auditor
must select the operator/verifier public keys, verifier ID, job, auth ID, policy
and current clock independently of the report. Only passing receipts are
verified in this precursor: fail/revoked records, receipt admission, effective
receipt selection and current release eligibility are NOT implemented here.
The domain prefix is incompatible with a legacy v1 signed receipt.

The verifier independently re-authenticates the token and report and checks
the artifact envelope and digest. For historical audit, it verifies the token
window at the signed verifier time (not before token issuance, and strictly
before expiry). A receipt cannot assert a time after the trusted audit clock.
That time is verifier-asserted, not independently witnessed; an expired token
can have a legitimately historic passing receipt, which does NOT enable new
execution. Only an auditor already authorised to hold the artifact should use
this interface. This module issues no credential and performs no SQL write.

`aorva_ledger::rr_audit::verify_receipt_inclusion` takes the opaque verified
receipt result and independently configured ledger identity / public key.
It reuses unchanged version-1 event and checkpoint framing: the exact v2
receipt hash, evidence digest, job, verification epoch (the existing event's
`committed_at` field) and positive receipt sequence are checked, followed by
strict checkpoint authentication and the existing Merkle inclusion verifier.
The checkpoint must not predate verification or be after the audit clock.
Proof of inclusion at a particular signed checkpoint is not proof of current
receipt validity, external witnessing, global log consistency, receipt-to-ledger
completeness, settlement, provenance, or release. The database still accepts
only its existing legacy receipt/append protocol, and RR remains gated.

The synthetic `receipt_vectors_v2.json` fixture is generated independently
in Python (`python generate_receipt_vectors.py`, optional cryptography package).
It contains a three-leaf mixed-format test tree, a deterministic passing v2
receipt and signed checkpoint. Rust verifies exact bytes and signatures;
correctly re-signed malformed, substituted, downgraded and time-invalid
receipts and genuine inclusion proofs for wrong events must refuse with the
specific boundary reason. No fixture is a live acceptance record. Test run
results are recorded on the PR/issue, not assumed from this description.
