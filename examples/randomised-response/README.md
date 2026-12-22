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
completeness, settlement, provenance, or release. At this offline milestone the database accepted only the legacy protocol.
Migration 042 below adds restricted RR admission and append; execution and
release remain gated.

The synthetic `receipt_vectors_v2.json` fixture is generated independently
in Python (`python generate_receipt_vectors.py`, optional cryptography package).
It contains a three-leaf mixed-format test tree, a deterministic passing v2
receipt and signed checkpoint. Rust verifies exact bytes and signatures;
correctly re-signed malformed, substituted, downgraded and time-invalid
receipts and genuine inclusion proofs for wrong events must refuse with the
specific boundary reason. No fixture is a live acceptance record. Test run
results are recorded on the PR/issue, not assumed from this description.

## Authoritative v2 receipt admission and ledger delivery (migration 042)

The execution-disabled CHECK (034) and unconditional RR release refusal
(041) are unchanged. In an ordinary installation there is no running or
committed RR frame. Only the harness provisions a synthetic committed
frame in a disposable database to exercise the new boundary.

The trusted verifier calls `Store::record_rr_receipt` with the expected job
and verifier ID from trusted service context, detached signature and exact
signed receipt bytes. The service reads the persisted 041 chain, checks its
operator against configured trust root, re-authenticates it and the receipt,
uses the merged #24 pass/adverse preflight, then calls the sole restricted RR definer. Passing statements require the
exact artifact envelope; fail/revoked statements use the distinct signed
`AORVA-RR-ADVERSE-v2` domain and add the authoritative numeric `committed_at`
epoch. They do not attest artifact availability and require no artifact bytes. They re-authenticate the signed chain at token issuance, so
an adverse statement can arrive after expiry. The public offline passing
auditor still refuses adverse statements.

Admission policy: the signed verification epoch must be no earlier than
the committed event's epoch (floor to seconds) or the signed token issuance,
and no later than the current database epoch. Pass must be strictly before
token expiry, including at submission against the database clock. Historical
passes remain offline-auditable after expiry, but cannot be newly admitted.
Adverse statements have no expiry cutoff.
These are signer-asserted times, not independent witnesses. SQL revalidates
profile, full pinned claim and immutable token/evidence/event/artifact
binding; it derives the receipt hash from the exact bytes. As in 041/legacy,
SQL does not independently verify Ed25519 or canonical byte rendering or
artifact bytes: the verifier service and its restricted credentials are TCB.

Admission and stale adverse retention use the same owner-only decision
core as legacy receipt ingestion; the legacy entry cannot select v2. Replay,
strict monotonic time, same-epoch adverse precedence and append-only stale
journal semantics are retained. Accepted receipts enter the existing
durable outbox atomically; retained adverse objections are journal entries,
not accepted-receipt ledger obligations. The existing designation and
append definers explicitly recognize v2 persisted RR frames, without
changing event/checkpoint v1 bytes or legacy history. Runtime roles cannot
write the core or tables directly. The ledger commits receipt existence,
not currency or release; inclusion of a genuine pass cannot enable RR
publication. No production start, incident recovery or end-to-end DP claim.

Fresh and populated-v41 harness tests exercise the actual restricted
identities, receipt/journal/outbox/event post-state, concurrent admission
and append, exact refusal reasons and mixed-tree verification. CI evidence
is recorded on the issue/PR.


## Explicit incident containment (migration 045)

For the pinned RR profile, the existing trusted app/verification transition
`uncertain` is an explicit incident declaration after a bound start: it
atomically freezes the entire shared population domain and retains the full
hold. The existing `charge_uncertain` action transfers that full hold to
spent once, without thawing the domain, producing an artifact or creating a
settlement frame. Cancel, uncertain and charge_uncertain reject supplied
evidence/amount/binding claims for RR; the signed settlement path remains
separate. A rejected signature or invalid settlement is not itself a freeze
command: the trusted controller must report uncertainty if work might have
occurred. No automatic crash detector, active worker kill, refund or thaw
is provided. A trusted app may cause a conservative denial of service.

The shared permit-issuance and byte-egress guard now requires READ COMMITTED
isolation (including legacy jobs). Locks alone cannot refresh an older
REPEATABLE READ or SERIALIZABLE snapshot. A disclosure which commits before
the incident remains a historical fact; a waiting disclosure after its
commit sees the frozen domain and refuses, rolling back permit consumption.
This is database decision-time containment, not retraction of bytes already
returned to a trusted service or an assertion of complete transcript privacy.

Fresh and populated-v44 synthetic tests exercise the prior execution
prohibition, explicit incident/rollback, held and spent totals, exact start,
reservation, refund and settlement refusal, concurrent charge, authenticated
legacy permit issue and disclosure, actual egress lock contention, stale
snapshot refusal and unchanged permit/disclosure/egress records after refusal.
The 034 execution and 041 release prohibitions remain unchanged. CI and
independent-review status are recorded separately on issue #13.


## Current publication-policy foundation (migration 046)

The pinned RR profile is still **unconditionally refused** by the public
`release_check` and the 034 execution prohibition still applies. This
migration introduces no production enable flag, no permit or byte mutation,
and no new runtime capability. It splits the existing release decision into
an owner-only shared policy and the existing (still RR-denying) wrapper.
The common state/policy/artifact, mature passing receipt, adverse precedence
and retained-objection rules are unchanged. The RR branch additionally
requires the exact v2 settlement/event/receipt frame, fixed claims, hashes
and authoritative database chronology. Both issuance and disclosure will
have to be before the token's signed expiry, even if a previously issued
permit has not expired. An authorisation-ID or worker-key denial from 044
also closes future disclosure, without rewriting historical evidence or
retracting an earlier disclosure. This is a deliberately conservative
prospective publication policy, not an expansion of retroactive revocation.

The policy is evaluated inside the existing shared maintenance/domain/job
locks; publication decisions require READ COMMITTED. The SQL definer
revalidates immutable persisted bindings, not Ed25519 or executed mechanism
truth. The existing authority checks matching registered bytes, inclusion
and the accepted checkpoint; the issuer/egress roles and transaction
mutations are unchanged. The checkpoint-specific RR temporal and
cryptographic authentication policy still needs dedicated review and
negative controls before enabling this profile in an ordinary installation.

In fresh and populated-v45 disposable synthetic databases, the harness
asserts the production start and permit refusals, then replaces only the
execution CHECK and the explicitly refusing wrapper **in that harness**.
It exercises the actual unchanged permit-issuance and byte-egress
functions against the candidate owner-only policy. The cases include a
genuine current receipt and checkpoint, missing ledger commitment, single
use, observed stale-adverse contention, later accepted revocation, separate
authorisation and worker denials, expiry across a real waiting disclosure,
and refused permit/disclosure/egress post-state. The synthetic positive
control is not production eligibility. No historical migration is edited.
CI evidence is recorded separately on issue #13.
