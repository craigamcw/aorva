# Accounting completeness under failure — working note P1

Status: working note, 2026-12-02. This document makes precise what the accounting
state machine guarantees and what it assumes. It is not a peer-reviewed result; the
mechanised artifact behind it is a bounded exhaustive abstraction (Section 6), not a
full TLC or mechanised proof. Status of the surrounding repo is unchanged: design
draft, no implemented or validated privacy guarantees, accountant epsilon figures are
untrusted inputs.

Scope of claims. Two things are claimed: (C1) completeness, the accounting protocol
leaves no execution path whose possible privacy loss is uncovered, under crash,
ambiguity and partial evidence, conditional on explicit assumptions A1-A6; and (C2) an
auditor-facing composition procedure that recomputes a realised-spend upper bound from
the durable event log alone.

## 1. System model

One domain holds a single population namespace with immutable policy version P and
componentwise caps (CAP_E, CAP_D) in fixed-point units (epsilon quantum 1e-9, delta
quantum 1e-18). Each job j carries a reservation r[j] = (e[j], d[j]) declared at
reserve time. Job states follow specifications/PRIVACY_MODEL.md and
storage/schema.sql:

    reserved -> running | cancelled
    running  -> uncertain (timeout or honest failure)
    running  -> uncertain AND domain frozen (over-cap or malformed reconciliation)
    running  -> committed (clean reconciliation with valid evidence)
    uncertain -> charged_uncertain (operator books the exposure)

Exposure of dimension k at time t:

    X[k](t) = spent[k](t) + held[k](t)
    held[k]  = sum of r[j][k] over j in {reserved, running, uncertain}
    spent[k] = sum of r[j][k] over j in {committed, charged_uncertain}

Cancelled and new jobs contribute nothing. The release step binds an artifact digest
to a committed job via release_check and lies outside budget bookkeeping: a release
either matches the charged state or returns false.

## 2. Trust and failure assumptions

- A1 (store). A transaction either fully commits or fully aborts. PostgreSQL
  semantics; verified live by the killed-session test
  (transaction_abort_and_persistence_after_session_kill in
  crates/aorva-store/tests/store.rs): a session terminated while its transaction is
  open loses the transaction; a committed reservation survives a later session kill.
- A2 (serialisation). Every writer locks the domain row before reading workload rows;
  concurrent reservations are admitted strictly one at a time. Checked live: 100
  concurrent reserve attempts against cap 10 admit exactly 10 with totals (0,0,10,10),
  and the database CHECK constraint spent + held <= cap is active on every row.
- A3 (execution binding, ENFORCED as a mechanism at the store and SQL boundaries,
  2026-12-02). The operator signs a start token binding job, reservation caps,
  config digest, policy version, the token's unique execution authorisation id
  (auth_id), an expiry (exp) and the worker's Ed25519 verifying key; the operator
  trust root is anchored in trusted store configuration, never fetched from the
  request. The store reconciles ONLY through the verified chain operator token ->
  token-pinned worker key -> worker-signed canonical evidence, requires the
  evidence to carry the token's auth_id (binding token, run identity and evidence
  into one authorisation), rejects expired tokens, enforces the signed policy and
  caps against the authoritative reservation (under-covered authorisations are
  invalid; the operator may over-grant), accepts only byte-exact canonical
  evidence, so the signed, hashed and stored bytes are one sequence, and
  reconciliation consumes the authorisation once (replay is rejected by the state
  machine). The same gate is enforced at the persistence boundary:
  schema.sql transition_job takes 'reconcile' only with a non-null evidence
  digest and schema.sql release_check requires a committed event that carries a
  non-null evidence digest. Verified across languages:
  crates/aorva-store/examples/binding_demo.rs produces the bundle,
  evidence-chain-demo.json holds it, and
  examples/private-training/verify_evidence.py (Python cryptography + Opacus)
  derives every field from authenticated bytes: it parses the token payload from
  the signed bytes, checks the worker identity against the key pinned INSIDE the
  token, re-parses the evidence from the signed canonical bytes and compares the
  bundle's copy against that record, recomputes the epsilon estimate from the
  evidence parameters alone: 8.73182993236997, reproduced exactly, with the
  ceil-at-1e-9 quantisation, and checks the token's claims and expiry. The
  production pipeline (examples/private-training/run_binding_pipeline.py) runs
  this chain end to end in CI against a real Opacus training run and independently
  recomputes the accountant estimate BEFORE reconciliation, so the reconciled
  fixed-point bound derives from the recomputation. Evidence bundles carry no
  database credentials.
  Residual scope: key rotation.
- A3.1 (authenticity is not truth; 2026-12-02). The chain above authenticates a
  REPORT: that an authorised worker produced signed evidence whose declared
  parameters reproduce the claimed bound. A signature does not prove that the
  worker executed the authorised mechanism with those parameters; the store
  enforces the authorised consumption claims against the accounting envelope, and
  the independent recomputation is a second evaluation of the declared mechanism
  line, not execution provenance. Execution-provenance mechanisms (attested
  runtimes, proof-of-training) are the complementary programme described in
  docs/ROADMAP_V2.md.
- A4 (declared caps are caps). The reservation r[j] declared at reserve time is an
  upper bound on the privacy loss any execution of that workload can cause. For the
  MVP this is an operator-supplied input on the mechanism line (Opacus with declared
  sampling, clipping and noise); the accountant's epsilon estimate computed from that
  input is NOT itself trusted. Validating accountant output is a separate programme
  (conformance testing against reference test vectors; see the prior art note on
  NIST-style conformance).
- A5 (operator decision). charge_uncertain books the full reservation for an
  uncertain job. The operator can under-state by refusing to charge; the protocol
  makes that refusal a deliberate, logged event (accounting_event) rather than a
  failure. A hostile operator can always break any accounting; A5 bounds this to
  explicit decisions, not silent omissions: an uncertain job that is never charged
  remains a visible open hold forever.
- A6 (one population, one policy). All jobs share one budget; no reset on policy
  change or deletion; overlapping populations are rejected. Per the privacy model,
  new policy versions do not reset spend.

Failure model. Crashes at instruction boundaries are durable no-ops. A crash inside
a transaction is a server-side abort (A1). An ambiguous outcome (the client cannot
observe whether a commit survived) is resolved by re-invoking the idempotent entry
point with the identical idempotency key and payload: reserve_job returns the
existing state, or creates it if the transaction had rolled back; a conflicting
payload is rejected. Between the crash and the resolution, no start authorisation can
be minted (A3), so no execution is possible while the ambiguity exists.

## 3. Definitions

- D1 accounted exposure. A[k](t) = spent[k](t) + held[k](t), the sum of charged caps
  and open holds, from the durable record.
- D2 possible exposure of job j. The supremum of privacy loss that any execution of
  job j consistent with observed facts up to t can have caused, given A3 and A4.
- D3 completeness. The protocol is complete if, in every reachable state under A1-A6,
  for every job j: possible exposure of j <= accounted contribution of j, where the
  accounted contribution is r[j][k] while j is in an active state, r[j][k] after a
  charge, and 0 only when j is new (so no execution was possible) or cancelled
  (so execution was pre-start only and never began).

## 4. Results

- T1 (safety). X[k](t) <= CAP[k] in every reachable state. The database CHECK
  constraints encode it on every write; the exhaustive abstraction asserts it in
  every visited state (mechanisation, Section 6): 338 states, 672 edges with the
  freeze dimension.
- T2 (state-account consistency). held and spent are derivable from job states by
  the sums in Section 1. In the implementation this is the consequence of atomic
  single-domain-row updates: hold and state change inside one transaction, with the
  event row appended atomically (schema.sql functions reserve_job, transition_job).
- T3 (completeness by case analysis).
  - new: no execution possible before a reservation commit (A3), accounted 0. OK.
  - reserved: no execution allowed before start (A3); hold covers the full cap. OK.
  - running: execution possible; hold covers the full cap. OK.
  - uncertain: entered on timeout, crash or missing/over-cap/malformed evidence;
    execution is deemed possible (conservatively) and the hold remains. OK.
  - committed / charged_uncertain: executed work is inside the charged cap. This
    uses A4 for the workload the cap describes. OK.
  - cancelled: reachable only from reserved (pre-start); A3 excludes execution
    before settle, and the store now enforces A3 by verifying an operator-signed
    start token whose worker key is pinned into the evidence chain. OK.
  - ambiguous commit of reserve: resolved by idempotent re-invocation; either the
    hold exists (counted) or it never did (no work could have started, A3). OK.
  The only uncovered case would be execution outside a settled reservation: exactly
  what A3 excludes, and what T1 of the roadmap (signed worker) enforces.
- T4 (containment). An incident freezes the domain. While frozen: no new
  reservations, no starts, no refunds except explicit cancel of existing holds, and
  freeze never lifts (mechanised: 120 frozen states, closure assertion P2). The
  blast radius of an incident is the pre-existing open exposure; nothing new can
  accrue on the frozen domain, and release is refused for every job
  (release_check requires NOT frozen).
- T5 (composition from the log). Under A1-A6 plus the basic-composition clause of
  the privacy model (one-pass jobs, single population, no interactive cross-job
  composition in the MVP), the realised privacy loss of the complete transcript is
  bounded componentwise by

      D_final[k] = spent[k](t_end) + held[k](t_end)

  for a quiescent domain, and by spent + held at any instant for the running
  transcript. The auditor recomputes D_final from the durable event log and receipt
  chain alone: each event contributes the cap it names (A4); no trust in operator
  summaries is required beyond A5's explicit-decision property. The composed bound
  is basic composition of the per-job caps; tighter composition (RDP across jobs) is
  future work because the current protocol charges full caps and stays lossless
  under basic composition.

## 5. Crash-point map

| Crash point | Durable effect | Exposure | Accounting consequence |
|---|---|---|---|
| before reserve commit | abort: nothing | 0 | job remains new; retry idempotent |
| during reserve transaction | abort: nothing | 0 | as above |
| after reserve commit | reservation exists | full cap held | covered |
| before start authorisation | reservation exists | full cap held | covered |
| during start (ambiguous) | A3: no execution without settled row | full cap held | covered |
| during the run | reservation exists | full cap held | covered |
| worker crash mid-run | running -> uncertain (operator or watchdog) | full cap held | covered |
| before reconcile commit | running; if evidence uncertain, -> uncertain | full cap held | covered |
| after reconcile commit (clean) | committed, charge | spent | covered |
| reconcile over-cap or malformed | uncertain AND frozen | full cap held + domain frozen | covered, contained (T4) |
| during charge_uncertain | either abort (still uncertain) or committed as charged_uncertain | held or spent | covered both ways |
| publication failure after charge | charge retained (schema.sql: no refund) | spent | covered |

## 6. Mechanisation

- Exhaustive abstraction (proofs/check_model.py): three unit jobs, two dimensions,
  freeze flag; successors mirror transition_job. Assertions P1 (safety), P2 (freeze
  closure), P3 (composition of the derived bookkeeping) and P4 (independent ledger
  counters, advanced per transition, agree with the derived representation in every
  reachable state) hold over the full
  reachable space: 338 states, 672 edges, of which 120 are frozen-domain states.
  The abstraction remains bounded: larger constants need TLC instancing (below).
- Live execution checks (2026-12-01): 17/17 SQL semantics checks on PostgreSQL 16.4
  against a disposable cluster, then 5/5 aorva-store integration tests in CI
  (crates/aorva-store/tests/store.rs), including killed-session determinism.
- Execution-binding chain (2026-12-02, security hardening sprint): 8/8 store
  integration tests including the positive chain and the adversarial set: tampered
  bytes, attacker-signed token, foreign job, mismatched config, rogue worker key,
  under-covered token caps, policy mismatch, parse-equivalent non-canonical bytes,
  wrong auth_id and expired tokens, each rejected with holds intact and nothing
  charged; unsigned reconciliation is impossible through the public store API (no
  reconcile without evidence) and through SQL (transition_job requires an evidence
  digest for 'reconcile'). The cross-language verifier checks named under A3 all
  pass, and CI runs fmt, clippy -D warnings, the store suite, the model checker and
  the production binding pipeline.
- Pending mechanisation: constants are a small instance; TLC instances of Budget.tla
  for larger Jobs/Caps are planned, along with the TLA extension for the frozen
  incident action. Property-based state-machine tests against aorva-store are the
  bridge between this abstraction and the implementation.
- Not mechanised: a proof OF the A3 mechanism (the binding is enforced and tested,
  not formally proved), key rotation, A4 validation, and the composition claim
  across RDP; nothing in this note should be cited as a proof of differential
  privacy.

## 7. Relation to published work

Positioned against the 2026-12-02 landscape check in docs/ROADMAP_V2.md (with
arXiv identifiers): budget-scheduling work allocates budgets across jobs but does
not define crash-complete accounting (2106.15335, 2212.13228); the 2026 budgeting
papers address adaptive savings (2601.10866) and experimentation economics
(2608.19944), not failure semantics; zero-knowledge proof-of-training proves
mechanisms expensively and is complementary to log-verifiable accounting evidence.
To our knowledge the completeness-by-state-machine formulation with a live-verified
crash map has no published antecedent; nearest-work re-verification is required
before submission.

## 7a. Second hardening sprint (2026-12-02)

Applied against the second review: the verifier trust root comes from the
verifier invocation, never from the bundle; the execution authorisation is
bound atomically at start (binding consumed once; reconciliation settles the
bound authorisation, with the same equality re-checked by SQL), so execution
replay and duplicate settlement are separately enforced invariants; release
eligibility requires an independent verification receipt (record_receipt) from
the verification-boundary role; PostgreSQL roles (aorva_app / aorva_verify)
restrict authoritative reconcile and receipts; versioned migrations replace the
bootstrap skip and seed() rejects conflicting configurations; the checker
compares independent counters on every incoming transition including already
visited states; Python dependencies are pinned and the verifier covers
tampering, identity binding, audit mode and cross-language canonicalisation
vectors (the verifier's worker-signature check was restored after the
adversarial suite caught its absence); CI hard-fails silently skipped database
tests. Interface-level enforcement is tabulated in docs/INTERFACE_MATRIX.md.

## 7b. Third hardening sprint (2026-12-02)

The persistence layer holds the boundary, not the roles alone: runtime roles
hold no direct table mutations (SELECT only), every privileged function is
revoked from PUBLIC, is owned by a dedicated non-login role and runs as
SECURITY DEFINER with a hardened search path, and the reconcile restriction
keys on session_user. Permission validation now happens over REAL restricted
login sessions (mutation denial, unauthorised invocation, legitimate
lifecycle). The binding validates the full claim set (config digest, policy,
cap coverage) atomically at start, so an execution whose authorisation does
not cover its reservation never enters running state. Receipts carry identity
and revision semantics (a later fail or revocation overrides a pass) and their
recomputed bounds must agree with the reservation and the reconciled values
before release. The verifier produces a structured, authenticated receipt
(version 1, Ed25519 over canonical receipt bytes) that the consuming boundary
verifies against its own trusted key before recording; the signature and
verifier key persist for the transparency ledger programme. Audit mode checks
the complete recorded execution interval with UTC-timezone discipline. The
migration runner takes an advisory lock so concurrent startups serialise.
Consume-of-authorisation is an accounting control: it does not, by itself,
prevent physical execution replay, which requires enforcement in the execution
environment; claims that suggested otherwise were corrected in code comments
and docs/INTERFACE_MATRIX.md.

## 8. Next steps

1. T1 execution binding (signed worker identity) is now enforced as a mechanism
   (A3); remaining T1 scope: key rotation and attested execution provenance
   (A3.1), which converts authenticity into truth rather than assumption.
2. TLA+ extension: add the frozen incident action to Budget.tla and instance TLC
   with larger constants; keep both explorers in CI.
3. Property-based state-machine tests: run the successors of Section 6's model
   against aorva-store as a model-based test oracle.
4. Receipt chaining (T2) turns Section 4's log composition into a signed artifact
   so T5's auditor procedure is executable by third parties.
