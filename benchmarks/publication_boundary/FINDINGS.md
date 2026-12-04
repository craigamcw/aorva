# Findings: Publication-Boundary Failure Injection (F11–F13)

Source commit of the runs recorded in `results.json`:
`c0db96b695ec0c9360d2b8df408cd17242be5009` (the research baseline; the
experiments added no implementation changes — the harness lives entirely in
integration tests and this directory). PostgreSQL server 16.4.

All numbers below are the recorded observations of the machine-readable
results file. Positive controls and negative controls assert at the
authoritative boundary; refusal strings are asserted verbatim so an
unrelated authentication or database error can never count as enforcement.

## 1. What the experiments establish

- **The commit-before-forwarding discipline is load-bearing and correct.**
  With the authoritative egress inside an explicit transaction, rolling back
  before any forwarding leaves ZERO external bytes and zero durable records
  (F11-B, F12-A): no disclosure row, no `artifact_egress` row, permit
  consumption reverted, accounting (`held_e/held_d, spent_e/spent_d`)
  unchanged.
- **The authoritative boundary is the single point of eligibility.** With an
  intervening revocation committed BEFORE any egress attempt, the original
  permit's disclosure is refused with the policy reason `receipt CHANGED
  since the permit was issued` — under the restricted egress identity, in
  autocommit and inside an explicit transaction (F13-A). The receiver sees
  zero bytes, no new disclosure record is created, the permit stays
  unconsumed, and the accounting charge is unchanged.
- **Partial delivery is never confirmed delivery.** Interrupting mid-transfer
  after a committed egress leaves the lifecycle at `transfer_started`; the
  7-byte prefix is recorded as received evidence, confirmation is absent,
  and the privacy expenditure is not refunded (F12-C, F11-C).
- **Post-delivery revocation cannot retract delivered bytes.** After a fully
  confirmed delivery, a subsequent revocation keeps the receiver's bytes
  (digest unchanged), keeps the historical disclosure records intact, refuses
  further disclosure attempts (the consumed permit for single-use reasons;
  a fresh permit is refused at the authorisation-point release policy
  itself), and leaves the accounting charge unchanged (F13-C).
- **The single-transaction discipline of the untrusted caller is exactly
  what protects the boundary** (F11-A): an intentionally unsafe comparator
  that forwards BEFORE committing can leave external bytes with NO durable
  disclosure record — which is the documented reason the trusted egress
  service must only transmit from its own committed state. No
  production-facing interface carries this pattern; it exists solely as the
  unsafe baseline for this comparison.

## 2. What the experiments do NOT establish

- The complete authenticated training lifecycle (the workloads are seeded
  administratively; publication semantics only). The full authenticated
  chain is exercised by `run_binding_pipeline.py`.
- Production deployment posture: no network reachability, adversary-capable
  egress service, or multi-tenant threat modelling is assumed here (see
  `docs/THREAT_MODEL.md` for those assumptions).
- Reconciliation behaviour past the `artifact_egress` horizon: resolving the
  `transfer_started` state to `potentially_disclosed` by the 15-minute
  reconcile path is documented by the migration and existing tests, but is
  not re-observed here (the experiments never wait out a horizon).

## 3. Which publication claims remain supported

- "The authoritative database decision is a commit-atomic event: external
  transmission either follows a committed disclosure or shares nothing." —
  supported (F11-B, F12-A, F13-A).
- "Receipt change (revocation) blocks egress at the authoritative boundary
  with an explicit policy reason and no permit consumption." — supported
  (F13-A, F13-C for subsequent attempts).
- "Partial physical delivery is never upgraded to confirmed delivery by the
  database." — supported (F12-C).
- "The privacy accounting charge is monotone: publication failure, partial
  delivery and post-delivery revocation do not refund it." — supported
  (F12-A/B/C, F13-A/B/C accounting snapshots).

## 4. Does P9 require a narrower interpretation?

P9 (the trusted-egress-service clause) requires the **decision-linearisation**
wording, not "continuous eligibility": linearisability is at the authoritative
commit, continuous eligibility is NOT what the implementation provides.

## 5. Authoritative commitment vs physical transmission

The two are distinct events. The authoritative commit is
linearisable, audited and permit-consuming; it is necessary but not
sufficient. The experiments demonstrate a window (F12-B, F13-B) in which the
database already represents the artifact as disclosed while no bytes have
physically moved (F12-B), and in which a permitted-by-history physical
transmission completes after an intervening revocation (F13-B).

## 6. Residual trusted-service assumptions

- The egress service is the sole component with the byte-path authority
  (`record_model_disclosure`, `confirm_egress`), and the trust root is
  configuration of that service.
- The egress service must be trusted, per the documented design, to transmit
  only from its own committed state and to report only the external receipts
  it actually received. F13-B (and F11-A) show that a service violating this
  trust duty cannot be corrected by an additional database-side check that
  merely simulates it.

## 7. Suggested manuscript wording (grounded in the observed results)

"The privacy accounting system enforces the publication boundary through
the authoritative database commit rather than the state of the physical
transmission. We empirically characterise this boundary: a rollback of the
authoritative transaction removes all durable disclosure state before any
external bytes have been transmitted; a committed disclosure durably
records the potential for disclosure even if the external transfer never
starts or is interrupted mid-flight, in which state the delivery is
neither confirmed nor refunded; an intervening revocation is enforced
exactly at the authoritative decision point and cannot affect an already
committed disclosure, whose post-commit physical transmission, if any,
remains a property of the trusted egress service rather than of the
database. The guarantee is decision-linearisable in the authoritative
commit, not continuously enforced across physical byte transmission."

## Observed results summary

| Scenario | Classification | Receiver bytes | Permit | Lifecycle | Verdict at end |
| -------- | -------------- | -------------- | ------ | --------- | -------------- |
| F11-A | OBSERVED_LIMITATION | 32 (unsafe: pre-commit) | unconsumed (rolled back) | absent | pass |
| F11-B | PASS | 0 | unconsumed | absent | pass |
| F11-C | PASS | 32 (full, digest match) | consumed | confirmed_delivery | pass |
| F12-A | PASS | 0 | unconsumed | absent | pass |
| F12-B | OBSERVED_LIMITATION | 0 | consumed | transfer_started | pass |
| F12-C | PASS | 7 (prefix) | consumed | transfer_started | pass |
| F13-A | PASS | 0 | unconsumed | absent | pass |
| F13-B | OBSERVED_LIMITATION | 32 (full, post-commit) | consumed | confirmed_delivery | pass |
| F13-C | PASS | 32 (full, pre-revocation) | consumed | confirmed_delivery | pass |

The accounting `held`/`spent` values were identical before and after every
scenario. The seeded exposure charges 8,000,000,000 epsilon and
6,000,000,000,000 delta against `population-v1` (the authoritative
settlement's own held-to-spent movement, seeded administratively), and no
publication-failure path in this suite ever refunded or duplicated any of
it. The F11-B / F12-A / F11-A rollbacks also reverted the in-flight `held`
reservation without any residue.
