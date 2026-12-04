# Publication-Boundary Failure Injection (F11–F13)

Research sprint against the frozen authoritative implementation at the
research baseline `c0db96b695ec0c9360d2b8df408cd17242be5009` (127 commits,
33 published migrations). These experiments establish empirically what the
publication boundary guarantees under transaction rollback, interrupted
external delivery and intervening revocation — and where the boundary sits
between an authoritative database decision and physical artifact
transmission.

## What is here

| Path | Contents |
| ---- | -------- |
| `results.json` | Machine-readable per-scenario rows (one row per scenario, keyed by scenario id; reruns preserve sibling rows). |
| `FINDINGS.md` | The research findings report and manuscript wording. |
| Harness | `crates/aorva-ledger/tests/integration.rs`, test `publication_boundary_experiments`. |

## How to run

```sh
cargo test -p aorva-ledger --test integration publication_boundary_experiments
```

with `DATABASE_URL` set to a disposable PostgreSQL 16 cluster (the same
contract as the rest of the workspace's live-store suite). The test fails
closed when the cluster is missing: this suite never reports a silent skip
as a pass.

## Experimental architecture

- One fresh disposable database per scenario via the shared test-resource
  lifecycle (lease-registered, expired leases collected by the delayed
  sweep).
- A separate **python3 receiver process** over loopback TCP: length-framed
  chunks, per-frame cumulative ACKs, a final `RECV <bytes> <sha256>` line.
  All synchronisation is blocking pipe/socket reads — deterministic
  barriers, no timing sleeps.
- An **experimental adapter** in the test drives the disclosure function
  inside its own explicit transaction and chooses the commit/forward/
  rollback order per scenario.
- **Restricted service identities** per migration 033's isolated grant
  matrix: acceptance through `aorva_authenticator`, permit issuance through
  `aorva_publish`, disclosure *and* confirmation through `aorva_egress`.
- Administrative credentials touch only fixture provisioning,
  verifier-signed receipt recording, and read-only post-state inspection.

## Disclosure

The committed workloads in this suite are **seeded administratively**
(direct INSERT of a committed workload and its committed accounting event;
the revocation receipts are recorded through the store's signed-receipt API
under an administrative session with authenticated content). The
experiments therefore **isolate publication semantics** and do **not**
validate the complete authenticated training lifecycle. The complete
lifecycle is exercised by `examples/private-training/run_binding_pipeline.py`.

## Scenarios

| ID | Question | Classification |
| -- | -------- | -------------- |
| F11-A | Can external receipt coexist with no durable disclosure records? | OBSERVED_LIMITATION (unsafe comparator) |
| F11-B | Does the commit-before-forwarding discipline roll back cleanly? | PASS |
| F11-C | Does a committed egress + confirmed delivery behave as documented? | PASS |
| F12-A | Interrupted before the authoritative commit: any trace? | PASS |
| F12-B | Interrupted after the commit, before forwarding: what does the durable state say? | OBSERVED_LIMITATION (conservative bookkeeping) |
| F12-C | Interrupted mid-transfer: is the partial delivery recorded as confirmed? | PASS |
| F13-A | Revocation before egress: is the original permit refused for the policy reason? | PASS |
| F13-B | Revocation after the egress commit, before forwarding: can bytes still be delivered? | OBSERVED_LIMITATION (decision-linearisation guarantee) |
| F13-C | Revocation after confirmed delivery: retraction, records, refund? | PASS |

`results.json` carries the outcome evidence for each row: transaction
ordering, commit/rollback result, receiver byte count and digest, permit
state, disclosure record counts, egress lifecycle state, effective receipt
verdict, accounting held/spent before and after, plus the verbatim refusal
reasons where applicable.
