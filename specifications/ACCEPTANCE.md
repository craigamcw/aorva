# Acceptance matrix — proposed

| ID | Test | Expected result |
|---|---|---|
| T01 | Reserve at exact epsilon and delta caps | Accepted |
| T02 | Exceed either cap by one quantum | Denied |
| T03 | Negative, NaN, overflow, delta >= 1 | Denied |
| T04 | 100 concurrent unique requests with capacity for 10 | Exactly 10 accepted; invariant holds |
| T05 | Identical idempotency key and payload repeated | One reservation |
| T06 | Same key different payload | Conflict |
| T07 | Cancel races start | At most one transition succeeds; no unsafe refund |
| T08 | Crash after start | Reservation retained; release denied |
| T09 | Final bound above cap | Incident; release denied; freeze new starts |
| T10 | Dataset version changes | Same domain spend retained |
| T11 | Unknown population overlap | Reject registration/workload |
| T12 | Checkpoint digest or policy mismatch | Release denied |
| T13 | Publication fails after charge | Charge retained; safe identical retry |
| T14 | Worker reports unsupported privacy unit | Denied |
| T15 | Database unavailable | No new authorization |
| T16 | Public baseline and DP training | Reproducible reports with observed results |
| T17 | Attempt external checkpoint export | Denied in controlled deployment; advisory-only if not enforced |
| T18 | Policy cap reduction below spent+reserved | Reject change |

In-memory unit tests locally cover T01-T06 and T09; the public side of T16 (baseline and DP reports) is reproduced under examples/; all other cases unexecuted. These are release criteria. Property-based state-machine tests and real PostgreSQL integration tests required; in-memory mocks alone insufficient.
