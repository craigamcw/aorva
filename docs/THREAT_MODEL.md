# Threat model — initial draft

Assets: protected data, checkpoints, gradients, accounting state, policy, credentials and evidence. Adversaries: unauthorized API clients, buggy adapters, competing jobs, replay, crashes and malicious external consumers. Trusted: operator, database, worker environment, accountant, release storage and identity provider. Compromised trusted components and host side channels are not solved by MVP.

| Threat | Required control | Residual risk |
|---|---|---|
| Concurrent overspend | Atomic domain transaction | DB compromise or incorrect isolation |
| Duplicate start | Unique execution authorization and idempotency | Worker violates contract |
| False domain separation | Single shared population; reject unknown overlap | Operator misclassification |
| Forged accountant evidence | Trusted authenticated adapter, bound configuration | Adapter bug or malicious worker |
| Intermediate leakage | Restricted storage, network and logging; no raw gradients outside boundary | Host compromise, side channels |
| Checkpoint substitution | Digest binding, immutable object reference, controlled export | External storage bypass |
| Crash after publish | Charge before export; never refund on ambiguous state | Availability loss |
| Numerical understatement | Checked fixed point and conservative validated conversion | Upstream numerical error |
| Sensitive telemetry | Public metadata only; separately account data-derived outputs | Accidental disclosure |

A prototype that lacks controlled storage must describe its release gate as advisory only. No sensitive real data until independent review and deployment validation.
