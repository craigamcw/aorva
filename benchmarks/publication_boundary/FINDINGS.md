# Publication-boundary findings — historical observations, corrected interpretation

The tracked `results.json` belongs to the original harness (`pubex-harness-v1`), run against the frozen implementation baseline `c0db96b695ec0c9360d2b8df408cd17242be5009` on PostgreSQL 16.4. It is preserved for provenance. Review 27 identified causal-isolation and assertion gaps; the corrected harness (`pubex-harness-v2`) requires a new targeted run before its outcomes can be cited. The table below reports historical recorded data, not newly verified findings.

| Scenario | Historical classification | Receiver bytes | Permit | Lifecycle | Effective verdict |
| --- | --- | ---: | --- | --- | --- |
| F11-A | OBSERVED_LIMITATION | 32 | unconsumed | absent | pass |
| F11-B | PASS | 0 | unconsumed | absent | pass |
| F11-C | PASS | 32 | consumed | confirmed_delivery | pass |
| F12-A | PASS | 0 | unconsumed | absent | pass |
| F12-B | OBSERVED_LIMITATION | 0 | consumed | transfer_started | pass |
| F12-C | PASS | 7 | consumed | transfer_started | pass |
| F13-A | PASS | 0 | unconsumed | absent | revoked |
| F13-B | OBSERVED_LIMITATION | 32 | consumed | confirmed_delivery | revoked |
| F13-C | PASS | 32 | consumed | confirmed_delivery | revoked |

## Interpretation and limits

- The v1 harness used independently available fixture bytes as the sender's payload; the observed receiver bytes cannot alone establish causal origin from the restricted egress function. In particular F13-B ignored returned bytes and did not assert confirmation success. F13-C did not assert fresh-permit refusal. v2 addresses these gaps; its observations are pending.
- The recorded F13-A refusal is `disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued`; the recorded post-state has no disclosure and an unconsumed permit. The v2 negative control must assert this exact reason and check the actual post-state.
- A caller with egress authority can obtain bytes within an uncommitted transaction. A correct trusted service must not forward externally until successful commit acknowledgement. F11-A is an intentionally unsafe comparator; it is not a production-facing API or a model of a trusted service.
- After a committed egress and before any forwarding, the durable state can be `transfer_started`. That is conservative bookkeeping, not evidence of external byte receipt and not a protocol defect. The horizon reconciliation path was not exercised.
- Eligibility is evaluated at the authoritative egress decision under the protocol's locking and transaction assumptions. A revocation ordered after that decision is not guaranteed to prevent subsequent forwarding of already-authorised bytes. The current protocol does not establish continuous eligibility at the moment of every physical byte transmission. This narrows the implementation-level interpretation of P9; the core and formal model are unchanged in this sprint.
- Partial transfer is unconfirmed in the cooperative adapter because it does not request confirmation. The database does not independently verify external receiver completeness. Confirmation and physical delivery are distinct.
- Before/after held exposure in the historical snapshots is zero. The workload is already committed; the seeded spent exposure is unchanged. There is no in-flight reservation refund or rollback of a held reservation in these experiments.
- The fixtures are administratively seeded synthetic artifacts and signed receipts are recorded by an administrative session. Explicit rollback and controlled disconnect are simulated interruptions, not actual process death. No training, independent external reproduction, production deployment or general network adversary claims follow.

## Candidate manuscript wording

The publication protocol checks eligibility when making the authoritative egress decision and records potential disclosure durably before a trusted adapter forwards externally. The guarantee does not require continuous eligibility during subsequent physical transmission. Confirmation is service-reported, not independently witnessed. Publication failures do not refund the previously settled charge. These are protocol-scope statements; corrected empirical evidence must be reported separately after the v2 experiment is successfully executed.
