# Product charter — draft 0.1 (2026-12-01)

Owner: Craig Allan-McWilliams. Repository: craigamcw/aorva.

## Outcome
Enable an ML engineer to reserve privacy expenditure, run a private training workload and obtain a controlled release decision without writing their own shared accounting service.

## Scope
Single trusted operator, one privacy population per workload, immutable population identity, conservative basic composition, PostgreSQL authoritative state, Rust API, Python Opacus example. Public/synthetic data only. A baseline classifier and reproducible private-training comparison. No claim of production readiness.

Non-goals: user-level training without validated contribution bounds, arbitrary overlapping domains, custom DP mechanisms, federated training, distributed consensus, cryptographic attestation or automated legal compliance.

## Success criteria
A fresh installation can reproduce the example; an invalid or over-budget request fails closed; concurrent transactions preserve both budget dimensions; uncertain failures remain charged or reserved; artifacts cannot be exported through the controlled release interface without matching evidence. Demonstrate limitations and publish measured results rather than targets as findings.

## Delivery
#1 charter; #2 privacy model and prior art; #3 typed domain; #4 state machine; #5 persistence; #6 independently written baseline; #7 private training; #8 release boundary; #9 benchmark; #10 quickstart and release; #11 transformer stretch; #12 assurance stretch.

## Governance
Maintainer approves specifications and commits. AI assistance disclosed; no automated commits or co-author trailers. Use local verified Git identity. Accept external feedback via issues; external contributions policy remains for owner decision. Release only after acceptance tests and security review; December is a target, not a deadline overriding correctness.
