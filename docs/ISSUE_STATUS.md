# Sprint 0-1 closure record — 2 December 2026

All 12 initiation issues were closed on maintainer adoption of the baseline. Evidence: commit 76353fd (Rust core compiled, cargo tests 5/5, clippy and rustfmt clean, specifications), commit for executed results (see git log: "test: execute Python examples"), CI "Reference checks" green. Outstanding acceptance items are consolidated in the v0.2 roadmap issue rather than silently dropped.

| Issue | Disposition | Delivered evidence | Outstanding (roadmap) |
|---|---|---|---|
| #1 charter | Completed, personas outstanding | PRODUCT_CHARTER (outcome, scope, non-goals, delivery map), THREAT_MODEL risk register, ACCEPTANCE criteria | User personas |
| #2 privacy model | Completed, full-paper review outstanding | PRIOR_ART: OpenDP, Opacus, PrivateKube, DPack, Tumult, NIST, Abadi, Mironov; PRIVACY_MODEL unit/adjacency/composition | Deep literature review |
| #3 domain types | Completed in reference scope | lib.rs types + invariants; boundary tests; cargo test 5/5 | Deeper validation |
| #4 state machine | Completed in reference scope | transitions, idempotency, uncertain charging, over-cap freeze, invariant under mutex | Execution binding |
| #5 persistence | Executed | schema.sql executed on 16.4; crates/aorva-store SQLx service; live concurrency/crash/idempotency tests | Authentication, roles, artifact storage, deployment validation |
| #6 deep learning lab | Partial | three-seed baseline.json (torch CPU), reproducible | Fashion-MNIST, written derivations |
| #7 Opacus adapter | Completed | baselines.json: rdp/Poisson/clipping/delta/unit recorded; baseline comparison executed | Trusted worker integration |
| #8 release gate | Decision checks executed | release_check negative matrix passed live (wrong artifact/config/policy, uncommitted, frozen) | Controlled publication/storage layer behind the decision |
| #9 benchmark | Completed, memory metrics outstanding | configs + actual results + variance (3 seeds), reproducible | Memory metrics, pre-registered comparison |
| #10 quickstart | Partial | README quickstart, CI + PostgreSQL service green, security docs, honest status | CLI wrapper over the store; release still gated |
| #11 transformer | Completed for v0.1 portion | executed decoder, causal-prefix test passed | Private training + memorisation experiments |
| #12 assurance | Partial | TLA+ draft; freeze-aware checker (338/672, 120 frozen); accounting completeness note (specifications/ACCOUNTING_COMPLETENESS.md) | TLC run, PET research (Flower, OpenDP, MPC, HE, TEE) |

Not claimed anywhere: production certification, proven end-to-end DP, PostgreSQL or TLC validation, memory metrics, release.
