# Issue-by-issue status — 1 December 2026

All issues remain open; maintainer review and publication pending.

| Issue | Delivered | Remaining |
|---|---|---|
| 1 | Charter, scope and rollout | Maintainer review, adoption |
| 2 | Prior art and privacy model drafts | Deep literature review, accountant numerical bounds |
| 3 | Rust budget types (compiled; 5/5 local tests) | Domain metadata and validation |
| 4 | Rust state machine; uncertain charge distinguished from successful commit (compiled; local tests pass) | Execution binding |
| 5 | PostgreSQL schema/functions reference | SQL execution, Rust/SQLx service, concurrency and crash tests |
| 6 | Synthetic classification and training lab | Local reference implementation and Fashion-MNIST |
| 7 | Opacus example | Install/run, validate assumptions and integrate trusted worker |
| 8 | SQL digest/config/policy decision check | Real evidence validation and controlled publication |
| 9 | Baseline experiment script (results sandbox-only, not in repo) | Reproducible in-repo results, private runs, controlled comparison |
| 10 | Quickstart and CI draft | CLI/service, CI execution, release gate |
| 11 | Tiny causal transformer script (sandbox-only execution) | Reproducible in-repo run; private training and memorisation experiments |
| 12 | TLA+ draft and bounded Python exploration | TLC run, proof, PET integrations |

No release. No sensitive data. No claims of proven DP, production safety or complete mediation. Verified locally (rustc 1.100.1): cargo tests 5/5, clippy clean, rustfmt clean; abstract checker re-run (218 states, 432 transitions). PostgreSQL, TLC, Opacus and PyTorch remain unvalidated in this environment.
