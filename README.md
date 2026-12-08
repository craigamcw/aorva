<p align="center">
  <img src="assets/aorva-logo.png" alt="Aorva logo" width="240">
</p>

# aorva

Privacy without exposure.

Experimental open-source privacy engineering infrastructure for trustworthy AI. Rust control plane, Python ML adapters. Maintainer: Craig Allan-McWilliams.

Status: research in progress. 35 forward-only migrations (accounting core, receipts, transparency ledger, controlled publication), a formal model at proofs/check_model.py (18/18 mutants detected), a store integration suite of 46 tests and a ledger integration suite of 38 tests; the authoritative enforcement and its evidence live under crates/, storage/ and docs/ — the implemented guarantees and their negative tests are catalogued in docs/INTERFACE_MATRIX.md and docs/RESEARCH_EVIDENCE_MATRIX.md. Licence: Apache-2.0. AI-assisted development, subject to maintainer review and iterative external review.

Read [charter](docs/PRODUCT_CHARTER.md), [privacy protocol](specifications/PRIVACY_MODEL.md), [prior art](research/PRIOR_ART.md), [threat model](docs/THREAT_MODEL.md), [acceptance tests](specifications/ACCEPTANCE.md), the [roadmap](docs/ROADMAP_V2.md), the [accounting completeness note](specifications/ACCOUNTING_COMPLETENESS.md), the [claims-to-evidence matrix](docs/RESEARCH_EVIDENCE_MATRIX.md) and the [reproducibility instructions](docs/REPRODUCIBILITY.md).

## Getting started

Start with [issue status](docs/ISSUE_STATUS.md). Run `cargo test --workspace`, `python proofs/check_model.py`, `python examples/deep-learning/train.py` and `python examples/transformer/train.py`. Optional private experiment: install Opacus, then `python examples/private-training/experiment.py --noise 0.8 1.2 2.0`. Full execution-binding chain with a real run (needs torch + opacus + DATABASE_URL): `python examples/private-training/run_binding_pipeline.py`. Executed baselines (torch 2.15.0+cpu, opacus 1.6.0, seeds 42-44): accuracy 0.95/0.94/0.89 at epsilon approx 8.7/3.8/1.7 (accountant estimate, RDP); results in `examples/*/*.json`. The SQL layer is accessible through a thin SQLx store (`crates/aorva-store`, tests require `DATABASE_URL`); the release boundary remains a decision check, not an enforcement service.
