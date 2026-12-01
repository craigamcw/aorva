# ADR 0001 — Rust control plane, Python training

Status: agreed direction; detailed implementation proposed.

Use Rust for typed policy and accounting protocol; PostgreSQL for authoritative transactions; Python/PyTorch/Opacus for training. Start with a small Rust core and service, not a large workspace of empty crates. HTTP boundary first; defer PyO3. Use existing DP mechanisms rather than hand-rolled cryptography or accountants. Conservative basic composition and full reservation charge in initial release. No raw dataset content in control plane. Formal model follows specification; do not claim proof before verification.

Tradeoffs: two languages and a service increase operational complexity; full-cap charging wastes budget but reduces reconciliation complexity. Revisit when measured usage supports it.
