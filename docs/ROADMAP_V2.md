# aorva roadmap v2 — 2026-12-02

Status of this document: planning artifact, not a release. Everything in it inherits the
repo's honesty language: design draft, no implemented or validated privacy guarantees,
accountant epsilon figures remain untrusted inputs until execution binding exists.

## Position

aorva builds the missing layer between privacy mechanisms and trust: accounting as a
distributed-systems problem. Concretely, a fail-closed privacy-budget state machine
(Rust core, PostgreSQL-persisted, SQLx access, Python/Opacus adapters) whose enforcement
events produce independently verifiable evidence. Companion project to raucle, which
proves what an agent did; aorva books what that proof cost.

## Landscape check (2026-12-02 arXiv/CT-log sweep)

The neighbouring literature splits cleanly, and the seam holds:

- Budget-as-resource line: Privacy Budget Scheduling (arXiv:2106.15335, 2021, the
  PrivateKube journal version), DPack (arXiv:2212.13228, 2022), fairness-oriented
  allocation (arXiv:2204.12903, 2022). Scheduling and allocation questions; none model
  persistence, concurrency, crash recovery or reconciliation evidence.
- Mechanism/theory line: Adaptive Privacy Budgeting (arXiv:2601.10866, Liang and Yi,
  2026) and A Privacy Budgeting Framework for Online Experimentation
  (arXiv:2608.19944, 2026) are both 2026 and neither is a systems account: the first is
  an algorithmic framework that adapts spend to observed outputs for savings; the second
  is an experiment-design/economics framing for firm-wide A/B budget allocation. Both are
  relevant future inputs; neither ships fail-closed transactional accounting.
- Proof-of-training is hot in zero-knowledge form: ZKBoost (arXiv:2602.04113, 2026),
  zkUnlearner (arXiv:2509.07290, 2025), PoTS backdoor detection (arXiv:2510.15106, 2025),
  blockchain ZKP federated learning (arXiv:2503.13255, 2025) and hardware-level compute
  governance (arXiv:2604.04712, 2026). These prove mechanisms with expensive cryptography.
  aorva's ledger targets the complementary trust model: auditor-verifiable accounting
  evidence (cheap, linkable) regardless of which mechanism ran.
- Transparency-log literature is entirely about the security of certificate-transparency
  logs themselves (for example anomaly detection, arXiv:2405.05206, 2024). No published
  work applies append-only transparency logs to AI model releases or privacy-budget
  receipts was found in this sweep.
- Compliance-first platform design appears once, as a healthcare position paper
  (arXiv:2608.06112, 2026); formal evidence-artifact relations for regulatory claims
  were not found.

Verdict: the two research programmes below remain open as of this sweep. Nearest work
will be re-checked before any submission.

## Tracks

### T1. Execution binding (in progress)

Bind an Opacus accountant report to the reservation that produced it: authenticated
worker, content-addressed evidence, reconciliation against actually-observed steps.
The store layer is live (commit ce99c52: schema executed on PostgreSQL 16.4, live
tests in CI, 100-task concurrency admits exactly 10, crash tests fail closed, release
gate decision checks negative-tested). Execution binding landed 2026-12-02 (commit
22911d1+): operator-signed start tokens, worker-signed canonical evidence, reconcile
through the verified chain, and a cross-language verifier that recomputes the epsilon
estimate from the evidence parameters alone (exact match on the recorded Opacus run).
The production adapter (run_binding_pipeline.py) now produces the chain in CI
(binding-e2e job): real Opacus training, worker-signed evidence, store-verified
reconcile, independent recomputation.
Done when (met 2026-12-02): the production adapter produces the chain in CI.
What remains: token expiry and rotation; checkpoint digests from controlled
storage.

### T2. Compliance receipts (regulatory article -> predicate -> signed artifact)

Machine-verifiable bridge: control predicates mapped to GDPR Art. 25/30, EU AI Act
Art. 26(6) logging, HIPAA expert determination and ISO/IEC 27701 controls; every claim
in a compliance report derivable from collected evidence artefacts, never from
assertions. Prototype the schema and one article end-to-end. Done when: a report
generator emits a receipt set that a verifier tool recomputes and each citation is an
enforcement event, not prose.

### T3. Purpose limitation, lineage and retention as accounting events

The `policy` column becomes a purpose boundary: jobs runnable only under bound policy
versions; retention expiry raised as a first-class accounting event; classification-
driven budget inheritance for discovered sensitive datasets. Links raucle's per-receipt
purpose field to aorva's budget enforcement. Done when: policy mismatch at reconcile
fails closed with evidence, and retention expiry consumes or releases budget visibly.

### T4. Transparency ledger for model releases

CT-style append-only log of budget receipts bound to artifact digests; third-party
verification with the same trust model as raucle's evidence bundles (self-hosted keys,
offline checking). Positioned against the ZK proof-of-training line above as the
accounting-evidence complement, not a competitor. Done when: an independent verifier
rebuilds the ledger from log and checkpoints alone and detects any tampering attempt.

### T5. Private measurement over the accounting plane

DP-aggregated fleet queries (budget utilisation, incident rates) that expose fleet
insights without tenant-level exposure. Small, useful, demonstrates the gate dogfooding
its own discipline. Done when: the fleet query answers with a DP guarantee and the
queries themselves are receipted.

### T6. Formal assurance

Extend proofs/Budget.tla and proofs/check_model.py toward the two programmes below;
mechanise invariants in Lean or continue the TLA+ route once TLC is runnable.
Current formal state: the abstract model is freeze-aware (338 states / 672 edges /
120 frozen states) and the accounting completeness working note
(specifications/ACCOUNTING_COMPLETENESS.md) states the theorem set, the failure map
and assumptions A1-A6.
Done when: the concurrency invariant and freeze closure are machine-checked
properties over the full reachable space, not just spot tests.

## Research programmes (Oxford/Cambridge-shaped)

### Programme 1. Fail-closed accounting: completeness of privacy-budget state
machines under failure

Claim to establish: a state machine with uncertainty conversion and conservative
charging yields no unaccounted exposure under crash, ambiguity and partial evidence,
and the realised-spend bound composes with RDP so an auditor can verify composition
from logs alone. Nearest work: the budget-scheduling line (2106.15335, 2212.13228)
does allocation, not completeness; the 2026 budgeting papers (2601.10866, 2608.19944)
do savings and experiment economics, not failure semantics. Target venue: PETS or
CSF as a first step, DPhil-shaped as a programme.

### Programme 2. Audited composition: soundness of compliance receipts

Claim to establish: a soundness relation for compliance reports, every claim derivable
from collected evidence, with a completeness check for what evidence would be missing;
applied to GDPR/Art. 26(6)/expert determination mappings. Nearest work: one
compliance-first platform position paper (2608.06112) and a 2020 GDPR document-
automation roadmap (arXiv:2012.12718); neither defines an evidence relation. Target
venue: PETS/USENIX Security; engineering form lands as T2.

## Sequence

December 2026: T1 signed worker + evidence chain; T2 schema prototype; P1 write-up
in repo as a working note (specifications/ACCOUNTING_COMPLETENESS.md, next).
January 2027: T3 policy-bound reconcile; T4 ledger prototype against raucle's
transparency-anchor work. T5/T6 after T1-T4 stabilise.

Constraints inherited from the charter: public or synthetic data only until deployment
validation; no release without acceptance tests and security review; AI assistance
disclosed; no automated commits or co-author trailers.
