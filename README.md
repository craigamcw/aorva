<p align="center">
  <img src="assets/aorva-logo.png" alt="Aorva logo" width="240">
</p>

# AORVA

**Privacy without exposure.**

Open-source privacy engineering infrastructure for trustworthy AI.

AORVA combines a Rust control plane, Python machine learning adapters, transactional privacy accounting and cryptographically verifiable evidence to support privacy-preserving AI development.

Maintainer: Craig Allan-McWilliams  
Licence: Apache-2.0

## Project status

AORVA is an experimental research prototype with implemented and tested privacy-accounting and controlled-publication mechanisms.

### Implemented capabilities

- Transactional privacy-budget enforcement and concurrent overspend prevention.
- Authenticated execution authorisation and cryptographically signed execution evidence.
- Independent privacy-accountant recomputation using Opacus.
- Controlled artifact publication, revocation, replay and artifact substitution protection.
- Cryptographic transparency ledgers, signed checkpoints and inclusion proofs.
- Crash recovery, durable accounting and separation of service identities and privileges.

## Research and validation

The repository's [research evidence matrix](docs/RESEARCH_EVIDENCE_MATRIX.md) records:

- Historical review-era snapshot: 33 migrations and 92 recorded passing workspace tests.
- Main `d3a6717` ([CI #115](https://github.com/craigamcw/aorva/actions/runs/50320354557)): 40 published migrations and 127 passing workspace tests.
- 752,768 explored model states and 4,277,352 transitions in a bounded exhaustive abstraction.
- 10/10 detected mutations in the recorded model-checking battery.
- Reproducible synthetic-data training experiments, adversarial security regression tests and exploratory performance and concurrency benchmarks.

These are recorded repository results, not newly executed tests or independent certification. See the evidence matrix for the relevant commits, assumptions and reproducibility instructions.

### Fixed randomised-response research profile

The [RR reference mechanism](examples/randomised-response/README.md) has
finite-model and Rust interoperability evidence (main `43eeec0`,
[CI #109](https://github.com/craigamcw/aorva/actions/runs/50277525303)).
Its pinned database profile requires at least 1098612289 epsilon units
(10^-9 each) and zero delta; RR execution remains disabled. The offline
v2 evidence verifier was validated at `d3a6717` ([CI #115](https://github.com/craigamcw/aorva/actions/runs/50320354557)).
Migration 041 adds a restricted settlement and immutable signed-evidence
foundation, while retaining the execution gate and explicitly denying RR
legacy receipt admission and release. An offline v2 receipt and inclusion
auditor adds an explicitly scoped signed-claim verification contract without
enabling database receipt admission, append or publication. Rust also checks passing receipts against an expected settlement and authenticates
signed failures and revocations without artifact access. Migration 042 supplies the authoritative settlement and database clock,
restricts admission to the versioned frame and reuses the existing receipt,
journal, outbox and ledger append authority. The database rechecks expiry for passing receipts after acquiring the publication
and receipt locks. Signed revocations can still arrive after expiry.
Before requesting a start, Rust checks the pinned RR token's exact signed bytes,
worker key, budget and validity window, with no allowance for future issuance.
Migration 043 checks RR issuance and expiry against the database clock under
lock. The legacy digest-only start path refuses this profile.
Migration 044 lets a separately provisioned `aorva_rr_revoker` permanently
deny future RR starts by exact authorisation ID or lowercase worker public key
using `public.revoke_rr_start('auth_id', id)` or
`public.revoke_rr_start('worker_key', key_hex)`. RR starts require READ COMMITTED.
Revocation leaves holds and prior evidence intact.
Migration 045 adds explicit RR uncertainty containment: uncertainty freezes the
shared domain while retaining the full reservation; an explicit charge moves
that hold to spent once and does not thaw the domain. The existing 034/041
execution and release prohibitions remain. Migration 046 adds a private,
version-aware RR release predicate binding the signed frame, digest,
chronology, expiry and prospective start revocation to the existing permit and
egress path. The public `release_check` still explicitly refuses RR; tests
exercise the otherwise existing publication definers only in disposable
harness databases after first proving the production refusal.

Main `8b36a00` ([CI #184](https://github.com/craigamcw/aorva/actions/runs/51101020636),
22 December 2026) passed all five jobs, including 15 Rust RR reference tests,
the cross-language conformance job, binding E2E, security guard, and bounded
formal/temporal model mutation batteries (18/18 and 7/7). This is historical
CI evidence, not a new run of tests.

Current main `f6ed1fa70cfb83e7d4a0c733adeed906b7c77110` passed [push CI #218](https://github.com/craigamcw/aorva/actions/runs/52902475303) on 31 December 2026. All five jobs and decoded logs were inspected: Rust workspace, formal model, RR conformance, security guard and binding E2E. The model reported 1,363,376 states / 7,885,536 transitions with 18/18 mutation detections and 86,728 temporal states with 7/7 detections. The RR job passed cross-language interoperability; binding E2E passed the synthetic verifier and revoked-egress clean-post-state control. These are bounded CI results, not transcript-DP or execution-provenance evidence.

RR execution and release remain disabled.
The [evidence matrix](docs/RESEARCH_EVIDENCE_MATRIX.md)
distinguishes historical tested results from the new contract; this is
not provenance or end-to-end differential privacy.

## Privacy guarantees and limitations

AORVA implements and tests privacy-related protocol invariants under explicitly documented trust assumptions.

Privacy-budget enforcement, authenticated accounting and controlled publication have implementation and validation evidence within the research prototype's defined scope.

End-to-end differential privacy, independently verified execution provenance, external checkpoint witnessing and production-grade security assurance remain outstanding research objectives. Accountant recomputation checks reported parameters; it does not prove that the authorised mechanism was actually executed or that numerical estimates are rigorous upper bounds.

No sensitive real-world data should be processed until independent security review and deployment validation are completed.

## Architecture and specifications

- [Product charter](docs/PRODUCT_CHARTER.md)
- [Privacy model](specifications/PRIVACY_MODEL.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Accounting completeness](specifications/ACCOUNTING_COMPLETENESS.md)
- [Complete-observation transcript model](specifications/TRANSCRIPT_OBSERVATION_MODEL.md)
- [Formal refinement](docs/FORMAL_REFINEMENT.md)
- [Transparency ledger](docs/TRANSPARENCY_LEDGER.md)
- [Acceptance criteria](specifications/ACCEPTANCE.md)
- [Research evidence matrix](docs/RESEARCH_EVIDENCE_MATRIX.md)
- [Prior art](research/PRIOR_ART.md)
- [Reproducibility](docs/REPRODUCIBILITY.md)

## Getting started

Run the Rust workspace tests and bounded model checker:

```bash
cargo test --workspace
python proofs/check_model.py
```

Run the machine learning examples:

```bash
python examples/deep-learning/train.py
python examples/transformer/train.py
```

Run the optional private-training experiment with Opacus installed:

```bash
python examples/private-training/experiment.py --noise 0.8 1.2 2.0
```

Execute the authenticated training and evidence-binding pipeline with Torch, Opacus and a configured `DATABASE_URL`:

```bash
python examples/private-training/run_binding_pipeline.py
```

The SQLx store is available in `crates/aorva-store`; database integration tests require `DATABASE_URL`. See the [reproducibility documentation](docs/REPRODUCIBILITY.md) for environment requirements and validation procedures.

## Research roadmap

The next research milestones focus on:

- Independent privacy-mechanism conformance validation.
- Verifiable execution provenance.
- External transparency-ledger witnessing.
- End-to-end privacy assurance.
- Private transformer training.
- Independent security assessment.

Track progress through the [development roadmap](docs/ROADMAP_V2.md), [issue status](docs/ISSUE_STATUS.md) and [GitHub issues](https://github.com/craigamcw/aorva/issues).

## Licence

[Apache License, Version 2.0](LICENSE).

**AORVA — Privacy without exposure.**
