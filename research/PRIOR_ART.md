# Initial prior-art review — 2026-12-01

Scope: public project documentation and paper landing pages; not an exhaustive systematic review or independent code audit.

| Reference | Finding | Design implication |
|---|---|---|
| [NIST SP 800-226](https://csrc.nist.gov/pubs/sp/800/226/final) | Evaluation of DP guarantees | Explicit privacy unit and assumptions |
| [OpenDP privacy filters](https://docs.opendp.org/en/stable/api/user-guide/combinators/privacy-filters.html) | Existing budget-limiting composition interface | Do not claim invention of privacy filters |
| [Opacus PrivacyEngine](https://opacus.ai/api/privacy_engine.html) | Private training and accountant integration; sampling and secure mode configurable | Pin version, validate sampling and randomness configuration |
| [PrivateKube, OSDI 2021](https://www.usenix.org/conference/osdi21/presentation/luo) | Privacy as a scheduled resource | Compare shared budget allocation and non-replenishment |
| [DPack](https://www.cs.columbia.edu/~junfeng/papers/dpack/) | Efficiency-oriented privacy scheduling | Defer scheduling optimization |
| [Rogers et al., 2016](https://arxiv.org/abs/1605.08294) | Adaptive privacy filters and odometers | Avoid naïve adaptive accounting claims |
| [Whitehouse et al., 2023](https://proceedings.mlr.press/v202/whitehouse23a.html) | Fully adaptive composition | Future theoretical review |
| [Abadi et al., 2016](https://arxiv.org/abs/1607.00133) | DP-SGD: per-example gradients, clipping and noise, moment accountant | Validate accountant behaviour and sampling assumptions; sum reduction requires care |
| [Mironov, 2017](https://arxiv.org/abs/1702.07476) | Rényi DP composition; basis of the Opacus rdp accountant | Treat epsilon estimates as accountant outputs to validate, not guarantees |

Hypothesis: a portable control plane for training and controlled release may offer useful integration value. Novelty unproven. Next: review full papers, compare APIs and threat models, investigate Tumult, Google DP and model registry integrations, collect user feedback.

## Experiment plan
Fashion-MNIST public dataset; fixed train/test split, small CNN, fixed architecture and training schedule, baseline versus Opacus configurations. At least three seeds if compute permits; report all runs, accuracy mean and variation, wall time, memory where measured, achieved epsilon at declared delta, clipping/noise/sampling and versions. No sensitive dataset. Do not reuse deterministic experimental randomness as a production security guarantee. Test set treated as public for experiment; private validation would require accounting. Pre-register budget targets and avoid reporting synthetic values as results.

## Learning evidence
Maintainer writes and explains baseline training loop, backpropagation and attention independently. Record decisions and AI assistance. Research notes distinguish derived math, observed measurements and untested hypotheses.

Tumult Analytics describes a session-wide privacy budget and protected changes per sensitive table: https://docs.tmlt.dev/analytics/latest/topic-guides/privacy-promise.html . This further limits any novelty claim for aorva. Opacus API docs: https://opacus.ai/api/privacy_engine.html . The prototype uses sum reduction for private training and its accountant estimates require validation before any authorization.
