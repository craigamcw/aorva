# Comparative ablation threat model

## Assets and trust boundaries (unchanged from frozen Aorva)

- The trusted verifier service authenticates receipts (Ed25519, trust-root
  keys from configuration). The SQL boundary enforces the admission
  conditions it can check; it does NOT verify signatures.
- Controlled artifact storage returns model bytes only through the
  restricted egress identity.
- The privacy accounting (held/spent exposure) is the accounting asset the
  mechanisms protect.

## Adversaries exercised by the ablation scenarios

| Adversary | Scenario | The mechanism that stops them (FULL) |
|---|---|---|
| A worker under-reporting exposure after ambiguous execution | C01 | conservative settlement (charges the reserved bound) |
| A crash/interruption between acceptance and durable obligation | C02 | atomic receipt + obligation creation |
| An operator freezing/withdrawing eligibility after a permit was issued | C03 | the disclosure-point eligibility re-check |
| A verifier issuing a stale-dated adverse against a monotone frame | C04/C05 | retained refusals (policy S7) + supersession |

## What the study deliberately does NOT cover

- End-to-end cryptographic verification of ablated paths: the ablation
  overlays act on disposable databases only; signature verification
  remains a trusted-service assumption (documented residual).
- Network-level delivery interruption beyond the ledger delivery boundary
  (the publication fixtures cover physical-transfer conservatism
  separately; the ablation isolates the LEDGER obligation).
- Performance: no throughput/latency claims are made from these
  correctness experiments.

## Ablation isolation guarantees

- Overlays are applied by the harness ONLY to fresh disposable databases
  registered in the shared test registry (ownership before visibility,
  single destructive teardown, inventory before/after every run).
- The repository's authoritative migration definers are never modified on
  disk by the study; the overlays ship as data files under
  research/comparative/ablations/.
- Ablated configurations are not selectable in production code paths
  (no configuration flags, no deployable interfaces).
