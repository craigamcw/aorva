# Comparative ablation protocol

Frozen research revision: `da957f997765e32a163a5f7b95a5fa00a6159468`
(branch `research/comparative-failure-resilience`). Author: Craig
Allan-McWilliams.

## 1. Scope

A controlled research-only ablation study. Five configurations:

| Configuration | Mechanism removed | Overlay |
|---------------|-------------------|---------|
| FULL | none (frozen Aorva) | — |
| A1 | conservative settlement (the ambiguous path charges the reserved bound) | `ablations/A1.sql` (transition_job) |
| A2 | atomic durable ledger-obligation creation (the receipt + obligation land in one committed transaction) | `ablations/A2.sql` (admit_signed_receipt) |
| A3 | the current-eligibility re-check at the egress/disclosure point (receipt-hash binding PRESERVED) | `ablations/A3.sql` (record_model_disclosure) |
| A4 | stale-adverse retention (receipt ordering, evidence maturity, frame binding and signature-verified ingestion PRESERVED) | `ablations/A4.sql` (admit_signed_receipt + release_check) |

Isolation: each ablation is an SQL overlay applied as an administrative
stand-in to a fresh disposable registry-tracked database by the harness.
No overlay is a production configuration option, none ships a deployable
interface, and the repository's authoritative definers (migrations
001-039) are untouched by any run.

## 2. Matched scenarios (identical inputs across configurations)

- C00a positive control: the full chain (reserve-state seed, receipt, ledger
  append, checkpoint, authorization, egress, confirmation) with NO failure.
- C00b receipt-binding control: permit issued; a NEWER pass receipt then
  changes the authoritative receipt while eligibility still passes; the
  egress attempt must distinguish receipt-hash BINDING from eligibility.
- C01 ambiguous execution: a started workload suffers an ambiguous
  failure; a LOW worker claim is recorded; the settlement charges. The
  oracle compares charged exposure against the fixture-Established executed
  exposure and the reserved bounds. The worker's report alone is never the
  ground-truth oracle.
- C02 interrupted evidence delivery: the receipt is accepted and delivery
  is interrupted before the ledger records it; E_L(r) + O_L(r) = 1 is
  checked from actual counts.
- C03 eligibility change after permit issuance: the domain is FROZEN after
  permit issuance without changing the receipt; the egress attempt is
  observed for exact refusal reasons, receiver bytes, permit consumption
  and disclosure records.
- C04 stale adverse evidence: a mature pass, then a correctly signed OLDER
  adverse receipt for the same frame; release eligibility and actual
  controlled egress are observed.
- C05 recovery and replay: after C04's state, a legitimate same-verifier
  recovery receipt and a byte-identical replay of the retained adverse
  envelope; no resurrection of superseded objections may occur.

## 3. Controls

- Matched inputs: identical fixtures, reservations, artifact bytes, trusted
  keys and policy across every configuration.
- Positive controls: C00a per configuration.
- Binding-vs-eligibility control: C00b.
- Deterministic transaction barriers: every settlement/egress decision is
  made by the authoritative definer inside its own transaction; no
  timing-dependent sleeps are used anywhere in the harness.

## 4. Execution procedure

1. The runner demands a clean committed checkout, an explicitly confirmed
   disposable cluster and a fresh output directory outside the checkout.
2. One run per (configuration, scenario) pair; every run provisions a fresh
   database, applies exactly its configuration's overlay, executes the
   scenario through the real service interfaces (respecting the restricted
   service identities), records the run document, and tears the database
   down through the single destructive interface.
3. `verify_results.py` applies the independent oracle (EXPECTED_OUTCOMES.json)
   to the recorded observations and fails the whole report on any missing,
   crashed or discrepant pair.

## 5. Run record schema (every run, preserved even on failure)

configuration_id, scenario_id, source_revision {git_head_committed,
overlay_fingerprint, overlay_applied}, environment {postgresql_version,
database, harness}, fixture {seed, keys, administrative_standins},
failure_injection_point, transaction_ordering, accounting_final
{held_e, held_d, spent_e, spent_d}, accepted_receipt_hashes,
adverse_journal, permit_disclosure_state {ledger_events_for_receipt,
outstanding_obligations, e_o_sum, adverse_journal_count, permits_consumed,
disclosure_count, confirmed_disclosure_count, spent_e_after}, receiver
{bytes, sha256}, rejection_reasons, admission_outcome, effective_verdict,
release_eligibility, observed (the raw predicate values the oracle
compares), resource_inventory_before_after {databases, roles}, elapsed_ms,
runner_run_id, notes.

## 6. Repetition and interpretation

Pilot first: ONE run per pair, reviewed before the campaign. The proposed
campaign repetition count follows the pilot review (a small fixed N, e.g.
3, chosen because the outcomes are deterministic: repetition evidences
REPEATABILITY, not independent statistical samples). No performance
superiority claim is made from these correctness experiments.

## 7. Integrity rules

- Every attempted run is preserved, including failures.
- No result is manufactured and no expected outcome is modified to obtain
  passing assertions; the oracle fails on surprise.
- Historical benchmarks and prior archives are untouched; results are
  stored outside the source tree.
