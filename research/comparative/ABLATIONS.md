# Ablation definitions (exact mechanisms and their overlays)

Each ablation removes ONLY its designated mechanism. The overlays are SQL
files applied by the harness as administrative stand-ins to disposable
databases; all four were validated to apply cleanly against the full
001-039 migration chain before any scenario ran.

## A1 — conservative settlement removed (`ablations/A1.sql`, transition_job)

The authoritative definer charges the FULL reserved bound on the ambiguous
path (`charge_uncertain` spends w.e/w.d). A1 charges only the REPORTED
claim recorded on the `uncertain` transition (from the accounting_event),
leaving the remainder of the reservation HELD. Locks, ordering, the
reconcile branch and the over-cap freeze are verbatim.

## A2 — atomic durable obligation creation removed (`ablations/A2.sql`, admit_signed_receipt)

The authoritative definer inserts the receipt AND the ledger_outbox
obligation in one committed transaction. A2 removes the obligation INSERT:
the durable obligation would be created by a separate later step (the
harness's stand-in obligation worker). Validations, locks, retention
semantics and the structured outcomes are verbatim.

## A3 — current egress eligibility re-check removed (`ablations/A3.sql`, record_model_disclosure)

The authoritative definer re-checks release eligibility at the disclosure
point. A3 removes exactly that consult. The permit's ownership, single-use
consumption, expiry, the RECEIPT-HASH BINDING (model_inclusion_check), the
registered-digest equality and the stored-bytes digest re-compute are
verbatim.

## A4 — stale-adverse retention removed (`ablations/A4.sql`, admit_signed_receipt + release_check)

A4 keeps the 038 admission's complete validation chain (ordering, maturity,
ceiling, frame binding, workload binding, replay identity, protocol
version) but REFUSES any stale receipt with the pre-036 exception and
writes NO journal row; the release gate loses ONLY the journal consult
(the 035 class-aware pick and evidence-maturity clauses are verbatim).

## What NO ablation removes

Signature verification remains at the trusted verifier service boundary in
every configuration (the SQL boundary never verifies Ed25519); the
authoritative frame binding, the acceptance ceiling, the protocol-version
check and replay identity remain in A2/A3/A1.

## Review 39 corrections (H01, H02, M01-M05, L01)

### H01 - fixture resource lifecycle
Every fixture database (`aorva_cmp_*`) and its three session roles are
registry-tracked (`record_resource`/`activate_now` with OID binding) and
torn down via the lifecycle's ONE destructive interface per kind
(`tear_down_tracked_database_blocking` / `tear_down_tracked_role_blocking`),
awaited and ASSERTED in the test body; the per-pair evidence lands in
`teardown.json` (zero residual assertion). Cluster-level inventories are
captured before and after the whole pilot, outside fixture lifetime, and
`new-residual-resources.txt` fails the run when non-empty. The pilot runs
against a FRESH disposable cluster whose own lifecycle (created / used /
destroyed) is recorded separately.

### H02 - actual receiver observations
The `Receiver` object is instantiated for EVERY scenario (C01's settlement
scenario included, where it measures the zero-byte no-egress state). On a
successful disclosure the SQL-returned hex text is DECODED and the raw
artifact bytes are what the receiver measures (32 bytes, not the 64-char
text). Refusals record a measured zero-byte observation naming the refusing
gate. The artifact digest is verified INDEPENDENTLY (sha256 over the
received bytes vs the registered digest) and the oracle re-derives the
receiver sha256 from the recorded `bytes_hex`.

### M01 - conservative settlement interpretation (corrected)
A1's C01 result demonstrates an INCORRECT SETTLEMENT with a STRANDED
RESERVATION: the ambiguous execution settles at the reported LOW claim,
charged < executed, and the reserved remainder is never converted or
released. It does NOT establish an aggregate privacy-cap violation (the
spent value is UNDER-charged; the cap cannot be exceeded on this path).
The executed exposure is a FIXTURE CONSTANT (`C01_EXECUTED_*`), established
independently of any worker report; it is NOT an independently measured
training expenditure. A separately controlled executed-operation experiment
(real Opacus run feeding the executed exposure) is proposed for the
campaign design phase; the pilot stays narrow.

### M02 - numerical accounting snapshots
Every run record carries NUMERIC snapshots (`held_e/held_d/spent_e/spent_d`
as integers) at the baseline (`accounting_initial`), the failure boundary
(`accounting_boundary`), and the final state (`accounting_final`); C01's
deltas are calculated from these snapshots.

### M03/M04 - recovery timeline and receipt evidence
C05 records four stage captures (before_stale_adverse, after_stale_adverse,
after_recovery, after_replay), each with journal identities (hash +
re-derived canonical digest), the complete accepted-receipt inventory,
obligations, ledger events and eligibility; the replay must leave journal
and obligations unchanged (`replay_state_unchanged`). C00b and C05 record
the COMPLETE accepted-receipt inventory. Scenario descriptions are
configuration-neutral.

### M05 - overlay scope and negative verification
The provision step hashes EVERY public definer before and after the overlay
apply and refuses any changed-definer set that is not EXACTLY the declared
scope (A1: transition_job; A2: admit_signed_receipt; A3:
record_model_disclosure; A4: release_check + admit_signed_receipt). The A2
positive-control audit is recorded in every A2 run record. The oracle runs
its own negative suite (`oracle_tests.py`: missing pairs, duplicated pairs,
mismatches, unexpected errors, incorrect digests, inconsistent state,
residual resources, wrong refusal class) BEFORE the matrix.

### L01 - archive portability
Manifests use paths relative to the archive root; provenance-final.txt is
written BEFORE SHA256SUMS and records the full commit identity, tree-clean
status, mode, and oracle results; sources/ pins the oracle, the applied
expectation table, the overlays, the harness and the runner with checksums.
After packaging, the archive is verified from a DIFFERENT directory
(checksums re-checked from the moved/extracted copy).
