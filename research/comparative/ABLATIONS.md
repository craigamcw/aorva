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
