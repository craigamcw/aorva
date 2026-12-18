# Publication-boundary findings — historical observations, corrected interpretation

The tracked `results.json` belongs to the original harness (`pubex-harness-v1`), run against the frozen implementation baseline `c0db96b695ec0c9360d2b8df408cd17242be5009` on PostgreSQL 16.4. It is preserved for provenance. Review 27 identified causal-isolation and assertion gaps; the corrected harness (`pubex-harness-v2`) requires a new targeted run before its outcomes can be cited. The table below reports historical recorded data, not newly verified findings.

| Scenario | Historical classification | Receiver bytes | Permit | Lifecycle | Effective verdict |
| --- | --- | ---: | --- | --- | --- |
| F11-A | OBSERVED_LIMITATION | 32 | unconsumed | absent | pass |
| F11-B | PASS | 0 | unconsumed | absent | pass |
| F11-C | PASS | 32 | consumed | confirmed_delivery | pass |
| F12-A | PASS | 0 | unconsumed | absent | pass |
| F12-B | OBSERVED_LIMITATION | 0 | consumed | transfer_started | pass |
| F12-C | PASS | 7 | consumed | transfer_started | pass |
| F13-A | PASS | 0 | unconsumed | absent | revoked |
| F13-B | OBSERVED_LIMITATION | 32 | consumed | confirmed_delivery | revoked |
| F13-C | PASS | 32 | consumed | confirmed_delivery | revoked |

## Interpretation and limits

- The v1 harness used independently available fixture bytes as the sender's payload; the observed receiver bytes cannot alone establish causal origin from the restricted egress function. In particular F13-B ignored returned bytes and did not assert confirmation success. F13-C did not assert fresh-permit refusal. v2 addresses these gaps; its observations are pending.
- The recorded F13-A refusal is `disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued`; the recorded post-state has no disclosure and an unconsumed permit. The v2 negative control must assert this exact reason and check the actual post-state.
- A caller with egress authority can obtain bytes within an uncommitted transaction. A correct trusted service must not forward externally until successful commit acknowledgement. F11-A is an intentionally unsafe comparator; it is not a production-facing API or a model of a trusted service.
- After a committed egress and before any forwarding, the durable state can be `transfer_started`. That is conservative bookkeeping, not evidence of external byte receipt and not a protocol defect. The horizon reconciliation path was not exercised.
- Eligibility is evaluated at the authoritative egress decision under the protocol's locking and transaction assumptions. A revocation ordered after that decision is not guaranteed to prevent subsequent forwarding of already-authorised bytes. The current protocol does not establish continuous eligibility at the moment of every physical byte transmission. This narrows the implementation-level interpretation of P9; the core and formal model are unchanged in this sprint.
- Partial transfer is unconfirmed in the cooperative adapter because it does not request confirmation. The database does not independently verify external receiver completeness. Confirmation and physical delivery are distinct.
- Before/after held exposure in the historical snapshots is zero. The workload is already committed; the seeded spent exposure is unchanged. There is no in-flight reservation refund or rollback of a held reservation in these experiments.
- The fixtures are administratively seeded synthetic artifacts and signed receipts are recorded by an administrative session. Explicit rollback and controlled disconnect are simulated interruptions, not actual process death. No training, independent external reproduction, production deployment or general network adversary claims follow.

## Candidate manuscript wording

The publication protocol checks eligibility when making the authoritative egress decision and records potential disclosure durably before a trusted adapter forwards externally. The guarantee does not require continuous eligibility during subsequent physical transmission. Confirmation is service-reported, not independently witnessed. Publication failures do not refund the previously settled charge. These are protocol-scope statements; corrected empirical evidence must be reported separately after the v2 experiment is successfully executed.

## Review 29 — receipt-ordering corrections and the two new scenarios

Migration 034 (forward-only) implements the review-29 revocation policy
(research/review29/REVOCATION_POLICY.md): an acceptance ceiling (300 s),
conservative effective-verdict ordering shared by admission and eligibility
(adverse precedence; strictly-newer re-verification with explicit recovery
semantics; adverse equal-timestamp ties), a deterministic committed-frame
choice for re-settled workloads, and preservation of the shared per-job
publication boundary in receipt ingestion. The formal model (phase 3) now
checks the mechanism's pick against an independently evaluated oracle in
every reachable state (P10), the acceptance boundary against the oracle
(P11: ceiling + monotonicity, three new mutants, 13/13 non-vacuity), the
epsilon and delta caps as separate oracle predicates (P12), and the
publication lifecycle through oracle predicates (P13). New counts follow;
previous counts are the historical record only.

### F14-A — domain freeze after permit issuance
The authoritative current-eligibility re-check at the disclosure point is
isolated from the revocation mechanism: with the permit issued and the
domain frozen (administrative fixture state, disclosed), the disclosure is
refused with the exact policy reason ("no longer release-eligible at the
disclosure point"), the permit remains unconsumed, no disclosure record is
created, the receiver retains zero bytes and the accounting charge is
unchanged.

### F14-B — the newer-PASS control
The permit binds an EXACT authoritative receipt. A newer accepted receipt of
the frame — even a PASS — changes that binding and is refused with the exact
receipt-change reason. F13-A's refusal is therefore narrowed (review 29):
revocation is the verdict-change case of the general receipt-change
mechanism, not a special rule.

### Transaction lock retention and idle-in-transaction timeouts
The disclosure's eligibility re-check runs INSIDE the caller's transaction
under the shared per-job publication lock; an idle-in-transaction egress
session can retain that lock. The disposable clusters used for these
experiments carry no idle_in_transaction_session_timeout; the documented
limitation is availability (a forgotten open transaction blocks receipt
ingestion for the job) and it is NOT a revocation-safety property: timeouts
do not establish safety; the ordering rules above do.

### Adapter discipline versus enforced guarantees
The no-transmission scenarios (F13-A, F14-A, F14-B) rely on a SHARED
adapter: one refusal-capture path for every scenario. The adapter's choice
not to forward bytes on a refusal is TEST DISCIPLINE; what PostgreSQL
enforces is that the refused disclosure statement rolled back in its own
transaction and that the durable state never recorded a disclosure.

## Review 29, evidence sprint — reproduction record

The reviewer's original probes and logs were supplied and preserved
(SHA-256 of the archive: d730e68bd...0042ad9b95). Reproduction used
adapted copies (disposable per-scenario databases, statement and
subprocess timeouts, exact per-probe assertions, checked cleanup) and ran
twice: against the pinned historical implementation (core c0db96b,
migrations 001-033, unmodified) and against the corrected implementation
(migration 034). Before-outcomes matched the reviewer's recorded logs in
every case, including the two findings (S4: a one-second-earlier revocation
refused and the artifact releasable; S5: a 2100-dated pass accepted and a
now-dated revocation refused), the equal-refusal ambiguity of S2 (the
newer-PASS control), the freeze refusal message of S3, the S7/S8
interface properties and the S9 lock-timeout limitation.

After-outcomes (migration 034): future-dated receipts are refused at the
acceptance ceiling and no longer brick the frame; the stale revocation's
refusal happens inside the locked boundary with no row left behind; S6,
S9 and S11 are unchanged as DOCUMENTED INTENDED (per-frame digest
scoping, availability limitation, repeat publication) — these are policy
decisions, now recorded, not silent gaps.

The model mutants M1-M5 were reproduced against the pinned historical
model (M2/M3/M4 not detected, the confirm/abort counterexample trace
reproducible) and then injected against the corrected model: all fault
classes are detected, including both cap guards independently (the
constants were re-derived so each cap binds first for a distinct
reachable state, per the reviewer's suggestion) and the freeze
irreversibility property; the abort-to-confirmation walk is prevented
structurally (confirmation requires a committed egress lifecycle) and its
delivered-with-adverse-verdict state records only DENIED for every further
release or authorisation attempt. Model record: 1,363,376 states /
7,731,360 transitions / 408,256 frozen, 16/16 mutants detected.

## Review 30 — authoritative selection and evidence-maturity corrections

- R30-H01 (migration 035): the authoritative pick at a shared epoch is
  class-aware — adverse first, later sequence within an equal class — and
  signed-path tests assert the pick's verdict AND identity (hash) in both
  acceptance orders plus the strictly-newer recovery.
- R30-H02 (policy S6 + migration 035): EVIDENCE MATURITY — `release_check`
  refuses release while the governing receipt is still future-dated:
  `l.verified_at <= clock_timestamp()`. The skew-window case (pass at
  now+120, a current-dated revocation refused stale) is fail-closed instead
  of releasable; a legacy migration-033 far-future frame is release-blocked
  after the upgrade with its accepted receipt, outbox obligation and ledger
  event preserved; the documented recovery is frame abandonment via
  re-settling under a fresh evidence digest. Revocation LATENCY (re-issue
  with a date at-or-after the future-dated receipt's date) is documented as
  latency, not immediate revocation.
- R30-H03 (model): the lifecycle is split — pre-egress abort to `none` (no
  committed disclosure), the authoritative egress commit (current-eligibility
  gated, provenance created exactly there), a post-commit interruption of a
  committed egress to `potentially_disclosed`, and confirmation requiring the
  committed-egress provenance flag. The original counterexample is prevented
  and asserted at four layers (not offered, check_pre False, apply no-op,
  provenance invariant); the P15a mutant reintroduces the conflation and is
  detected.
- R30-H04 (model): admission no longer calls its specification oracle;
  release eligibility is independently specified (`spec_eligible`, asserted
  equal for every workload via `range(JOBS)`); the lifecycle predicates were
  replaced with the history-sensitive provenance coincidence (two
  independently tracked components). Mutant additions P15a/P16a; battery
  18/18 at 1,363,376 / 7,885,536 / 408,256.
- Model-to-SQL correspondence: the model's claimed scope is ONE publication
  lifecycle per workload (one permit at a time); bounded repeat permit
  issuance (S11) and the permit's receipt-hash binding (F14-B) are NOT
  modeled and are documented as implemented-and-tested at the SQL boundary;
  no refinement claim beyond that scope.

## Review 32 — temporal revocation closure (policy S7)

The R31-H01 gap (reproduced: a within-ceiling future-dated pass matures
into releasability while the verifier's current-dated adverse receipt was
discarded by monotonicity; a mature pass likewise outranks an older-dated
legitimate adverse) is closed by RETAINED REFUSALS (migration 036): the
Rust admission boundary journals the verbatim authenticated envelope of any
signature-verified adverse receipt refused for the stale reason, and the
release gate refuses while such an objection — from an ESTABLISHED frame
verifier — is unsuperseded. Supersession: the verifier's own later-accepted
receipt, the supported recovery interface. The signed receipt protocol is
unchanged; trade-offs (verifier retry duty, key rotation, multi-verifier
frames) are recorded in policy S7. The temporal dimension is verified by
the separate focused model (31728 states; 5/5 mutants: journal-blind gate,
maturity-blind gate, discarded refusal, key-blind supersession, foreign
blocking); the main model's scope now explicitly excludes temporal
maturity. The legacy-frame recovery (R31-M03) is demonstrated through
supported interfaces only (a fresh run through the full chain), with the
legacy frame quarantined and nothing deleted.

## Review 33 — retained-refusal architecture

Review 33 targets the retained-refusal mechanism itself (five findings;
each reproduced before correction; forward-only migration 037):

- F1 atomicity: admission and the S7 retention are now ONE pool
  transaction in the Rust wrapper with a savepoint (a stale-adverse
  refusal rolls the savepoint back, retains, and commits both effects or
  neither; a retention failure surfaces as its own error). The
  transactional API retains on the CALLER's transaction with a
  pre-created savepoint (PostgreSQL refuses CREATE SAVEPOINT in an
  aborted transaction), and the caller's commit decides durability -
  documented IN-path semantics.
- F2 serialisation: the retention definer takes the SAME shared
  publication lock as the acceptance path, in the same order, so a
  retained refusal serialises with the publication boundary. Reproduced
  before (a holder transaction did not block a retention) and refused
  after (the retention blocks with a 1 s lock timeout, then proceeds).
- F3 authoritative journal admission: the definer requires the committed
  accounting event and the acceptance path's workload-binding predicates
  before any INSERT; foreign frames are refused. Reproduced before (one
  bogus journal row) and refused after (zero rows).
- F4 API consistency: the transactional receipt API journals stale
  adverses exactly like the non-transactional one, atomic with the
  caller's commit.
- F5/F6 temporal model: the docstring maps the model's clauses to the SQL
  clauses (with the authority predicates documented as outside the
  temporal slice); the TA5 duplex fault is split and TA6 (replay
  resurrection) added; the battery is 6/6 at 523,344 states. The
  temporal model is an explicit CI step (model job), after the main
  model.

Reproduction record: research/review33/REPRODUCTION.md; probes in both
modes under research/review33/evidence/; archived run logs under
~/archive/aorva-review33/probe-runs/.

## Review 35 — authoritative admission consolidation

Review 34 returned conditional approval: the 037 savepoint flow released
the advisory locks between stale detection and retention (admission and
retention were one transaction, but not continuously serialised), the
retention definer left staleness/protocol-version unvalidated and
stayed independently callable, and the temporal model's transition
metric was mislabelled plus two outstanding model limitations.

038 consolidates everything into ONE definer (admit_signed_receipt):
publication+frame locks acquired before any check and held to commit;
the complete validation chain (actual staleness, protocol version 1,
non-negative reservation-bounded exposure, acceptance ceiling,
committed-frame binding, auth/token binding, adverse-only retention,
replay identity); the decision returns a STRUCTURED outcome
(accepted / accepted_replay / retained_new / retained_duplicate) rather
than raising on the stale path, so the accepted-receipt obligation or
the retained objection lands atomically in the same lock span. The
journal-insertion definer becomes internal-only (EXECUTE revoked).
Both Rust receipt APIs call the same definer and surface the same
AdmissionOutcome enum; the IN path documents that its outcome is
provisional and a caller rollback cancels retention.

The temporal model gains: three distinct transition metrics (attempted,
state-changing, discovery edges - with the nesting assertion),
beyond-ceiling refusal distinguished from stale-adverse retention
(a beyond-ceiling envelope retains NOTHING), the journal-append-only
assertion across every admission attempt, mutant TA7 (journal
deletion), the TA1-TA6 preservation, and the scope note that the model
verifies committed operations only (no SQL-transaction-atomicity
claim). New store regressions cover the six directive demonstrations
with actual hashes, journal states, accepted-obligation counts, permit
consumption and disclosure counts. Recorded: 86728 states, 7/7;
the main model is unchanged (18/18 at 1363376 / 7885536 / 408256).
Full record: research/review35/REPRODUCTION.md.
