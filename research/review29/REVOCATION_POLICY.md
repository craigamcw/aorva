# Review 29 — Evidence-Ordering and Revocation Policy (proposed, pre-implementation)

Status: policy definition required by the review-29 directives BEFORE
implementation. Reproduction evidence: `PHASE1_FINDINGS.md` (+ `repro_out.log`,
`repro_ordering.sql`, `repro_scenarios.sql`), frozen implementation
`ce2327b5df0067034e91d5c11dd6515febfb0d72`.

## S1. Evidence frames

A **frame** is the pair `(job, evidence_digest)`. Receipts attest exactly one
frame; the authoritative acceptance definer serialises and orders receipts
within one frame; one monotonicity rule and one ceiling apply per frame.

The **active frame** of a job is the evidence digest of the LATEST committed
accounting event (existing definition, migration 031's
`authoritative_receipt`). Cross-frame adverse evidence does NOT affect another
frame's eligibility: a new computation is new evidence. This is a documented
policy decision (Phase 4): the release gate separately pins the artifact
digest, config digest and policy version from the workload row, so rotating
evidence without a corresponding artifact cannot open a gate for existing
bytes. (Reproduced in R4: cross-digest adverse evidence reaches no gate.)

## S2. Acceptance rules (both boundaries: SQL definer and Rust admission)

A1. Verdicts are exactly `pass | fail | revoked` (existing; kept).
A2. Monotonic frame time (existing; kept): a receipt whose verified_at is
    strictly OLDER than the frame's maximum verified_at is refused (`stale
    receipt rejected: monotonic verification time required`).
A3. **NEW — acceptance ceiling**: a receipt whose verified_at is LATER than
    PostgreSQL's clock plus `ACPT_CEIL` (5 minutes) is refused for precisely
    the reason `receipt dated beyond the acceptance ceiling`. Rationale:
    bounded, documented skew tolerance; nothing can brick a frame beyond the
    ceiling, so future-dated evidence can never gain indefinite precedence
    (R1/R2 closed at the door).
A4. Equal verified_at receipts within a frame are acceptable (the order of
    acceptance may then differ from the evidence dates; see S3).

## S3. Effective-verdict ordering (ONE shared rule, one shared definer)

The effective verdict of a frame is computed by the single definer
`authoritative_receipt(job)` (the same definer the ledger's authoritative
append and the release gate both use):

O1. Within one verdict class, the winner is the receipt with max verified_at;
    ties are broken by max seq (later ACCEPTED record wins, record-keeping
    only).
O2. Across classes: an ADVERSE verdict (`fail | revoked`) beats a pass
    UNLESS a pass's verified_at is STRICTLY GREATER than the winner-adverse's
    verified_at (strictly newer re-verification re-opens the frame). Equal
    verified_at between adverse and pass resolves ADVERSELY.
O3. Consequences (each maps to a directive requirement):
    - future-dated evidence has bounded reach: acceptance (A3) clamps the
      ceiling, so no receipt can take precedence beyond a bounded window
      (R1 closed);
    - a future-dated receipt can never permanently disable legitimate
      later evidence: the later receipt is either accepted (inside the
      ceiling) or, if it lost a within-frame race against an out-of-ceiling
      date, such an out-of-ceiling date can exist only from pre-034 history
      and is surfaced by the ordering (R2 documented; see S5);
    - equal-timestamp cross-verdict ties resolve adversely (R3 closed: the
      authoritative pick and the gate share one rule);
    - historical replay of an older-dated pass can never restore eligibility
      after adverse evidence with an equal-or-later date;
    - legitimate recovery has explicit semantics: re-verification means a
      verifier-signed pass whose EVIDENCE date is strictly newer than the
      loser-adverse's evidence date.
O4. Admission and eligibility share exactly this ordering (compatible ordering
    rules): the release gate's NOT EXISTS clause is retained as
    defence-in-depth against definer drift but cannot disagree with the pick
    under O1-O3.

## S4. Conservation

Every ACCEPTED receipt of any verdict produces exactly one outbox obligation
and (through the authoritative append) exactly one ledger event (existing
contract; unchanged by this sprint). The PICK (O1-O3) chooses which receipt is
the frame's authoritative view — the ledger's transparency surface and the
gate now agree on it — but never changes the acceptance event count.

## S5. Limitations recorded with the policy

- [REVIEWED-BY-S6/S7] A pre-034 frame whose max verified_at is beyond the
  ceiling keeps that history (migrations are forward-only); new receipts in
  that frame must carry timestamps at-or-after it, which now has a BOUNDED
  remaining lifetime for POST-034-accepted receipts and is UNBOUNDED for
  legacy frames; S6's maturity clause makes the legacy frame QUARANTINED
  (release-blocked, nothing deleted) and S7 records the supported recovery:
  a FRESH RUN through the full service chain (the lifecycle cannot
  re-reserve a committed job). The wording here predates S6/S7 for the
  legacy case and is superseded by them
- Cross-frame effects are out of scope by S1; the release gate's other
  predicates (artifact/config/policy binding) do the cross-artifact pinning.
- The verifier's key remains the trust root for verdicts; acceptance ordering
  is a robustness layer against verifier clock error, not a second signer.

## S6. Review-30 corrections: stale-adverse, replay, recovery, legacy (defined BEFORE the protocol change)

R30-H02 requires an explicit decision on the remaining clock-dependent
guarantees. The decision, effective from migration 035:

- EVIDENCE MATURITY (new, fail-closed): a receipt authorises a release only
  FROM its own verification date onward. `release_check` (the one gate both
  the release path and the publication disclosure consult) additionally
  requires the authoritative receipt's `verified_at <= clock_timestamp()`.
  A within-ceiling future-dated PASS (the R30-H02 skew-window case: pass at
  now+120s) therefore BLOCKS release until its own date arrives, instead of
  authorising it. This replaces the earlier "bounded residual window"
  wording: while the governing receipt is future-dated, the workload is
  NOT currently releasable, and this is not dependent on the skew width.
- STALE-ADVERSE: a verifier-issued revocation stamped BETWEEN the pass's
  date and now is refused by frame monotonicity (unchanged) AND its loss
  does not enable release (maturity). The revocation's effect begins once a
  strictly-newer revocation (stamped at-or-after the pass's date) is
  accepted. For post-034-accepted receipts that delay is bounded by the
  300 s ceiling plus the verifier's own issuance delay; for legacy frames it
  is bounded by the legacy receipt's date (see legacy).
- REPLAY: historical replay can never restore eligibility (O3, unchanged).
  Replay + maturity: even a replayed pass pick cannot authorise a release
  while its date is in the future (maturity) or after adverse newer
  evidence (adverse precedence).
- RECOVERY: strictly-newer re-verification (O2, unchanged; a verifier-signed
  pass whose evidence date is strictly newer than the loser-adverse date).
  A pass that dated ITSELF in the future recovers only when the clock passes
  its date; in the interim, fail-closed.
- LEGACY (pre-034 far-future receipts, R30-H02b): accepted receipts and
  ledger obligations are PRESERVED (never deleted). The frame's governing
  legacy receipt is future-dated, so maturity makes the frame
  release-BLOCKED - for the legacy case potentially for years to decades.
  Explicit documented recovery: abandon the frame - re-settle the workload
  under a FRESH evidence digest (digest rotation is a normal, disclosed
  path; the fresh frame's receipts are subject to the ceiling); the stale
  frame remains fail-closed and its evidence/obligations remain part of the
  ledger record. No automatic repair, no administrative supersession SQL.
- CLOCK-DEPENDENT GUARANTEES (honest statement): admission's ceiling and
  monotonicity are clock-dependent by design; the maturity clause makes
  release depend on the same trusted clock. Revocation LATENCY is now
  bounded by (skew to the future-dated govern receipt's date) rather than
  removed: a revocation stamped before the govern receipt's date is refused
  and must be re-issued with a date at-or-after it. The manuscript must
  state this as revocation latency, not immediate revocation.

## S7. Review-32 policy: retained-refusal semantics for authenticated stale adverse evidence (R31-H01)

The reproduction (review 31): a within-ceiling future-dated PASS matures and
release re-opens, while the verifier's current-dated adverse receipt — refused
by frame monotonicity — was DISCARDED. The timestamp-ordered accepted-evidence
guarantee is correct for the ACCEPTED frame but loses the verifier's adverse
intent. The decision, from migration 036:

- RETAINED REFUSALS (the protocol decision): when the Rust admission boundary
  refuses a SIGNATURE-VERIFIED adverse receipt (verdict `fail` or `revoked`)
  for the stale-receipt reason, the SAME authenticated envelope is durably
  retained by a forward-only definer (`retain_refused_receipt`) into
  `verification_adverse_journal`: receipt hash (unique, primary key),
  frame identity, verifier key, verdict, the full canonical bytes, the
  signature, the receipt's own date, the retention time and the frame's
  maximum accepted sequence at retention. The caller still receives the
  original stale-refusal error verbatim; retention is a durability side
  effect, not a second decision.
- RELEASE GATE (immediate enforcement): `release_check` additionally refuses
  while the frame has an UNSUPERSEDED retained refusal. The block is
  immediate at submission time, durable, and fail-closed: no retry timer, no
  deletion, no timeout lifts it.
- TRUST: only Rust-verified adverses are retained (the envelope signature is
  verified against the trusted verifier key in configuration BEFORE the SQL
  definer is consulted); the SQL boundary never retains unverified rows, so
  a third party cannot poison the journal. A foreign-verifier journal row
  (a key absent from the accepted frame) is retained for audit but does NOT
  block: only an objection from an ESTABLISHED frame verifier governs.
- REPLAY RESISTANCE: retention is keyed by the receipt hash; an identical
  replay of already-retained bytes is a no-op duplicate. Distinct
  re-signatures (distinct hashes) retain separately, each still unsuperseded
  until the verifier's own later-accepted receipt answers them.
- SUPERSESSION (legitimate recovery, same supported interface): a retained
  refusal stops blocking when the frame LATER ACCEPTS a receipt signed by
  the SAME verifier key with a sequence beyond the frame's maximum at
  retention — i.e. the verifier's own later statement re-verifies (or
  re-confirms) the frame after its earlier stale-dated objection. The
  journal row is NEVER deleted (history, audit, and the transparency
  argument; only its blocking effect is superseded). This is the supported
  recovery interface: the verifier resubmits through `record_signed_receipt`
  once its own clock has caught up; NO administrative path exists or is
  needed.
- WHAT REMAINS TIMESTAMP-ORDERED: the accepted frame (admission
  monotonicity and the ceiling are unchanged). Retention adds an
  out-of-band fail-closed layer: adverse intent is enforced from its
  submission time even though its STAMP is stale. The two mechanisms are
  deliberately distinct and documented as such.
- TRADE-OFFS STATED (per the directive, before implementation):
  - Immediate adverse-evidence enforcement IS achieved without changing the
    signed receipt wire protocol (the retained row is the verbatim
    authenticated envelope; no new fields, no new signatures, no
    re-issuance requirement).
  - Residual 1 (false-positive blocking): a verifier that habitually stamps
    stale-dated adverses blocks its own frames until it resubmits with a
    date the admission accepts. This is fail-closed by design; the remedy is
    a supported retry, not operator intervention.
  - Residual 2 (verifier-key governance): revoking or rotating a verifier
    key does not by itself unblock retained objections (the blocker is the
    verifier's own later receipt). Rotation procedures must include a
    closing receipt; documented, not invented here.
  - Residual 3 (multi-verifier frames): only vks established in the accepted
    frame block; a new verifier's first stale objection is audit-only. A
    frame's verifier set is exactly its accepted receipts' keys.
- Legacy frames (R31-M03): quarantine wording stands (S6); the RECOVERY
  demonstration through supported interfaces is delivered as a regression
  (legacy snapshot + the modern service path).

### Review 33 correction (migration 037)

Review 33 hardens S7's mechanical realisation (three findings, each
reproduced against the 036-era tree before correction):

1. Atomicity. Admission and retention were two separate definer calls
   on separate implicit transactions in the wrapper; a crash between
   them could lose the retained objection. The wrapper now runs
   admission and retention in ONE pool transaction with a savepoint
   (refusal, then ROLLBACK TO SAVEPOINT, then retention, then commit; a
   retention failure propagates as its own error). The transactional
   API (record_signed_receipt_in) retains on the CALLER's transaction:
   the savepoint is created BEFORE the definer call (in PostgreSQL only
   ROLLBACK TO SAVEPOINT is legal in an aborted transaction) and the
   caller's commit decides durability - the documented IN-path
   semantics. Regression: transactional_path_retains_stale_adverse.
2. Serialisation. retain_refused_receipt takes the SHARED publication
   lock (aorva_publication:<job>) before the frame lock - the same key
   and order the acceptance path uses - so a retained refusal
   serialises with the publication boundary exactly as an acceptance
   does. Regression: retention_refused_while_
   publication_boundary_holds_the_shared_lock.
3. Authoritative journal admission. The definer now requires the
   envelope to bind an AUTHORITATIVE frame: the committed accounting
   event for (job, digest) must exist, and the binding (auth id, token
   digest, reservation bounds) must match the workload - the same
   predicates the acceptance path enforces. Non-authoritative frames
   are refused with "journal admission refused: not an authoritative
   frame". Regressions: journal_admission_requires_authoritative_frame;
   before/after probes under research/review33/evidence/ (run in both
   modes; the BEFORE run reproduces the gaps, the AFTER run shows the
   refusals).
4. Temporal model correspondence. The temporal model's docstring now
   maps each mechanism clause to its implementation clause (governing
   pick, evidence maturity, journal consult, retention savepoint flow,
   established-verifier scope) and states which authority predicates
   live outside the temporal slice. New mutant TA6 (replay
   resurrection: a duplicate retention resetting the supersession
   window) is detected via the admission-predicate-based refusal
   property; battery 6/6 at 523,344 states / 523,343 transitions.

### Review 35 correction (migration 038)

Review 34 approved the shared publication lock within the
committed-operation scope but confirmed that the 037 two-call flow
released the advisory locks at the savepoint (admission and retention
were one transaction, but not CONTINUOUSLY serialised), and that the
retention definer still did not establish actual staleness or the
supported protocol version, and remained independently callable.

038 consolidates the boundary into ONE authoritative admission function
(admit_signed_receipt): the publication and frame locks are acquired
FIRST, before any check, and held to COMMIT; the complete validation
chain (staleness, protocol version 1, non-negative
reservation-bounded exposure, the acceptance ceiling, the committed
frame binding, auth/token binding, adverse-only retention, replay
identity) runs under the same lock span; the definer RETURNS a
structured outcome ('accepted' / 'accepted_replay' / 'retained_new' /
'retained_duplicate') instead of raising on the stale path, so the
retention lands in the SAME transaction with NO lock release. The
journal-insertion definer loses its independent EXECUTE grant (internal
only). Both Rust receipt APIs use the same definer and the same
structured outcome type (AdmissionOutcome).

The durability and linearisation guarantee begins at successful COMMIT,
not at submission: an uncommitted admission or retention creates no
obligation, retains nothing durable, and does not prevent egress.
