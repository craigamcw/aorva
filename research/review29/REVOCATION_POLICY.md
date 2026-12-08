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

- A pre-034 frame whose max verified_at is beyond the ceiling keeps that
  history (migrations are forward-only); new receipts in that frame must carry
  timestamps at-or-after it, which now has a BOUNDED remaining lifetime
  (the frame un-bricks when the clock reaches its max). The policy documents
  this as the residual, and the ordering makes the eventual recovery
  deterministic.
- Cross-frame effects are out of scope by S1; the release gate's other
  predicates (artifact/config/policy binding) do the cross-artifact pinning.
- The verifier's key remains the trust root for verdicts; acceptance ordering
  is a robustness layer against verifier clock error, not a second signer.
