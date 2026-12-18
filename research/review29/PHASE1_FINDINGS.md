# Review 29 Phase 1 — reproduction record

Run: 2026-12-08, disposable PostgreSQL 16 cluster (container `aorva-pg`, port 54329),
frozen implementation at `ce2327b5df0067034e91d5c11dd6515febfb0d72` (nothing modified).
Scripts: `repro_ordering.sql` (fixture) + `repro_scenarios.sql`; raw outcomes in
`repro_out.log`. The `r29.store_receipt` helper drives the authoritative SQL
acceptance definer `store_authenticated_receipt` directly (signature verification
lives in the Rust boundary; all ordering, monotonicity and gate semantics under
reproduction are SQL-level).

## R1 — future-dated PASS receives indefinite precedence; revocation refused
REPRODUCED (defect in acceptance, worse than reported).

Sequence observed:
1. receipt `pass` with verified_at = now + 1 year: **ACCEPTED** (t). Acceptance
   enforces per-(job,digest) monotonicity (`022_receipt_ledger_outbox.sql`:
   `to_timestamp(p_verified_at) < v_max` → refuse) but has NO upper ceiling.
2. the legitimate NOW-dated revocation: **REFUSED** (`stale receipt rejected:
   monotonic verification time required`).
3. `release_check` on the same artifact/config/policy: **t (eligible)** — the
   workload's only evidence is a receipt dated +1 year, and no revocation can
   ever be accepted for the frame.

## R2 — future-dated adverse receipt denies all later legitimate evidence
REPRODUCED (the same acceptance hole, reversed direction).

Sequence observed:
1. `pass` at now: accepted.
2. `revoked` at now + 1 week: accepted (future-dated).
3. recovery `pass` at now + 1 s: **REFUSED** as stale — the frame is bricked
   until the cluster clock reaches the future date. With the monotonicity rule,
   ANY future-dated acceptance, regardless of verdict, blocks every later
   legitimately-dated receipt for the (job, digest).

## R3 — equal-timestamp ordering: the two orderings disagree at one instant
REPRODUCED.

Sequence observed (`r29-job3`): `revoked` (accepted) then `pass` at the SAME
verified_at (accepted; monotonicity only refuses strictly-older receipts).
- authoritative pick (`authoritative_receipt`, `ORDER BY seq DESC`): **pass**
  (later-accepted wins), which feeds the LEDGER obligation;
- release gate: **false / blocked** (`NOT EXISTS adverse verified_at >= pick`).

The LEDGER's published view (pass) and the release gate's effective verdict
(revoked) disagree at the same instant: receipt acceptance's ordering and
release eligibility's ordering are not the same rule.

NOTE: an equal-timestamp pass accepted AFTER the revocation is conservative at
the gate; the finding is the OBSERVABLE MISMATCH between the transparency
ledger's receipt view and the gate, not an eligibility hole at the tie itself.

## R4 — cross-evidence-digest adverse receipts are silently out of scope
REPRODUCED-AS-INTENDED? (policy decision required; both directions observed)

1. adverse receipt on digest X (job has committed digest D): accepted for the
   job, and the release gate on D is `f` (no pass on D → conservative).
2. a pass on D (newer) restores eligibility (`t` in r4b) while the job-level
   adverse evidence on X remains completely out of scope — no ledger or gate
   surface records any effect for it.

Scope: revocation is (job, digest)-scoped by both the acceptance definer and
`authoritative_receipt` (the committed digest of the LATEST committed accounting
event). Whether adverse evidence about ONE computation of a workload should
affect a DIFFERENT computation's artifact is a protocol-policy decision.

## Additional reproduced defect (not in the review-29 directives list; bonus)

Repeated settlement of the same job (two `committed` accounting events) makes
`release_check` itself ERROR with `more than one row returned by a subquery
used as an expression` (the `committed` CTE feeds a scalar subquery without a
LIMIT). Fail-closed in effect (callers treat errors as refusal), but the gate
breaks rather than decides. Preserved in the first-run log excerpt above.

## Non-reproduced notes
- Equal-timestamp ties at the RELEASE GATE are already conservative: the
  `NOT EXISTS ... verified_at >= l.verified_at` clause blocks an adverse
  receipt dated EQUAL to the authoritative pass. The gate-side tie rule needs
  no fix; the authoritative-pick rule (R3) and the acceptance ceiling (R1/R2)
  do.
