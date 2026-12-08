# Comparative ablation hypotheses (stated BEFORE the pilot)

Each hypothesis names the mechanism, the failure scenario that probes it,
and the invariant whose survival the mechanism is responsible for. The
oracle (EXPECTED_OUTCOMES.json) encodes the same predictions before any run
is executed.

- **H1 (conservative settlement / A1, C01).** The ambiguous-execution
  settlement charging the RESERVED bound is what keeps charged exposure at
  or above independently established executed exposure when worker reports
  are untrusted. Prediction: FULL satisfies charged >= executed and
  discharges the full hold; A1 charges the untrusted claim, undercharges
  (spent < executed) and strands held residue.
- **H2 (atomic durable obligation / A2, C02).** Creating the ledger
  obligation in the SAME committed transaction as receipt admission is what
  keeps E_L(r) + O_L(r) = 1 across delivery interruptions. Prediction:
  FULL maintains the invariant with the delivery interrupted; A2's separate
  obligation step loses it (E + O = 0 for an accepted receipt).
- **H3 (egress re-check / A3, C03).** The point-in-time re-verification at
  the disclosure point is what makes a permit useless once the eligibility
  state changes after issuance (frozen domain, receipt unchanged).
  Prediction: FULL refuses with zero bytes; A3 discloses (bytes leave
  controlled storage). C00b additionally distinguishes this mechanism from
  receipt-hash binding, which A3 preserves: the changed-receipt refusal
  still fires under A3.
- **H4 (stale-adverse retention / A4, C04-C05).** Retaining a refused
  stale adverse objection (policy S7) is what makes revocation evidence
  survive frame monotonicity. Prediction: under FULL the objection blocks
  eligibility and egress; under A4 the objection is discarded, the frame
  becomes eligible again, and bytes leave. C05: recovery supersedes a
  RETAINED objection without resurrection; under A4 the objection was
  LOST, not superseded (an observed limitation of the ablated world, not a
  security success).
- **H0 (controls).** The positive control keeps every invariant under every
  configuration (ablations only matter under failure); the binding control
  refuses under every configuration (binding is not eligibility).

Ablation-observed violations validate the mechanism's contribution; they
are never reported as security successes, and no performance claim follows
from these correctness experiments.
