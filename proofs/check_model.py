"""Exhaustive finite abstract model of the combined aorva accounting,
receipt, ledger and publication protocol. NOT a proof of the Rust or SQL
implementation; see docs/FORMAL_REFINEMENT.md for the refinement mapping
and the explicit list of implementation behaviours the model does not
represent.

Five independent state dimensions, as of review 15 (the publication dimension remapped onto actual artifact egress):
  1. Accounting lifecycle: per-workload state
     new / reserved / running / committed / uncertain / charged_uncertain /
     cancelled, with the domain freeze flag. A charged workload does NOT
     imply a receipt. BOTH running -> uncertain transitions are modelled as
     the implementation distinguishes them: the ordinary non-freezing
     timeout (action 'uncertain') and the over-cap incident (reconcile
     exceeding the reservation, which sets freeze).
  2. Authenticated receipt history: zero or more receipts per workload,
     each pass / fail / revoked AND a submission timestamp, including
     multiple receipts and stale submissions (bounded to MAX_RECEIPTS).
     Receipt-acceptance preconditions mirror the AUTHORITATIVE SQL boundary
     (012/013): the workload must exist with matching auth/token digest and
     in-reservation bounds - it need NOT be settled; auth_id binds at start
     (007), so the faithful precondition is the post-start states
     running / uncertain / committed / charged_uncertain.
     SCOPE NARROWED BY MIGRATION 038 (review 36): from 038 the SQL layer also
     requires the COMMITTED authoritative frame (the settled accounting
     event), so post-038 admission is settled-only. This model KEEPS the
     pre-038 abstract allowance and deliberately does NOT represent 038's
     committed-frame requirement: the ordering properties verified here
     (caps, ceiling, monotonicity, lifecycle) are unaffected, and the SQL
     enforcement is exercised by the 038 admission regressions ("not an
     authoritative frame"). No full SQL refinement is claimed.
  3. Ledger delivery: per accepted receipt, pending / in_flight /
     committed. pending and in_flight both count as the outstanding
     obligation O_L(r), so E_L(r) + O_L(r) = 1 continuously, including
     through interrupted deliveries.
  4. Release decisions: per workload, driven by explicit release ATTEMPTS.
     ReleaseEligible(j, binding) is settled-workload committed AND the
     abstract artifact/configuration/policy/authorisation/evidence binding
     matching AND an EFFECTIVE passing receipt AND an unfrozen domain; the
     effective verdict is the (timestamp, fail-dominance) maximum, so a
     stale or equal-time pass can never override a later revocation. Every
     attempt records its allowed/denied outcome INDEPENDENTLY of the
     historical decision (review 14 P0): a refused repeat and a
     wrongly-authorised repeat can no longer leave the same state.
  5. Artifact EGRESS (review 15 P1, review 16 correction): per workload,
     none / authorised / egress / potentially_disclosed / delivered - an
     explicit AUTHORISATION POINT (prior decision AND current eligibility
     issue a single-use permit), an interruptible delivery whose EGRESS
     re-checks CURRENT eligibility (a revocation landing between
     authorisation and delivery blocks the bytes), external delivery
     confirmation as a separate record, and an interruption that resolves
     CONSERVATIVELY to potentially_disclosed (absence of an acknowledgement
     NEVER implies absence of disclosure). egress, potentially_disclosed
     and delivered all mean the artifact may be outside; all irreversible.

The FUSED atomic transition is RECEIPT ACCEPTANCE + OBLIGATION CREATION
(migration 022: one transaction), NOT accounting settlement plus receipt
acceptance.

Properties, checked in every reachable state and on every labelled
transition (actual preconditions and postconditions asserted):
  P1 exposure safety / P2 freeze closure / P3 composition / P4 path
     independence of accounting.
  P5 receipt-to-ledger completeness: E_L(r) + O_L(r) = 1 for EVERY accepted
     receipt r, 0 otherwise.
  P6 designated-ledger binding: a wrong-ledger delivery attempt leaves the
     entire state unchanged - it can never discharge an obligation.
  P7 delivery integrity: an interrupted delivery aborts to the persistent
     obligation, and a retry against a committed receipt is a no-op.
  P8 release safety: an attempt's allowed outcome requires CURRENT
     eligibility (C, the binding, an effective pass, an unfrozen domain)
     AT the attempt; a NEW decision can only be authorised at a moment
     that satisfies the same predicate.
  P9 publication safety (review 14, remapped per review 30's lifecycle):
     the artifact BYTES leave controlled storage only at an AUTHORITATIVE
     EGRESS commit (gated by current eligibility) after a prior authorised
     decision; the lifecycle is split: a PRE-EGRESS abort resolves to None
     (no committed disclosure), a POST-COMMIT interruption of a committed
     egress resolves to PotentiallyDisclosed (the bytes may have crossed),
     and confirmation requires committed egress provenance; a revocation
     blocks any not-yet-egressed artifact and cannot undo an egress that
     already happened.

  TEMPORAL SCOPE (review 32, R31-M01): this model verifies at a single
  logical instant with a fixed clock; it does NOT represent admission skew,
  evidence maturity, time progression, or retained-refusal (journal)
  semantics, and makes NO temporal-maturity claim. Those properties are
  verified by the separate focused temporal model at
  proofs/check_temporal_model.py (its own oracle + 5 mutants).

  Model-to-SQL correspondence scope (review 30, explicit): the model's
  publication dimension tracks ONE publication lifecycle per workload -
  one permit at a time, consumed by its delivery. Bounded REPEAT permit
  issuance (fresh permits re-authorising the same artifact bytes, the
  S11 SQL property) and the permit's RECEIPT-HASH BINDING (the newer-PASS
  invalidation of F14-B) are NOT modeled; they are implemented and tested
  at the SQL boundary (migration 031 request_model_publication +
  record_model_disclosure; the review-29 evidence probes). Do not claim
  refinement between this model and the SQL beyond that scope.

The SPECIFICATION ORACLE layer (review 29, phase 3) - spec_can_accept,
spec_epsilon_ok, spec_delta_ok and the independently-evaluated spec ordering
derivation inside invariants() - encodes the intended boundary semantics
(migration 034: frame acceptance monotonicity + ceiling, effective-verdict
ordering with adverse precedence and adverse ties). The ORACLE is derived
independently of the mechanism the transition implementation drives; every
reachable state asserts implementation==oracle agreement (P10/P11).

apply() is the transition IMPLEMENTATION under test (mutable by the
mutation battery); check_pre/check_post encode the labelled pre- and
postconditions and invariants() checks each reachable state. The mutation
battery at the bottom proves NON-VACUITY per property: each broken variant
of apply() MUST be caught by its intended property, so a passing
exploration is not an assertion of a value against itself.
"""
from collections import deque

JOBS = 4
# Review-29 evidence-reproduction correction (reviewer finding 2): the
# costs and caps are chosen so EACH cap binds first for a DISTINCT
# reachable state, instead of the delta cap masking the epsilon cap (the
# old choice ((1, 2), (2, 1), (1, 1)) with cap (3, 3) blocked every case
# the epsilon cap would). With these constants, and three independent
# fault traces:
# - epsilon-only breach (P12a): reserve job0 (2, 1) then job1 (2, 1):
#   held (4, 2) with epsilon 4 > 3 and delta 2 <= 2;
# - delta-only breach (P12b): charge job2 (spent (1, 2)) then reserve
#   job0: held+spent (2, 3) with delta 3 > 2 and epsilon 2 <= 3;
# - freeze-irreversibility trace (P14a): reserve job2 + job3 ((2, 2)),
#   start job3, overcap job3 (domain frozen, job2 still reserved),
#   cancel job2: the freeze must NOT lift.
# MAX_RECEIPTS stays 2; the fourth job replaces the old three-job space's
# cap combinations without widening any dimension.
COSTS = ((2, 1), (2, 1), (1, 2), (1, 0))
CAP = (3, 2)
ACTIVE = ("reserved", "running", "uncertain")
CHARGED = ("committed", "charged_uncertain")
# The authoritative receipt boundary (012 store_authenticated_receipt) binds
# auth_id/token_digest, which become non-null only at start (007): receipts
# can be accepted for running, uncertain, committed and charged_uncertain
# workloads - not for new, reserved or cancelled ones.
ACCEPT_STATES = ("running", "uncertain", "committed", "charged_uncertain")
VERDICTS = ("pass", "fail", "revoked")
MAX_RECEIPTS = 2  # bounded-model-checking bound on accepted receipts
# Bounded submission timestamps with an explicit model clock: CLOCK is the
# "now" of every state; an accepted receipt's ts must be <= CLOCK + CEIL
# (acceptance ceiling) and >= every earlier accepted ts of its frame
# (monotonicity). ts=3 is the beyond-ceiling representative: the honest
# boundary REFUSES it (a refused acceptance is a no-op and costs no state),
# and the P11a mutant (ceiling broken) accepts it, which P11 then catches.
TIMESTAMPS = (1, 2, 3)
CLOCK = 2
CEIL = 0  # ceiling slack in ts units: accepted iff ts <= CLOCK + CEIL
DELIVERY = (
    "pending",
    "in_flight",
    "committed",
    "committed_unconsumed",
    "accepted_no_obligation",
)
# Delivery view -> (E_L(r), O_L(r)) contributions: "committed_unconsumed"
# is the broken-implementation artifact (event persisted, obligation not
# consumed) - unreachable in the verified relation, reachable under the P5b
# mutant, which is exactly how P5 catches it.
E_O = {
    "pending": (0, 1),
    "in_flight": (0, 1),
    "committed": (1, 0),
    "committed_unconsumed": (1, 1),
    "accepted_no_obligation": (0, 0),
}

# Artifact EGRESS states (review 15 P1): the publication dimension is no
# longer a mere "a disclosure row exists" flag - P9 is mapped onto the ACTUAL
# artifact leaving controlled storage, through an explicit AUTHORISATION
# POINT (a single-use permit, review 14/15) and an interruptible delivery:
#   none        nothing authorised (no artifact is leaving)
#   authorised  the authorisation point CURRENTLY ELIGIBLE -> permit issued
#   egress      the artifact bytes actually left controlled storage
#   delivered   the egress was externally confirmed
#   potentially_disclosed  the transfer was interrupted: the bytes MAY have
#               been exposed (review 16 - the CONSERVATIVE resolution: the
#               absence of an acknowledgement NEVER implies the absence of
#               disclosure; the disclosure obligation survives)
# egress, potentially_disclosed and delivered all mean the artifact may be
# outside (irreversible); a crash AFTER the durable transfer_started record
# is potentially_disclosed, never "nothing happened".
EGRESS = ("none", "authorised", "egress", "potentially_disclosed", "delivered")

# Abstract release-request bindings (review 13 P1): the five concrete
# bindings (artifact, configuration, policy, authorisation, evidence) are
# collapsed into one abstract flag with a MATCH value and two representative
# mismatch values; the honest gate requires ALL of them to match, so a
# mismatched request is representative of each concrete mismatch class.
BINDINGS = ("match", "artifact_mismatch", "policy_mismatch")


# ---------------- specification ORACLE layer (review 29 phase 3) -----------
def spec_can_accept(receipts, job, ts):
    """The acceptance boundary oracle (migration 034): frame monotonicity
    (ts >= every earlier accepted ts of the job's frame) and the ceiling
    (ts <= CLOCK + CEIL). REFUSALS answer False; the implementation under
    test must agree (refuse -> a no-op)."""
    latest = max((r[2] for r in receipts if r[0] == job), default=None)
    if ts <= CLOCK + CEIL:
        if latest is None or ts >= latest:
            return True
    return False


def spec_effective_verdict(receipts, job):
    """Independent derivation of the effective verdict (review 29 phase 3):
    derived by SET-comprehension over the frame rather than the mechanism's
    key-comparison loop, so the implementation-side effective_verdict is
    checked against a structurally different computation of the same policy
    (migration 034: adverse precedence; strictly-newer re-verification;
    adverse ties; later-accepted wins within an equal (date, class) tie)."""
    rank = {"pass": 0, "fail": 1, "revoked": 1}
    frame = [(r[2], rank[r[1]], r) for r in receipts if r[0] == job]
    if not frame:
        return None
    adverse = [f for f in frame if f[1] > 0]
    passes = [f for f in frame if f[1] == 0]
    chosen_date = None
    if passes and (not adverse or max(f[0] for f in passes) > max(f[0] for f in adverse)):
        chosen_date = max(f[0] for f in passes)
        pool = passes
    else:
        chosen_date = max(f[0] for f in adverse)
        pool = adverse
    # within the equal (date, class) tie: later accepted (list order) wins
    at_date = [f[2][1] for f in pool if f[0] == chosen_date]
    return at_date[-1]


def spec_epsilon_ok(states):
    """Epsilon-cap enforcement oracle: held epsilon plus charged epsilon
    never exceeds the domain's epsilon cap."""
    return held_of(states, 0) + spent_of(states, 0) <= CAP[0]


def spec_delta_ok(states):
    """Delta-cap enforcement oracle: held delta plus charged delta never
    exceeds the domain's delta cap."""
    return held_of(states, 1) + spent_of(states, 1) <= CAP[1]


def spec_egress_committed_provenance(published, egress_committed, j):
    """History-sensitive provenance oracle (review 30, R30-H04/M01): compares
    TWO independently tracked state components - the published lifecycle
    value and the committed-egress HISTORY flag - instead of restating one.
    The artifact is in a may-be-outside lifecycle class EXACTLY WHEN an
    authoritative egress commit happened; a pre-egress abort that claimed
    disclosure (the R30-H03 conflation) or a confirm-without-egress breaks
    this coincidence."""
    return egress_committed[j] == (
        published[j] in ("egress", "potentially_disclosed", "delivered")
    )


def spec_confirm_requires_egress(published, egress_committed, i):
    """Confirmation requires COMMITTED-EGRESS PROVENANCE (the history flag),
    not merely a lifecycle-shaped published value."""
    return egress_committed[i]


def spec_eligible(state, job, binding="match"):
    """Independent release-eligibility oracle (review 30, R30-H04): the same
    policy as eligible() but derived through the ORACLE layer
    (spec_effective_verdict) with structurally independent checks. The
    mechanism-side eligible() is asserted equal to this in every reachable
    state for every workload (P10 extension)."""
    states, frozen, receipts, _r, _p, _e, _a = state
    return (
        binding == "match"
        and states[job] == "committed"
        and spec_effective_verdict(receipts, job) == "pass"
        and not frozen
    )


MUTANTS = ("P5a", "P5b", "P6", "P7", "P8a", "P8b", "P8c", "P8d", "P8e", "P8f",
           "P10a", "P11a", "P11b", "P12a", "P12b", "P14a", "P15a", "P16a")
MUTANT = None  # set by the mutation battery


def held_of(states, dim):
    return sum(c[dim] for c, s in zip(COSTS, states) if s in ACTIVE)


def spent_of(states, dim):
    return sum(c[dim] for c, s in zip(COSTS, states) if s in CHARGED)


def effective_verdict(receipts, job):
    """The implementation-side effective verdict (the mechanism the gate and
    the ledger pick use): the maximum receipt by (timestamp, rank) where
    fail/revoked outrank pass on equal timestamps. THE ORACLE
    (spec_effective_verdict) checks this with an independently evaluated
    derivation in every reachable state (review 29, P10)."""
    rank = {"pass": 0, "fail": 1, "revoked": 1}
    if MUTANT == "P10a":
        # broken: pass-dominant equal-timestamp ties (a later-ACCEPTED or
        # equal-timestamp pass overrides adverse evidence)
        rank = {"pass": 1, "fail": 0, "revoked": 0}
    best_receipt = None
    best_key = None
    for r in receipts:
        if r[0] != job:
            continue
        key = (r[2], rank[r[1]])
        # Within an equal (date, class) tie the LATER-ACCEPTED receipt wins
        # (the SQL analog of max(seq), migration 034's O1): receipt history
        # is in acceptance order.
        if best_key is None or key >= best_key:
            best_key = key
            best_receipt = r
    return best_receipt[1] if best_receipt is not None else None


def binding_matches(binding):
    """True when the abstract release-request binding matches (the five
    concrete bindings - artifact, configuration, policy, authorisation and
    evidence - collapse into this flag; see BINDINGS)."""
    return binding == "match"


def eligible(state, job, binding="match"):
    """ReleaseEligible(j, binding) = C(j) AND A(j, the abstract binding)
    AND V(j) AND the domain is not frozen."""
    states, frozen, receipts, _released, _published, _egress, _attempts = state
    return (
        binding_matches(binding)
        and states[job] == "committed"
        and effective_verdict(receipts, job) == "pass"
        and not frozen
    )


def _published_state(published, i):
    return published[i]


def labels(state):
    """Every labelled transition applicable in this state."""
    states, frozen, receipts, _released, published, egress_committed, _attempts = state
    for i, st in enumerate(states):
        if st == "new" and not frozen:
            yield ("reserve", i)
        elif st == "reserved":
            if not frozen:
                yield ("start", i)
            yield ("cancel", i)
        elif st == "running":
            yield ("commit", i)
            yield ("overcap", i)
            yield ("timeout", i)
        elif st == "uncertain":
            yield ("charge_uncertain", i)
        if st in ACCEPT_STATES and len(receipts) < MAX_RECEIPTS:
            for verdict in VERDICTS:
                for ts in TIMESTAMPS:
                    # Receipt acceptance is INDEPENDENT of settlement beyond
                    # the authoritative boundary's post-start gate: it models
                    # the verifier service's signed receipt arriving at the
                    # store, fused with the durable obligation write (022).
                    # ALL submission timestamps are expressible as labels,
                    # INCLUDING beyond-ceiling (ts > CLOCK) and frame-stale
                    # ones: the honest boundary REFUSES them (apply answers
                    # with the no-op state, explore skips it) and the
                    # verifier's boundary-agreement property (P11) holds in
                    # both directions. The P11a/P11b mutants accept where the
                    # oracle refuses; P11 catches them.
                    yield ("accept", i, verdict, ts)
        if st == "committed":
            # Release ATTEMPTS are always expressible for settled workloads,
            # for MATCHING and MISMATCHED binding variants alike; the
            # eligibility gate refuses ineligible ones (a refusal is the
            # no-op outcome), mirroring the implemented release check.
            for binding in BINDINGS:
                yield ("release", i, binding)
            # The publication flow is an explicit AUTHORISATION POINT plus a
            # lifecycle with THREE post-authorisation steps (review 30
            # R30-H03): the authoritative egress commit (current-eligibility
            # gated), a PRE-EGRESS abort (authorised -> None; NO committed
            # disclosure and no bytes outside) and - only after a COMMITTED
            # egress - the post-commit interruption (Egress ->
            # PotentiallyDisclosed) and the external confirmation.
            if published[i] in ("none", "authorised"):
                yield ("publish_authorise", i)
        eg = published[i]
        if eg == "authorised":
            yield ("publish_egress", i)
            yield ("publish_abort", i)
        elif eg == "egress":
            # Only a COMMITTED egress can be interrupted into the
            # conservative may-have-crossed state (the R30-H03 split).
            yield ("publish_interrupt", i)
            # Confirmed external delivery is a separate record: the outcome
            # of an interrupted transfer can also be established later
            # (potentially_disclosed -> delivered when acknowledged).
            yield ("confirm_delivery", i)
        elif eg == "potentially_disclosed":
            yield ("confirm_delivery", i)
        if MUTANT == "P16a" and eg in ("none", "authorised"):
            # Broken variant (P16a): confirmation OFFERED without a committed
            # egress; check_pre and apply accept it in the broken variant and
            # the provenance invariant catches the wrong record.
            yield ("confirm_delivery", i)
    for i, r in enumerate(receipts):
        if r[3] == "pending":
            yield ("deliver_begin", i)
        elif r[3] == "in_flight":
            yield ("deliver_abort", i)
            yield ("deliver_commit", i)
        elif r[3] == "committed":
            yield ("retry", i)
        # A wrong-ledger attempt is ALWAYS possible: it is refused.
        yield ("wrong_ledger", i)


def check_pre(label, state):
    """Label preconditions (asserted by the explorer, never trusted)."""
    states, frozen, receipts, _released, published, egress_committed, _attempts = state
    kind = label[0]
    if kind == "reserve":
        i = label[1]
        return states[i] == "new" and not frozen
    if kind == "start":
        return states[label[1]] == "reserved" and not frozen
    if kind == "cancel":
        return states[label[1]] == "reserved"
    if kind == "commit":
        return states[label[1]] == "running"
    if kind == "overcap":
        return states[label[1]] == "running"
    if kind == "timeout":
        return states[label[1]] == "running"
    if kind == "charge_uncertain":
        return states[label[1]] == "uncertain"
    if kind == "accept":
        i = label[1]
        return states[i] in ACCEPT_STATES and len(receipts) < MAX_RECEIPTS
    if kind == "release":
        # The ATTEMPT requires settlement (C); V and the freeze flag are
        # gate-checked (a failed gate is the refusal, a no-op); the moment
        # of acceptance is verified by check_post.
        return states[label[1]] == "committed"
    if kind == "deliver_begin":
        return receipts[label[1]][3] == "pending"
    if kind == "deliver_abort":
        return receipts[label[1]][3] == "in_flight"
    if kind == "deliver_commit":
        return receipts[label[1]][3] == "in_flight"
    if kind == "retry":
        return receipts[label[1]][3] == "committed"
    if kind == "publish_authorise":
        return states[label[1]] == "committed"
    if kind == "publish_egress":
        return published[label[1]] == "authorised"
    if kind == "publish_abort":
        return published[label[1]] == "authorised"
    if kind == "publish_interrupt":
        return published[label[1]] == "egress"
    if kind == "confirm_delivery":
        return (
            published[label[1]] in ("egress", "potentially_disclosed")
            or MUTANT == "P16a"
        )
    if kind == "wrong_ledger":
        return True
    raise AssertionError(f"unknown label {label}")


def apply(label, state):
    """The transition IMPLEMENTATION under test. Broken variants enter
    through MUTANT; the verified relation is the default branch."""
    (states, frozen, receipts, released, published, egress_committed, attempts) = state
    kind = label[0]
    if kind == "reserve":
        i = label[1]
        nxt = states[:i] + ("reserved",) + states[i + 1 :]
        e_ok = (held_of(nxt, 0) + spent_of(nxt, 0) <= CAP[0]) or MUTANT == "P12a"
        d_ok = (held_of(nxt, 1) + spent_of(nxt, 1) <= CAP[1]) or MUTANT == "P12b"
        if e_ok and d_ok:
            return (nxt, frozen, receipts, released, published, egress_committed, attempts)
        return state  # precondition held, budget lacks headroom: refused, no-op
    if kind == "start":
        i = label[1]
        return (states[:i] + ("running",) + states[i + 1 :], frozen, receipts, released, published, egress_committed, attempts)
    if kind == "cancel":
        i = label[1]
        frozen2 = False if MUTANT == "P14a" else frozen
        return (
            states[:i] + ("cancelled",) + states[i + 1 :],
            frozen2,
            receipts,
            released,
            published,
            egress_committed,
            attempts,
        )
    if kind == "commit":
        i = label[1]
        return (states[:i] + ("committed",) + states[i + 1 :], frozen, receipts, released, published, egress_committed, attempts)
    if kind == "overcap":
        # The over-cap incident: uncertain AND freeze.
        i = label[1]
        return (states[:i] + ("uncertain",) + states[i + 1 :], True, receipts, released, published, egress_committed, attempts)
    if kind == "timeout":
        # The ordinary non-freezing timeout (action 'uncertain'): running ->
        # uncertain with NO freeze change (migration 005, line 53).
        i = label[1]
        return (states[:i] + ("uncertain",) + states[i + 1 :], frozen, receipts, released, published, egress_committed, attempts)
    if kind == "charge_uncertain":
        i = label[1]
        return (
            states[:i] + ("charged_uncertain",) + states[i + 1 :],
            frozen,
            receipts,
            released,
            published,
            egress_committed,
            attempts,
            )
    if kind == "accept":
        i, verdict, ts = label[1], label[2], label[3]
        # The boundary's refusal is a no-op (migration 034: frame
        # monotonicity + ceiling). R30-H04: the ADMISSION MECHANISM is
        # implemented here independently of the specification oracle (no
        # spec_can_accept call in the transition implementation); the oracle
        # remains the verifier side (P11 asserts agreement in both
        # directions via check_post).
        frame_latest = max((r[2] for r in receipts if r[0] == i), default=None)
        admitted = ts <= CLOCK + CEIL and (
            frame_latest is None or ts >= frame_latest
        )
        if MUTANT == "P11a":
            # broken: the CEILING is not enforced - every beyond-ceiling
            # submission is additionally admitted (the honest branch keeps
            # the rest, so only the oracle-disagreeing acceptances differ).
            admitted = admitted or ts > CLOCK + CEIL
        if MUTANT == "P11b":
            # broken: frame MONOTONICITY is not enforced - stale submissions
            # (strictly older than the frame's latest accepted date) are
            # additionally admitted.
            admitted = admitted or (
                frame_latest is not None and ts < frame_latest
            )
        if not admitted:
            return state
        if MUTANT == "P5a":
            # broken: acceptance without the durable obligation write - the
            # receipt exists (E=0) with no obligation (O=0)
            return (
                states,
                frozen,
                receipts + ((i, verdict, ts, "accepted_no_obligation"),),
                released,
                published,
                egress_committed,
                attempts,
            )
        return (
            states,
            frozen,
            receipts + ((i, verdict, ts, "pending"),),
            released,
            published,
            egress_committed,
            attempts,
        )
    if kind == "release":
        i, binding = label[1], label[2]
        # The verified relation: C is the attempt precondition; the binding,
        # the effective verdict and the freeze flag are gate-checked; EVERY
        # attempt records its allowed/denied outcome (review 14 P0).
        def record(ok, decision):
            if ok:
                return (
                    states if not decision else states,
                    frozen,
                    receipts,
                    released[:i] + (True,) + released[i + 1 :] if decision else released,
                    published,
                    egress_committed,
                    attempts[:i] + ("allowed",) + attempts[i + 1 :],
                )
            return (
                states,
                frozen,
                receipts,
                released,
                published,
                egress_committed,
                attempts[:i] + ("denied",) + attempts[i + 1 :],
            )
        if MUTANT == "P8a":
            # broken: unauthorised release - the gate ignores the eligibility
            # predicate entirely (a denied workload is authorised)
            return (
                states,
                frozen,
                receipts,
                released[:i] + (True,) + released[i + 1 :],
                published,
                egress_committed,
                attempts[:i] + ("allowed",) + attempts[i + 1 :],
            )
        if MUTANT == "P8b":
            # broken: stale-pass reinstatement - the gate reads the
            # FIRST-ARRIVED receipt for the job (ignores the ordering rule
            # entirely), so an OLDER pass receipt reinstates a workload whose
            # effective verdict is adverse. After the review-29 boundary
            # alignment the original arrival-order variant coincided with the
            # honest verdict in every reachable state (stale submissions no
            # longer slip past acceptance), so the reachable fault form is
            # the first-arrived one; the oracle comparison (P10) still
            # detects it.
            if not binding_matches(binding):
                return record(False, False)
            oldest = None
            for r in receipts:
                if r[0] == i:
                    oldest = r[1]
                    break  # arrival order: stops at the first (oldest)
            return record(oldest == "pass", oldest == "pass" and not released[i])
        if MUTANT == "P8c":
            # broken: missing binding check - C, V and the freeze flag are
            # verified but the binding is IGNORED
            ok = eligible(state, i)
            return record(ok, ok and not released[i])
        if MUTANT == "P8d":
            # broken: incorrect repeated release decision - a repeated
            # request for an ALREADY-decided workload is treated as a fresh
            # authorisation that publishes the artifact. The gate re-ranks
            # receipts by ARRIVAL order EXCLUDING effective revocations, so
            # a revocation is invisible to the repeated decision
            if released[i] and binding_matches(binding):
                stale_latest = None
                for r in receipts:
                    if r[0] == i and r[1] != "revoked":
                        stale_latest = r[1]
                if stale_latest == "pass":
                    return (
                        states,
                        frozen,
                        receipts,
                        released,
                        published[:i] + (True,) + published[i + 1 :],
                        egress_committed,
                        attempts[:i] + ("allowed",) + attempts[i + 1 :],
                    )
                return record(False, False)
            ok = eligible(state, i, binding)
            return record(ok, ok and not released[i])
        if MUTANT == "P8f":
            # broken: incorrectly authorised repeated release request - an
            # INELIGIBLE repeated request is recorded ALLOWED instead of
            # denied (an incorrect authorisation result, observable
            # independently of the historical decision)
            return record(True, eligible(state, i, binding) and not released[i])
        ok = eligible(state, i, binding)
        return record(ok, ok and not released[i])
    if kind == "publish_authorise":
        i = label[1]
        # Review 14 P0 at the AUTHORISATION POINT; review 15 P1 remaps the
        # remaining gates onto the actual artifact egress: a PRIOR AUTHORISED
        # DECISION plus CURRENT eligibility yield a single-use permit; the
        # bytes themselves leave only at the later gated egress.
        ok = released[i] and eligible(state, i)
        if ok:
            result = "authorised" if published[i] == "none" else published[i]
            return (
                states,
                frozen,
                receipts,
                released,
                published[:i] + (result,) + published[i + 1 :],
                egress_committed,
                attempts[:i] + ("allowed",) + attempts[i + 1 :],
            )
        return (
            states,
            frozen,
            receipts,
            released,
            published,
            egress_committed,
            attempts[:i] + ("denied",) + attempts[i + 1 :],
        )
    if kind == "publish_egress":
        i = label[1]
        # The ACTUAL EGRESS: the artifact bytes leave controlled storage only
        # while the workload is CURRENTLY release-eligible AT THE EGRESS
        # MOMENT (030's disclosure re-check under the shared lock); a
        # revocation that lands between the authorisation point and the
        # delivery blocks the egress. What a revocation cannot do is undo an
        # egress that already happened.
        ok = eligible(state, i)
        if MUTANT == "P8e":
            # broken: publication after revocation - the delivery gate checks
            # only the PRIOR AUTHORISATION and drops the current-eligibility
            # re-check at the egress moment
            ok = True
        if ok:
            # The AUTHORITATIVE EGRESS COMMIT: the only transition that sets
            # the committed-egress provenance (R30-H03).
            return (
                states,
                frozen,
                receipts,
                released,
                published[:i] + ("egress",) + published[i + 1 :],
                egress_committed[:i] + (True,) + egress_committed[i + 1 :],
                attempts,
            )
        # The refused egress: the artifacts stay sealed; the permit's refusal
        # does not touch the attempt outcome (the AUTHORISATION was allowed
        # and stays recorded - a denial must not hide an authorisation).
        return (
            states,
            frozen,
            receipts,
            released,
            published[:i] + ("none",) + published[i + 1 :],
            egress_committed,
            attempts,
        )
    if kind == "publish_abort":
        i = label[1]
        # R30-H03: a PRE-egress abort. The transfer NEVER began: no committed
        # disclosure exists, the bytes stay sealed and the provenance flag
        # stays False. (The review-16 conservative interrupted-transfer
        # semantics now apply ONLY to the post-commit interruption below.)
        result = "potentially_disclosed" if MUTANT == "P15a" else "none"
        return (
            states,
            frozen,
            receipts,
            released,
            published[:i] + (result,) + published[i + 1 :],
            egress_committed,
            attempts,
        )
    if kind == "publish_interrupt":
        i = label[1]
        # R30-H03: the POST-COMMIT interruption. A crash AFTER the durable
        # committed-egress record means the bytes MAY have crossed - the
        # outcome is potentially_disclosed and the disclosure obligation
        # survives (review 16's conservative resolution, now scoped to
        # committed egresses only).
        return (
            states,
            frozen,
            receipts,
            released,
            published[:i] + ("potentially_disclosed",) + published[i + 1 :],
            egress_committed,
            attempts,
        )
    if kind == "confirm_delivery":
        i = label[1]
        # Defence-in-depth in the IMPLEMENTATION as well (matching the SQL
        # definer's own internal re-checks): confirmation refuses without
        # committed-egress provenance even if an upstream gate were removed
        # - the R30-H03/H04 requirement that the mechanism independently
        # enforces its precondition.
        if not egress_committed[i]:
            return state
        return (
            states,
            frozen,
            receipts,
            released,
            published[:i] + ("delivered",) + published[i + 1 :],
            egress_committed,
            attempts,
        )
    if kind == "deliver_begin":
        i = label[1]
        j, verdict, ts, _ = receipts[i]
        return (
            states,
            frozen,
            receipts[:i] + ((j, verdict, ts, "in_flight"),) + receipts[i + 1 :],
            released,
            published,
            egress_committed,
            attempts,
        )
    if kind == "deliver_abort":
        i = label[1]
        j, verdict, ts, _ = receipts[i]
        return (
            states,
            frozen,
            receipts[:i] + ((j, verdict, ts, "pending"),) + receipts[i + 1 :],
            released,
            published,
            egress_committed,
            attempts,
        )
    if kind == "deliver_commit":
        i = label[1]
        j, verdict, ts, _ = receipts[i]
        if MUTANT == "P5b":
            # broken: the event lands but the obligation is not consumed -
            # the real database state (ledger_events row + surviving outbox)
            return (
                states,
                frozen,
                receipts[:i]
                + ((j, verdict, ts, "committed_unconsumed"),)
                + receipts[i + 1 :],
                released,
                published,
                egress_committed,
                attempts,
            )
        return (
            states,
            frozen,
            receipts[:i] + ((j, verdict, ts, "committed"),) + receipts[i + 1 :],
            released,
            published,
            egress_committed,
            attempts,
        )
    if kind == "retry":
        i = label[1]
        if MUTANT == "P7":
            # broken: a retry re-creates the obligation
            j, verdict, ts, _ = receipts[i]
            return (
                states,
                frozen,
                receipts[:i] + ((j, verdict, ts, "pending"),) + receipts[i + 1 :],
                released,
                published,
                egress_committed,
                attempts,
            )
        return (states, frozen, receipts, released, published, egress_committed, attempts)
    if kind == "wrong_ledger":
        i = label[1]
        if MUTANT == "P6":
            # broken: a wrong-ledger attempt discharges the obligation
            j, verdict, ts, _ = receipts[i]
            return (
                states,
                frozen,
                receipts[:i] + ((j, verdict, ts, "committed"),) + receipts[i + 1 :],
                released,
                published,
                egress_committed,
                attempts,
            )
        return (states, frozen, receipts, released, published, egress_committed, attempts)
    raise AssertionError(f"unknown label {label}")


def check_post(label, before, after):
    """Labelled postconditions - the verifier side, independent of apply()."""
    (bs, bf, breceipts, breleased, bpublished, begress, battempts) = before
    (astates, afrozen, areceipts, areleased, apublished, aegress, aattempts) = after
    kind = label[0]
    # Freeze irreversibility (review-29 evidence sprint): the domain freeze
    # is permanent - NO transition lifts it, and only the freeze-setting
    # transitions enter it (the reviewer's M5 fault class). Asserted for
    # EVERY labelled transition, before the per-class branches.
    assert afrozen >= bf, "the domain freeze was lifted"
    # Dimensions are independent: accounting labels touch only the lifecycle;
    # receipt labels only history and delivery; release/publish only their
    # own decision and publication dimensions (review 13 P1).
    if kind in ("reserve", "start", "cancel", "commit", "overcap", "timeout", "charge_uncertain"):
        assert areceipts == breceipts, "an accounting transition touched the receipt history"
        assert areleased == breleased, "an accounting transition touched release decisions"
        assert apublished == bpublished, "an accounting transition touched publication"
    elif kind in ("accept", "deliver_begin", "deliver_abort", "deliver_commit", "retry", "wrong_ledger"):
        assert astates == bs and afrozen == bf, (
            "a receipt transition touched the accounting lifecycle"
        )
        assert areleased == breleased, "a receipt transition touched release decisions"
        assert apublished == bpublished, "a receipt transition touched publication"
    else:
        assert astates == bs and afrozen == bf and areceipts == breceipts, (
            "a release or publication transition touched another dimension"
        )
        if kind != "publish_egress":
            assert aegress == begress, (
                "committed-egress provenance changed outside the "
                "authoritative egress commit"
            )
        # Review 14 P0: EVERY release/publication attempt carries an explicit
        # allowed/denied outcome for its workload (recorded independently of
        # the historical decision); repeated attempts may legitimately repeat
        # an identical outcome, so the check is on validity, not on change.
        if kind in ("release", "publish"):
            i = label[1] if len(label) > 1 else None
            assert i is not None
            assert aattempts[i] in ("allowed", "denied"), (
                f"the {kind} attempt outcome was not recorded"
            )
            assert aattempts[:i] == battempts[:i] and aattempts[i + 1 :] == battempts[i + 1 :], (
                f"the {kind} attempt touched another workload's outcome"
            )
    if kind == "accept":
        i, verdict, ts = label[1], label[2], label[3]
        # Boundary agreement (review 29, P11): an acceptance happened exactly
        # where the oracle accepts; refused submissions are verbatim no-ops.
        agreed = spec_can_accept(breceipts, i, ts)
        if not agreed:
            assert after == before, (
                "the boundary accepted where the oracle refuses"
            )
        else:
            assert len(areceipts) == len(breceipts) + 1, "acceptance did not add a receipt"
            assert areceipts[:-1] == breceipts, "acceptance disturbed other receipts"
            assert areceipts[-1][0] == i and areceipts[-1][1] == verdict
            assert areceipts[-1][2] == ts, "acceptance dropped the submission timestamp"
            # The fused atomic obligation creation (migration 022):
            assert areceipts[-1][3] == "pending", (
                "acceptance did not atomically create the durable obligation"
            )
    if kind == "deliver_begin":
        i = label[1]
        assert areceipts[i][3] == "in_flight" and breceipts[i][3] == "pending"
    if kind == "deliver_abort":
        i = label[1]
        assert areceipts[i][3] == "pending" and breceipts[i][3] == "in_flight", (
            "an interrupted delivery must abort to the persistent obligation"
        )
    if kind == "deliver_commit":
        i = label[1]
        assert areceipts[i][3] == "committed" and breceipts[i][3] == "in_flight", (
            "delivery postcondition violated: the event must become committed and consume the obligation"
        )
    if kind == "retry":
        assert areceipts == breceipts, "a retry must be a no-op"
    if kind == "wrong_ledger":
        assert after == before, "a wrong-ledger attempt changed the state"
    if kind == "release":
        i, binding = label[1], label[2]
        assert astates == bs and afrozen == bf and areceipts == breceipts
        assert areleased[i] in (breleased[i], True)
        # A release decision NEVER publishes the artifact: eligibility, the
        # historical decision and publication are distinct (review 13 P1);
        # a repeated request after a revocation cannot create a fresh one.
        assert apublished == bpublished, (
            "a release decision cannot publish the artifact: repeated "
            "requests after a revocation cannot create fresh authorisations"
        )
        # Review 14 P0: EVERY attempt's outcome is checked against CURRENT
        # eligibility independently of the historical decision - the checker
        # can distinguish a refused repeat from a wrongly-authorised repeat.
        if aattempts[i] == "allowed":
            assert eligible(before, i, binding), (
                "a release attempt is recorded allowed without current eligibility"
            )
        elif aattempts[i] == "denied":
            assert not eligible(before, i, binding), (
                "a release attempt was recorded denied although the workload "
                "was release-eligible: a denial must not hide an authorisation"
            )
        # P8 at the release MOMENT: a NEW decision must have satisfied the
        # eligibility predicate at its attempt; a refused attempt on an
        # already-released workload is the idempotent no-op.
        if areleased[i] and not breleased[i]:
            if not binding_matches(binding):
                raise AssertionError(
                    "mismatched release request: the artifact/configuration/"
                    "policy/authorisation/evidence binding must match"
                )
            if effective_verdict(breceipts, i) != "pass":
                raise AssertionError(
                    "unauthorised release / stale-pass reinstatement: the "
                    "effective verdict at the release attempt is not a pass"
                )
            if bf:
                raise AssertionError("unauthorised release of a frozen domain")
            assert bs[i] == "committed", (
                "unauthorised release of an unsettled workload"
            )
    if kind == "publish_authorise":
        i = label[1]
        # The AUTHORISATION POINT: an allowed outcome requires a prior
        # authorised decision AND current eligibility; the decision is
        # upstream of the artifact (it does not itself move the artifact).
        if aattempts[i] == "allowed":
            # A repeated authorisation re-issues a permit (single-use only:
            # the CONSUMED permit state is the delivery's), so the egress
            # state must land on 'authorised' from none or authorised.
            assert apublished[i] == "authorised" and bpublished[i] in ("none", "authorised"), (
                "an allowed authorisation must issue the permit at the "
                "authorisation point"
            )
        if aattempts[i] == "allowed":
            assert breleased[i], (
                "the authorisation point was allowed without a prior "
                "authorised release decision"
            )
            assert eligible(before, i), (
                "the authorisation point was allowed without current "
                "eligibility"
            )
        elif aattempts[i] == "denied":
            assert not breleased[i] or not eligible(before, i), (
                "the authorisation point was denied although the workload "
                "held a prior decision and remained eligible"
            )
        # The authorisation itself does NOT move the artifact: egress only
        # happens through the gated delivery below.
    if kind == "publish_egress":
        i = label[1]
        # Review 15 P1 - the PUBLICATION-SAFETY property, remapped onto the
        # ACTUAL ARTIFACT: the bytes leave controlled storage only at a
        # moment when the workload is CURRENTLY release-eligible (a
        # revocation landing between authorisation and delivery blocks the
        # egress), after a prior authorised decision. An interrupted delivery
        # leaves nothing outside; egress is irreversible (a later revocation
        # cannot pull the bytes back).
        assert apublished[i] in ("egress", "none"), "egress must leave a well-formed state"
        if apublished[i] == "egress":
            assert bpublished[i] == "authorised", (
                "the egress must follow the prior authorisation point"
            )
            assert eligible(before, i), (
                "publication requires current eligibility at the "
                "publication authorisation point: publication after "
                "revocation"
            )
            # R30-H03: the provenance flag is set EXACTLY at the
            # authoritative egress commit.
            assert aegress[i] is True and begress[i] is False, (
                "committed-egress provenance must be created exactly at the "
                "authoritative egress commit"
            )
        else:
            # the refused egress: back to none
            assert bpublished[i] == "authorised"
            assert aegress[i] is False, (
                "a refused egress must not create committed-egress provenance"
            )
    if kind == "publish_abort":
        i = label[1]
        # R30-H03: a PRE-EGRESS abort. The transfer never began, so there is
        # NO committed disclosure and the bytes stay sealed: the abort lands
        # on NONE (the review-16 conservative potentially_disclosed outcome
        # is reserved for POST-COMMIT interruptions). This assertion is the
        # counterexample killer: an abort that claims disclosure is the
        # detectable P15a fault.
        assert bpublished[i] == "authorised", (
            "the pre-egress abort must follow the authorisation point"
        )
        assert apublished[i] == "none", (
            "a pre-egress abort must leave NO committed disclosure: the "
            "reviewer's authorised-to-potentially_disclosed conflation is "
            "refused; an interruption can only follow a committed egress"
        )
        assert aegress[i] is False and begress[i] is False, (
            "a pre-egress abort must not create committed-egress provenance"
        )
        assert aattempts == battempts, (
            "a pre-egress abort must not record an attempt outcome"
        )
    if kind == "publish_interrupt":
        i = label[1]
        # R30-H03: the POST-COMMIT interruption - the conservative
        # potentially_disclosed outcome exists ONLY downstream of a
        # committed egress.
        assert bpublished[i] == "egress" and apublished[i] == "potentially_disclosed", (
            "an interrupted transfer must follow a committed egress"
        )
        assert aegress[i] is True and begress[i] is True, (
            "the post-commit interruption preserves committed-egress provenance"
        )
        assert aattempts == battempts, (
            "an interrupted publication must not record an attempt outcome"
        )
    if kind == "confirm_delivery":
        i = label[1]
        assert apublished[i] == "delivered", (
            "confirmed delivery resolves to the delivered record only"
        )
        assert bpublished[i] in ("egress", "potentially_disclosed"), (
            "the external acknowledgement records only after the durable "
            "transfer_started fact"
        )
        # R30-H03/M01: the HISTORY-SENSITIVE gate - confirmation requires
        # committed-egress PROVENANCE (the independently tracked flag), not
        # merely a lifecycle-shaped published value.
        assert aegress[i] is True, (
            "confirmation recorded without committed egress provenance"
        )
    if kind == "timeout":
        i = label[1]
        assert astates[i] == "uncertain" and bs[i] == "running", (
            "the timeout transition must take running to uncertain"
        )
    # Overcap is the only freeze-setter.
    if kind != "overcap":
        assert afrozen == bf, "only the over-cap transition sets the freeze flag"


def invariants(state, indep):
    states, frozen, receipts, released, published, egress_committed, attempts = state
    # P1 exposure safety
    assert held_of(states, 0) + spent_of(
        states, 0
    ) <= CAP[0], "held + spent exceeded the epsilon cap (spec_epsilon_ok)"
    assert held_of(states, 1) + spent_of(
        states, 1
    ) <= CAP[1], "held + spent exceeded the delta cap (spec_delta_ok)"
    # P3 composition
    assert held_of(states, 0) == sum(c[0] for c, s in zip(COSTS, states) if s in ACTIVE)
    assert held_of(states, 1) == sum(c[1] for c, s in zip(COSTS, states) if s in ACTIVE)
    assert spent_of(states, 0) == sum(c[0] for c, s in zip(COSTS, states) if s in CHARGED)
    assert spent_of(states, 1) == sum(c[1] for c, s in zip(COSTS, states) if s in CHARGED)
    # P5 receipt-to-ledger completeness: E_L(r) + O_L(r) = 1 per accepted
    # receipt (in_flight still counts the obligation: the consuming
    # transaction has not committed); a workload WITHOUT receipts has no
    # obligation - including committed and charged-uncertain workloads.
    # Receipts may exist for RUNNING/UNCERTAIN workloads (the SQL boundary
    # does not require settlement) - no settlement constraint here.
    for j, r in enumerate(receipts):
        assert r[0] in range(JOBS) and r[1] in VERDICTS and r[2] in TIMESTAMPS
        assert r[3] in E_O, f"unknown delivery state {r[3]}"
        e, o = E_O[r[3]]
        assert e + o == 1, (
            f"receipt-to-ledger invariant violated for receipt {j}: E={e} O={o}"
        )
    # P8 release safety, state-derivable component only: C(j) is terminal,
    # so Released(j) => C(j) holds in every state. V(j) and \u00acF are checked
    # AT the release attempt (check_post 'release'); they are point-in-time
    # conditions - a later revocation or freeze is a new circumstance, not a
    # retroactive violation of the release.
    for j, rel in enumerate(released):
        assert rel in (False, True), "release flag must be boolean"
        if rel:
            assert states[j] == "committed", (
                "a released workload must be committed (C of the release predicate)"
            )
    # Publication is downstream of a decision and irreversible: a published
    # artifact must have a prior authorised release decision (review 13 P1);
    # the decision record alone does NOT keep a not-yet-published artifact
    # publishable - revocation blocks it (review 14 P0, enforced at the
    # publish gate and postcondition).
    for j, pub in enumerate(published):
        assert pub in EGRESS, f"unknown egress state {pub!r}"
        # egress, potentially_disclosed and delivered all mean the artifact
        # MAY be outside controlled storage (irreversible, downstream of a
        # prior authorised DECISION - the release flag is terminal). An
        # 'authorised' permit alone does NOT move the artifact.
        if pub in ("egress", "potentially_disclosed", "delivered"):
            assert released[j], (
                "an artifact outside controlled storage must have a prior "
                "authorised release decision"
            )
            assert states[j] == "committed", (
                "an artifact outside controlled storage must belong to a "
                "committed workload"
            )
        if pub == "authorised":
            assert states[j] == "committed", (
                "an issued permit must belong to a settled workload"
            )
    # Attempt outcomes are exactly none/allowed/denied, and 'allowed' outcomes
    # coincide with a decision record (an allowed attempt authorises).
    for j, res in enumerate(attempts):
        assert res in ("none", "allowed", "denied"), "unknown attempt outcome"
        if res == "allowed":
            assert released[j], (
                "an allowed release attempt must leave the authorised decision"
            )
    # P4 independent counters agree with the derived representation
    ihe, ida, ise, isd = indep[state]
    assert (ihe, ida) == (held_of(states, 0), held_of(states, 1)), (
        "independent held counters diverged from the derived representation"
    )
    assert (ise, isd) == (spent_of(states, 0), spent_of(states, 1)), (
        "independent spent counters diverged from the derived representation"
    )
    # ---- review 29 properties against the SPEC ORACLE layer ----
    # P10 (revocation precedence + ordering): the mechanism's pick equals
    # the independently derived oracle pick in EVERY reachable state.
    # R30-H04/M02: every WORKLOAD is covered (range(JOBS), never a literal
    # prefix) and the release-eligibility gate is independently specified:
    # the mechanism's eligible() must equal the oracle-side spec_eligible()
    # for every workload AND every supported binding variant (review 32
    # R31-L02: the comparison covers BINDINGS explicitly, not just the
    # default binding).
    for j in range(JOBS):
        mine = effective_verdict(receipts, j)
        oracle = spec_effective_verdict(receipts, j)
        assert mine == oracle, (
            "the mechanism's effective verdict diverged from the "
            f"specification oracle (job {j}): {mine} vs {oracle}"
        )
        for binding in BINDINGS:
            assert eligible(state, j, binding) == spec_eligible(state, j, binding), (
                f"the mechanism's release eligibility diverged from the "
                f"specification oracle (job {j}, binding {binding})"
            )
        frame = [r for r in receipts if r[0] == j]
        adverse = [r[2] for r in frame if r[1] in ("fail", "revoked")]
        passing = [r[2] for r in frame if r[1] == "pass"]
        if adverse and mine == "pass":
            assert max(passing) > max(adverse), (
                "a pass verdict was picked without a strictly newer "
                "re-verification date (revocation precedence broken)"
            )
    # P11 (acceptance boundary): no receipt beyond the ceiling; within a
    # frame a strictly-older date never follows a newer one.
    seen_frame = {}
    for r in receipts:
        assert r[2] <= CLOCK + CEIL, (
            "a receipt exists beyond the acceptance ceiling"
        )
        prev = seen_frame.get(r[0])
        if prev is not None:
            assert r[2] >= prev, (
                "a frame contains a strictly-older date after a newer one "
                "(acceptance monotonicity broken)"
            )
            seen_frame[r[0]] = max(prev, r[2])
        else:
            seen_frame[r[0]] = r[2]
    # P12 (caps as independent oracles): epsilon and delta boundaries hold
    # SEPARATELY, each through its own oracle predicate.
    assert spec_epsilon_ok(states), "the epsilon cap was exceeded"
    assert spec_delta_ok(states), "the delta cap was exceeded"
    # P13 (publication lifecycle, history-sensitive per review 30): the
    # published value and the independently tracked committed-egress history
    # must COINCIDE (spec_egress_committed_provenance), the artifact may be
    # outside only downstream of a release decision, confirmation requires
    # the committed-egress PROVENANCE, and a delivered record requires it
    # too. Every workload is covered (range(JOBS)).
    for j in range(JOBS):
        assert spec_egress_committed_provenance(published, egress_committed, j), (
            f"committed-egress provenance diverged from the published "
            f"lifecycle (job {j})"
        )
        if published[j] in ("egress", "potentially_disclosed", "delivered"):
            assert released[j], (
                "an artifact outside controlled storage must have a prior "
                "authorised release decision"
            )
            assert states[j] == "committed"
        if published[j] in ("delivered", "potentially_disclosed"):
            assert spec_confirm_requires_egress(published, egress_committed, j), (
                "confirmation recorded without committed egress provenance"
            )
        if published[j] == "delivered":
            assert egress_committed[j], (
                "the delivered record requires committed egress provenance"
            )


def explore():
    init = (
        ("new",) * JOBS,
        False,
        (),
        (False,) * JOBS,
        ("none",) * JOBS,
        (False,) * JOBS,
        ("none",) * JOBS,
    )
    visited: set = {init}
    todo: deque = deque([init])
    edges = 0
    frozen_states = 0
    indep: dict[tuple, tuple] = {init: (0, 0, 0, 0)}
    while todo:
        state = todo.popleft()
        invariants(state, indep)
        states, frozen, _receipts, _released, _published, _egress, _attempts = state
        if frozen:
            frozen_states += 1
        for label in labels(state):
            assert check_pre(label, state), f"precondition gate mismatch for {label}"
            nxt = apply(label, state)
            check_post(label, state, nxt)
            if nxt == state:
                continue  # no-op transitions (no headroom, refused, idempotent)
            # P2 freeze closure
            if frozen:
                assert nxt[1] is True, "a frozen domain unfroze"
            edges += 1
            ihe, ida, ise, isd = indep[state]
            nhe, nda, nse, nsd = ihe, ida, ise, isd
            for j, (old_st, new_st) in enumerate(zip(states, nxt[0])):
                c = COSTS[j]
                if old_st == "new" and new_st == "reserved":
                    nhe += c[0]
                    nda += c[1]
                elif old_st == "reserved" and new_st == "cancelled":
                    nhe -= c[0]
                    nda -= c[1]
                elif old_st == "running" and new_st == "committed":
                    nhe -= c[0]
                    nda -= c[1]
                    nse += c[0]
                    nsd += c[1]
                elif old_st == "running" and new_st == "uncertain":
                    pass
                elif old_st == "uncertain" and new_st == "charged_uncertain":
                    nhe -= c[0]
                    nda -= c[1]
                    nse += c[0]
                    nsd += c[1]
            key = nxt
            if key in visited:
                if indep[key] != (nhe, nda, nse, nsd):
                    raise AssertionError(
                        "path-dependent accounting totals: "
                        f"existing {indep[key]} vs incoming {(nhe, nda, nse, nsd)}"
                    )
            else:
                indep[key] = (nhe, nda, nse, nsd)
                visited.add(key)
                todo.append(key)
    return len(visited), edges, frozen_states


EXPECTED_CATCH = {
    # P5b may be caught by the delivery postcondition OR the state invariant:
    # both are the fused-consume property, checking two layers.
    "P5a": "acceptance did not atomically create the durable obligation",
    "P5b": "the event must become committed and consume the obligation",
    "P6": "a wrong-ledger attempt changed the state",
    "P7": "a retry must be a no-op",
    # Review-29 evidence-reproduction additions (reviewer fault classes):
    # the capped-dimension guards are exercised independently (the costs and
    # caps bind each dimension first for a distinct reachable state).
    "P12a": (
        "held + spent exceeded the epsilon cap",
        "the epsilon cap was exceeded",
    ),
    "P12b": (
        "held + spent exceeded the delta cap",
        "the delta cap was exceeded",
    ),
    # The domain freeze is permanent (reviewer M5: cancel-after-freeze MUST
    # NOT lift the domain freeze); the monotone-freeze postcondition catches
    # any lifting transition.
    "P14a": "the domain freeze was lifted",
    # Review 30 (R30-H03): a PRE-EGRESS abort that claims disclosure is the
    # counterexample conflation - caught by the abort postcondition.
    "P15a": "a pre-egress abort must leave NO committed disclosure",
    # Review 30 (R30-H04/M01): confirmation without committed-egress
    # provenance - caught by the history-sensitive provenance invariant.
    "P16a": (
        "committed-egress provenance diverged",
        "the delivered record requires committed egress provenance",
        "confirmation recorded without committed egress provenance",
        "confirmed delivery resolves to the delivered record only",
    ),
    # Each release mutant may be caught by its named moment-postcondition OR
    # by the review-14 outcome checks; both establish the same property.
    "P8a": "recorded allowed without current eligibility",
    "P8b": (
        "a denial must not hide an authorisation",
        "recorded allowed without current eligibility",
    ),
    "P8c": "recorded allowed without current eligibility",
    "P8d": "a release decision cannot publish the artifact",
    # Review 14 P0: publication AFTER a revocation must be refused - a
    # not-yet-published artifact needs CURRENT eligibility at the
    # publication authorisation point.
    "P8e": "publication requires current eligibility",
    # Review 14 P0: a repeated release request must be independently
    # allowed/denied: authorising a repeated request while the workload is
    # INELIGIBLE is caught on the outcome record.
    "P8f": "a release attempt is recorded allowed without current eligibility",
    "P10a": "effective verdict diverged from the",
    "P11a": (
        "a receipt exists beyond the acceptance ceiling",
        "the boundary accepted where the oracle refuses",
    ),
    "P11b": (
        "a frame contains a strictly-older date after a newer one",
        "the boundary accepted where the oracle refuses",
    ),
}


def mutation_battery():
    """Non-vacuity per property: EVERY broken implementation variant must be
    caught by its intended property's postcondition or invariant."""
    global MUTANT
    results = []
    for mutant in MUTANTS:
        MUTANT = mutant
        try:
            explore()
            results.append((mutant, False, "NOT DETECTED"))
        except AssertionError as exc:
            expected = EXPECTED_CATCH[mutant]
            texts = expected if isinstance(expected, tuple) else (expected,)
            caught = any(text in (str(exc) or " ") for text in texts)
            results.append((mutant, caught, "caught" if caught else str(exc)[:200]))
    MUTANT = None
    return results


if __name__ == "__main__":
    states, edges, frozen = explore()
    print(
        f"Abstract reachable states, transitions, states with frozen domain: "
        f"{states} {edges} {frozen}"
    )
    results = mutation_battery()
    detected = sum(1 for _, caught, _ in results if caught)
    for mutant, caught, note in results:
        print(f"mutation {mutant}: {'detected' if caught else 'MISSED'}")
    assert detected == len(results), "a mutation escaped detection"
    print(f"Mutation battery detected: {detected}/{len(results)}")
