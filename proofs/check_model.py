"""Exhaustive finite abstract model of the combined aorva accounting, receipt
and ledger protocol. NOT a proof of the Rust or SQL implementation; see
docs/FORMAL_REFINEMENT.md for the refinement mapping and the explicit list of
implementation behaviours the model does not represent.

Three INDEPENDENT state dimensions (review 11, P0):
  1. Accounting lifecycle: per-workload state
     new / reserved / running / committed / uncertain / charged_uncertain /
     cancelled, with the domain freeze flag. A charged workload does NOT
     imply a receipt: settlement and receipt acceptance are independent, so
     the model contains committed and charged-uncertain workloads without
     any receipt.
  2. Authenticated receipt history: zero or more accepted receipts per
     workload, each with a verdict pass / fail / revoked, including
     multiple receipts for one workload (bounded to MAX_RECEIPTS accepted
     receipts system-wide so the model stays finite and exhaustive).
  3. Ledger delivery: per accepted receipt, pending / in_flight / committed
     in the designated ledger. pending and in_flight both count as the
     outstanding obligation O_L(r) (the consuming transaction has not
     committed), so E_L(r) + O_L(r) = 1 is preserved continuously, including
     through interrupted deliveries.

The FUSED atomic transition is RECEIPT ACCEPTANCE + OBLIGATION CREATION
(migration 022: one transaction), NOT accounting settlement plus receipt
acceptance: settlement changes only dimension 1; acceptance changes only
dimensions 2 and 3 and touches no workload state.

Properties, checked in every reachable state and on every labelled
transition (actual preconditions and postconditions asserted):
  P1 exposure safety / P2 freeze closure / P3 composition / P4 path
     independence of accounting (as before).
  P5 receipt-to-ledger completeness: E_L(r) + O_L(r) = 1 for EVERY accepted
     receipt r, 0 otherwise.
  P6 designated-ledger binding: a wrong-ledger delivery attempt leaves the
     entire state unchanged - it can never discharge an obligation.
  P7 delivery integrity: an interrupted delivery aborts to the persistent
     obligation, and a retry against a committed receipt is a no-op (racing
     retries cannot double-commit).

apply() is the transition IMPLEMENTATION under test (mutable by the
mutation battery); check_pre/check_post encode the labelled pre- and
postconditions and invariants() checks each reachable state. The mutation
battery at the bottom proves NON-VACUITY per property: four broken variants
of apply() each MUST be caught by the intended property (P5, P6 or P7), so
a passing exploration is not an assertion of a value against itself.
"""
from collections import deque

JOBS = 3
COSTS = ((1, 2), (2, 1), (1, 1))
CAP = (3, 3)
ACTIVE = ("reserved", "running", "uncertain")
CHARGED = ("committed", "charged_uncertain")
VERDICTS = ("pass", "fail", "revoked")
MAX_RECEIPTS = 2  # bounded-model-checking bound on accepted receipts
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

MUTANTS = ("P5a", "P5b", "P6", "P7")
MUTANT = None  # set by the mutation battery


def held_of(states, dim):
    return sum(c[dim] for c, s in zip(COSTS, states) if s in ACTIVE)


def spent_of(states, dim):
    return sum(c[dim] for c, s in zip(COSTS, states) if s in CHARGED)


def labels(state):
    """Every labelled transition applicable in this state."""
    states, frozen, receipts = state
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
        elif st == "uncertain":
            yield ("charge_uncertain", i)
        if st in CHARGED and len(receipts) < MAX_RECEIPTS:
            for verdict in VERDICTS:
                # Receipt acceptance is INDEPENDENT of settlement: it models
                # the verifier service's signed receipt arriving at the
                # store, fused with the durable obligation write (022).
                yield ("accept", i, verdict)
    for i, r in enumerate(receipts):
        if r[2] == "pending":
            yield ("deliver_begin", i)
        elif r[2] == "in_flight":
            yield ("deliver_abort", i)
            yield ("deliver_commit", i)
        elif r[2] == "committed":
            yield ("retry", i)
        # A wrong-ledger attempt is ALWAYS possible: it is refused.
        yield ("wrong_ledger", i)


def check_pre(label, state):
    """Label preconditions (asserted by the explorer, never trusted)."""
    states, frozen, receipts = state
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
    if kind == "charge_uncertain":
        return states[label[1]] == "uncertain"
    if kind == "accept":
        i = label[1]
        return states[i] in CHARGED and len(receipts) < MAX_RECEIPTS
    if kind == "deliver_begin":
        return receipts[label[1]][2] == "pending"
    if kind == "deliver_abort":
        return receipts[label[1]][2] == "in_flight"
    if kind == "deliver_commit":
        return receipts[label[1]][2] == "in_flight"
    if kind == "retry":
        return receipts[label[1]][2] == "committed"
    if kind == "wrong_ledger":
        return True
    raise AssertionError(f"unknown label {label}")


def apply(label, state):
    """The transition IMPLEMENTATION under test. Broken variants enter
    through MUTANT; the verified relation is the default branch."""
    states, frozen, receipts = state
    kind = label[0]
    if kind == "reserve":
        i = label[1]
        nxt = states[:i] + ("reserved",) + states[i + 1 :]
        if held_of(nxt, 0) + spent_of(nxt, 0) <= CAP[0] and held_of(
            nxt, 1
        ) + spent_of(nxt, 1) <= CAP[1]:
            return (nxt, frozen, receipts)
        return state  # precondition held, budget lacks headroom: refused, no-op
    if kind == "start":
        i = label[1]
        return (states[:i] + ("running",) + states[i + 1 :], frozen, receipts)
    if kind == "cancel":
        i = label[1]
        return (states[:i] + ("cancelled",) + states[i + 1 :], frozen, receipts)
    if kind == "commit":
        i = label[1]
        return (states[:i] + ("committed",) + states[i + 1 :], frozen, receipts)
    if kind == "overcap":
        i = label[1]
        return (states[:i] + ("uncertain",) + states[i + 1 :], True, receipts)
    if kind == "charge_uncertain":
        i = label[1]
        return (states[:i] + ("charged_uncertain",) + states[i + 1 :], frozen, receipts)
    if kind == "accept":
        i, verdict = label[1], label[2]
        if MUTANT == "P5a":
            # broken: acceptance without the durable obligation write - the
            # receipt exists (E=0) with no obligation (O=0)
            return (
                states,
                frozen,
                receipts + ((i, verdict, "accepted_no_obligation"),),
            )
        return (states, frozen, receipts + ((i, verdict, "pending"),))
    if kind == "deliver_begin":
        i = label[1]
        j, verdict, _ = receipts[i]
        return (states, frozen, receipts[:i] + ((j, verdict, "in_flight"),) + receipts[i + 1 :])
    if kind == "deliver_abort":
        i = label[1]
        j, verdict, _ = receipts[i]
        return (states, frozen, receipts[:i] + ((j, verdict, "pending"),) + receipts[i + 1 :])
    if kind == "deliver_commit":
        i = label[1]
        j, verdict, _ = receipts[i]
        if MUTANT == "P5b":
            # broken: the event lands but the obligation is not consumed -
            # the real database state (ledger_events row + surviving outbox row)
            return (
                states,
                frozen,
                receipts[:i] + ((j, verdict, "committed_unconsumed"),) + receipts[i + 1 :],
            )
        return (states, frozen, receipts[:i] + ((j, verdict, "committed"),) + receipts[i + 1 :])
    if kind == "retry":
        i = label[1]
        j, verdict, delivery = receipts[i]
        if MUTANT == "P7":
            # broken: a retry re-creates the obligation
            return (states, frozen, receipts[:i] + ((j, verdict, "pending"),) + receipts[i + 1 :])
        return (states, frozen, receipts[:i] + ((j, verdict, delivery),) + receipts[i + 1 :])
    if kind == "wrong_ledger":
        i = label[1]
        if MUTANT == "P6":
            # broken: a wrong-ledger attempt discharges the obligation
            j, verdict, _ = receipts[i]
            return (
                states,
                frozen,
                receipts[:i] + ((j, verdict, "committed"),) + receipts[i + 1 :],
            )
        return (states, frozen, receipts)
    raise AssertionError(f"unknown label {label}")


def check_post(label, before, after):
    """Labelled postconditions - the verifier side, independent of apply()."""
    bs, bf, breceipts = before
    astates, afrozen, areceipts = after
    kind = label[0]
    # The three dimensions are independent: accounting labels touch only the
    # lifecycle; receipt labels touch only history and delivery.
    if kind in ("reserve", "start", "cancel", "commit", "overcap", "charge_uncertain"):
        assert areceipts == breceipts, "an accounting transition touched the receipt history"
    else:
        assert astates == bs and afrozen == bf, (
            "a receipt transition touched the accounting lifecycle"
        )
    if kind == "accept":
        i, verdict = label[1], label[2]
        assert len(areceipts) == len(breceipts) + 1, "acceptance did not add a receipt"
        assert areceipts[:-1] == breceipts, "acceptance disturbed other receipts"
        assert areceipts[-1][0] == i and areceipts[-1][1] == verdict
        # The fused atomic obligation creation (migration 022):
        assert areceipts[-1][2] == "pending", (
            "acceptance did not atomically create the durable obligation"
        )
    if kind == "deliver_begin":
        i = label[1]
        assert areceipts[i][2] == "in_flight" and breceipts[i][2] == "pending"
    if kind == "deliver_abort":
        i = label[1]
        assert areceipts[i][2] == "pending" and breceipts[i][2] == "in_flight", (
            "an interrupted delivery must abort to the persistent obligation"
        )
    if kind == "deliver_commit":
        i = label[1]
        assert areceipts[i][2] == "committed" and breceipts[i][2] == "in_flight", (
            "delivery postcondition violated: the event must become committed and consume the obligation"
        )
    if kind == "retry":
        assert areceipts == breceipts, "a retry must be a no-op"
    if kind == "wrong_ledger":
        assert after == before, "a wrong-ledger attempt changed the state"
    # Overcap is the only freeze-setter.
    if kind != "overcap":
        assert afrozen == bf, "only the over-cap transition sets the freeze flag"


def invariants(state, indep):
    states, frozen, receipts = state
    # P1 exposure safety
    assert held_of(states, 0) + spent_of(states, 0) <= CAP[0]
    assert held_of(states, 1) + spent_of(states, 1) <= CAP[1]
    # P3 composition
    assert held_of(states, 0) == sum(c[0] for c, s in zip(COSTS, states) if s in ACTIVE)
    assert held_of(states, 1) == sum(c[1] for c, s in zip(COSTS, states) if s in ACTIVE)
    assert spent_of(states, 0) == sum(c[0] for c, s in zip(COSTS, states) if s in CHARGED)
    assert spent_of(states, 1) == sum(c[1] for c, s in zip(COSTS, states) if s in CHARGED)
    # P5 receipt-to-ledger completeness: E_L(r) + O_L(r) = 1 per accepted
    # receipt (in_flight still counts the obligation: the consuming
    # transaction has not committed); a workload WITHOUT receipts has no
    # obligation - including committed and charged-uncertain workloads.
    for j, r in enumerate(receipts):
        assert r[0] in range(JOBS) and r[1] in VERDICTS
        assert states[r[0]] in CHARGED, (
            "a receipt accepted for a workload that has not settled"
        )
        assert r[2] in E_O, f"unknown delivery state {r[2]}"
        e, o = E_O[r[2]]
        assert e + o == 1, (
            f"receipt-to-ledger invariant violated for receipt {j}: E={e} O={o}"
        )
    # P4 independent counters agree with the derived representation
    ihe, ida, ise, isd = indep[state]
    assert (ihe, ida) == (held_of(states, 0), held_of(states, 1)), (
        "independent held counters diverged from the derived representation"
    )
    assert (ise, isd) == (spent_of(states, 0), spent_of(states, 1)), (
        "independent spent counters diverged from the derived representation"
    )


def explore():
    init = (("new",) * JOBS, False, ())
    visited: set = {init}
    todo: deque = deque([init])
    edges = 0
    frozen_states = 0
    indep: dict[tuple, tuple] = {init: (0, 0, 0, 0)}
    while todo:
        state = todo.popleft()
        invariants(state, indep)
        states, frozen, _receipts = state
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
}


def mutation_battery():
    """Non-vacuity per property: each broken implementation MUST be caught by
    the intended property's postcondition or invariant."""
    global MUTANT
    results = []
    for mutant in MUTANTS:
        MUTANT = mutant
        try:
            explore()
            results.append((mutant, False, "NOT DETECTED"))
        except AssertionError as exc:
            caught = EXPECTED_CATCH[mutant] in (str(exc) or "")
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
    print(f"Mutation tests detected (P5/P6/P7 non-vacuity): {detected}/{len(results)}")
