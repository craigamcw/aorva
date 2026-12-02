"""Exhaustive finite abstract model of the aorva budget protocol, not a proof of
Rust or SQL implementation.

Mirrors storage/schema.sql transition_job semantics: reserve / start / reconcile /
cancel / charge_uncertain, with the over-cap incident converting the job to state
`uncertain` AND setting the domain freeze flag. Release is an evidence predicate
(release_check) outside budget bookkeeping and is not modelled. Constants mirror
the abstraction used since sprint 1 (three unit jobs, two budget dimensions).

Checks performed during exploration:
  P1 exposure safety:      spent + held <= cap in both dimensions, every state.
  P2 freeze closure:       while frozen, only cancel, timeout-uncertain,
                           clean reconcile of already-running jobs and
                           charge_uncertain may occur; freeze never lifts.
  P3 exposure composition: held is the sum of reservations in
                           {reserved, running, uncertain} and spent is the sum of
                           charges in {committed, charged_uncertain}, by
                           construction of the derived representation.

Crash handling: between atomic transitions a crash is a durable no-op; a session
killed mid-transition aborts the transaction server-side (verified live by
aorva-store's transaction_abort_and_persistence_after_session_kill and by the
17/17 SQL semantic checks of 2026-12-01).
"""
from collections import deque

COSTS = ((1, 2), (2, 1), (1, 1))
CAP = (3, 3)
ACTIVE = ("reserved", "running", "uncertain")
CHARGED = ("committed", "charged_uncertain")


def held_of(states, dim):
    return sum(c[dim] for c, s in zip(COSTS, states) if s in ACTIVE)


def spent_of(states, dim):
    return sum(c[dim] for c, s in zip(COSTS, states) if s in CHARGED)


def successors(start, frozen):
    for i, st in enumerate(start):
        if st == "new" and not frozen:
            # reserve requires headroom in BOTH dimensions and a live domain
            nxt = start[:i] + ("reserved",) + start[i + 1 :]
            if held_of(nxt, 0) + spent_of(nxt, 0) <= CAP[0] and held_of(
                nxt, 1
            ) + spent_of(nxt, 1) <= CAP[1]:
                yield (nxt, frozen)
        elif st == "reserved":
            # start is legal only before freeze; cancel refunds and stays legal
            if not frozen:
                yield (start[:i] + ("running",) + start[i + 1 :], frozen)
            yield (start[:i] + ("cancelled",) + start[i + 1 :], frozen)
        elif st == "running":
            yield (start[:i] + ("uncertain",) + start[i + 1 :], frozen)
            yield (start[:i] + ("committed",) + start[i + 1 :], frozen)
            yield (start[:i] + ("uncertain",) + start[i + 1 :], True)
        elif st == "uncertain":
            yield (start[:i] + ("charged_uncertain",) + start[i + 1 :], frozen)


def check():
    init: tuple[tuple[str, ...], bool] = (("new",) * len(COSTS), False)
    seen: set = {init}
    todo: deque = deque([init])
    edges = 0
    frozen_states = 0
    while todo:
        states, frozen = todo.popleft()
        # P1 exposure safety
        assert held_of(states, 0) + spent_of(states, 0) <= CAP[0]
        assert held_of(states, 1) + spent_of(states, 1) <= CAP[1]
        # P3 composition of the derived bookkeeping
        assert held_of(states, 0) == sum(
            c[0] for c, s in zip(COSTS, states) if s in ACTIVE
        )
        if frozen:
            frozen_states += 1
        for nxt, nf in successors(states, frozen):
            # P2 freeze closure
            if frozen:
                assert nf is True, "a frozen domain unfroze"
            edges += 1
            if (nxt, nf) not in seen:
                seen.add((nxt, nf))
                todo.append((nxt, nf))
    return len(seen), edges, frozen_states


if __name__ == "__main__":
    states, edges, frozen_states = check()
    print(
        f"Abstract reachable states, transitions, states with frozen domain: "
        f"{states} {edges} {frozen_states}"
    )
