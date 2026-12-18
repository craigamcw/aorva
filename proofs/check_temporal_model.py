#!/usr/bin/env python3
"""The focused TEMPORAL model (review 32, R31-M01).

The main abstract model (proofs/check_model.py) verifies ordering and the
publication lifecycle at a single logical instant with a fixed clock. This
file is the SEPARATE, focused model for the time dimension per policy S7:
admission skew (the ceiling), evidence MATURITY, stale-adverse RETAINED
REFUSALS, replay resistance, supersession (recovery) and the release gate.

State (one frame, bounded):
  clock    in 0..CLOCK_MAX (3)
  accepted a tuple of (verdict, ts, seq, vk): admission requires
           ts <= clock + CEIL and ts >= the frame's max accepted ts
           (frame monotonicity); seq numbers acceptances in order
  journal  a tuple of (verdict, ts, seq_at_retention, vk): appended
           exactly when admission REFUSES a verified adverse receipt for
           the stale reason; an IDENTICAL replay is a no-op (replay
           resistance is modelled by entry identity on (verdict, ts, vk))

Verdicts: 'pass' | 'adverse'. Verifier keys: 'V' (the frame's verifier) and
'W' (a second key: established only once it has an ACCEPTED receipt).

The release gate (release_ok, the mechanism): the governing accepted
receipt (max by (ts, class, seq); adverse dominates a pass at an equal
(ts, seq)) must be a MATURE pass (its own date <= clock) — and no
UNSUPERSEDED retained adverse refusal from an ESTABLISHED frame verifier
may stand. Supersession = a LATER-ACCEPTED receipt by the SAME verifier
key with a sequence beyond the frame's maximum at retention.

The independent oracle (spec_release_ok) derives the same answer by set
comprehension over the two histories, structurally unlike the mechanism.

CORRESPONDENCE WITH THE IMPLEMENTATION (review 33). Each temporal
mechanism clause maps to an implementation clause:
  - the governing pick               == release_check's 035 class-aware row
    (max by (ts, adverse-first, seq): ORDER BY verdict-class, seq DESC)
  - the maturity test                == release_check's evidence-maturity
    clause (verified_at <= clock_timestamp(), migration 035/policy S6)
  - the retained-refusal consult     == release_check's journal clause
    (verification_adverse_journal EXISTS with supersession via
    frame_max_seq_at_retention, migration 036/policy S7)
  - the stale-adverse retention      == migration 038's consolidated
    authoritative admission (admit_signed_receipt): a stale refusal of a
    VERIFIED adverse receipt RETAINS within the same continuously-locked
    decision (no savepoint; review 36 correction - the pre-038 flow text
    referenced the retired savepoint mechanism)
  - the established-verifier scope   == 036's verifier binding: only a
    verifier that holds an accepted receipt of the frame can answer its
    own objection
Outside this temporal slice (enforced elsewhere, not re-modelled): the
frame's digest authority (the 037 committed-event and workload-binding
predicates) and the trust-root signature verification in the Rust
boundary, which together make a foreign-key retention unreachable
through any supported interface.

REMAINING BOUNDED ABSTRACTIONS (review 36). Replay identity in this
model is keyed on the receipt's (verdict, ts, verifier key); the
implementation's journal keys by the VERBATIM receipt hash with
structured duplicate outcomes (038's retained_duplicate) - coarser and
finer at once in abstraction terms: the model's key is a projection
(same-key same-timestamp replays ARE the identity across both), and
hash-collision identity is outside the temporal slice (the hash is
SHA-256 over the canonical bytes). Both accepted and retained histories
are BOUNDED (MAX_ACCEPTED = 3, MAX_JOURNAL = 2): bounded-model-checking
censors the retention assertion at the journal bound, and every claim
here is under those bounds. The model assumes complete committed
operations; it does not prove PostgreSQL transaction atomicity (see the
scope assumption below).

Modelled fault sites (mutants) and their named properties:
  TA1 the gate ignores the journal   -> "the gate diverged from the
      temporal oracle"
  TA2 the gate ignores maturity      -> "a future-dated governing pass
      released before maturity"
  TA3 refused adverses are DISCARDED (the R31-H01 gap) -> "a refused
      adverse receipt must be durably retained"
  TA4 supersession ignores the verifier key -> "a retained adverse
      objection must block until the same verifier answers it"
  TA5 the gate treats a foreign (non-established) verifier's retained
      refusal as blocking -> "a foreign verifier's retention must not
      block an established verifier's mature frame"
  TA7 journal deletion: an admitted receipt deletes an existing retained
      objection -> "the retained-refusal journal is append-only".

SCOPE ASSUMPTION (review 35). The temporal model verifies the DECISION
semantics of complete, committed operations: it assumes each transition
is atomic and durable (the implementation's guarantee begins at
successful commit - migration 038's definer plus the wrapper's
transaction). It does NOT prove PostgreSQL transaction atomicity, lock
serialisation or crash recovery; those are the deployment layer's
guarantees, exercised by the connection-interruption and savepoint
regressions in the store suite. An uncommitted transition is OUTSIDE
this model.
"""

from collections import deque

CLOCK_MAX = 3
CEIL = 1
MAX_ACCEPTED = 3
VERDICTS = ("pass", "adverse")
KEYS = ("V", "W")

MUTANTS = ("TA1", "TA2", "TA3", "TA4", "TA5", "TA6", "TA7")
MUTANT = None

EXPECTED_CATCH = {
    "TA1": "the gate diverged from the temporal oracle",
    "TA2": (
        "a future-dated governing pass released before maturity",
        "the gate diverged from the temporal oracle",
    ),
    "TA3": "a refused adverse receipt must be durably retained",
    "TA4": (
        "a retained adverse objection must block until the same verifier "
        "answers it",
        "the gate diverged from the temporal oracle",
    ),
    # The fifth mutant: the gate treats a FOREIGN (non-established)
    # verifier's retained refusal as blocking - the T5 property catches it.
    "TA5": (
        "a foreign verifier's retention must not block an established "
        "verifier's mature frame",
        "the gate diverged from the temporal oracle",
    ),
    # The sixth mutant: a duplicate retention RESURRECTS the objection by
    # resetting the supersession window to the CURRENT acceptance count.
    "TA6": (
        "a duplicate retention must be a no-op",
        "the gate diverged from the temporal oracle",
    ),
    # The seventh mutant: an admitted receipt DELETES a retained objection
    # (journal deletion) - caught by the append-only property (T6).
    "TA7": ("the retained-refusal journal is append-only",),
}


def governing(accepted):
    """The mechanism's pick: max by (ts, class-adverse-first, seq)."""
    best = None
    best_key = None
    for (v, ts, seq, _vk) in accepted:
        key = (ts, 0 if v == "adverse" else -1, seq)
        if best_key is None or key >= best_key:
            best_key = key
            best = (v, ts, seq, _vk)
    return best


def superseded_mechanism(entry, accepted):
    """The mechanism's supersession (TA4 breaks the key equality)."""
    _v, _ts, seq_at, vk = entry
    if MUTANT == "TA4":
        return any(s > seq_at for _, _, s, _ in accepted)
    return any(vk2 == vk and s > seq_at for _, _, s, vk2 in accepted)


def release_ok(accepted, journal, clock):
    """The MECHANISM (what the implementation computes)."""
    journal_view = () if MUTANT == "TA1" else journal
    g = governing(accepted)
    if g is None:
        return False
    verdict, ts, _seq, _vk = g
    if verdict != "pass":
        return False
    if MUTANT != "TA2" and ts > clock:
        return False
    established = {vk for _, _, _, vk in accepted}
    for entry in journal_view:
        v, _tsj, seq_at, vk = entry
        if v != "adverse":
            continue
        if vk not in established and MUTANT != "TA5":
            continue
        if not superseded_mechanism(entry, accepted):
            return False
    return True


def spec_release_ok(accepted, journal, clock):
    """The INDEPENDENT oracle: the frame is releasable iff (a) its accepted
    evidence set is non-empty and every adverse receipt is DATED BEFORE the
    frame's newest pass date (the O1-O3 ordering, expressed as a set
    comprehension), (b) that newest pass is MATURE (its own date <= clock)
    and (c) no unsuperseded retained adverse refusal by an established
    verifier stands."""
    if not accepted:
        return False
    top_ts = max(ts for (_, ts, _s, _vk) in accepted)
    if any(v == "adverse" and ts >= top_ts for (v, ts, _s, _vk) in accepted):
        return False
    mature_at_top = any(
        v == "pass" and ts == top_ts and ts <= clock
        for (v, ts, _s, _vk) in accepted
    )
    if not mature_at_top:
        return False
    established = {vk for (_, _, _, vk) in accepted}
    live = {
        (tsj, seq_at, vk)
        for (v, tsj, seq_at, vk) in journal
        if v == "adverse"
        and vk in established
        and not any(vk2 == vk and s > seq_at for (_, _, s, vk2) in accepted)
    }
    return not live


def dedup_journal(journal):
    """Replay resistance is modelled on entry identity (verdict, ts, vk):
    a duplicate submission is a no-op."""
    seen = set()
    out = []
    for (v, ts, s, vk) in journal:
        key = (v, ts, vk)
        if key in seen:
            continue
        seen.add(key)
        out.append((v, ts, s, vk))
    return out


def invariants(state):
    clock, accepted, journal = state
    journal = dedup_journal(journal)
    # T1: the gate agrees with the independent oracle.
    assert release_ok(accepted, journal, clock) == spec_release_ok(
        accepted, journal, clock
    ), "the gate diverged from the temporal oracle"
    # T2: a future-dated governing pass can never authorise release.
    g = governing(accepted)
    if g is not None and g[0] == "pass" and g[1] > clock:
        assert not release_ok(accepted, journal, clock), (
            "a future-dated governing pass released before maturity"
        )
    # T3: a live retained objection by an ESTABLISHED verifier blocks.
    established = {vk for (_, _, _, vk) in accepted}
    for (v, tsj, seq_at, vk) in journal:
        if v != "adverse" or vk not in established:
            continue
        answered = any(vk2 == vk and s > seq_at for (_, _, s, vk2) in accepted)
        if not answered:
            assert not release_ok(accepted, journal, clock), (
                "a retained adverse objection must block until the same "
                "verifier answers it"
            )
    # T5: a foreign (non-established) verifier's retention alone never
    # decides a mature-pass frame.
    foreign_only = journal and all(vk not in established for (_, _, _, vk) in journal)
    if (
        foreign_only
        and g is not None
        and g[0] == "pass"
        and g[1] <= clock
        and not any(v == "adverse" and ts >= g[1] for (v, ts, _s, _vk) in accepted)
    ):
        assert release_ok(accepted, journal, clock), (
            "a foreign verifier's retention must not block an established "
            "verifier's mature frame"
        )


def labels(state):
    _clock, accepted, _journal = state
    if len(accepted) < MAX_ACCEPTED:
        for v in VERDICTS:
            for ts in range(CLOCK_MAX + 1):
                for vk in KEYS:
                    yield ("accept", v, ts, vk)
    yield ("release",)
    if _clock < CLOCK_MAX:
        yield ("tick",)


MAX_JOURNAL = 2  # bounded-model-checking bound on retained refusals


def check_pre(label, state):
    clock, accepted, journal = state
    kind = label[0]
    if kind == "accept":
        return len(accepted) < MAX_ACCEPTED
    if kind == "tick":
        return clock < CLOCK_MAX
    if kind == "release":
        return True
    raise AssertionError(label)


def apply(label, state):
    """The transition IMPLEMENTATION under test. Broken variants enter
    through MUTANT; the verified relation is the default branch."""
    clock, accepted, journal = state
    kind = label[0]
    if kind == "accept":
        v, ts, vk = label[1], label[2], label[3]
        latest = max((s_ts for (_, s_ts, _s, _vk) in accepted), default=None)
        # Review 35: admission has TWO distinct refusal classes with
        # different side effects. BEYOND-CEILING (ts > clock + CEIL): the
        # definer refuses BEFORE the frame-lock/monotonicity decision and
        # retains NOTHING (038's ceiling guard precedes every retention
        # decision; a verified beyond-ceiling envelope is discarded with NO
        # journal row, regardless of verdict). STALE (ts < latest): a
        # verified ADVERSE receipt is RETAINED (policy S7); a stale PASS is
        # refused with no side effect (038 keeps the 034 semantics). A
        # submission neither beyond-ceiling nor stale is ADMITTED.
        beyond_ceiling = ts > clock + CEIL
        stale = latest is not None and ts < latest
        if not beyond_ceiling and not stale:
            if journal and MUTANT == "TA7":
                # broken: an admitted receipt deletes one retained objection
                # (journal deletion) - review 35's TA7.
                journal = journal[1:]
            return (clock, accepted + ((v, ts, len(accepted) + 1, vk),), journal)
        if beyond_ceiling:
            return state  # refused with NO side effect (no retention)
        # STALE REFUSED: policy S7 retention for verified adverse receipts.
        # The replay key is the receipt's identity (verdict, ts, verifier
        # key): an identical replay is a NO-OP (the entry already exists).
        duplicate = any(
            ev == v and ets == ts and evk == vk
            for (ev, ets, _s, evk) in journal
        )
        if v == "adverse":
            if MUTANT == "TA3":
                return state  # broken: the refusal is DISCARDED (R31-H01 gap)
            seq_at = len(accepted)
            at_bound = len(dedup_journal(journal)) >= MAX_JOURNAL
            if duplicate:
                if MUTANT == "TA6":
                    # broken: a duplicate retention RESETS the supersession
                    # window (replay resurrection - review 33's TA6).
                    journal = tuple(
                        (ev, ets, seq_at, evk)
                        if (ev, ets, evk) == (v, ts, vk)
                        else (ev, ets, s, evk)
                        for (ev, ets, s, evk) in dedup_journal(journal)
                    )
                return (clock, accepted, journal)  # no-op duplicate
            if not at_bound:
                journal = journal + ((v, ts, seq_at, vk),)
            return (clock, accepted, journal)
        return state
    if kind == "tick":
        return (clock + 1, accepted, journal)
    if kind == "release":
        return state
    raise AssertionError(label)


def check_post(label, before, after):
    clock, accepted, journal = before
    _aclock, aaccepted, ajournal = after
    kind = label[0]
    # T4: both histories only grow, append-only.
    assert not set(accepted) - set(aaccepted), (
        "accepted receipts must never shrink"
    )
    if kind == "accept":
        v, ts, vk = label[1], label[2], label[3]
        before_dup = any(
            ev == v and ets == ts and evk == vk for (ev, ets, _s, evk) in journal
        )
        # The ADMISSION predicates decide refusal - not state equality
        # (review 33): a duplicate retention mutates the journal under the
        # TA6 fault, so after == before would miss it. Review 35: the
        # refusal CLASSES differ - BEYOND-CEILING retains NOTHING; only the
        # STALE class retains a verified adverse receipt.
        latest = max((s_ts for (_, s_ts, _s, _vk) in accepted), default=None)
        beyond_ceiling = ts > clock + CEIL
        stale = latest is not None and ts < latest
        if beyond_ceiling:
            # Refused BEFORE any retention decision: nothing changes at all
            # (no obligation, no journal row) - review 35 distinguishes the
            # beyond-ceiling refusal from the stale-adverse retention.
            assert after == before, "a beyond-ceiling refusal must change nothing"
        elif stale:
            if before_dup and v == "adverse":
                # The REPLAY-RESISTANCE property (TA6): a duplicate adverse
                # RETENTION attempt must be a verbatim no-op.
                assert ajournal == journal and aaccepted == accepted, (
                    "a duplicate retention must be a no-op"
                )
            # A refused ADVERSE must be durably retained (TA3 catches the
            # discarded refusal - the R31-H01 gap).
            if v == "adverse" and len(dedup_journal(journal)) < MAX_JOURNAL:
                # (bounded-model-checking censors the retention assertion at
                # the journal bound)
                fresh_or_duplicate = any(
                    ev == v and ets == ts and evk == vk for (ev, ets, _s, evk) in ajournal
                )
                assert fresh_or_duplicate, (
                    "a refused adverse receipt must be durably retained"
                )
            if v == "pass" and not before_dup:
                # A refused (stale) PASS mutates nothing: 038/034 semantics.
                assert after == before, "a refused pass must change nothing"
            elif before_dup and v == "adverse":
                pass  # (the duplicate-retention assertions are above)
        if kind == "accept":
            # T6 (review 35): the journal is APPEND-ONLY across EVERY
            # admission attempt - an entry never disappears. The TA7
            # journal-deletion fault is caught here.
            assert not {(v2, ts2, vk2) for (v2, ts2, _s2, vk2) in journal} - {
                (v2, ts2, vk2) for (v2, ts2, _s2, vk2) in ajournal
            }, "the retained-refusal journal is append-only"
    if kind == "release":
        # T1 re-checked at the release moment.
        assert release_ok(accepted, dedup_journal(journal), clock) == spec_release_ok(
            accepted, dedup_journal(journal), clock
        ), "the gate diverged from the temporal oracle"


def explore():
    init = (0, (), ())
    visited = {init}
    todo = deque([init])
    # Review 35 (R34-M01): THREE distinct transition metrics.
    #   attempted: every labelled transition explored (precondition-checked
    #              and checked by check_post, whether or not previously seen)
    #   state_changing: transitions whose application yielded a different
    #              state value (the semantics-relevant subset)
    #   discovery_edges: transitions to a PREVIOUSLY UNSEEN state (the BFS
    #              tree edges the old counter conflated with the total)
    attempted = 0
    state_changing = 0
    discovery_edges = 0
    while todo:
        state = todo.popleft()
        invariants(state)
        for label in labels(state):
            assert check_pre(label, state), f"precondition gate mismatch for {label}"
            attempted += 1
            nxt = apply(label, state)
            check_post(label, state, nxt)
            if nxt != state:
                state_changing += 1
            if nxt not in visited:
                visited.add(nxt)
                todo.append(nxt)
                discovery_edges += 1
    return len(visited), discovery_edges, attempted, state_changing


def mutation_battery():
    global MUTANT
    results = []
    for mutant in MUTANTS:
        MUTANT = mutant
        try:
            explore()
            results.append((mutant, False, "NOT DETECTED"))
        except AssertionError as exc:
            texts = EXPECTED_CATCH[mutant]
            texts = texts if isinstance(texts, tuple) else (texts,)
            caught = any(text in (str(exc) or " ") for text in texts)
            results.append((mutant, caught, "caught" if caught else str(exc)[:160]))
    MUTANT = None
    return results


if __name__ == "__main__":
    states, discovery_edges, attempted, state_changing = explore()
    print(
        f"Temporal model: {states} states; {attempted} attempted transitions "
        f"({state_changing} state-changing), {discovery_edges} discovery edges"
    )
    assert discovery_edges <= state_changing <= attempted, (
        "the transition metrics must nest: discovery <= state-changing <= attempted"
    )
    results = mutation_battery()
    detected = sum(1 for _, caught, _ in results if caught)
    for mutant, caught, note in results:
        print(f"mutation {mutant}: {'detected' if caught else 'MISSED'}")
    assert detected == len(results), "a temporal mutation escaped detection"
    print(f"Temporal mutation battery detected: {detected}/{len(results)}")
