#!/usr/bin/env python3
"""Review-29 model reproduction, BEFORE side (adapted from the reviewer's
model_probes.py: portable SRC path via environment, exact expectations per
finding, non-zero exit on mismatch).

Runs against the PINNED HISTORICAL model (core c0db96b): the reviewer's
M1-M5 mutants, then the abort-to-confirmation reachability walk.
"""
import sys, os, importlib.util
from collections import deque
SRC = os.environ['AORVA_PROBE_MODEL_SRC']  # pinned historical proofs/check_model.py
assert os.path.isfile(SRC)
FAILS = []

def load(edits=()):
    src = open(SRC).read()
    for old, new in edits:
        assert src.count(old) == 1, (old, src.count(old))
        src = src.replace(old, new)
    ns = {"__name__": "m"}; exec(compile(src, "m", "exec"), ns); return ns

def mutant(name, edits, expect_detected):
    ns = load(edits)
    detected = False
    try:
        r = ns["explore"](); print(f"{name}: NOT DETECTED states/edges/frozen={r}")
    except AssertionError as e:
        print(f"{name}: detected -> {str(e)[:110]}"); detected = True
    if detected != expect_detected:
        FAILS.append(name)

print("== extra mutants (reviewer M1-M5, expected outcomes per the review report)")
mutant("M1 eligibility ignores freeze", [("        and not frozen\n    )\n\n\ndef _published", "    )\n\n\ndef _published")], True)
mutant("M2 equal-time pass beats revocation", [('rank = {"pass": 0, "fail": 1, "revoked": 1}', 'rank = {"pass": 1, "fail": 0, "revoked": 0}')], False)
mutant("M3 revocation never counts (arrival of any pass wins)", [("    return best_receipt[1] if best_receipt is not None else None", '    return "pass" if any(r[0]==job and r[1]=="pass" for r in receipts) else None')], False)
mutant("M4 reserve ignores epsilon cap", [("<= CAP[0] and held_of(", "<= 99 and held_of(")], False)
mutant("M5 cancel after freeze also unfreezes", [('("cancelled",) + states[i + 1 :], frozen,', '("cancelled",) + states[i + 1 :], False,')], True)

print("== reachability: confirm/abort after revocation without passing the egress gate")
ns = load()
init = (("new",)*3, False, (), (False,)*3, ("none",)*3, ("none",)*3)
seen = {init: None}; q = deque([init]); found = None
while q:
    s = q.popleft()
    for l in ns["labels"](s):
        n = ns["apply"](l, s)
        if l[0] == "publish_abort" and not ns["eligible"](s, l[1]):
            path = [l]; c = s
            while seen[c]: c, pl = seen[c]; path.append(pl)
            n2 = ns["apply"](("confirm_delivery", l[1]), n)
            try:
                ns["check_post"](("confirm_delivery", l[1]), n, n2); ns["check_post"](l, s, n)
                held = True
            except AssertionError:
                held = False
            found = (tuple(reversed(path)), n2[4][l[1]], ns["effective_verdict"](n2[2], l[1]), held)
            for p in found[0]: print("  ", p)
            print(f"   ('confirm_delivery',) -> {found[1]} | effective verdict: {found[2]} | all postconditions held: {found[3]}")
            break
        if n != s and n not in seen: seen[n] = (s, l); q.append(n)
    if found: break
if found is None:
    print("  none found"); FAILS.append('counterexample: unreachable on the pinned historical model (reviewer reported a reachable trace)')
else:
    print("counterexample reproduced on the pinned historical model")
print("BEFORE model run:", "ALL REVIEWER REPORTS REPRODUCED" if not FAILS else f"MISMATCHES: {FAILS}")
sys.exit(1 if FAILS else 0)
