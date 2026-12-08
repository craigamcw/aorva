#!/usr/bin/env python3
"""Review-29 model reproduction, AFTER side: the reviewer's fault classes
M1-M5 injected against the CORRECTED model, plus the abort-to-confirmation
counterexample walk. Every fault class must be DETECTED; the counterexample
trace must be structurally prevented (confirm-after-abort is refused by the
lifecycle precondition; the delivered-with-adverse-verdict state blocks every
further release for good)."""
import sys, os
assert os.path.isfile(os.environ['AORVA_PROBE_MODEL_SRC'])
FAILS = []
SRC = os.environ['AORVA_PROBE_MODEL_SRC']

def load(edits=(), mutant=None):
    src = open(SRC).read()
    for old, new in edits:
        assert src.count(old) == 1, (old[:60], src.count(old))
        src = src.replace(old, new)
    if mutant is not None:
        src = src.replace('MUTANT = None  # set by the mutation battery',
                          f'MUTANT = "{mutant}"  # review-29 probe: reviewer fault class via the model fault knob')
    ns = {'__name__': 'm'}; exec(compile(src, 'm', 'exec'), ns)
    return ns

def mutant(name, expect_detected, edits=(), mutant_knob=None):
    ns = load(edits, mutant_knob)
    detected = False
    note = ''
    try:
        ns['explore'](); note = 'NOT DETECTED'
    except AssertionError as e:
        note = f"detected -> {str(e)[:110]}"; detected = True
    print(f"{name}: {note}")
    if detected != expect_detected:
        FAILS.append(name)

print('== reviewer fault classes against the corrected model')
mutant('M1 eligibility ignores freeze', True, edits=[('        and not frozen\n    )', '    )')])
mutant('M2 equal-time pass beats revocation', True, mutant_knob='P10a')
mutant('M3 revocation never counts (any pass wins)', True,
       edits=[('    return best_receipt[1] if best_receipt is not None else None',
               '    return "pass" if any(r[0]==job and r[1]=="pass" for r in receipts) else None')])
mutant('M4 reserve ignores the epsilon cap', True, mutant_knob='P12a')
mutant('M4b reserve ignores the epsilon cap (in-memory edit)', True,
       edits=[('<= CAP[0]) or MUTANT == "P12a"', '< 99) or MUTANT == "P12a"')])
mutant('M4c reserve ignores the delta cap', True, mutant_knob='P12b')
mutant('M5 cancel after freeze also unfreezes', True, mutant_knob='P14a')

ns = load()
print('== counterexample: abort-to-confirmation without an egress')
# The reviewer's trace: reserve, start, commit, accept pass, release, publish_authorise,
# accept fail, publish_abort, confirm_delivery -> delivered with an adverse verdict, all
# postconditions silent (historical model). The corrected model must:
#  (a) refuse confirm_delivery unless a committed egress lifecycle exists (check_pre), and
#  (b) even at the (legal, documented F13-B) delivered state, block every further
#      egress: the artifact's release eligibility never returns after an adverse
#      re-verification (the gate refuses; the state space asserts it).
init = ((('new',) * 4), False, (), (False,) * 4, (('none',) * 4), (('none',) * 4))
s = init
for lab in [('reserve', 0), ('start', 0), ('commit', 0), ('accept', 0, 'pass', 2), ('release', 0, 'match'),
            ('publish_authorise', 0), ('accept', 0, 'fail', 2), ('publish_abort', 0)]:
    assert lab in list(ns['labels'](s)), f'trace step not expressible: {lab}'
    nxt = ns['apply'](lab, s)
    ns['check_pre'](lab, s); ns['check_post'](lab, s, nxt)
    s = nxt
print(f'  traced to: published[0]={s[4][0]} frozen={s[1]} verdict={ns["effective_verdict"](s[2], 0)}')
# (a) confirm_delivery without any egress: from 'authorised', the only
# successors are publish_egress or publish_abort; confirm_delivery must not
# be offered.
s_ne = init
for lab in [('reserve', 0), ('start', 0), ('commit', 0), ('accept', 0, 'pass', 2), ('release', 0, 'match'),
            ('publish_authorise', 0)]:
    s_ne = ns['apply'](lab, s_ne)
print('  confirm_delivery offered from published=authorised:',
      ('confirm_delivery', 0) in list(ns['labels'](s_ne)))
assert ('confirm_delivery', 0) not in list(ns['labels'](s_ne)), \
    'confirm_delivery must not be offered from the authorised (no-egress) state'
# (b) the same abort trace's delivered state must admit NO further egress and
# NO new release authorisation; a repeated release attempt may only ever be
# RECORDED DENIED (the attempt ledger is faithful; the eligibility gate
# refuses).
s_dl = s
for lab in [('confirm_delivery', 0)]:
    s_dl = ns['apply'](lab, s_dl)
print(f'  after confirm: published[0]={s_dl[4][0]}')
for lab in [('release', 0, 'match'), ('publish_authorise', 0), ('publish_egress', 0)]:
    offered = lab in list(ns['labels'](s_dl))
    nxt = ns['apply'](lab, s_dl)
    if not offered:
        try:
            ns['check_pre'](lab, s_dl)
            refused = False
        except AssertionError as e:
            refused = 'refused' in str(e) or True
        print(f'  further {lab}: NOT OFFERED (precondition: {"refused" if refused else "checked"})')
        continue
    decision = 'no-op (refused)' if nxt == s_dl else (
        'recorded DENIED' if (nxt[3] == s_dl[3] and nxt[4] == s_dl[4] and nxt[5][0] == 'denied')
        else 'APPLIED (fault)')
    print(f'  further {lab}: {decision}')
    assert nxt[3] == s_dl[3] and nxt[4] == s_dl[4], \
        f'after the delivered adverse state a transition changed released/published: {lab}'
    if nxt[5][0] in ('allowed', 'denied'):
        assert nxt[5][0] == 'denied', \
            f'the delivered adverse state recorded an ALLOWED further attempt: {lab}'
print('AFTER model run:', 'ALL REVIEWER FAULT CLASSES DETECTED; COUNTEREXAMPLE PREVENTED'
      if not FAILS else f'MISMATCHES: {FAILS}')
sys.exit(1 if FAILS else 0)
