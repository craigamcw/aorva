#!/usr/bin/env python3
"""Review-30 regression evidence (R30-M04 + the regression-quality directive).

Replays the ORIGINAL Review-29 counterexample trace against the corrected
model and asserts the invalid transition is ACTUALLY prevented:

  authorised -> publish_abort -> (potentially_disclosed, old) -> confirm

The corrected model resolves a pre-egress abort to None; every step of the
prevention is asserted through the model's public gates:

  1. the abort lands on 'none' (no committed disclosure),
  2. the committed-egress provenance flag stays False,
  3. confirm_delivery is NOT offered by the label set,
  4. check_pre(('confirm_delivery',)) returns False - asserted, NOT ignored,
  5. apply() refuses it as a verbatim no-op,
  6. the state invariants still hold.

'COUNTEREXAMPLE PREVENTED' is printed ONLY after 1-6 all held. The
reintroduced-conflation mutants (P15a: pre-egress abort creates disclosure;
P16a: confirmation without committed egress) are re-demonstrated detected.
Every assertion raises on failure; nothing is swallowed."""
import os
import sys

SRC = os.environ['AORVA_PROBE_MODEL_SRC']
assert os.path.isfile(SRC), SRC


def load(mutant=None):
    src = open(SRC).read()
    if mutant is not None:
        src = src.replace('MUTANT = None  # set by the mutation battery',
                          f'MUTANT = "{mutant}"  # review-30 probe: fault class')
    ns = {'__name__': 'm'}
    exec(compile(src, 'm', 'exec'), ns)
    return ns


def main():
    ns = load()
    state = (
        ('new',) * 4, False, (), (False,) * 4,
        ('none',) * 4, (False,) * 4, ('none',) * 4,
    )
    trace = [
        ('reserve', 0),
        ('start', 0),                      # R30-M02: range(JOBS) coverage (job 0 of 4)
        ('commit', 0),
        ('accept', 0, 'pass', 2),
        ('release', 0, 'match'),
        ('publish_authorise', 0),
        ('accept', 0, 'fail', 2),
        ('publish_abort', 0),              # the counterexample's invalid step
    ]
    for lab in trace:
        assert lab in list(ns['labels'](state)), f'trace step not expressible: {lab}'
        assert ns['check_pre'](lab, state) is True, f'check_pre refused a step: {lab}'
        nxt = ns['apply'](lab, state)
        ns['check_post'](lab, state, nxt)
        state = nxt
    published_after = state[4][0]
    egress_flag = state[5][0]
    print(f'  abort resolved to: published[0]={published_after!r}, '
          f'egress_committed[0]={egress_flag!r}')
    assert published_after == 'none', (
        'the pre-egress abort must resolve to none (no committed disclosure)'
    )
    assert egress_flag is False, (
        'the pre-egress abort must not create committed-egress provenance'
    )
    confirm = ('confirm_delivery', 0)
    offered = confirm in list(ns['labels'](state))
    assert offered is False, (
        'confirm_delivery must not be OFFERED after a pre-egress abort'
    )
    accepted_by_gate = ns['check_pre'](confirm, state)
    assert accepted_by_gate is False, (
        'check_pre must REFUSE confirm_delivery after a pre-egress abort '
        '(the response was asserted, not ignored)'
    )
    applied = ns['apply'](confirm, state)
    assert applied == state, (
        'apply must refuse confirm_delivery as a verbatim no-op after a '
        'pre-egress abort'
    )
    print('  prevention verified: not offered; check_pre False; apply no-op')
    print()
    print('== reintroduced-conflation mutants (demonstrated detection)')

    def mutant_detected(mutant, expect_texts=()):
        with_mut = load(mutant)
        try:
            with_mut['explore']()
            detected, note = False, 'NOT DETECTED'
        except AssertionError as exc:
            detected = any(text in (str(exc) or ' ') for text in expect_texts)
            note = f"{'' if detected else 'WRONG PROPERTY: '}caught -> {str(exc)[:100]}"
        print(f'  mutation {mutant}: {note}')
        assert detected, f'mutation {mutant} was not detected by its named property'
        return detected

    mutant_detected('P15a', ('a pre-egress abort must leave NO committed disclosure',))
    mutant_detected('P16a', (
        'committed-egress provenance diverged',
        'the delivered record requires committed egress provenance',
        'confirmation recorded without committed egress provenance',
        'confirmed delivery resolves to the delivered record only',
    ))
    print()
    print('COUNTEREXAMPLE PREVENTED '
          '(the original invalid transition is actually prevented: the '
          'abort postcondition passed, label absence asserted, check_pre '
          'False asserted, apply no-op asserted; both reintroduction '
          'mutants detected by their named properties)')


if __name__ == '__main__':
    main()
