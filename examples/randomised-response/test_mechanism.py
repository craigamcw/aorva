import itertools
import unittest
from fractions import Fraction
from unittest.mock import patch
import mechanism as m


def distribution(bit):
    return {y: Fraction(sum(m._map(bit, r) == y for r in range(4)), 4)
            for y in (False, True)}


class Conformance(unittest.TestCase):
    def test_exact_distribution(self):
        for b in (False, True):
            self.assertEqual(distribution(b), {b: Fraction(3, 4), not b: Fraction(1, 4)})

    def test_all_inputs_and_events(self):
        for a, b in itertools.product((False, True), repeat=2):
            for event in ((), (False,), (True,), (False, True)):
                self.assertLessEqual(sum(distribution(a)[y] for y in event),
                                     3 * sum(distribution(b)[y] for y in event))

    def test_fixed_point_upper_bound(self):
        # ln(3) = 2 sum (1/2)^(2k+1)/(2k+1).
        # Bound the positive remainder by a geometric series.
        n = 20
        x = Fraction(1, 2)
        lower = 2 * sum(x**(2*k+1) / (2*k+1) for k in range(n))
        upper = lower + 2*x**(2*n+1) / ((2*n+1)*(1-x*x))
        cap = Fraction(m.EPSILON_FIXED, 10**9)
        self.assertLessEqual(upper, cap)
        self.assertGreater(lower, cap - Fraction(1, 10**9))
        self.assertEqual(m.DELTA_FIXED, 0)

    def test_public_path_all_draws(self):
        for b, r in itertools.product((False, True), range(4)):
            with patch.object(m.secrets, 'randbits', return_value=r) as rng:
                self.assertIs(m.randomised_response(b), b ^ (r == 0))
                rng.assert_called_once_with(2)

    def test_invalid_predicate_rejected_before_rng(self):
        with patch.object(m.secrets, 'randbits') as rng:
            for b in (0, 1, None, 'true', [], {}):
                with self.assertRaisesRegex(TypeError, 'boolean predicate'):
                    m.randomised_response(b)
            rng.assert_not_called()

    def test_invalid_draw_rejected(self):
        for r in (-1, 4, True, 0.0, None):
            with self.assertRaisesRegex(ValueError, 'two-bit draw'):
                m._map(False, r)

    def test_rng_failure_returns_no_answer(self):
        with patch.object(m.secrets, 'randbits', side_effect=OSError('entropy unavailable')):
            with self.assertRaisesRegex(OSError, 'entropy unavailable'):
                m.randomised_response(True)

    def test_negative_control_truthful_mutant(self):
        with patch.object(m, '_map', side_effect=lambda b, r: b):
            self.assertGreater(distribution(True)[True], 3*distribution(False)[True])

    def test_negative_control_biased_mutant(self):
        with patch.object(m, '_map', side_effect=lambda b, r: b or r == 0):
            self.assertGreater(distribution(False)[False], 3*distribution(True)[False])


if __name__ == '__main__':
    unittest.main()
