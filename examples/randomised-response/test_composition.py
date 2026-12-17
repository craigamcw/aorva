"""Exact finite transcript checks for the ideal RR mechanism, not runtime leakage."""
import itertools
import unittest
from collections import Counter
from mechanism import _map


def distribution(bits):
    return Counter(tuple(_map(b,d) for b,d in zip(bits,draws))
                   for draws in itertools.product(range(4), repeat=len(bits)))


class Transcript(unittest.TestCase):
    def test_composition_all_binary_sequences(self):
        for k in range(1,5):
            ds=[distribution(bits) for bits in itertools.product((False,True),repeat=k)]
            for p,q in itertools.product(ds,repeat=2):
                for y in p.keys() | q.keys():
                    self.assertLessEqual(p[y],3**k*q[y])
    def test_tight_composition(self):
        for k in range(1,5):
            y=(True,)*k
            self.assertEqual(distribution(y)[y],3**k*distribution((False,)*k)[y])
    def test_identical_retry_is_postprocessing(self):
        a,b=distribution((True,)),distribution((False,))
        for repeat in range(1,10):
            p={y*repeat:n for y,n in a.items()}; q={y*repeat:n for y,n in b.items()}
            self.assertTrue(all(p[y]<=3*q[y] and q[y]<=3*p[y] for y in p))
    def test_fresh_retry_breaks_single_bound(self):
        p,q=distribution((True,True)),distribution((False,False))
        self.assertGreater(p[(True,True)],3*q[(True,True)])
    def test_raw_predicate_in_transcript_breaks_dp(self):
        p={(True,y):n for y,n in distribution((True,)).items()}
        q={(False,y):n for y,n in distribution((False,)).items()}
        self.assertTrue(any(p[y]>3*q.get(y,0) for y in p))
    def test_random_draw_in_transcript_breaks_dp(self):
        p=Counter((_map(True,d),d) for d in range(4))
        q=Counter((_map(False,d),d) for d in range(4))
        self.assertTrue(any(p[y]>3*q[y] for y in p))
