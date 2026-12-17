"""Synthetic-only reference for AORVA-RR-001; not an authorised release API."""
import secrets

EPSILON_FIXED = 1_098_612_289
DELTA_FIXED = 0


def _map(bit: bool, draw: int) -> bool:
    if type(bit) is not bool:
        raise TypeError("expected a boolean predicate")
    if type(draw) is not int or not 0 <= draw < 4:
        raise ValueError("expected a two-bit draw")
    return bit ^ (draw == 0)


def randomised_response(bit: bool) -> bool:
    """One output only; caller must supply a synthetic boolean."""
    if type(bit) is not bool:
        raise TypeError("expected a boolean predicate")
    return _map(bit, secrets.randbits(2))
