"""A load-robust CPU bound for the hostile-text parser tests (NEXT 539).

An absolute CPU-time cap flakes under suite load: process_time grows when the machine is
oversubscribed even though the parser does the same work (test_next343_t4_parsers.py's
fixed ``< 0.1`` failed at 0.1025 s on suite next498). This module measures the cost at the
full input and at a quarter of it with an injectable clock, and accepts the result when
the full cost is under ``budget`` or grows about linearly from the quarter cost.

    within_linear_bound(fn, text, *, clock=time.process_time, budget=0.1) -> bool

- ``fn(text)`` and ``fn(text[:len(text) // 4])`` are each measured best-of-3 with
  ``clock`` (a zero-argument callable returning seconds).
- True when the full cost is at or under ``budget`` (the absolute floor), or when
  ``full / quarter`` is at most ``LINEAR_RATIO`` (linear is 4; quadratic is 16).
- PEN RULING R1, binding: an absolute ceiling too. A full cost above
  ``CEILING_FACTOR * budget`` (10 x) is False even when growth looks linear: a 10 s
  linear parser on SEARCH_CAP text is still a hang.
- A uniform scaling of the clock (machine load) changes neither the ratio nor the
  answer; the absolute floor/ceiling still apply to the scaled cost.

Synthetic callers use fake clocks; this module never sleeps and starts no load.
"""
import time

LINEAR_RATIO = 8.0      # between 6 and 12: linear = 4, quadratic = 16; 2x headroom each way
CEILING_FACTOR = 10.0   # R1: full cost above 10 x budget is False even when the growth is linear
ROUNDS = 3              # best of a few: the cheapest run is the least disturbed by load


def _best(clock, fn, text):
    best = None
    for _ in range(ROUNDS):
        start = clock()
        fn(text)
        elapsed = clock() - start
        if best is None or elapsed < best:
            best = elapsed
    return best


def within_linear_bound(fn, text, *, clock=time.process_time, budget=0.1) -> bool:
    """True when ``fn(text)`` is cheap enough or grows about linearly from a quarter of the input.

    ``fn`` is called as ``fn(text)`` and ``fn(text[:len(text) // 4])``; ``clock`` returns
    seconds. Returns a real bool. The absolute ceiling (R1) is checked first: a full
    cost above 10 x ``budget`` is False whatever the ratio says.
    """
    full = _best(clock, fn, text)
    if full > CEILING_FACTOR * budget:
        return False
    if full <= budget:
        return True
    quarter = _best(clock, fn, text[:len(text) // 4])
    if quarter <= 0.0:
        return full <= 0.0
    return bool(full <= LINEAR_RATIO * quarter)