"""A load-robust CPU bound for the hostile-text parser tests (NEXT 539).

An absolute CPU-time cap flakes under suite load: process_time grows when the machine is
oversubscribed even though the parser does the same work (test_next343_t4_parsers.py's
fixed ``< 0.1`` failed at 0.1025 s on suite next498). This module measures the cost at the
full input and at a quarter of it with an injectable clock, and accepts the result when
the full cost is under ``budget`` or grows about linearly from the quarter cost.

    within_linear_bound(fn, text, *, clock=time.process_time, budget=0.1) -> bool

- ``fn(text)`` and ``fn(text[:len(text) // 4])`` are each measured with ``clock`` (a
  zero-argument callable returning seconds), best of ``ROUNDS``.
- True when the full cost is at or under ``budget`` (the absolute floor), or when
  ``full / quarter`` is at most ``LINEAR_RATIO`` (linear is 4; quadratic is 16).
- PEN RULING D1 (binding, replaces R1's 10 x): an absolute ceiling too. Any full-length
  run above ``CEILING_FACTOR * budget`` (5 x, 0.5 s at the 0.1 s budget) is False even
  when growth looks linear: a 0.9 s linear parser on SEARCH_CAP text is still a hang to us.
  The ceiling is checked on EVERY full-length run, so a memoized cold call fails and a
  hang runs once, not ``ROUNDS`` times. Residual: a memoized cold cost between ``budget``
  and the ceiling still passes.
- A uniform scaling of the clock (machine load) changes neither the ratio nor the answer
  between the floor and the ceiling; the floor/ceiling still apply to the scaled cost.

Synthetic callers use fake clocks; this module never sleeps and starts no load.
"""
import time

LINEAR_RATIO = 8.0      # between 6 and 12: linear = 4, quadratic = 16; 2x headroom each way
CEILING_FACTOR = 5.0    # D1: any full-length run above 5 x budget is False even when linear
ROUNDS = 3              # best of a few: the cheapest run is the least disturbed by load


def _best(clock, fn, text, ceiling=None):
    """The cheapest of ROUNDS measured runs of ``fn(text)``, or None if a run goes
    backwards or (when ``ceiling`` is given) exceeds it. The ceiling is passed for the
    full-length runs only: a hang runs once, and a cold call cannot hide behind best-of-N."""
    best = None
    for _ in range(ROUNDS):
        start = clock()
        fn(text)
        elapsed = clock() - start
        if elapsed < 0.0 or (ceiling is not None and elapsed > ceiling):
            return None
        if best is None or elapsed < best:
            best = elapsed
    return best


def within_linear_bound(fn, text, *, clock=time.process_time, budget=0.1) -> bool:
    """True when ``fn(text)`` is cheap enough or grows about linearly from a quarter of the input.

    ``fn`` is called as ``fn(text)`` and ``fn(text[:len(text) // 4])``; ``clock`` returns
    seconds. Returns a real bool. The D1 absolute ceiling is checked on every full-length
    run first: any run above 5 x ``budget`` is False whatever the ratio says (a hang runs
    once, not ``ROUNDS`` times). The floor and the growth ratio use the best of ``ROUNDS``
    runs, so a single load spike is absorbed.
    """
    ceiling = CEILING_FACTOR * budget
    full = _best(clock, fn, text, ceiling)
    if full is None:
        return False
    if full <= budget:
        return True
    quarter = _best(clock, fn, text[:len(text) // 4])
    if quarter is None:
        return False
    if quarter <= 0.0:
        return full <= 0.0
    return bool(full <= LINEAR_RATIO * quarter)