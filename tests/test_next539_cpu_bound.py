"""NEXT 539: unit tests for tests/cpu_bound.py, the load-robust CPU bound.

The acceptance file (tests/test_next539_acceptance.py) covers the real parsers, a quadratic,
and a linear function just above the budget. This file pins the rest of the contract: the
PEN RULING D1 absolute ceiling (5 x budget; a linear 2 s function is False), the growth
threshold between linear 4 and quadratic 16, a zero quarter baseline, best-of-3 absorbing a
one-off spike, the ceiling checked on every full run (a cold 5 s call fails, a hang runs
once), uniform clock scaling, a backwards clock failing closed, and a real bool. Fake clocks
only: no sleeps, no load."""
from tests.cpu_bound import CEILING_FACTOR, LINEAR_RATIO, ROUNDS, within_linear_bound

CAP = 4096
TEXT = "A" * CAP


class Meter:
    """A fake CPU clock: `now` moves only when `spend` is called; `scale` is the load factor."""

    def __init__(self, scale: float = 1.0):
        self.now, self.scale = 0.0, scale

    def __call__(self) -> float:
        return self.now

    def spend(self, seconds: float) -> None:
        self.now += seconds * self.scale


def test_a_linear_function_above_the_ceiling_is_false_even_when_growth_is_linear():
    """D1 (binding): 2 s at SEARCH_CAP, exactly linear from a quarter: a hang, not a bound pass."""
    for scale in (1.0, 3.0):
        meter = Meter(scale)

        def linear(text, meter=meter):
            meter.spend(2.0 * len(text) / CAP)
        assert within_linear_bound(linear, TEXT, clock=meter) is False, f"linear 2 s passed at load x{scale}"


def test_a_quadratic_function_fails_at_every_load():
    for scale in (1.0, 3.0):
        meter = Meter(scale)

        def quadratic(text, meter=meter):
            meter.spend(2.0 * (len(text) / CAP) ** 2)
        assert within_linear_bound(quadratic, TEXT, clock=meter) is False, f"quadratic passed at load x{scale}"


def test_the_ratio_threshold_sits_between_linear_and_quadratic():
    """6x growth (super-linear, not quadratic) passes; 16x (quadratic) fails; threshold is 6..12."""
    assert 6.0 < LINEAR_RATIO < 12.0
    meter = Meter()

    def six_x(text, meter=meter):
        meter.spend(0.15 * (6.0 if len(text) == CAP else 1.0) / 6.0)

    def sixteen_x(text, meter=meter):
        meter.spend(0.15 * (16.0 if len(text) == CAP else 1.0) / 16.0)
    assert within_linear_bound(six_x, TEXT, clock=meter) is True
    assert within_linear_bound(sixteen_x, TEXT, clock=meter) is False


def test_the_absolute_ceiling_is_five_times_the_budget():
    """D1: the ceiling is 5 x budget (0.5 s); at the ceiling a linear passes, above it fails."""
    assert CEILING_FACTOR == 5.0
    meter = Meter()

    def at_ceiling(text, meter=meter):
        meter.spend(0.5 * len(text) / CAP)          # full = 5 x 0.1: at the ceiling, linear
    assert within_linear_bound(at_ceiling, TEXT, clock=meter) is True

    def over_ceiling(text, meter=meter):
        meter.spend(0.51 * len(text) / CAP)
    assert within_linear_bound(over_ceiling, TEXT, clock=meter) is False


def test_best_of_three_absorbs_one_spiked_full_round():
    """MINOR 3: the incident's shape, a one-off +0.09 s spike on round 1 of a 0.02 s function.
    The cheapest run is the least disturbed, so the verdict stays True; ROUNDS=1, a max, or a
    single run makes this fail."""
    meter = Meter()
    rounds = []

    def spiky(text, meter=meter):
        if len(text) == CAP:
            rounds.append(len(rounds) + 1)
            meter.spend(0.11 if len(rounds) == 1 else 0.02)
        else:
            meter.spend(0.005)
    assert within_linear_bound(spiky, TEXT, clock=meter) is True
    assert len(rounds) == ROUNDS == 3


def test_a_cold_call_above_the_ceiling_fails_and_a_hang_runs_once():
    """MINOR 2: the ceiling is on every full-length run, not the best of them. A memoized 5 s
    cold call (0.01 s once warm) is False; a 30 s hang is called once, not three times."""
    meter = Meter()
    calls = []

    def memoized(text, meter=meter):
        calls.append(len(text))
        meter.spend(5.0 if len(calls) == 1 else 0.01)
    assert within_linear_bound(memoized, TEXT, clock=meter) is False
    assert calls == [CAP]

    meter = Meter()
    calls = []

    def hang(text, meter=meter):
        calls.append(len(text))
        meter.spend(30.0)
    assert within_linear_bound(hang, TEXT, clock=meter) is False
    assert calls == [CAP]


def test_a_zero_quarter_cost_fails_closed_not_by_division_error():
    """A free quarter and a real full cost: no ZeroDivision; only a free full passes."""
    meter = Meter()

    def only_full_costs(text):
        if len(text) == CAP:
            meter.spend(0.5)
    assert within_linear_bound(only_full_costs, TEXT, clock=meter) is False

    def nothing_costs(text):
        pass
    assert within_linear_bound(nothing_costs, TEXT, clock=meter) is True


def test_uniform_clock_scaling_does_not_change_the_answer():
    """Load scales every delta: the ratio is unchanged, so a linear verdict is unchanged
    while the scaled cost stays under the D1 ceiling."""
    def build(scale):
        meter = Meter(scale)

        def fn(text, meter=meter):
            meter.spend(0.15 * len(text) / CAP)
        return within_linear_bound(fn, TEXT, clock=meter)
    assert build(1.0) is True
    assert build(3.0) is True


def test_clock_scaling_still_meets_the_absolute_ceiling():
    """The ceiling is absolute: a scaled linear cost above 5 x budget is False even though
    the growth is linear (the ceiling is on the cost, not on the ratio)."""
    meter = Meter(10.0)

    def linear(text, meter=meter):
        meter.spend(0.15 * len(text) / CAP)         # 0.15 x 10 = 1.5 s > 5 x budget
    assert within_linear_bound(linear, TEXT, clock=meter) is False


def test_a_clock_running_backwards_fails_closed():
    """An injected clock that goes backwards gives a negative elapsed: no bound claim."""
    class Backwards:
        def __init__(self):
            self.now = 1.0

        def __call__(self):
            return self.now

        def spend(self, seconds):
            self.now -= seconds

    meter = Backwards()

    def linear(text):
        meter.spend(0.01)
    assert within_linear_bound(linear, TEXT, clock=meter) is False


def test_the_result_is_a_real_bool():
    meter = Meter()

    def linear(text, meter=meter):
        meter.spend(0.15 * len(text) / CAP)
    assert type(within_linear_bound(linear, TEXT, clock=meter)) is bool