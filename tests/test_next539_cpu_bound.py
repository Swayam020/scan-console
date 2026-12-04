"""NEXT 539: unit tests for tests/cpu_bound.py, the load-robust CPU bound.

The acceptance file (tests/test_next539_acceptance.py) covers the real parsers, a quadratic,
and a linear function just above the budget. This file pins the rest of the contract: the
PEN RULING R1 absolute ceiling (a linear 2 s function is False), the growth threshold
between linear 4 and quadratic 16, a zero quarter baseline, uniform clock scaling, and a
real bool. Fake clocks only: no sleeps, no load."""
from tests.cpu_bound import CEILING_FACTOR, LINEAR_RATIO, within_linear_bound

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


def _cost(full_seconds: float, ratio: float):
    """A function whose full-length cost is `full_seconds` and quarter cost is full/ratio."""
    def fn(text):
        meter.spend(full_seconds * (len(text) / CAP) if len(text) * ratio == CAP
                    else full_seconds / ratio)
    return fn


def test_a_linear_function_above_the_ceiling_is_false_even_when_growth_is_linear():
    """R1 (binding): 2 s at SEARCH_CAP, exactly linear from a quarter: a hang, not a bound pass."""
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


def test_the_absolute_ceiling_is_ten_times_the_budget():
    assert CEILING_FACTOR == 10.0
    meter = Meter()

    def at_ceiling(text, meter=meter):
        meter.spend(1.0 * len(text) / CAP)          # full = 10 x 0.1: at the ceiling, linear
    assert within_linear_bound(at_ceiling, TEXT, clock=meter) is True

    def over_ceiling(text, meter=meter):
        meter.spend(1.01 * len(text) / CAP)
    assert within_linear_bound(over_ceiling, TEXT, clock=meter) is False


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
    while the scaled cost stays under the R1 ceiling."""
    def build(scale):
        meter = Meter(scale)

        def fn(text, meter=meter):
            meter.spend(0.15 * len(text) / CAP)
        return within_linear_bound(fn, TEXT, clock=meter)
    assert build(1.0) is True
    assert build(3.0) is True


def test_clock_scaling_still_meets_the_absolute_ceiling():
    """R1 is absolute: a scaled linear cost above 10 x budget is False even though the
    growth is linear (the ceiling is on the cost, not on the ratio)."""
    meter = Meter(10.0)

    def linear(text, meter=meter):
        meter.spend(0.15 * len(text) / CAP)         # 0.15 x 10 = 1.5 s > 10 x budget
    assert within_linear_bound(linear, TEXT, clock=meter) is False


def test_the_result_is_a_real_bool():
    meter = Meter()

    def linear(text, meter=meter):
        meter.spend(0.15 * len(text) / CAP)
    assert type(within_linear_bound(linear, TEXT, clock=meter)) is bool