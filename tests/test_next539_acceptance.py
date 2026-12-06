"""NEXT 539 acceptance (RED first): a CPU bound for the hostile-text tests that load cannot trip, and that still catches
a quadratic blowup.

tests/test_next343_t4_parsers.py (`_cpu`, process_time, a fixed 0.1 s) failed at 0.1025 s under suite load. process_time
counts CPU time, which grows when the machine is oversubscribed (cache, SMT, steal), so an absolute cap is the wrong
instrument. The builder provides the module `tests/cpu_bound.py` (tests/ is on sys.path, like test_manager) with

    within_linear_bound(fn, text, *, clock=time.process_time, budget=0.1) -> bool

Contract: it measures fn(text) and fn(text[:len(text) // 4]) with `clock` (a zero-argument callable returning seconds;
it may repeat and take the best of a few), and returns True when the full-length cost is under `budget`, or when it grows
about linearly from the quarter-length cost (a ratio near 4; a quadratic is 16, so any threshold between about 6 and 12
separates them). It returns False for growth that is not roughly linear. A uniform scaling of the clock (load) changes
neither ratio, so it cannot flip the answer. The builder then uses it in test_next343_t4_parsers.py in place of the
fixed `< 0.1`, keeping every existing test id. The fake clocks here advance only when the function under test "spends"
cost, so no test burns CPU or sleeps. Synthetic data only."""
import sys
import time
from pathlib import Path

from scanengine import lightjudge
from scanengine.lightjudge import server_products

TESTS = Path(__file__).resolve().parent


def _bound():
    from tests.cpu_bound import within_linear_bound          # RED: the module does not exist yet
    return within_linear_bound


class Meter:
    """A fake CPU clock: `now` moves only when `spend` is called; `scale` is the machine's load factor on every delta."""

    def __init__(self, scale: float = 1.0):
        self.now, self.scale = 0.0, scale

    def __call__(self) -> float:
        return self.now

    def spend(self, seconds: float) -> None:
        self.now += seconds * self.scale


def _text() -> str:
    return ("Phoenix S7-1500 " * 300)[:lightjudge.SEARCH_CAP]


def test_a_quadratic_function_still_fails_the_bound():
    """RED (import): the catch is kept: cost ~ n^2, 2.0 s at SEARCH_CAP (0.125 s at a quarter), fails, also under 3x load."""
    bound = _bound()
    for scale in (1.0, 3.0):
        meter = Meter(scale)

        def quadratic(text, meter=meter):
            meter.spend(2.0 * (len(text) / lightjudge.SEARCH_CAP) ** 2)
        assert bound(quadratic, _text(), clock=meter) is False, f"a quadratic passed at load x{scale}"


def test_the_real_parsers_pass_when_every_timing_is_scaled_3x():
    """RED (import): the real ot_medical_ids and server_products on the SEARCH_CAP text, with a clock that multiplies every
    process_time delta by 3 (no real load): still within the bound."""
    bound = _bound()
    start = time.process_time()

    def tripled():
        return 3.0 * (time.process_time() - start)
    for fn in (lightjudge.ot_medical_ids, server_products):
        assert bound(fn, _text(), clock=tripled) is True, fn.__name__


def test_a_linear_function_just_above_the_absolute_budget_passes():
    """RED (import): cost = 0.15 s at SEARCH_CAP, above the 0.1 s absolute cap, but exactly linear: not a blowup."""
    bound = _bound()
    for scale in (1.0, 3.0):
        meter = Meter(scale)

        def linear(text, meter=meter):
            meter.spend(0.15 * len(text) / lightjudge.SEARCH_CAP)
        assert bound(linear, _text(), clock=meter) is True, f"a linear function failed at load x{scale}"


def test_guard_the_hostile_text_cases_still_exist_by_node_id():
    """GUARD (green now): the suite still collects and runs every current hostile-text/title/DER
    node id of test_next343_t4_parsers, checked in-process in milliseconds (a collect-only
    subprocess took ~3.5 min under suite load; NEXT 539 pen-allowed mechanism change).

    For each of the same three test functions this asserts, from the module's own objects:
    - ``[m.name for m in fn.pytestmark] == ["parametrize"]`` with argname "tag" and no other
      kwargs: an added skip/slow mark or an ``ids=`` cannot slip the cases out of the suite;
    - ``getattr(fn, "__test__", True) is True``: ``__test__ = False`` cannot drop them;
    - the module has no ``pytestmark``: a module-level mark cannot deselect or skip them.
    The same three test names and the same >= 40 parametrize ids are asserted as before."""
    sys.path.insert(0, str(TESTS))
    try:
        import test_next343_t4_parsers as parsers
    finally:
        sys.path.remove(str(TESTS))
    assert not getattr(parsers, "pytestmark", None), "module-level marks could deselect or skip the hostile cases"
    want = {f"test_cpu_hostile_text_at_the_search_cap[{t}]" for t in parsers.HOSTILE_TEXT}
    want |= {f"test_cpu_hostile_titles_headers_and_banners_at_the_cap[{t}]" for t in parsers.HOSTILE_TEXT}
    want |= {f"test_cpu_hostile_der_at_the_cap[{t}]" for t in parsers.HOSTILE_DER}
    assert len(parsers.HOSTILE_TEXT) >= 20 and len(want) >= 40
    have = set()
    for name in ("test_cpu_hostile_text_at_the_search_cap",
                 "test_cpu_hostile_titles_headers_and_banners_at_the_cap",
                 "test_cpu_hostile_der_at_the_cap"):
        fn = getattr(parsers, name)
        marks = list(getattr(fn, "pytestmark", []))
        assert [m.name for m in marks] == ["parametrize"], (name, [m.name for m in marks])
        assert marks[0].args[0] == "tag" and not marks[0].kwargs, (name, marks[0].args, marks[0].kwargs)
        assert getattr(fn, "__test__", True) is True, name
        have |= {f"{name}[{tag}]" for tag in marks[0].args[1]}
    assert not want - have, sorted(want - have)
