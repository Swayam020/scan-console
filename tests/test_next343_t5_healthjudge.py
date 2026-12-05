"""NEXT 343 T5 (FRAGILE-TIERS-1N, spec v6 §3, §7 I8): `scanengine/healthjudge.py`, the pure judge of the health check.

- baseline(samples): the larger of exactly 2 clean samples (a check answer with ok True, error None and finite seconds
  >= 0); None when either is not clean, or the count is not 2, or anything cannot be read.
- verdict(baseline, check): FAILED for a check that is not clean (refused, timed out, wrong kind of answer) or anything
  it cannot read (the baseline included); SLOW when seconds > max(3 x baseline, baseline + 0.1); else PASS.
- final_verdict(ports, ping): "stopped answering entirely" when every port is lost AND the ping is lost; a port answered
  = PASS or SLOW (anything else is lost: FAILED, "not checked: time", unreadable); the ping answered only as "answered"
  (lost, "not checked: time", "ping not sent: no answer at baseline" all count as lost). Input it cannot read gives
  "stopped answering entirely" (fail closed: the cautious reading).
Pure: no I/O, no clock, no import beyond math and dataclasses; only the guard imports it. Documentation values only."""
import ast
import math
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from scanengine import healthjudge as hj
from scanengine.healthjudge import (ANSWERED, ANSWERING, ENTIRELY, FAILED, LOST, NOT_CHECKED, PASS, PING_NOT_SENT, SLOW,
                                    baseline, final_verdict, slow_cutoff, verdict)

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "scanengine" / "healthjudge.py"


@dataclass(frozen=True)
class Ans:
    """A check answer as the wire gives it (duck-typed: the judge never imports the wire)."""
    ok: bool = True
    error: str | None = None
    seconds: float = 0.05
    kind: str = "ssh"


def clean(s):
    return Ans(seconds=s)


# --- constants ---------------------------------------------------------------------------------------------------------

def test_the_constants_are_the_specs():
    assert hj.BASELINE_SAMPLES == 2
    assert hj.SLOW_FACTOR == 3 and hj.SLOW_FLOOR_S == 0.1
    assert hj.FINAL_DELAY_S == 10 and hj.FINAL_WALL_S == 30 and hj.CHECK_MAX_AGE_S == 30


def test_the_words_are_fixed():
    assert (PASS, SLOW, FAILED) == ("pass", "slow", "failed")
    assert NOT_CHECKED == "not checked: time"
    assert PING_NOT_SENT == "ping not sent: no answer at baseline"
    assert hj.PING_NO_BASELINE == "ping not sent: no baseline ping"          # r1 (safety r0 N5)
    assert hj.NOT_CHECKED_ERROR == "not checked: internal error"              # r1 (safety r0 S1); T7b B4 words
    assert (ANSWERED, LOST) == ("answered", "lost")
    assert (ANSWERING, ENTIRELY) == ("answering", "stopped answering entirely")


# --- baseline ----------------------------------------------------------------------------------------------------------

def test_the_baseline_is_the_larger_of_two_clean_samples():
    assert baseline([clean(0.02), clean(0.07)]) == 0.07
    assert baseline((clean(0.07), clean(0.02))) == 0.07
    assert baseline([clean(0.0), clean(0.0)]) == 0.0


@pytest.mark.parametrize("bad", [
    Ans(ok=False, error="timeout", seconds=0.01), Ans(ok=True, error="refused"), Ans(ok=False, error=None),
    Ans(error="wrong_kind"), Ans(seconds=-0.01), Ans(seconds=math.inf), Ans(seconds=math.nan), Ans(seconds=True),
    Ans(seconds="0.1"), Ans(seconds=None), Ans(ok=1), "not an answer", None,
], ids=repr)
def test_one_sample_that_is_not_clean_gives_no_baseline(bad):
    assert baseline([clean(0.02), bad]) is None
    assert baseline([bad, clean(0.02)]) is None


@pytest.mark.parametrize("samples", [[], [clean(0.02)], [clean(0.02)] * 3, None, "ab", 7, {0: clean(0.1), 1: clean(0.1)},
                                     iter([clean(0.1), clean(0.1)])],
                         ids=lambda v: "iterator" if type(v).__name__ == "list_iterator" else repr(v))  # stable for xdist
def test_anything_but_exactly_two_samples_gives_no_baseline(samples):
    assert baseline(samples) is None


def test_an_int_seconds_value_is_read():
    assert baseline([Ans(seconds=0), Ans(seconds=1)]) == 1


# --- verdict -----------------------------------------------------------------------------------------------------------

def test_a_clean_check_within_the_limit_passes():
    assert verdict(0.25, clean(0.3)) == PASS
    assert verdict(0.25, clean(0.0)) == PASS


def test_the_3x_rule_holds_above_50_ms():
    b = 0.25                                       # 3 x b = 0.75 > b + 0.1 = 0.35
    assert verdict(b, clean(0.75)) == PASS          # exactly equal is not slow
    assert verdict(b, clean(math.nextafter(0.75, 1))) == SLOW
    assert verdict(b, clean(math.nextafter(0.75, 0))) == PASS


def test_the_100_ms_floor_holds_below_50_ms():
    b = 0.01                                        # b + 0.1 = 0.11 > 3 x b = 0.03
    edge = b + 0.1
    assert verdict(b, clean(edge)) == PASS
    assert verdict(b, clean(math.nextafter(edge, 1))) == SLOW
    assert verdict(b, clean(0.05)) == PASS          # past 3 x b, under the floor: not slow


def test_at_50_ms_both_rules_meet():
    b = 0.05
    edge = max(3 * b, b + 0.1)
    assert verdict(b, clean(edge)) == PASS
    assert verdict(b, clean(math.nextafter(edge, 1))) == SLOW


def test_a_zero_baseline_slows_past_100_ms():
    assert verdict(0.0, clean(0.1)) == PASS
    assert verdict(0.0, clean(math.nextafter(0.1, 1))) == SLOW


@pytest.mark.parametrize("check", [
    Ans(ok=False, error="timeout"), Ans(ok=False, error="refused"), Ans(ok=False, error="wrong_kind"),
    Ans(ok=True, error="wrong_kind"), Ans(ok=False, error=None), Ans(seconds=-1.0), Ans(seconds=math.nan),
    Ans(seconds=math.inf), Ans(seconds=False), Ans(seconds="0.01"), Ans(ok="yes"), None, "pass", 0.01,
], ids=repr)
def test_a_check_that_is_not_clean_or_cannot_be_read_fails(check):
    assert verdict(0.25, check) == FAILED


@pytest.mark.parametrize("base", [None, -0.1, math.nan, math.inf, True, "0.2", [0.2]], ids=repr)
def test_a_baseline_that_cannot_be_read_fails(base):
    assert verdict(base, clean(0.01)) == FAILED


def test_a_baseline_above_float_range_fails():
    """MF2: math.isfinite raises OverflowError for an int above float range; the judge keeps its FAILED answer."""
    assert verdict(10 ** 400, clean(0.01)) == FAILED


def test_a_wall_above_float_range_gives_no_cutoff():
    """MF2: math.isfinite raises OverflowError for an int above float range; the cutoff stays None (fail closed)."""
    assert slow_cutoff(10 ** 400) is None


def test_a_check_object_that_raises_on_read_fails():
    class Bad:
        @property
        def ok(self):
            raise RuntimeError("boom")
    assert verdict(0.25, Bad()) == FAILED
    assert baseline([Bad(), clean(0.1)]) is None


# --- final verdict ------------------------------------------------------------------------------------------------------

P1, P2 = ("192.0.2.10", 443), ("192.0.2.10", 22)


def test_one_answering_port_means_answering():
    assert final_verdict({P1: PASS, P2: FAILED}, LOST) == ANSWERING
    assert final_verdict({P1: SLOW, P2: NOT_CHECKED}, LOST) == ANSWERING


def test_the_ping_alone_answering_means_answering():
    assert final_verdict({P1: FAILED, P2: NOT_CHECKED}, ANSWERED) == ANSWERING


def test_every_port_lost_and_the_ping_lost_is_entirely():
    assert final_verdict({P1: FAILED, P2: FAILED}, LOST) == ENTIRELY
    assert final_verdict({P1: NOT_CHECKED, P2: FAILED}, NOT_CHECKED) == ENTIRELY
    assert final_verdict({P1: NOT_CHECKED}, NOT_CHECKED) == ENTIRELY


@pytest.mark.parametrize("ports", [{P1: FAILED}, {P1: PASS}, {P1: SLOW, P2: FAILED}, {P1: NOT_CHECKED, P2: FAILED},
                                   {P1: FAILED, P2: FAILED}, {P1: NOT_CHECKED}], ids=repr)
def test_a_ping_not_sent_reads_exactly_as_a_lost_ping(ports):
    """Pen 343-T5 (b): when the baseline ping got no answer, the final ping is not sent and recorded as such; the
    verdict equals the count-it-as-lost reading."""
    assert final_verdict(ports, PING_NOT_SENT) == final_verdict(ports, LOST)


@pytest.mark.parametrize("ports", [{P1: FAILED}, {P1: PASS}, {P1: SLOW, P2: FAILED}, {P1: NOT_CHECKED, P2: FAILED},
                                   {P1: FAILED, P2: FAILED}, {P1: NOT_CHECKED}], ids=repr)
@pytest.mark.parametrize("ping", ["no-baseline-ping", "error"])
def test_a_ping_never_sent_or_cut_by_an_error_reads_exactly_as_a_lost_ping(ports, ping):
    """r1 (safety r0 N5, S1): an address never pinged at baseline, and a ping an audit failure cut, are lost."""
    word = hj.PING_NO_BASELINE if ping == "no-baseline-ping" else hj.NOT_CHECKED_ERROR
    assert final_verdict(ports, word) == final_verdict(ports, LOST)


def test_a_port_an_error_cut_counts_as_lost():
    assert final_verdict({P1: hj.NOT_CHECKED_ERROR}, LOST) == ENTIRELY
    assert final_verdict({P1: hj.NOT_CHECKED_ERROR, P2: PASS}, LOST) == ANSWERING


@pytest.mark.parametrize("value", ["PASS", "answered", None, 1, True, "pass ", "slow\n"], ids=repr)
def test_a_port_result_it_cannot_read_counts_as_lost(value):
    assert final_verdict({P1: value}, LOST) == ENTIRELY


@pytest.mark.parametrize("ping", ["ANSWERED", None, True, PASS, "answered ", 0], ids=repr)
def test_a_ping_result_it_cannot_read_counts_as_lost(ping):
    assert final_verdict({P1: FAILED}, ping) == ENTIRELY


@pytest.mark.parametrize("ports", [{}, None, [(P1, PASS)], "pass", 7], ids=repr)
def test_ports_it_cannot_read_give_the_cautious_verdict(ports):
    assert final_verdict(ports, ANSWERED) == ENTIRELY


# --- purity and importers -----------------------------------------------------------------------------------------------

ALLOWED_IMPORTS = {"math", "dataclasses"}
BANNED_NAMES = {"socket", "ssl", "subprocess", "os", "sys", "time", "lightwire", "importlib", "builtins", "__import__",
                "exec", "eval", "compile", "open", "Path", "globals", "locals", "vars", "print", "input", "breakpoint"}
BANNED_ATTRS = {"now", "monotonic", "sleep", "time", "perf_counter", "system", "popen", "connect", "read_text",
                "read_bytes", "open", "import_module", "__import__", "socket", "subprocess", "lightwire"}


def _module_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    package = list(path.relative_to(REPO).parent.parts)
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = package[:len(package) - (node.level - 1)] if node.level else []
            module = ".".join([*base, *(node.module.split(".") if node.module else [])])
            out |= {f"{module}.{a.name}" for a in node.names} if module == "scanengine" else {module}
    return out


def test_healthjudge_is_pure():
    assert _module_imports(SOURCE) <= ALLOWED_IMPORTS, _module_imports(SOURCE)
    tree = ast.parse(SOURCE.read_text())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & BANNED_NAMES, names & BANNED_NAMES
    assert not attrs & BANNED_ATTRS, attrs & BANNED_ATTRS


def _names_healthjudge(path: Path) -> bool:
    tree = ast.parse(path.read_text())
    for parent in ast.walk(tree):
        for n in ast.iter_child_nodes(parent):
            if isinstance(n, ast.Attribute) and n.attr == "healthjudge":
                return True
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and "healthjudge" in n.value \
                    and not isinstance(parent, ast.Expr):
                return True
            if isinstance(n, ast.ImportFrom) and ("healthjudge" in (n.module or "")
                                                  or any(a.name == "healthjudge" for a in n.names)):
                return True
            if isinstance(n, ast.Import) and any("healthjudge" in a.name for a in n.names):
                return True
    return False


def test_only_the_guard_imports_healthjudge():
    users = sorted(p.relative_to(REPO).as_posix() for d in ("scanengine", "app") for p in (REPO / d).rglob("*.py")
                   if p != SOURCE and _names_healthjudge(p))
    assert users == ["scanengine/guard.py"], users


@pytest.mark.parametrize("src", ["import scanengine.healthjudge\n", "from scanengine import healthjudge\n",
                                 "from scanengine.healthjudge import verdict\n", "from . import healthjudge\n",
                                 "import importlib\nimportlib.import_module('scanengine.healthjudge')\n",
                                 "def f(g):\n    return g.healthjudge.verdict\n"])
def test_the_importer_pin_sees_every_way_in(tmp_path, src):
    (tmp_path / "scanengine").mkdir()
    p = tmp_path / "scanengine" / "m.py"
    p.write_text(src)
    assert _names_healthjudge(p)


def test_the_judge_is_cheap_on_hostile_input():
    class Huge:
        ok, error, seconds = True, None, 10.0 ** 308
    start = time.process_time()
    for _ in range(1000):
        verdict(1e308, Huge())
        baseline([Huge(), Huge()])
        final_verdict({(str(i), i): FAILED for i in range(50)}, LOST)
    assert time.process_time() - start < 1.0


def test_clean_seconds_reads_one_sample():
    assert hj.clean_seconds(clean(0.04)) == 0.04
    for bad in (Ans(ok=False, error="timeout"), Ans(error="wrong_kind"), Ans(seconds=math.nan), Ans(seconds=True), None):
        assert hj.clean_seconds(bad) is None
