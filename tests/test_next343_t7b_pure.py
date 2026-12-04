"""NEXT 343 T7b (v6.1 B4, B6): healthjudge's slow-baseline cut-off, derived from the wire's own walls, never a literal;
the words of a final check cut by an internal error."""
import math

import pytest

from scanengine import healthjudge as hj
from scanengine import lightwire


def test_the_cut_off_is_the_wall_over_the_slow_factor():
    assert hj.slow_cutoff(lightwire.WALL_S) == pytest.approx(10.0 / 3)          # ssh, http(s): 3.33 s
    assert hj.slow_cutoff(lightwire.HANDSHAKE_S) == pytest.approx(5.0 / 3)      # tls: 1.67 s
    assert hj.slow_cutoff(30.0) == pytest.approx(30.0 / hj.SLOW_FACTOR)


@pytest.mark.parametrize("wall", [0, -1, math.inf, math.nan, None, "10", True, [10]])
def test_a_wall_it_cannot_read_gives_none(wall):
    assert hj.slow_cutoff(wall) is None


def test_no_cut_off_literal_in_the_judge_or_the_guard():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "scanengine"
    for name in ("healthjudge.py", "guard.py"):
        text = (root / name).read_text()
        for literal in ("3.33", "1.67", "3.333", "1.666"):
            assert literal not in text, (name, literal)


def test_the_internal_error_words():
    assert hj.NOT_CHECKED_ERROR == "not checked: internal error"
    assert "stopped answering" not in hj.NOT_CHECKED_ERROR
