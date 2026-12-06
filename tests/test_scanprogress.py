"""app/scanprogress.py: the running step's name and its own estimate as a percent (P2 Task 3, spec §7.4,
pins P1/P3-P6). Pure: a status dict as `ScanManager.status` returns it and a clock passed in; no files,
no processes. Synthetic data only."""
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import scanprogress
from app.scanprogress import progress_fields

IST = timezone(timedelta(hours=5, minutes=30))
T0 = datetime(2026, 11, 12, 14, 0, tzinfo=IST)
NULLS = {"step_name": None, "step_pct": None, "step_over": False}


@pytest.fixture(autouse=True)
def fresh_shown():
    scanprogress._SHOWN.clear()
    yield
    scanprogress._SHOWN.clear()


def status(stage: str = "ports", *, estimate=100, started=T0.isoformat(), state="running", **extra) -> dict:
    counts = {} if estimate is None else {"estimate_s": estimate}
    entry = {"state": state, "started": started, "counts": counts}
    return {"state": "running", "stages": {"discover": {"state": "done", "started": T0.isoformat(), "counts": {}},
                                           stage: {**entry, **extra}}}


def at(seconds: float) -> float:
    return T0.timestamp() + seconds


def run_dir(name: str = "20261112_140000") -> Path:
    return Path("/nonexistent/runs/lab") / name


def test_step_pct_is_the_running_steps_estimate_capped_at_95():
    assert progress_fields(status(), run_dir(), now=at(40)) == {
        "step_name": "Checking which network doors are open", "step_pct": 40, "step_over": False}
    scanprogress._SHOWN.clear()
    assert progress_fields(status(), run_dir(), now=at(99))["step_over"] is False
    late = progress_fields(status(), run_dir(), now=at(500))
    assert late["step_pct"] == 95 and late["step_over"] is True
    assert progress_fields(status(), run_dir(), now=at(100))["step_over"] is True    # elapsed == estimate


def test_step_pct_never_goes_down_inside_a_step():
    seen = [progress_fields(status(), run_dir(), now=at(t))["step_pct"] for t in range(0, 100, 2)]
    assert seen == sorted(seen) and seen[0] == 0 and seen[-1] == 95
    top = seen[-1]
    assert progress_fields(status(), run_dir(), now=at(98 - 30))["step_pct"] == top    # the clock stepped back
    scanprogress._SHOWN.clear()
    future = status(started=(T0 + timedelta(seconds=60)).isoformat())
    assert progress_fields(future, run_dir(), now=at(0))["step_pct"] == 0             # never negative


def test_step_pct_is_null_without_a_positive_numeric_estimate():
    for estimate in (None, 0, -3, "x", True, math.nan, math.inf):
        body = progress_fields(status(estimate=estimate), run_dir(), now=at(40))
        assert body["step_pct"] is None and body["step_over"] is False, estimate
        assert body["step_name"] == "Checking which network doors are open"
    body = progress_fields(status(started=None), run_dir(), now=at(40))
    assert body["step_pct"] is None and body["step_over"] is False


def test_progress_never_raises():
    shapes = [None, {}, {"stages": []}, {"stages": "x"}, {"stages": {"ports": "running"}},
              {"stages": {"ports": {"state": "running", "started": T0.isoformat(), "counts": []}}},
              {"stages": {"ports": {"state": "running", "started": "garbage", "counts": {"estimate_s": 100}}}},
              {"stages": {"ports": {"state": "running", "started": 12, "counts": {"estimate_s": 100}}}},
              {"stages": {7: {"state": "running"}}}, [], "x",
              # MF1: math.isfinite raises OverflowError for an int above float range (a junk run.json)
              {"stages": {"ports": {"state": "running", "started": T0.isoformat(), "counts": {"estimate_s": 10 ** 400}}}},
              # MF1: elapsed * 100 // a positive subnormal float gives inf, and int(inf) raises OverflowError
              {"stages": {"ports": {"state": "running", "started": T0.isoformat(), "counts": {"estimate_s": 1e-320}}}}]
    for shape in shapes:
        body = progress_fields(shape, run_dir(), now=at(40))
        assert body["step_pct"] is None and body["step_over"] is False, shape
        assert set(body) == set(NULLS)
    assert progress_fields(status(), "not a path", now="x")["step_over"] is False


def test_step_name_is_the_catalogue_plain_word():
    assert progress_fields(status("ports"), run_dir(), now=at(1))["step_name"] == \
        "Checking which network doors are open"
    assert progress_fields(status("discover"), run_dir("b"), now=at(1))["step_name"] == \
        "Finding devices on the network"


def test_step_name_unknown_or_between_stages_is_null():
    assert progress_fields(status("zz9"), run_dir(), now=at(40))["step_name"] is None
    between = status(state="done")
    assert progress_fields(between, run_dir(), now=at(40)) == NULLS


def test_the_shown_figures_are_bounded_to_the_latest_run():
    for n in range(50):
        progress_fields(status(), run_dir(f"run{n}"), now=at(40))
    assert {key[0] for key in scanprogress._SHOWN} == {str(run_dir("run49"))}


def test_step_pct_is_floored_on_the_whole_figure():
    """T3 M-1: 29 s of 100 s is 29 %, never 28 (a float product truncated under the figure)."""
    for t in (29, 57, 58):
        scanprogress._SHOWN.clear()
        assert progress_fields(status(), run_dir(), now=at(t))["step_pct"] == t


def test_step_over_never_goes_back_inside_a_step():
    """T3 M-3: once over its estimate, a clock that steps back keeps "taking longer", never 95 % again."""
    assert progress_fields(status(), run_dir(), now=at(150))["step_over"] is True
    back = progress_fields(status(), run_dir(), now=at(60))
    assert back["step_over"] is True and back["step_pct"] == 95


def test_a_naive_started_is_local_time():
    """T3 M-6: a `started` with no offset is read as local time, as the engine's own naive stamps are."""
    naive = datetime(2026, 11, 12, 14, 0)
    now = naive.astimezone().timestamp() + 40
    assert progress_fields(status(started=naive.isoformat()), run_dir(), now=now)["step_pct"] == 40


@pytest.mark.parametrize("started", ["0001-01-01T00:00:00", "9999-12-31T23:59:59"])
def test_a_started_with_no_epoch_keeps_the_step_name(started):
    """T3 M-2: a naive stamp at the calendar's ends has no epoch; the estimate is null, the name kept."""
    assert progress_fields(status(started=started), run_dir(), now=at(40)) == {
        **NULLS, "step_name": "Checking which network doors are open"}
