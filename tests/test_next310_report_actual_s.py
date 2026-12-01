"""NEXT 310 (pen 1 Dec, report R7 review NIT-3): the report stage records its own `actual_s` (finished - started, whole
seconds) beside its `estimate_s`, as every scan stage does (pipeline.run_pipeline), so a slow print shows as "took" on the
run page. The appendix's Stage times still leave the post stages out (pen 1 Dec, option a), so its over_twice flag never reads
it. A print that failed or was stopped records its time too, as a scan stage's does; a rerun never keeps an older actual_s. The clock is a stand-in: the print 'takes' 100 s without the test waiting."""
import pytest

import scanengine.pipeline as pipeline
from scanengine.estimate import over_twice
from scanengine.run import StageState
from test_pipeline import _report_stage_run, make_ctx, new_state

T0, T1 = "2026-11-12T14:50:00+05:30", "2026-11-12T14:51:40+05:30"      # 100 s apart


@pytest.fixture
def clock(monkeypatch):
    """now_iso reads T0 until the print runs, T1 after it."""
    printed = []
    monkeypatch.setattr(pipeline, "now_iso", lambda: T1 if printed else T0)
    return printed


def _printer(printed, fail=None):
    def generate(run_dir, site, now, chrome=None):
        printed.append(1)
        if fail is not None:
            raise fail
        return None, None
    return generate


def test_a_slow_print_records_its_actual_over_twice_its_estimate(tmp_path, monkeypatch, clock):
    monkeypatch.setattr(pipeline, "_report_estimate", lambda state, i: 7)
    _, finished, _ = _report_stage_run(tmp_path, monkeypatch, _printer(clock))
    stage = finished.stages["report"]
    assert stage.state == "done" and stage.counts == {"estimate_s": 7, "actual_s": 100}
    assert over_twice(stage.counts["estimate_s"], stage.counts["actual_s"])


def test_a_failed_print_records_its_time_too(tmp_path, monkeypatch, clock):
    from scanengine import report
    monkeypatch.setattr(pipeline, "_report_estimate", lambda state, i: 7)
    _, finished, _ = _report_stage_run(tmp_path, monkeypatch, _printer(clock, report.ReportError("no Chrome")))
    stage = finished.stages["report"]
    assert stage.state == "failed" and stage.counts == {"estimate_s": 7, "actual_s": 100}


def test_a_print_stopped_midway_records_its_time_up_to_the_stop(tmp_path, monkeypatch, clock):
    """Review c8681640 nit: Stop pressed during the print (the stand-in print raises Stopped, as _until_stopped does)."""
    from scanengine.guard import Stopped
    monkeypatch.setattr(pipeline, "_report_estimate", lambda state, i: 7)
    _, finished, _ = _report_stage_run(tmp_path, monkeypatch, _printer(clock, Stopped("run was stopped")))
    stage = finished.stages["report"]
    assert stage.state == "stopped" and stage.counts == {"estimate_s": 7, "actual_s": 100}


def test_no_estimate_still_records_the_actual(tmp_path, monkeypatch, clock):
    monkeypatch.setattr(pipeline, "_report_estimate", lambda state, i: None)
    _, finished, _ = _report_stage_run(tmp_path, monkeypatch, _printer(clock))
    assert finished.stages["report"].counts == {"actual_s": 100}


def test_a_rerun_never_keeps_an_older_actual(tmp_path, monkeypatch):
    """The older 999 s is dropped when the print starts; the stand-in print here gets 0 s."""
    monkeypatch.setattr(pipeline, "_report_estimate", lambda state, i: 7)
    monkeypatch.setattr(pipeline, "now_iso", lambda: T0)
    seen = []
    (tmp_path / "a").mkdir()
    run, _, _ = _report_stage_run(tmp_path / "a", monkeypatch, lambda *a, **k: (None, None))
    state = new_state(["discover"])
    state.stages["report"] = StageState(counts={"estimate_s": 3, "actual_s": 999, "other": 1})
    state.stages["analyse"].state = "done"
    ctx = make_ctx(run)

    def printing(ctx, now):
        seen.append(dict(state.stages["report"].counts))
    monkeypatch.setattr(pipeline, "_print_report", printing)
    pipeline._post_stage(state, ctx, "report")
    assert seen == [{"other": 1, "estimate_s": 7}]                      # while printing: no older actual on show
    assert state.stages["report"].counts == {"other": 1, "estimate_s": 7, "actual_s": 0}


def test_a_skipped_print_records_no_actual(tmp_path, monkeypatch):
    """A print that never starts (analyse did not finish, so the stage is skipped) has no times and no actual_s."""
    run, _, _ = _report_stage_run(tmp_path, monkeypatch, lambda *a, **k: (None, None))
    state = new_state(["discover"])
    state.stages["report"] = StageState()
    state.stages["analyse"].state = "skipped"
    pipeline._post_stage(state, make_ctx(run), "report")
    assert state.stages["report"].state == "skipped" and "actual_s" not in (state.stages["report"].counts or {})
