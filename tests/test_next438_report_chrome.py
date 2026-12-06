"""NEXT 438: the report keeps failing (Swayam 2 Dec: "why is the report failing again and again").
(a) the PDF print finds a browser named in config/report.yml (chrome_path) without CHROME_PATH, and CHROME_PATH still wins;
(b) no browser is said when the console starts and when a scan starts, not when the report stage fails 13 minutes in;
(c) `scan report <run>` and the console's re-print turn a finished run's failed report stage into done, with an audit line.
Synthetic data only (RFC 5737, example.com); no real browser is started."""
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanengine import cli, report
from scanengine.run import RunState, StageState

NOW = datetime(2026, 12, 2, 21, 30, tzinfo=timezone.utc)


def browser(tmp_path, name="chrome", mode=0o755) -> Path:
    path = tmp_path / name
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(mode)
    return path


def config(tmp_path, monkeypatch, text) -> Path:
    path = tmp_path / "report.yml"
    path.write_text(text, encoding="utf-8")
    monkeypatch.setattr(report, "CHROME_CONFIG", path)
    return path


# --- (a) the configured browser ----------------------------------------------------------------------------------------

def test_the_configured_browser_is_found_without_chrome_path(tmp_path, monkeypatch):
    chrome = browser(tmp_path)
    config(tmp_path, monkeypatch, f"chrome_path: {chrome}\n")
    monkeypatch.delenv("CHROME_PATH", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/chromium")
    assert report.find_chrome() == str(chrome)              # before the PATH names


def test_chrome_path_still_wins_over_the_configured_browser(tmp_path, monkeypatch):
    config(tmp_path, monkeypatch, f"chrome_path: {browser(tmp_path)}\n")
    env = browser(tmp_path, "env-chrome")
    monkeypatch.setenv("CHROME_PATH", str(env))
    assert report.find_chrome() == str(env)


@pytest.mark.parametrize("text", [
    "chrome_path: {missing}\n",            # gone
    "chrome_path: {plain}\n",              # not executable
    "chrome_path: {folder}\n",             # a folder
    "chrome_path: ''\n",                   # blank
    "chrome_path: [a, b]\n",               # not a string
    "other: 1\n",                          # no key
    "- just a list\n",                     # not a mapping
    "chrome_path: [unclosed\n",            # not YAML
    "chrome_path: chrome\n",               # relative (r0 #6): found from the cwd, which differs per process
    "chrome_path: ~/chrome\n",             # not expanded: relative too
])
def test_a_configured_path_that_is_not_an_executable_file_falls_through_to_the_path_names(tmp_path, monkeypatch, text):
    plain = browser(tmp_path, "plain", 0o644)
    (tmp_path / "folder").mkdir()
    config(tmp_path, monkeypatch, text.format(missing=tmp_path / "gone", plain=plain, folder=tmp_path / "folder"))
    monkeypatch.delenv("CHROME_PATH", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/chromium" if name == "chromium" else None)
    assert report.find_chrome() == "/usr/bin/chromium"


def test_a_relative_chrome_path_is_never_used_even_when_the_cwd_holds_one(tmp_path, monkeypatch):
    """r0 #6: the console and the engine run from different folders, so a relative path would name two files."""
    browser(tmp_path, "chrome")
    monkeypatch.chdir(tmp_path)
    config(tmp_path, monkeypatch, "chrome_path: chrome\n")
    monkeypatch.delenv("CHROME_PATH", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert report.find_chrome() is None


def test_no_config_file_and_no_browser_is_none_and_the_message_names_the_config(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "CHROME_CONFIG", tmp_path / "absent.yml")
    monkeypatch.delenv("CHROME_PATH", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert report.find_chrome() is None
    assert "chrome_path in config/report.local.yml" in report.NO_CHROME and "CHROME_PATH" in report.NO_CHROME


def test_the_shipped_config_leaves_chrome_path_empty():
    """NEXT 443: the shipped file has no machine path (the conftest stub points the module elsewhere,
    so the real file is read here by its own path). The local override is git-ignored."""
    import yaml
    root = Path(report.__file__).resolve().parents[1]
    shipped = root / "config" / "report.yml"
    doc = yaml.safe_load(shipped.read_text(encoding="utf-8"))
    assert set(doc) == {"chrome_path"}
    assert doc["chrome_path"] in (None, "")
    assert report.configured_chrome(shipped) is None
    ignored = (root / ".gitignore").read_text(encoding="utf-8")
    assert "config/report.local.yml" in ignored
    example = (root / "config" / "report.local.yml.example").read_text(encoding="utf-8")
    assert "chrome_path:" in example and "/data/agentic/" not in example


def test_the_local_override_names_the_browser_when_the_shipped_path_is_empty(tmp_path, monkeypatch):
    chrome = browser(tmp_path)
    shipped = tmp_path / "report.yml"
    shipped.write_text("chrome_path:\n", encoding="utf-8")
    local = tmp_path / "report.local.yml"
    local.write_text(f"chrome_path: {chrome}\n", encoding="utf-8")
    monkeypatch.setattr(report, "CHROME_CONFIG", shipped)
    monkeypatch.setattr(report, "CHROME_LOCAL_CONFIG", local)
    monkeypatch.delenv("CHROME_PATH", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/chromium")
    assert report.find_chrome() == str(chrome)


def test_a_missing_local_override_falls_through_when_the_shipped_path_is_empty(tmp_path, monkeypatch):
    shipped = tmp_path / "report.yml"
    shipped.write_text("chrome_path:\n", encoding="utf-8")
    monkeypatch.setattr(report, "CHROME_CONFIG", shipped)
    monkeypatch.setattr(report, "CHROME_LOCAL_CONFIG", tmp_path / "absent-local.yml")
    monkeypatch.delenv("CHROME_PATH", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/chromium" if name == "chromium" else None)
    assert report.find_chrome() == "/usr/bin/chromium"



# --- (b) said at the start ---------------------------------------------------------------------------------------------

def test_the_console_says_no_browser_when_it_starts(monkeypatch, capsys, tmp_path):
    from app import server
    started = []
    monkeypatch.setattr(server, "create_app", lambda *a, **k: SimpleNamespace(state=SimpleNamespace(manager=None)))
    monkeypatch.setattr(server, "recover_analyst", lambda runs: [])
    monkeypatch.setattr(server.uvicorn, "run", lambda app, **k: started.append(k))
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    assert server.main(["--runs", str(tmp_path / "runs"), "--sites", str(tmp_path / "sites")]) == 0
    err = capsys.readouterr().err
    assert started and "WARNING" in err and report.NO_CHROME in err and "report stage" in err


def test_the_console_says_nothing_when_a_browser_is_found(monkeypatch, capsys, tmp_path):
    from app import server
    monkeypatch.setattr(server, "create_app", lambda *a, **k: SimpleNamespace(state=SimpleNamespace(manager=None)))
    monkeypatch.setattr(server, "recover_analyst", lambda runs: [])
    monkeypatch.setattr(server.uvicorn, "run", lambda app, **k: None)
    monkeypatch.setattr(report, "find_chrome", lambda: "/usr/bin/chromium")
    server.main(["--runs", str(tmp_path / "runs"), "--sites", str(tmp_path / "sites")])
    assert "no Chrome found" not in capsys.readouterr().err


@pytest.mark.parametrize("found", [None, "/usr/bin/chromium"])
def test_a_scan_says_no_browser_as_it_starts(tmp_path, monkeypatch, capsys, found):
    from test_cli import approve, run_args, stub_pipeline, use_site
    approve(use_site(tmp_path, monkeypatch))
    seen = stub_pipeline(monkeypatch)
    monkeypatch.setattr(report, "find_chrome", lambda: found)
    cli.main(run_args("--no-baseline"))
    assert "state" in seen                                   # the run started: a warning, never a refusal
    assert (cli.NO_PRINT_AT_START in capsys.readouterr().err) == (found is None)


# --- (c) a re-made report turns the failed stage into done --------------------------------------------------------------

def failed_report_run(runs: Path, *, run_state="done", stage="failed", reason=report.NO_CHROME,
                      site_name="example") -> Path:
    run_dir = runs / site_name / "20261202_205518"
    run_dir.mkdir(parents=True)
    RunState(id=run_dir.name, range="192.0.2.0/24", profile="quick", started="2026-12-02T20:55:18+05:30",
             scanner_ip="192.0.2.6", privileged=False,
             stages={"analyse": StageState(state="done"),
                     "report": StageState(state=stage, reason=reason if stage == "failed" else None,
                                          started="2026-12-02T21:08:00+05:30", finished="2026-12-02T21:08:05+05:30")},
             state=run_state, finished=None if run_state == "running" else "2026-12-02T21:08:05+05:30",
             site=site_name).save(run_dir)
    return run_dir


def audit_lines(run_dir: Path) -> list[dict]:
    path = run_dir.parent / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_a_failed_report_stage_becomes_done_with_an_audit_line_keeping_the_old_reason(tmp_path):
    run_dir = failed_report_run(tmp_path)
    assert report.record_remade(run_dir, "example", NOW) is True
    stage = RunState.load(run_dir).stages["report"]
    assert (stage.state, stage.reason) == ("done", None)
    assert audit_lines(run_dir) == [{"ts": "2026-12-02T21:30:00+00:00", "event": "report_remade",
                                     "result": "REPORT-REMADE", "tool": "report", "site": "example",
                                     "run": run_dir.name, "was": "failed",
                                     "reason": "the report was made again; the report stage had failed: "
                                               + report.NO_CHROME}]
    assert RunState.load(run_dir).state == "done" and RunState.load(run_dir).stages["analyse"].state == "done"


@pytest.mark.parametrize("run_state", ["partial", "interrupted", "stopped"])
def test_any_finished_run_has_its_failed_report_stage_made_good(tmp_path, run_state):
    """r0 #2: a partial run (a scan stage failed) is the likely real case, not only done."""
    run_dir = failed_report_run(tmp_path, run_state=run_state)
    assert report.record_remade(run_dir, "example", NOW) is True
    loaded = RunState.load(run_dir)
    assert loaded.stages["report"].state == "done" and loaded.state == run_state


def test_the_audit_names_the_run_folder_as_the_guard_does(tmp_path):
    """r0 #3: the feed matches audit lines on the folder name."""
    run_dir = failed_report_run(tmp_path)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["id"] = "something-else"
    (run_dir / "run.json").write_text(json.dumps(raw))
    report.record_remade(run_dir, "example", NOW)
    assert audit_lines(run_dir)[0]["run"] == run_dir.name


@pytest.mark.parametrize("run_state, stage", [("running", "failed"), ("done", "done"), ("done", "skipped"),
                                              ("stopped", "stopped"), ("done", "running")])
def test_only_a_failed_stage_of_a_finished_run_is_changed(tmp_path, run_state, stage):
    run_dir = failed_report_run(tmp_path, run_state=run_state, stage=stage)
    before = (run_dir / "run.json").read_text()
    assert report.record_remade(run_dir, "example", NOW) is False
    assert (run_dir / "run.json").read_text() == before and audit_lines(run_dir) == []


def test_a_run_with_no_report_stage_or_no_readable_run_json_is_left_alone(tmp_path):
    run_dir = failed_report_run(tmp_path)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["stages"].pop("report")
    (run_dir / "run.json").write_text(json.dumps(raw))
    assert report.record_remade(run_dir, "example", NOW) is False
    (run_dir / "run.json").write_text("{not json")
    assert report.record_remade(run_dir, "example", NOW) is False and audit_lines(run_dir) == []


def test_an_audit_that_cannot_be_written_leaves_run_json_saying_failed(tmp_path, monkeypatch):
    run_dir = failed_report_run(tmp_path)

    def refuse(path, record):
        raise PermissionError("audit.jsonl: read-only")

    monkeypatch.setattr(report.auditlog, "append", refuse)
    with pytest.raises(OSError):
        report.record_remade(run_dir, "example", NOW)
    assert RunState.load(run_dir).stages["report"].state == "failed"


def _fake_print(monkeypatch, fail=None):
    def fake(html_path, pdf_path, chrome=None, **kw):
        if fail:
            raise report.PrintError(fail)
        pdf_path.write_bytes(b"%PDF-1.4 fake")
        return pdf_path
    monkeypatch.setattr(report, "render_pdf", fake)


def _cli_failed_run(tmp_path, monkeypatch):
    from test_cli import SITE, use_site
    use_site(tmp_path, monkeypatch)
    run_dir = failed_report_run(tmp_path / "runs", site_name=SITE)
    (run_dir / "inventory.json").write_text("[]", encoding="utf-8")
    (run_dir / "findings.json").write_text('{"findings": []}', encoding="utf-8")
    return run_dir


def test_scan_report_turns_the_failed_stage_into_done_and_says_so(tmp_path, monkeypatch, capsys):
    run_dir = _cli_failed_run(tmp_path, monkeypatch)
    _fake_print(monkeypatch)
    assert cli.main(["report", str(run_dir)]) == 0
    assert RunState.load(run_dir).stages["report"].state == "done"
    assert "report stage failed -> done" in capsys.readouterr().out
    assert [r["event"] for r in audit_lines(run_dir)] == ["report_remade"]


def test_scan_report_that_fails_to_print_leaves_the_stage_failed(tmp_path, monkeypatch, capsys):
    run_dir = _cli_failed_run(tmp_path, monkeypatch)
    _fake_print(monkeypatch, fail=report.NO_CHROME)
    assert cli.main(["report", str(run_dir)]) == 2
    assert RunState.load(run_dir).stages["report"].state == "failed" and audit_lines(run_dir) == []


def test_scan_report_whose_audit_cannot_be_written_still_exits_0_and_warns(tmp_path, monkeypatch, capsys):
    run_dir = _cli_failed_run(tmp_path, monkeypatch)
    _fake_print(monkeypatch)

    def refuse(path, record):
        raise PermissionError("read-only")

    monkeypatch.setattr(report.auditlog, "append", refuse)
    assert cli.main(["report", str(run_dir)]) == 0
    assert "still says the report stage failed" in capsys.readouterr().err
    assert RunState.load(run_dir).stages["report"].state == "failed"


def test_the_console_re_print_turns_the_failed_stage_into_done(tmp_path, monkeypatch):
    from test_web_runs import DONE_ID, SITE, build, plant_run
    app, _l, client = build(tmp_path, monkeypatch)
    stages = {"analyse": StageState(state="done"), "report": StageState(state="failed", reason=report.NO_CHROME)}
    run_dir = plant_run(tmp_path / "runs", DONE_ID, stages=stages,
                        files={"inventory.json": "[]", "findings.json": '{"findings": []}'})
    _fake_print(monkeypatch)
    resp = client.post(f"/runs/{SITE}/{DONE_ID}/report", follow_redirects=False,
                       data={"token": app.state.console.token})
    assert resp.status_code == 204          # NEXT 458a: /ui reads the answer itself; no redirect to a deleted page
    assert RunState.load(run_dir).stages["report"].state == "done"
    assert [(r["event"], r["reason"].endswith(report.NO_CHROME)) for r in audit_lines(run_dir)] == [("report_remade", True)]


def test_the_console_re_print_whose_audit_cannot_be_written_still_answers_204_and_logs(tmp_path, monkeypatch, caplog):
    """r0 #1: a good print is never a 500 because audit.jsonl is unwritable; run.json keeps saying failed."""
    from test_web_runs import DONE_ID, SITE, build, plant_run
    app, _l, client = build(tmp_path, monkeypatch)
    stages = {"analyse": StageState(state="done"), "report": StageState(state="failed", reason=report.NO_CHROME)}
    run_dir = plant_run(tmp_path / "runs", DONE_ID, stages=stages,
                        files={"inventory.json": "[]", "findings.json": '{"findings": []}'})
    _fake_print(monkeypatch)

    def refuse(path, record):
        raise PermissionError("read-only")

    monkeypatch.setattr(report.auditlog, "append", refuse)
    with caplog.at_level("WARNING", logger="scan-console.runs"):
        resp = client.post(f"/runs/{SITE}/{DONE_ID}/report", follow_redirects=False,
                           data={"token": app.state.console.token})
    assert resp.status_code == 204 and (run_dir / "report.pdf").is_file()
    assert RunState.load(run_dir).stages["report"].state == "failed"
    assert any("run.json not updated" in r.getMessage() for r in caplog.records)


def test_the_console_re_print_that_fails_leaves_the_stage_failed(tmp_path, monkeypatch):
    from test_web_runs import DONE_ID, SITE, build, plant_run
    app, _l, client = build(tmp_path, monkeypatch)
    stages = {"analyse": StageState(state="done"), "report": StageState(state="failed", reason=report.NO_CHROME)}
    run_dir = plant_run(tmp_path / "runs", DONE_ID, stages=stages,
                        files={"inventory.json": "[]", "findings.json": '{"findings": []}'})
    _fake_print(monkeypatch, fail=report.NO_CHROME)
    resp = client.post(f"/runs/{SITE}/{DONE_ID}/report", data={"token": app.state.console.token})
    assert resp.status_code == 503
    assert RunState.load(run_dir).stages["report"].state == "failed" and audit_lines(run_dir) == []


def test_a_re_made_report_is_no_guard_call_in_the_run_feed(tmp_path):
    """r1 finding 1: the feed's audit events are guard calls (the Pipeline view counts every non-ALLOWED one refused):
    the report_remade line stays in audit.jsonl and on the scope page, never in the feed."""
    from app.feedview import FileMemo, audit_lines
    from scanengine import auditlog
    run_dir = failed_report_run(tmp_path)
    auditlog.append(run_dir.parent / "audit.jsonl", {"ts": "2026-12-02T15:00:00+00:00", "result": "ALLOWED",
                                                     "tool": "nmap", "run": run_dir.name, "targets": ["192.0.2.5"]})
    assert report.record_remade(run_dir, "example", NOW) is True
    assert [r["result"] for r in audit_lines(run_dir.parent, run_dir.name, FileMemo())] == ["ALLOWED"]
    assert [r.get("event") for r in audit_lines_file(run_dir)] == [None, "report_remade"]

def test_record_remade_keeps_an_unknown_run_json_key(tmp_path):
    """NEXT 443: patch only stages.report in the raw file, so a newer minor's keys are not dropped."""
    run_dir = failed_report_run(tmp_path)
    raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    raw["future_minor_key"] = "keep-me"
    (run_dir / "run.json").write_text(json.dumps(raw, indent=1), encoding="utf-8")
    assert report.record_remade(run_dir, "example", NOW) is True
    after = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert after["future_minor_key"] == "keep-me"
    assert after["stages"]["report"]["state"] == "done" and after["stages"]["report"]["reason"] is None
    assert after["state"] == "done" and after["stages"]["analyse"]["state"] == "done"


def test_audit_note_when_the_only_line_is_report_remade(tmp_path):
    """r2 nit: a run whose only audit line is report_remade has no guard record."""
    from app.feedview import FileMemo, NO_AUDIT_NOTE, snapshot
    run_dir = failed_report_run(tmp_path)
    assert report.record_remade(run_dir, "example", NOW) is True
    status = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    snap = snapshot(tmp_path, "example", run_dir.name, status, memo=FileMemo())
    assert snap["audit_note"] == NO_AUDIT_NOTE
    assert not [e for e in snap["events"] if e["type"] == "audit"]


def audit_lines_file(run_dir):
    return [json.loads(line) for line in (run_dir.parent / "audit.jsonl").read_text().splitlines()]


# --- NEXT 483: record_remade's refusals and a failing write ------------------------------------------------------------

def _no_tmp_left(run_dir):
    return list(run_dir.glob(".report-*.tmp")) == []


def test_a_failing_os_replace_leaves_run_json_failed_and_no_temp_file(tmp_path, monkeypatch):
    run_dir = failed_report_run(tmp_path)
    before = (run_dir / "run.json").read_text()

    def refuse(src, dst):
        raise PermissionError("replace refused")

    monkeypatch.setattr(report.os, "replace", refuse)
    with pytest.raises(OSError):
        report.record_remade(run_dir, "example", NOW)
    assert (run_dir / "run.json").read_text() == before
    assert RunState.load(run_dir).stages["report"].state == "failed" and _no_tmp_left(run_dir)


def test_a_failing_atomic_write_propagates_and_leaves_no_temp_file(tmp_path, monkeypatch):
    run_dir = failed_report_run(tmp_path)

    def refuse(tmp, mode):
        raise OSError("chmod refused")

    monkeypatch.setattr(report.os, "chmod", refuse)
    with pytest.raises(OSError):
        report.record_remade(run_dir, "example", NOW)
    assert RunState.load(run_dir).stages["report"].state == "failed" and _no_tmp_left(run_dir)


def test_a_missing_run_json_is_left_alone(tmp_path):
    run_dir = tmp_path / "20261202_205518"
    run_dir.mkdir()
    assert report.record_remade(run_dir, "example", NOW) is False
    assert audit_lines(run_dir) == [] and not (run_dir / "run.json").exists()


def test_a_run_json_that_is_a_json_array_is_left_alone(tmp_path):
    run_dir = failed_report_run(tmp_path)
    (run_dir / "run.json").write_text("[1, 2]")
    assert report.record_remade(run_dir, "example", NOW) is False
    assert (run_dir / "run.json").read_text() == "[1, 2]" and audit_lines(run_dir) == []


@pytest.mark.parametrize("version", ["99.0", "banana", 3])
def test_a_newer_major_or_malformed_schema_run_json_is_refused_untouched(tmp_path, version):
    run_dir = failed_report_run(tmp_path)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["schema_version"] = version
    (run_dir / "run.json").write_text(json.dumps(raw))
    before = (run_dir / "run.json").read_text()
    assert report.record_remade(run_dir, "example", NOW) is False
    assert (run_dir / "run.json").read_text() == before and audit_lines(run_dir) == [] and _no_tmp_left(run_dir)


def test_scan_report_says_when_the_stage_still_says_failed(tmp_path, monkeypatch, capsys):
    """The PDFs were made but record_remade returned False (a run.json this engine will not patch)."""
    run_dir = _cli_failed_run(tmp_path, monkeypatch)
    _fake_print(monkeypatch)
    monkeypatch.setattr(report, "record_remade", lambda *a, **k: False)
    assert cli.main(["report", str(run_dir)]) == 0
    assert "still says the report stage failed" in capsys.readouterr().out


@pytest.mark.parametrize("exc", [OSError("run.json is gone"), ValueError("run.json is not JSON"),
                                 KeyError("stages"), TypeError("a list, not an object")])
def test_scan_report_whose_run_json_cannot_be_read_again_still_exits_0_and_warns(tmp_path, monkeypatch, capsys, exc):
    """nit 1 (NEXT 483): the PDFs are made, then run.json is unreadable when the CLI re-reads it (record_remade
    left the stage failed). The report exists, so a changed run.json must not traceback or exit nonzero."""
    run_dir = _cli_failed_run(tmp_path, monkeypatch)
    _fake_print(monkeypatch)
    monkeypatch.setattr(report, "record_remade", lambda *a, **k: False)
    real_load = cli.RunState.load
    loads = []

    class ChangedRunState:
        @classmethod
        def load(cls, run_dir):
            loads.append(run_dir)
            if len(loads) > 1:              # the first is cmd_report's own read, before the print
                raise exc
            return real_load(run_dir)

    monkeypatch.setattr(cli, "RunState", ChangedRunState)
    assert cli.main(["report", str(run_dir)]) == 0
    captured = capsys.readouterr()
    assert "warning:" in captured.err and "could not be read again" in captured.err
    assert "Traceback" not in captured.err
    assert "still says the report stage failed" not in captured.out


def test_scan_report_success_prints_no_still_failed_line(tmp_path, monkeypatch, capsys):
    """nit 2 (NEXT 483): the success path prints "failed -> done" and never the still-failed line."""
    run_dir = _cli_failed_run(tmp_path, monkeypatch)
    _fake_print(monkeypatch)
    assert cli.main(["report", str(run_dir)]) == 0
    captured = capsys.readouterr()
    assert "report stage failed -> done" in captured.out
    assert "still says the report stage failed" not in captured.out
    assert "warning:" not in captured.err


def test_scan_report_with_the_stage_already_done_prints_no_still_failed_line(tmp_path, monkeypatch, capsys):
    """nit 2 (NEXT 483): record_remade returns False for a stage that is not failed; nothing is said."""
    from test_cli import SITE, use_site
    use_site(tmp_path, monkeypatch)
    run_dir = failed_report_run(tmp_path / "runs", stage="done", site_name=SITE)
    (run_dir / "inventory.json").write_text("[]", encoding="utf-8")
    (run_dir / "findings.json").write_text('{"findings": []}', encoding="utf-8")
    _fake_print(monkeypatch)
    assert cli.main(["report", str(run_dir)]) == 0
    captured = capsys.readouterr()
    assert "still says the report stage failed" not in captured.out
    assert "warning:" not in captured.err
