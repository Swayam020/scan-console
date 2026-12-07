"""NEXT 104: one print per run folder across processes. An exclusive non-blocking flock on the run folder itself
(`sitelock.acquire_print`): the console, `scan report` and a second console over the same runs root contend on it."""
import select
import subprocess
import sys

import pytest

from app import web_runs  # noqa: F401  (imported so a module-level break shows here)
from scanengine import cli, report
from scanengine.sitelock import PRINT_BUSY, LockHeld, acquire_print
from test_cli import _analysed_run, _fake_print, site  # noqa: F401  (site is a fixture)
from test_web_report import ANALYSED, DONE_ID, SITE, build, fake_print, plant_run, post

HOLDER = ("import sys\nfrom pathlib import Path\nfrom scanengine.sitelock import acquire_print\n"
          "lock = acquire_print(Path(sys.argv[1]))\nprint('held', flush=True)\nsys.stdin.readline()\n")


def hold_in_another_process(run_dir):
    """A second process holding the run's print lock until its stdin closes; returns the Popen once it holds it.
    The handshake has a timeout and the child is killed and reaped on every path (NEXT 104 m2)."""
    p = subprocess.Popen([sys.executable, "-c", HOLDER, str(run_dir)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    try:
        ready, _, _ = select.select([p.stdout], [], [], 20)
        assert ready and p.stdout.readline().strip() == "held"
    except BaseException:
        p.kill()
        p.wait()
        raise
    return p


def let_go(p):
    try:
        p.stdin.close()
        assert p.wait(timeout=20) == 0
    except BaseException:
        p.kill()
        p.wait()
        raise


def test_a_second_acquire_of_one_run_is_refused_and_a_release_frees_it(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    first = acquire_print(d)
    with pytest.raises(LockHeld) as held:
        acquire_print(d)
    assert str(held.value).startswith(PRINT_BUSY) and PRINT_BUSY.startswith("a report is being made")
    first.release()
    acquire_print(d).release()
    assert list(d.iterdir()) == []                         # a directory lock leaves nothing in the run or the site


def test_the_lock_of_one_run_does_not_hold_another(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    la = acquire_print(a)
    acquire_print(b).release()
    la.release()


def test_scan_report_is_refused_while_another_process_prints_the_run(site, tmp_path, monkeypatch, capsys):  # noqa: F811
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    calls = []
    monkeypatch.setattr(cli.report, "generate", lambda *a, **k: calls.append(a))
    p = hold_in_another_process(run_dir)
    capsys.readouterr()
    try:
        assert cli.main(["report", str(run_dir)]) == 2
    finally:
        let_go(p)
    assert "a report is being made" in capsys.readouterr().err and calls == []
    assert not (run_dir / "report.html").exists()


def test_scan_report_runs_again_once_the_other_print_is_over(site, tmp_path, monkeypatch):  # noqa: F811
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    let_go(hold_in_another_process(run_dir))
    assert cli.main(["report", str(run_dir)]) == 0 and (run_dir / "report.html").is_file()


def test_the_console_answers_409_being_made_while_another_process_prints_then_204(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    calls = []
    real = report.generate
    monkeypatch.setattr(report, "generate", lambda *a, **k: calls.append(1) or real(*a, **k))
    p = hold_in_another_process(run_dir)
    try:
        busy = post(client, app, headers={"Accept": "*/*"})
        assert calls == [] and not (run_dir / "report.html").exists()
    finally:
        let_go(p)
    assert busy.status_code == 409 and busy.json()["detail"].startswith("a report is being made")
    assert post(client, app).status_code == 204 and calls == [1]


def test_scan_report_gives_the_print_lock_back_so_a_second_in_process_call_is_not_refused(
        site, tmp_path, monkeypatch):  # noqa: F811
    """NEXT 104 m3: pins the CLI's own release (cli.main called twice in one process: a leaked fd would hold the lock)."""
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    assert cli.main(["report", str(run_dir)]) == 0
    assert cli.main(["report", str(run_dir)]) == 0
    acquire_print(run_dir).release()


def test_the_scan_report_refusal_keeps_the_page_prefix_and_says_how_to_find_an_orphaned_chrome(
        site, tmp_path, monkeypatch, capsys):  # noqa: F811
    """NEXT 109 N1: PRINT_BUSY stays the prefix (net.js matches it); the recovery hint follows."""
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    held = acquire_print(run_dir)
    capsys.readouterr()
    try:
        assert cli.main(["report", str(run_dir)]) == 2
    finally:
        held.release()
    err = capsys.readouterr().err
    assert f"scan report: {PRINT_BUSY}" in err and "pgrep -f" in err and "the resolved run folder" in err
