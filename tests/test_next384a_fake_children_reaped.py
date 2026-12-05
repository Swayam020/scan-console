"""NEXT 384(a) (pen 5 Dec, condition 1+2): no fake engine outlives the test that started it, even while the
pytest worker that started it is still alive. The fakes start in a session of their own
(app.quickstart_launch.launch: start_new_session) and may wait for good (FAKE_QS_HOLD, a run until SIGINT);
each spawn has its own fixture closer, but a closer only runs if that fixture set up and its teardown reaches
the kill, and a leftover fake then runs until its parent (the pytest worker) exits, because its own orphan
watch fires only when the parent changes (tests/fake_engine.py:watch_parent). tests/conftest.py's autouse
fixture reaps the worker's own fakes at the end of every test (tests/fake_reaper.py).

The first test is the forced-failure proof: a scratch inner pytest (a file under tmp_path, loaded with
`-p conftest` so this tree's conftest applies) fails a test that starts a held fake_quickstart and does not
reap it, then keeps its worker alive in a second test while this test checks the fake is gone. Its parent is
unchanged at the check, so the orphan watch cannot be what reaped it. On the base tree (no reaper) the fake is
still alive there and the test fails; on this tree it is stopped at the failing test's teardown. Fakes only:
no network, 192.0.2.0/24; the inner run is bounded and killed in the finally."""
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from parent_watch import die_with_parent
from test_manager import alive, wait_until

REPO = Path(__file__).resolve().parents[1]
TESTS = REPO / "tests"
FAKE_QS = TESTS / "fake_quickstart.py"
FAKE = TESTS / "fake_engine.py"
WAIT = 120.0                                        # startup under a loaded suite; a hang guard, not a delay
REAPED_WITHIN = 10.0

INNER = '''
import os, subprocess, sys, time
from pathlib import Path


def test_a_test_that_fails_leaves_its_fake_running(tmp_path):
    """The forced failure: the fake is started the way the launchers start one (own session, held) and the test
    then fails before anything reaps it. Only the suite's autouse fixture can reap it now."""
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    runs.mkdir(); sites.mkdir()
    env = {"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(runs), "SCAN_SITES_DIR": str(sites),
           "FAKE_QS_HOLD": str(tmp_path / "never")}
    proc = subprocess.Popen([sys.executable, os.environ["FAKE"], "-m", "scanengine.cli", "quickstart",
                             "--json", "--site-per-network", "--run-id", "20261205_235901"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True, env=env, cwd=os.environ["REPO"])
    Path(os.environ["PIDFILE"]).write_text(str(proc.pid))
    assert False, "the forced failure: this test leaves its fake engine running"


def test_the_worker_stays_alive_until_released():
    """The check must happen while the fake's parent is still this worker (the orphan watch is not the reaper)."""
    Path(os.environ["RUNNING"]).write_text("")
    end = time.monotonic() + float(os.environ["HOLD_S"])
    while not Path(os.environ["GO"]).exists() and time.monotonic() < end:
        time.sleep(0.02)
'''


def _inner_run(tmp_path: Path) -> tuple[subprocess.Popen, Path]:
    """The scratch inner worker: its Popen, the file its output lands in."""
    inner = tmp_path / "inner"
    inner.mkdir()
    (inner / "test_inner.py").write_text(INNER)
    out = tmp_path / "inner.out"
    env = {**os.environ, "FAKE": str(FAKE_QS), "REPO": str(REPO), "PIDFILE": str(tmp_path / "fake.pid"),
           "RUNNING": str(tmp_path / "running"), "GO": str(tmp_path / "go"), "HOLD_S": "120",
           "PYTHONPATH": str(TESTS)}
    for key in ("PYTEST_CURRENT_TEST", "PYTEST_XDIST_WORKER", "SCAN_SUITE_SH"):
        env.pop(key, None)
    with out.open("w") as log:
        worker = subprocess.Popen([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "conftest",
                                   str(inner / "test_inner.py")],
                                  cwd=str(REPO), env=env, stdin=subprocess.DEVNULL, stdout=log,
                                  stderr=subprocess.STDOUT, preexec_fn=die_with_parent())
    return worker, out


def _kill(pid: int) -> None:
    """SIGKILL a process the way its shape asks: its whole group when it leads one, else the pid alone (a fake
    that runs in this worker's own group, as test_fake_staged starts one)."""
    try:
        if os.getpgid(pid) == pid:
            os.killpg(pid, signal.SIGKILL)
        else:
            os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _stopped(worker: subprocess.Popen, pid: int, tmp_path: Path) -> None:
    """Let the inner worker go, then make sure neither it nor any fake it started is left behind."""
    (tmp_path / "go").touch()
    if pid and alive(pid):
        _kill(pid)                                  # its own session (start_new_session), as the launchers start one
    try:
        worker.wait(timeout=WAIT)
    except subprocess.TimeoutExpired:
        worker.kill()
        worker.wait(timeout=WAIT)


def test_a_failed_test_leaves_no_fake_engine_in_a_live_worker(tmp_path):
    """The proof (a): a test fails with a held fake still running; while its worker lives, the fake is gone."""
    worker, out = _inner_run(tmp_path)
    pid = 0
    try:
        assert wait_until((tmp_path / "running").is_file, WAIT), \
            f"the inner worker never reached its second test:\n{out.read_text(errors='replace')}"
        assert worker.poll() is None, "the inner worker exited before the check: a dead parent is the orphan watch's case"
        pid = int((tmp_path / "fake.pid").read_text())
        assert wait_until(lambda: not alive(pid), REAPED_WITHIN), \
            f"fake engine {pid} outlived its test while the worker that started it lives:\n" \
            f"{out.read_text(errors='replace')}"
    finally:
        _stopped(worker, pid, tmp_path)


def test_the_reap_is_wired_into_every_test(request):
    """The autouse fixture is what makes the invariant hold on every path (failure, error, skip): a test
    that does not name any fixture still gets it."""
    assert "_no_fake_engine_outlives_its_test" in request.fixturenames


def _start_ignoring_fake(tmp_path: Path, *, new_session: bool) -> tuple[subprocess.Popen, Path]:
    """A running fake_engine that ignores SIGINT (only a kill stops it) and has recorded its tool."""
    runs = tmp_path / "runs"
    run_id = "20261205_235902"
    env = {"PATH": os.environ.get("PATH", ""), "FAKE_RUNS": str(runs), "FAKE_IGNORE_SIGINT": "1"}
    proc = subprocess.Popen([sys.executable, str(FAKE), "run", "--site", "lab", "--range", "192.0.2.0/24",
                             "--profile", "quick", "--stages", "discover", "--run-id", run_id],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=new_session, cwd=str(REPO), env=env)
    pgids = runs / "lab" / run_id / "tool-pgids"
    assert wait_until(pgids.is_file, 30), "the fake never recorded its tool"
    return proc, pgids


@pytest.mark.parametrize("new_session", [True, False], ids=["own-session", "worker-group"])
def test_a_fake_that_ignores_sigint_is_killed_and_reaped(tmp_path, monkeypatch, new_session):
    """The second half of the reap (checklist 4): SIGINT is the fake's own stop; a fake that ignores it
    (FAKE_IGNORE_SIGINT) is SIGKILLed after the bounded grace, its status taken here. Both process shapes are
    covered: the launchers' own session and a fake in this worker's group (test_fake_staged's)."""
    import fake_reaper
    proc, _pgids = _start_ignoring_fake(tmp_path, new_session=new_session)
    try:
        assert proc.pid in fake_reaper.own_fakes(), "the suite's scan did not name the fake it started"
        monkeypatch.setattr(fake_reaper, "REAP_GRACE", 1.0)     # the 10 s bound may only run after a fake is found
        fake_reaper.reap_own_fakes()
        assert wait_until(lambda: not alive(proc.pid), 5.0), "the fake that ignores SIGINT was not killed"
    finally:
        _kill(proc.pid)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
        for line in _pgids.read_text().split():                  # the tool's own session: a kill leaves it
            if line.isdigit():
                _kill(int(line))


def test_a_relative_fake_argv_is_found(tmp_path):
    """The launchers' own shape: argv[1] is "tests/fake_quickstart.py", resolved against the child's cwd by the
    same is_test_fake_argv the fakes-only guard uses (the absolute shapes are covered above)."""
    import fake_reaper
    (tmp_path / "sites").mkdir()
    proc = subprocess.Popen([sys.executable, "tests/fake_quickstart.py", "--json", "--site-per-network",
                             "--run-id", "20261205_235904"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True, cwd=str(REPO),
                            env={"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(tmp_path / "runs"),
                                 "SCAN_SITES_DIR": str(tmp_path / "sites"),
                                 "FAKE_QS_HOLD": str(tmp_path / "never")})
    try:
        assert wait_until(lambda: b"fake_quickstart.py" in Path(f"/proc/{proc.pid}/cmdline").read_bytes(), 10)
        assert proc.pid in fake_reaper.own_fakes(), "the relative argv[1] (the launchers' shape) was not matched"
    finally:
        _kill(proc.pid)
        proc.wait(timeout=30)


def test_a_child_that_is_not_a_fake_is_left_alone(tmp_path):
    """No wrong kill: the scan names fakes only (its argv test is the fakes-only guard's own)."""
    import fake_reaper
    proc = subprocess.Popen(["sleep", "30"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        assert wait_until(lambda: Path(f"/proc/{proc.pid}/cmdline").read_bytes() == b"sleep\x0030\x00", 10)
        assert proc.pid not in fake_reaper.own_fakes()
    finally:
        proc.kill()
        proc.wait(timeout=30)


@pytest.mark.parametrize("patched", ["raises", "no-op"], ids=["patched-kill-raises", "patched-kill-no-ops"])
def test_a_patched_os_kill_during_the_test_cannot_stop_the_reap(tmp_path, monkeypatch, patched):
    """Finding 1 (review of 9419e2d7): a test's monkeypatch of os.kill/os.killpg is still live when the autouse
    fixture runs at teardown (it is set up first, so torn down last), e.g. test_manager_stop_own's `sent`. The
    reaper's calls are bound at import, so a left-behind fake is still reaped whatever the patch does: one that
    raises must not turn a test into an ERROR, one that no-ops must not leave the fake running."""
    import fake_reaper
    (tmp_path / "runs").mkdir()
    (tmp_path / "sites").mkdir()
    proc = subprocess.Popen([sys.executable, str(FAKE_QS), "--json", "--site-per-network",
                             "--run-id", "20261205_235905"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True, cwd=str(REPO),
                            env={"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(tmp_path / "runs"),
                                 "SCAN_SITES_DIR": str(tmp_path / "sites"),
                                 "FAKE_QS_HOLD": str(tmp_path / "never")})
    try:
        assert wait_until(lambda: b"fake_quickstart.py" in Path(f"/proc/{proc.pid}/cmdline").read_bytes(), 10)
        assert proc.pid in fake_reaper.own_fakes(), "the held fake was not found: the reap would be a no-op"

        def boom(pid, sig):
            raise AssertionError(f"the reaper reached the patched kill({pid}, {sig})")

        def noop(pid, sig):
            return None

        with monkeypatch.context() as patched_os:
            patched_os.setattr(os, "kill", boom if patched == "raises" else noop)
            patched_os.setattr(os, "killpg", boom if patched == "raises" else noop)
            patched_os.setattr(fake_reaper, "REAP_GRACE", 1.0)     # the 10 s bound runs only after a fake is found
            fake_reaper.reap_own_fakes()
        assert wait_until(lambda: not alive(proc.pid), 5.0), \
            f"fake engine {proc.pid} outlived the reap: a patched os.kill/os.killpg reached it"
    finally:
        _kill(proc.pid)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=30)


def test_a_fake_that_survives_sigkill_is_named(tmp_path, monkeypatch, capsys):
    """Checklist 4, fail closed: when a fake does not die, the reaper says so by name instead of passing."""
    import fake_reaper
    proc = subprocess.Popen([sys.executable, str(FAKE_QS), "--json", "--site-per-network",
                             "--run-id", "20261205_235903"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True, cwd=str(REPO),
                            env={"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(tmp_path / "runs"),
                                 "SCAN_SITES_DIR": str(tmp_path / "sites"),
                                 "FAKE_QS_HOLD": str(tmp_path / "never")})
    try:
        (tmp_path / "sites").mkdir()
        assert wait_until(lambda: b"fake_quickstart.py" in Path(f"/proc/{proc.pid}/cmdline").read_bytes(), 10)
        monkeypatch.setattr(fake_reaper, "_signal", lambda pid, sig: None)   # nothing is ever delivered
        monkeypatch.setattr(fake_reaper, "REAP_GRACE", 0.1)
        fake_reaper.reap_own_fakes()
        assert f"fake engine {proc.pid} survived SIGKILL" in capsys.readouterr().err
    finally:
        _kill(proc.pid)
        proc.wait(timeout=30)
