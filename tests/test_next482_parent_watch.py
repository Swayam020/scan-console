"""NEXT 482 review nits N1-N3: one parent watch (tests/parent_watch.py) for the render kit, its --elsewhere plant and the
NEXT 265 test's kit and middle process. Each refusal path has its own test: a child whose parent is already gone (or is not
the process that built the watch) kills itself before exec; a prctl that fails stops the start (fail closed)."""
import os
import signal
import subprocess
import sys

import pytest

import parent_watch


def _marker_argv(marker):
    return [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]


def test_a_watched_child_carries_sigkill_as_its_parent_death_signal(tmp_path):
    out = subprocess.run(
        [sys.executable, "-c", "import parent_watch; print(parent_watch.parent_death_signal())"],
        cwd=str(parent_watch.HERE), capture_output=True, text=True, timeout=30,
        preexec_fn=parent_watch.die_with_parent(),
    )
    assert out.returncode == 0, out.stderr
    assert int(out.stdout) == signal.SIGKILL


def test_an_unwatched_process_reports_no_parent_death_signal():
    out = subprocess.run(
        [sys.executable, "-c", "import parent_watch; print(parent_watch.parent_death_signal())"],
        cwd=str(parent_watch.HERE), capture_output=True, text=True, timeout=30,
    )
    assert out.returncode == 0, out.stderr
    assert int(out.stdout) == 0


def test_a_child_whose_parent_is_not_the_watcher_kills_itself_before_exec(tmp_path):
    """N1: the race guard compares against the pid captured before the fork, not 1 (a subreaper's pid is not 1)."""
    marker = tmp_path / "ran"
    stranger = os.getppid()                                  # never this process's pid, so the child's ppid differs
    proc = subprocess.Popen(_marker_argv(marker), preexec_fn=parent_watch.die_with_parent(parent=stranger))
    assert proc.wait(timeout=30) == -signal.SIGKILL
    assert not marker.exists()


def test_a_failing_prctl_stops_the_start(tmp_path, monkeypatch):
    """Fail closed: prctl returns -1 in the child, the preexec_fn raises, Popen raises and the command never runs."""
    monkeypatch.setattr(parent_watch, "_libc_prctl", lambda: (lambda *a: -1))
    marker = tmp_path / "ran"
    with pytest.raises(subprocess.SubprocessError):
        subprocess.Popen(_marker_argv(marker), preexec_fn=parent_watch.die_with_parent()).wait(timeout=30)
    assert not marker.exists()


def test_a_failing_prctl_read_raises(monkeypatch):
    monkeypatch.setattr(parent_watch, "_libc_prctl", lambda: (lambda *a: -1))
    with pytest.raises(OSError):
        parent_watch.parent_death_signal()


def test_libc_is_resolved_in_the_parent_not_in_the_child(monkeypatch):
    """N2: no dlopen after fork. die_with_parent resolves prctl once, in the caller; the preexec_fn only calls it."""
    calls = []
    real = parent_watch._libc_prctl

    def counting():
        calls.append(1)
        return real()

    monkeypatch.setattr(parent_watch, "_libc_prctl", counting)
    fn = parent_watch.die_with_parent()
    assert calls == [1]
    monkeypatch.setattr(parent_watch, "_libc_prctl", lambda: pytest.fail("libc resolved in the child"))
    subprocess.run([sys.executable, "-c", "pass"], preexec_fn=fn, check=True, timeout=30)


def test_render_kit_and_the_kit_test_share_the_one_watch():
    """N3: no second copy of the function."""
    tests = parent_watch.HERE
    for name in ("render_kit.py", "test_next265_kit_term.py"):
        text = (tests / name).read_text()
        assert "def _die_with_parent" not in text and "libc.so.6" not in text, name
        assert "die_with_parent(" in text, name
