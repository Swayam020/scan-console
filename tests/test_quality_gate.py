"""Gate: the tree must pass the code-quality ratchet (tools/quality_ratchet.py, check mode).

The gate covers scanengine/ and app/ only: ruff E9/F/B findings and LONG-FUNC (any function
longer than 100 lines). tests/ and every other folder are NOT covered. The ratchet compares
against quality-baseline.json: a new file/rule or a risen count fails the suite; a fall only
prints "may lower baseline", which this gate reports as a pytest warning naming every
lowerable entry. The warning is never a failure: two branches lowering different entries
must not turn each other red.

The second gate runs the mypy ratchet (tools/mypy_check.py, check mode) on the real tree: a
mypy error count that rises in scanengine/guard.py, pipeline.py, cli.py or app/manager.py, or
a new file/code, fails the suite against mypy-baseline.json.
"""
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
import warnings
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RATCHET = REPO_ROOT / "tools" / "quality_ratchet.py"
MYPY_CHECK = REPO_ROOT / "tools" / "mypy_check.py"
_MC_SPEC = importlib.util.spec_from_file_location("mypy_check_for_gate", MYPY_CHECK)
mc_gate = importlib.util.module_from_spec(_MC_SPEC)
_MC_SPEC.loader.exec_module(mc_gate)
MYPY_TIMEOUT_S = mc_gate.TIMEOUT_S
# A hang guard, not a speed assert: the ruff ratchet was the gate that timed out at 60 s under
# load (NEXT 600). For the mypy gate the tool's own timeout must fire first, so the gate keeps a
# 60 s margin above the tool's timeout (a cold run measured ~13 s; the cache is always fresh now).
TIMEOUT_S = MYPY_TIMEOUT_S + 60
LOWERABLE = "ratchet: may lower baseline:"
MYPY_LOWERABLE = "mypy_check: may lower baseline:"
COVERAGE = (
    "the gate covers scanengine/ and app/ only: ruff E9/F/B findings, ruff C901 "
    "(functions with mccabe complexity above 15) and LONG-FUNC "
    "(any function longer than 100 lines); tests/ and every other folder are NOT covered"
)


def _lowerable_entries(stdout):
    """The entries named by the ratchet's "may lower baseline" lines (prefix dropped)."""
    entries = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith(LOWERABLE):
            entry = line[len(LOWERABLE):].strip()
            if entry:
                entries.append(entry)
    return entries


def _warn_if_lowerable(stdout):
    """Name every lowerable baseline entry in a pytest warning; never fails the gate."""
    entries = _lowerable_entries(stdout)
    if entries:
        warnings.warn(
            "quality gate: the baseline can be lowered "
            "(run tools/quality_ratchet.py --update): " + "; ".join(entries),
            stacklevel=2,
        )
    return entries


def _mypy_lowerable_entries(stdout):
    """The entries named by the mypy ratchet's "may lower baseline" lines."""
    entries = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith(MYPY_LOWERABLE):
            entry = line[len(MYPY_LOWERABLE):].strip()
            if entry:
                entries.append(entry)
    return entries


def _warn_if_mypy_lowerable(stdout):
    """Name every lowerable mypy baseline entry in a pytest warning; never fails the gate."""
    entries = _mypy_lowerable_entries(stdout)
    if entries:
        warnings.warn(
            "mypy gate: the baseline can be lowered "
            "(run python tools/mypy_check.py --update): " + "; ".join(entries),
            stacklevel=2,
        )
    return entries


def _kill_group(proc):
    """Kill the process group `proc` leads, then reap it."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _run_gate(argv, cwd, timeout_s):
    """Run a gate command in its own session; on a timeout or any other escape kill its group."""
    proc = subprocess.Popen(argv, cwd=str(cwd), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        raise
    except BaseException:
        _kill_group(proc)
        raise
    return proc.returncode, stdout, stderr


def _wait_pid_gone(pid, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def test_mypy_lowerable_entries_become_a_warning():
    stdout = (
        "mypy_check: may lower baseline: app/a.py union-attr 4 -> 3\n"
        "mypy_check: ok (baseline can be lowered: run --update)\n"
    )
    with pytest.warns(UserWarning) as caught:
        entries = _warn_if_mypy_lowerable(stdout)
    assert entries == ["app/a.py union-attr 4 -> 3"]
    assert "app/a.py union-attr 4 -> 3" in "\n".join(str(w.message) for w in caught)


def test_gate_timeout_kills_the_process_group(tmp_path):
    """A gate that hangs is killed with its children: no mypy is left running."""
    pids = tmp_path / "pids"
    pids.mkdir()
    script = tmp_path / "hang.py"
    script.write_text(
        "import os, pathlib, subprocess, sys, time\n"
        f"d = pathlib.Path({str(pids)!r})\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "(d / 'child.pid').write_text(str(child.pid))\n"
        "(d / 'parent.pid').write_text(str(os.getpid()))\n"
        "time.sleep(60)\n")
    with pytest.raises(subprocess.TimeoutExpired):
        _run_gate([sys.executable, str(script)], tmp_path, 2.0)
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)


def test_lowerable_entries_become_a_warning():
    stdout = (
        "ratchet: may lower baseline: app/a.py LONG-FUNC 2 -> 1\n"
        "ratchet: may lower baseline: scanengine/b.py B904 3 -> 2\n"
        "ratchet: ok (baseline can be lowered: run --update)\n"
    )
    with pytest.warns(UserWarning) as caught:
        entries = _warn_if_lowerable(stdout)
    assert entries == [
        "app/a.py LONG-FUNC 2 -> 1",
        "scanengine/b.py B904 3 -> 2",
    ]
    message = "\n".join(str(w.message) for w in caught)
    assert "app/a.py LONG-FUNC 2 -> 1" in message
    assert "scanengine/b.py B904 3 -> 2" in message


def test_ok_without_lowerable_entries_does_not_warn():
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert _warn_if_lowerable("") == []
        assert _warn_if_lowerable("ratchet: ok\n") == []
    assert caught == []


def test_gate_failure_names_the_nonzero_exit(tmp_path, monkeypatch):
    """A missing baseline exits 1: the failure must say the ratchet exited nonzero, not why."""
    (tmp_path / "scanengine").mkdir()
    (tmp_path / "app").mkdir()
    (tmp_path / "scanengine" / "a.py").write_text("x = 1\n")
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", tmp_path)
    with pytest.raises(AssertionError) as caught:
        test_quality_ratchet_gate(tmp_path)
    assert ("the ratchet exited nonzero "
            "(a finding, missing ruff or baseline, or bad arguments)") in str(caught.value)


def test_quality_ratchet_gate(tmp_path):
    """Run the ratchet in check mode and fail the suite on a nonzero exit.

    Check mode is the tool's default (it takes no positional "check" argument). The explicit
    --paths pin the coverage above: the ratchet refuses when they differ from the baseline's
    paths. The subprocess runs in tmp_path, never the caller's cwd, so the gate cannot depend
    on where pytest was started; it makes no network call.
    """
    argv = [sys.executable, str(RATCHET), "--root", str(REPO_ROOT),
            "--paths", "scanengine", "app"]
    try:
        proc = subprocess.run(argv, cwd=tmp_path, capture_output=True, text=True,
                              timeout=TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"quality gate: {' '.join(argv)} did not finish within {TIMEOUT_S}s; {COVERAGE}. "
            "A hang means the gate cannot run; nothing was asserted."
        )
    except OSError as exc:
        pytest.fail(f"quality gate: could not start {' '.join(argv)}: {exc!r}; {COVERAGE}.")
    assert proc.returncode == 0, (
        f"quality gate failed (rc {proc.returncode}): the ratchet exited nonzero "
        f"(a finding, missing ruff or baseline, or bad arguments); {COVERAGE}.\n"
        f"command: {' '.join(argv)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
    _warn_if_lowerable(proc.stdout)


def _check_mypy_gate(argv, cwd, timeout_s):
    """Run a mypy-gate command, fail on a nonzero exit or a hang, and warn on lowerable entries."""
    try:
        returncode, stdout, stderr = _run_gate(argv, cwd, timeout_s)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"mypy gate: {' '.join(argv)} did not finish within {timeout_s}s; a hang means "
            "the gate cannot run; nothing was asserted."
        )
    except OSError as exc:
        pytest.fail(f"mypy gate: could not start {' '.join(argv)}: {exc!r}.")
    assert returncode == 0, (
        f"mypy gate failed (rc {returncode}): exited nonzero (a rise, missing mypy or "
        "baseline, a mypy failure, a targets mismatch); the tool's output below names the "
        f"cause; do not raise the baseline.\ncommand: {' '.join(argv)}\n"
        f"stdout:\n{stdout}\nstderr:\n{stderr}"
    )
    _warn_if_mypy_lowerable(stdout)
    return returncode


def test_mypy_ratchet_gate(tmp_path):
    """Run the mypy ratchet in check mode on the real tree and fail on a nonzero exit.

    The tool counts mypy errors per file and code for the four safety-critical files
    (scanengine/guard.py, pipeline.py, cli.py, app/manager.py) and compares them with
    mypy-baseline.json: a count that rises, or a new file/code, exits 1. The subprocess runs
    in tmp_path, never the caller's cwd, so the gate cannot depend on where pytest was
    started; it makes no network call. The tool measures with a fresh temp cache it removes
    itself, so a stale or planted cache cannot change the result. TIMEOUT_S keeps 60 s above the
    tool's own timeout, so the tool kills its mypy group and removes its cache before the gate's
    hang guard fires.
    """
    argv = [sys.executable, str(MYPY_CHECK), "--root", str(REPO_ROOT)]
    _check_mypy_gate(argv, tmp_path, TIMEOUT_S)


def test_mypy_gate_timeout_keeps_a_margin_over_the_tool_timeout():
    """The gate must not fire before the tool's own timeout (MF3: an equal gate timeout orphaned
    mypy and leaked the temp cache)."""
    assert TIMEOUT_S == MYPY_TIMEOUT_S + 60


def test_mypy_gate_warns_on_lowerable_output(tmp_path):
    """The gate calls _warn_if_mypy_lowerable on the tool's output (M10)."""
    script = tmp_path / "emit.py"
    script.write_text("print('mypy_check: may lower baseline: app/a.py union-attr 4 -> 3')\n")
    with pytest.warns(UserWarning, match="app/a.py union-attr 4 -> 3"):
        _check_mypy_gate([sys.executable, str(script)], tmp_path, 60)


def test_mypy_gate_failure_names_a_rise(tmp_path):
    """A nonzero exit fails the suite with the current header text (M11)."""
    script = tmp_path / "fail.py"
    script.write_text("import sys\nsys.exit(1)\n")
    with pytest.raises(AssertionError) as caught:
        _check_mypy_gate([sys.executable, str(script)], tmp_path, 60)
    assert ("exited nonzero (a rise, missing mypy or baseline, a mypy failure, a targets mismatch)"
            in str(caught.value))


_HANGING_MYPY = (
    "import os, pathlib, subprocess, sys, time\n"
    "d = pathlib.Path(%r)\n"
    "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
    "(d / 'child.pid').write_text(str(child.pid))\n"
    "(d / 'parent.pid').write_text(str(os.getpid()))\n"
    "time.sleep(60)\n"
)


def _fake_mypy_bin(tmp_path, pids):
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    os.symlink(getattr(sys, "_base_executable", sys.executable), fakebin / "python")
    fake = fakebin / "mypy"
    fake.write_text(f"#!{sys.executable}\n" + _HANGING_MYPY % str(pids))
    fake.chmod(0o755)
    return fakebin


def test_mypy_gate_lets_the_tool_timeout_fire_and_leaves_nothing(tmp_path, monkeypatch):
    """The real tool under the gate with a hanging fake mypy (its own session, with a child): the
    tool's own timeout fires first, kills the whole mypy group and removes the temp cache."""
    pids = tmp_path / "pids"
    pids.mkdir()
    fakebin = _fake_mypy_bin(tmp_path, pids)
    root = tmp_path / "root"
    (root / "app").mkdir(parents=True)
    (root / "app" / "a.py").write_text("x = 1\n")
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py"]\n')
    (root / "mypy-baseline.json").write_text(json.dumps(
        {"python_version": "3.13", "follow_imports": "silent",
         "targets": ["app/a.py"], "files": {}}))
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    monkeypatch.setenv("TMPDIR", str(tmpdir))
    argv = [str(fakebin / "python"), str(MYPY_CHECK), "--root", str(root), "--timeout", "2"]
    returncode, stdout, stderr = _run_gate(argv, tmp_path, 2 + 60)   # the gate's 2 s + 60 s margin
    assert returncode != 0
    assert "timed out after 2s; killed its process group" in (stdout + stderr)
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)
    assert not list(tmpdir.glob("mypy-check-cache-*"))
