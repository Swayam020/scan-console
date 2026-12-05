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
import subprocess
import sys
import warnings
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RATCHET = REPO_ROOT / "tools" / "quality_ratchet.py"
MYPY_CHECK = REPO_ROOT / "tools" / "mypy_check.py"
# A hang guard, not a speed assert: mypy takes ~35 s cold (~3 s warm) and timed out at 60 s
# under three parallel suites (NEXT 600).
TIMEOUT_S = 300
LOWERABLE = "ratchet: may lower baseline:"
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


def test_mypy_ratchet_gate(tmp_path):
    """Run the mypy ratchet in check mode on the real tree and fail on a nonzero exit.

    The tool counts mypy errors per file and code for the four safety-critical files
    (scanengine/guard.py, pipeline.py, cli.py, app/manager.py) and compares them with
    mypy-baseline.json: a count that rises, or a new file/code, exits 1. The subprocess runs
    in tmp_path, never the caller's cwd, so the gate cannot depend on where pytest was
    started; it makes no network call. The tool pins mypy's cache to <root>/.mypy_cache (the
    gitignored dev cache; the tool's logic is not changed here), so the cache is shared with
    a warm local run rather than written under tmp_path.
    """
    argv = [sys.executable, str(MYPY_CHECK), "--root", str(REPO_ROOT)]
    try:
        proc = subprocess.run(argv, cwd=tmp_path, capture_output=True, text=True,
                              timeout=TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"mypy gate: {' '.join(argv)} did not finish within {TIMEOUT_S}s; a hang means "
            "the gate cannot run; nothing was asserted."
        )
    except OSError as exc:
        pytest.fail(f"mypy gate: could not start {' '.join(argv)}: {exc!r}.")
    assert proc.returncode == 0, (
        f"mypy gate failed (rc {proc.returncode}): a mypy error count rose above "
        "mypy-baseline.json, or a new file/code appeared (fix the type error; do not raise "
        f"the baseline).\ncommand: {' '.join(argv)}\n"
        f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
