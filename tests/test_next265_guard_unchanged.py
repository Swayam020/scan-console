"""NEXT 265 (pen 30 Nov): six fake engines outlived suites that were killed mid-run (a killed pytest runs no fixture teardown,
and the fakes start in their own session). coord/suite.sh now runs each suite in a named scope that a stop kills whole; a
parallel run without it (SCAN_SUITE_SH unset) gets a warning from conftest's pytest_sessionstart. That hook sits after the
fakes-only guard (P3-C2-25N), whose bytes stay exactly as they were on 538bf62a: this file pins them."""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

CONFTEST = Path(__file__).resolve().parent / "conftest.py"
REPO = CONFTEST.parents[1]
START, MARK = "_FAKES_ONLY = pytest.MonkeyPatch()", "\n\n\n# NEXT 265:"
GUARD_SHA256 = "379fcaa4426085c6354f21be438c269b7df6f42f44b474e2b0ce78e0d70c9a5b"   # 538bf62a, start to the old end
WARN = "a parallel run outside coord/suite.sh"


def test_the_fakes_only_guard_is_byte_unchanged():
    text = CONFTEST.read_text()
    guard = text[text.index(START):text.index(MARK) + 1]           # the guard ends with its own newline
    assert len(guard) == 5608 and hashlib.sha256(guard.encode()).hexdigest() == GUARD_SHA256
    for hook in ("def pytest_configure(", "def pytest_unconfigure(", "def pytest_runtest_setup(", "def pytest_runtest_call("):
        assert text.count(hook) == 1 and hook in guard
    tail = text[text.index(MARK):]
    assert text.count("def pytest_sessionstart(") == 1 and "def pytest_sessionstart(" in tail
    assert "_FAKES_ONLY" not in tail and "_fakes_only" not in tail


def _run(n, suite_env):
    env = {k: v for k, v in os.environ.items() if k not in ("SCAN_SUITE_SH", "PYTEST_XDIST_WORKER", "PYTEST_CURRENT_TEST")}
    if suite_env:
        env["SCAN_SUITE_SH"] = "suite-test-unit"
    argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *(("-n", "2") if n else ("-p", "no:xdist")),
            f"{Path(__file__).name}::test_the_fakes_only_guard_is_byte_unchanged"]
    r = subprocess.run(argv, cwd=REPO / "tests", env=env, capture_output=True, text=True, timeout=120)   # a nested pytest run, not node: keeps its own 120 s (like test_stable_ids)
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout + r.stderr


def test_a_parallel_run_outside_suite_sh_is_warned_once():
    out = _run(n=True, suite_env=False)
    assert out.count(WARN) == 1, out                     # the controller only, never a worker


def test_no_warning_under_suite_sh_or_without_xdist():
    assert WARN not in _run(n=True, suite_env=True)
    assert WARN not in _run(n=False, suite_env=False)
