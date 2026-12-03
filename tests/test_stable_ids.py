"""L-2DEC-XDIST-ID (Swayam 2 Dec: "Yes, build the xdist id check"): a test id that holds a memory address (an object's
default repr, e.g. ids=repr over iter([...])) differs between xdist workers, so the full suite fails collection while focused
runs (no xdist) pass. tests/stable_ids.py fails every run, focused or full, whose collected ids hold " at 0x<hex>"."""
import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent

UNSTABLE = '''
import pytest

@pytest.mark.parametrize("it", [iter([1, 2])], ids=repr)
def test_it(it):
    assert list(it) == [1, 2]
'''

STABLE = '''
import pytest

@pytest.mark.parametrize("it", [iter([1, 2])], ids=["two-items"])
def test_it(it):
    assert list(it) == [1, 2]

@pytest.mark.parametrize("n", [0x1f, 255])
def test_hex_values_are_fine(n):
    assert n
'''


def _run(tmp_path, body, *extra):
    (tmp_path / "test_case.py").write_text(body)
    argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "stable_ids", *extra, str(tmp_path)]
    env = {"PYTHONPATH": str(TESTS), "PATH": "/usr/bin:/bin"}
    return subprocess.run(argv, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)


def test_an_id_holding_a_memory_address_fails_the_run(tmp_path):
    r = _run(tmp_path, UNSTABLE)
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert "test_case.py::test_it[<list_iterator object at 0x" in out
    assert "L-2DEC-XDIST-ID" in out
    assert " passed" not in out


def test_the_check_sees_ids_a_k_filter_would_deselect(tmp_path):
    r = _run(tmp_path, UNSTABLE, "-k", "not test_it")
    assert r.returncode != 0, r.stdout + r.stderr


def test_stable_ids_and_hex_values_pass(tmp_path):
    r = _run(tmp_path, STABLE)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "3 passed" in r.stdout


def test_offending_ids_regex():
    from stable_ids import unstable_ids
    assert unstable_ids(["a.py::t[<function f at 0x7f00aa>]", "a.py::t[0x1f]", "a.py::t[x at 0xZZ]", "a.py::t[1]"]) \
        == ["a.py::t[<function f at 0x7f00aa>]"]


def test_the_suite_conftest_loads_the_check():
    import conftest
    import stable_ids
    assert conftest.pytest_collection_modifyitems is stable_ids.pytest_collection_modifyitems
