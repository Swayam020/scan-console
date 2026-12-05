"""mypy ratchet: counts may stay or fall, never rise (tools/mypy_check.py)."""
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "mypy_check", Path(__file__).resolve().parents[1] / "tools" / "mypy_check.py"
)
mc = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mc)

RETURN_VALUE = "def f(x: int) -> str:\n    return x\n"
TWO_RETURN_VALUES = RETURN_VALUE + "def g(y: str) -> int:\n    return y\n"
ASSIGNMENT = "x = 1\nx = 's'\n"
NOTE_ONLY = "reveal_type(1)\n"


def _tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def _write_baseline(root, targets, files=None):
    """Write a baseline directly (the refusal tests never need a real mypy measurement)."""
    doc = {"python_version": mc.DEFAULT_PYTHON_VERSION,
           "follow_imports": mc.DEFAULT_FOLLOW_IMPORTS,
           "targets": list(targets), "files": files or {}}
    (root / "mypy-baseline.json").write_text(json.dumps(doc))


def test_measure_counts_errors_per_file_and_code(tmp_path):
    _tree(tmp_path, {"app/a.py": RETURN_VALUE, "app/b.py": ASSIGNMENT})
    got = mc.measure(tmp_path, ["app/a.py", "app/b.py"])
    assert got == {"app/a.py": {"return-value": 1}, "app/b.py": {"assignment": 1}}


def test_notes_and_clean_files_are_not_counted(tmp_path):
    _tree(tmp_path, {"app/c.py": NOTE_ONLY, "app/clean.py": "x = 1\n"})
    assert mc.measure(tmp_path, ["app/c.py", "app/clean.py"]) == {}


def test_compare_equal_and_fall_pass_rise_and_new_entries_fail():
    base = {"app/a.py": {"return-value": 2}}
    assert mc.compare(base, base) == ([], [])
    errors, notes = mc.compare(base, {"app/a.py": {"return-value": 1}})
    assert errors == []
    assert notes == ["mypy_check: may lower baseline: app/a.py return-value 2 -> 1"]
    errors, _ = mc.compare(base, {"app/a.py": {"return-value": 3}})
    assert errors and "app/a.py" in errors[0] and "return-value" in errors[0] and "2 -> 3" in errors[0]
    # a new file or a new code in a known file is a rise, even at 1
    errors, _ = mc.compare({}, {"app/new.py": {"assignment": 1}})
    assert errors and "app/new.py" in errors[0] and "new file" in errors[0]
    errors, _ = mc.compare(base, {"app/a.py": {"return-value": 2, "assignment": 1}})
    assert errors and "assignment" in errors[0]
    # one code rising fails even when another falls
    errors, notes = mc.compare({"app/a.py": {"return-value": 2, "assignment": 1}},
                               {"app/a.py": {"return-value": 3, "assignment": 0}})
    assert errors and "return-value" in errors[0]
    assert notes == ["mypy_check: may lower baseline: app/a.py assignment 1 -> 0"]


def test_main_check_init_and_update_cycle(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": TWO_RETURN_VALUES})
    baseline = root / "mypy-baseline.json"
    args = ["--root", str(root), "--baseline", str(baseline), "--targets", "app/a.py"]
    # no baseline file yet: --init writes it, with the settings it measured under
    assert mc.main(args + ["--init"]) == 0
    doc = json.loads(baseline.read_text())
    assert doc["files"] == {"app/a.py": {"return-value": 2}}
    assert doc["targets"] == ["app/a.py"] and doc["python_version"] == "3.13"
    assert doc["follow_imports"] == "silent"
    assert mc.main(args) == 0
    # fix one: check passes with a note, update lowers
    (root / "app/a.py").write_text(RETURN_VALUE)
    assert mc.main(args) == 0
    assert "mypy_check: may lower baseline" in capsys.readouterr().out
    assert mc.main(args + ["--update"]) == 0
    assert json.loads(baseline.read_text())["files"] == {"app/a.py": {"return-value": 1}}
    assert mc.main(args) == 0
    # rise: check fails, update refuses and leaves the file alone
    (root / "app/a.py").write_text(TWO_RETURN_VALUES)
    assert mc.main(args) == 1
    before = baseline.read_text()
    assert mc.main(args + ["--update"]) == 1
    assert baseline.read_text() == before


def test_missing_or_unreadable_baseline_prints_init_hint(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE})
    baseline = root / "mypy-baseline.json"
    args = ["--root", str(root), "--baseline", str(baseline), "--targets", "app/a.py"]
    for extra in ([], ["--update"]):
        assert mc.main(args + extra) == 1
        out = capsys.readouterr()
        assert out.out.count("\n") == 1 and "--init" in out.out
    baseline.write_text("{not json")
    assert mc.main(args) == 1
    assert "--init" in capsys.readouterr().out
    baseline.write_text("{}")  # valid JSON, no "files" key
    assert mc.main(args) == 1
    assert "--init" in capsys.readouterr().out


def test_explicit_targets_must_match_baseline_targets(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE, "app/b.py": ASSIGNMENT})
    baseline = root / "mypy-baseline.json"
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py", "--init"]) == 0
    capsys.readouterr()
    before = baseline.read_text()
    for extra in ([], ["--update"]):
        assert mc.main(["--root", str(root), "--baseline", str(baseline),
                        "--targets", "app/b.py"] + extra) == 1
        out = capsys.readouterr().out
        assert out.count("\n") == 1 and "--targets" in out and "--init" in out
        assert baseline.read_text() == before


def test_settings_come_from_pyproject_and_fall_back_when_malformed(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[tool.mypy]\n"
        'files = ["app/a.py"]\n'
        'python_version = "3.13"\n'
        'follow_imports = "silent"\n'
    )
    assert mc._settings(tmp_path) == (["app/a.py"], "3.13", "silent")
    (tmp_path / "pyproject.toml").write_text("[tool.mypy]\nfiles = 7\n")
    assert mc._settings(tmp_path) == (mc.DEFAULT_TARGETS, mc.DEFAULT_PYTHON_VERSION,
                                      mc.DEFAULT_FOLLOW_IMPORTS)
    (tmp_path / "pyproject.toml").write_text("[tool.mypy\n")
    assert mc._settings(tmp_path) == (mc.DEFAULT_TARGETS, mc.DEFAULT_PYTHON_VERSION,
                                      mc.DEFAULT_FOLLOW_IMPORTS)


def test_missing_target_is_a_named_failure_not_a_count(tmp_path):
    with pytest.raises(SystemExit) as exc:
        mc.measure(tmp_path, ["app/nope.py"])
    assert "mypy failed (rc 2)" in str(exc.value) and "Cannot read file" in str(exc.value)


def test_baseline_without_targets_is_refused(tmp_path, capsys):
    """A baseline with no "targets" cannot pin what was measured: refuse, never measure."""
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"], files={"app/a.py": {"return-value": 1}})
    doc = json.loads(baseline.read_text())
    del doc["targets"]                          # an older baseline: no targets recorded
    baseline.write_text(json.dumps(doc))
    capsys.readouterr()
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 1
    out = capsys.readouterr().out
    assert 'has no "targets"' in out and "--init" in out


def test_measure_writes_no_mypy_cache_into_the_repo(tmp_path):
    """Each run caches in a temp directory it removes: the repo is never written."""
    _tree(tmp_path, {"app/a.py": ASSIGNMENT})
    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    assert mc.measure(tmp_path, ["app/a.py"]) == {"app/a.py": {"assignment": 1}}
    after = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    assert after == before
    assert not (tmp_path / ".mypy_cache").exists()


def test_measure_uses_a_temp_cache_outside_the_root_and_removes_it(tmp_path, monkeypatch):
    _tree(tmp_path, {"app/a.py": "x = 1\n"})
    seen = []
    real_popen = subprocess.Popen

    def spy(argv, *args, **kwargs):
        seen.append(list(argv))
        return real_popen(argv, *args, **kwargs)

    monkeypatch.setattr(mc.subprocess, "Popen", spy)
    assert mc.measure(tmp_path, ["app/a.py"]) == {}
    cache = Path(seen[0][seen[0].index("--cache-dir") + 1])
    assert cache != tmp_path / ".mypy_cache"
    assert not cache.is_relative_to(tmp_path)
    assert not cache.exists()                   # removed by the tool itself


@pytest.mark.parametrize("line", [
    'disable_error_code = ["assignment"]',
    "ignore_errors = true",
    "ignore_missing_imports = true",
])
def test_suppressing_tool_mypy_setting_is_refused(tmp_path, capsys, line):
    """[tool.mypy] keys that hide errors make the gate pass vacuously: refuse, named."""
    root = _tree(tmp_path, {"app/a.py": "x = 1\n"})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py"]\n' + line + "\n")
    assert mc.main(["--root", str(root), "--baseline", str(baseline)]) == 1
    out = capsys.readouterr().out
    key = line.split(" =")[0]
    assert key in out and "[tool.mypy]" in out and "refusing" in out


def test_suppressing_override_for_a_target_is_refused(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": "x = 1\n"})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    (root / "pyproject.toml").write_text(
        '[tool.mypy]\nfiles = ["app/a.py"]\n'
        '[[tool.mypy.overrides]]\nmodule = ["app.a"]\nignore_errors = true\n')
    assert mc.main(["--root", str(root), "--baseline", str(baseline)]) == 1
    out = capsys.readouterr().out
    assert "overrides" in out and "ignore_errors" in out and "refusing" in out


def test_suppressing_override_for_another_module_is_not_refused(tmp_path):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE})
    (root / "pyproject.toml").write_text(
        '[tool.mypy]\nfiles = ["app/a.py"]\n'
        '[[tool.mypy.overrides]]\nmodule = "some.other"\nignore_errors = true\n')
    assert mc._config_suppressions(root, ["app/a.py"]) == []


def test_pyproject_files_differing_from_baseline_targets_is_refused(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE, "app/b.py": ASSIGNMENT})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py", "app/b.py"]\n')
    assert mc.main(["--root", str(root), "--baseline", str(baseline)]) == 1
    out = capsys.readouterr().out
    assert "--targets" in out and "--init" in out


def _wait_pid_gone(pid, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def _hanging_fake_mypy(tmp_path, pids):
    """An executable that spawns a child and hangs, recording both pids."""
    fake = tmp_path / "fake_mypy"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, subprocess, sys, time\n"
        f"d = pathlib.Path({str(pids)!r})\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "(d / 'child.pid').write_text(str(child.pid))\n"
        "(d / 'parent.pid').write_text(str(os.getpid()))\n"
        "time.sleep(60)\n")
    fake.chmod(0o755)
    return fake


def test_timeout_kills_the_whole_mypy_process_group(tmp_path, monkeypatch):
    """A hanging mypy is killed with its children: no mypy is left running."""
    pids = tmp_path / "pids"
    pids.mkdir()
    monkeypatch.setattr(mc, "_mypy_bin",
                        lambda: str(_hanging_fake_mypy(tmp_path, pids)))
    with pytest.raises(SystemExit) as exc:
        mc.measure(tmp_path, ["app/a.py"], timeout=2.0)
    assert "timed out" in str(exc.value) and "process group" in str(exc.value)
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)


def test_main_without_targets_uses_pyproject_files(tmp_path):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE})
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py"]\n')
    baseline = root / "mypy-baseline.json"
    assert mc.main(["--root", str(root), "--baseline", str(baseline), "--init"]) == 0
    assert json.loads(baseline.read_text())["files"] == {"app/a.py": {"return-value": 1}}
    assert mc.main(["--root", str(root), "--baseline", str(baseline)]) == 0
