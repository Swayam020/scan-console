"""NEXT 475: neighbour-tests.sh selects the tests that read what a branch changed.

All tests use small made-up git repositories in tmp_path. No test walks the real
repo's history or runs pytest over the real repo: the two real acceptance pairs
are run by the builder/pen, not by this focused gate.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Import the helper next to the shell wrapper without writing to the worktree.


def _load():
    path = ROOT / "scripts" / "neighbour-tests.py"
    spec = importlib.util.spec_from_file_location("neighbour_tests", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


nt = _load()

TOO_BROAD = "too broad: the hand-off full suite covers it"


def _git(repo: Path, *args: str, check: bool = True) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=check)
    return r.stdout


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev Example")
    (repo / "pkg").mkdir()
    (repo / "pkg" / "__init__.py").write_text("")
    (repo / "pkg" / "widget.py").write_text("def greet():\n    return 'hi'\n\nOLD_HELPER = 1\n")
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "ui.js").write_text("export function productText(p) { return p; }\n")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_widget.py").write_text(
        "def test_greet():\n"
        "    assert 'pkg.widget' and 'greet'\n"
    )
    (repo / "tests" / "test_pin.py").write_text(
        "def test_mentions_old_helper():\n"
        "    assert 'OLD_HELPER' or True\n"
        "def test_mentions_js():\n"
        "    assert 'app/ui.js' or True\n"
        "def test_unique_removed_line():\n"
        "    assert 'unique leftover sentence about the helper' or True\n"
    )
    # more dummy tests so a small selection stays under the 25% cap
    for i in range(12):
        (repo / "tests" / f"test_extra_{i}.py").write_text(f"def test_ok_{i}():\n    assert True\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    return repo


def _commit(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


def test_selects_a_test_that_imports_the_changed_module(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "pkg" / "widget.py").write_text("def greet():\n    return 'hello'\n\nOLD_HELPER = 1\n")
    _commit(repo, "change widget")
    assert "tests/test_widget.py" in nt.select_tests(repo, base, "HEAD")


def test_selects_a_test_that_names_the_changed_path_qualified_basename(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "app" / "ui.js").write_text("export function productText(p) { return p.name; }\n")
    _commit(repo, "change ui.js")
    assert "tests/test_pin.py" in nt.select_tests(repo, base, "HEAD")


def test_bare_basename_does_not_select(tmp_path):
    """A bare "ui.js" in prose is not a path reference (must-fix 1)."""
    repo = _init_repo(tmp_path)
    (repo / "tests" / "test_bare.py").write_text(
        "def test_prose():\n    assert 'ui.js' or True\n"
    )
    _commit(repo, "add bare prose test")
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "app" / "ui.js").write_text("export function productText(p) { return p.name; }\n")
    _commit(repo, "change ui.js")
    got = nt.select_tests(repo, base, "HEAD")
    assert "tests/test_pin.py" in got
    assert "tests/test_bare.py" not in got


def test_bare_stem_does_not_select_a_python_module(tmp_path):
    """A bare stem is too loose: `vulns` matches hundreds of tests."""
    repo = _init_repo(tmp_path)
    (repo / "scanengine").mkdir()
    (repo / "scanengine" / "vulns.py").write_text("STAGE_TOTALS = {}\n")
    (repo / "tests" / "test_word.py").write_text(
        "def test_word():\n    assert 'vulns' or True\n"
    )
    _commit(repo, "add vulns and prose")
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "scanengine" / "vulns.py").write_text("STAGE_TOTALS = {'matches': 1}\n")
    _commit(repo, "change vulns")
    got = nt.select_tests(repo, base, "HEAD")
    assert "tests/test_word.py" not in got


def test_selects_a_test_that_names_a_removed_identifier(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "pkg" / "widget.py").write_text("def greet():\n    return 'hi'\n")
    _commit(repo, "drop OLD_HELPER")
    assert "tests/test_pin.py" in nt.select_tests(repo, base, "HEAD")


def test_selects_a_test_that_repeats_removed_line_text(tmp_path):
    repo = _init_repo(tmp_path)
    (repo / "pkg" / "widget.py").write_text(
        "def greet():\n    return 'hi'\n\n"
        "comment = 'unique leftover sentence about the helper'\n"
        "OLD_HELPER = 1\n"
    )
    _commit(repo, "add unique line")
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "pkg" / "widget.py").write_text("def greet():\n    return 'hi'\n\nOLD_HELPER = 1\n")
    _commit(repo, "drop unique line")
    assert "tests/test_pin.py" in nt.select_tests(repo, base, "HEAD")


def test_includes_the_changed_test_file_itself(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    path = repo / "tests" / "test_widget.py"
    path.write_text(path.read_text() + "\ndef test_more():\n    assert True\n")
    _commit(repo, "extend test")
    assert "tests/test_widget.py" in nt.select_tests(repo, base, "HEAD")


def test_changed_test_file_needles_are_not_mined(tmp_path):
    """A changed test file is selected, never mined (NEXT 498 finding 1).

    The removed >=15-char line lives only in a test file and another test
    repeats it. The old "needles from any changed file" code selected
    test_other.py through it; the non-test-only diff must not.
    """
    repo = _init_repo(tmp_path)
    sentence = "a unique sentence that lives in a test file only"
    (repo / "tests" / "test_other.py").write_text(
        f"def test_token():\n    assert '{sentence}' or True\n"
    )
    path = repo / "tests" / "test_widget.py"
    path.write_text(f"def test_greet():\n    assert '{sentence}' or True\n")
    _commit(repo, "add a test-only sentence")
    base = _git(repo, "rev-parse", "HEAD").strip()
    path.write_text("def test_greet():\n    assert 'hi'\n")
    _commit(repo, "change test only")
    got = nt.select_tests(repo, base, "HEAD")
    assert "tests/test_widget.py" in got
    assert "tests/test_other.py" not in got


def test_selects_a_test_of_a_renamed_module(tmp_path):
    repo = _init_repo(tmp_path)
    (repo / "pkg" / "oldmod.py").write_text("def greet():\n    return 'hi'\n")
    (repo / "tests" / "test_old.py").write_text(
        "import pkg.oldmod\n\ndef test_greet():\n    assert 'pkg.oldmod'\n"
    )
    _commit(repo, "add oldmod")
    base = _git(repo, "rev-parse", "HEAD").strip()
    _git(repo, "mv", "pkg/oldmod.py", "pkg/newmod.py")
    _commit(repo, "rename oldmod to newmod")
    assert "tests/test_old.py" in nt.select_tests(repo, base, "HEAD")


def test_too_broad_prints_the_message_and_runs_nothing(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "pkg" / "widget.py").write_text(
        "def greet():\n    return 'hi'\n\nSHARED_TOKEN_FOR_EVERY_EXTRA_TEST = 1\n"
    )
    # put the token into every test so selection is huge (changed test files, tier 1)
    for i in range(12):
        p = repo / "tests" / f"test_extra_{i}.py"
        p.write_text(f"SHARED_TOKEN_FOR_EVERY_EXTRA_TEST = {i}\ndef test_ok_{i}():\n    assert True\n")
    (repo / "tests" / "test_widget.py").write_text(
        "SHARED_TOKEN_FOR_EVERY_EXTRA_TEST = 1\ndef test_greet():\n    assert True\n"
    )
    _commit(repo, "broad change")
    code, line = nt.run(repo, base, "HEAD", python=Path(sys.executable))
    # Tier 1 over the cap must not read like a pass (NEXT 498 finding 2).
    assert code == 1
    assert line.startswith(TOO_BROAD)
    assert "rc 1" in line
    assert "tier 1:" in line
    assert "too broad: the hand-off full suite covers it\n" not in line


def test_too_broad_names_the_needle_that_made_tier1_broad(tmp_path):
    """One removed line in a non-test file selects 14 tests (NEXT 498 finding 3)."""
    repo = _init_repo(tmp_path)
    needle = "# the quarterly report needs a stable fixture"
    for p in (repo / "tests").glob("test_*.py"):
        p.write_text(p.read_text() + f"{needle}\n")
    (repo / "pkg" / "widget.py").write_text(
        "def greet():\n    return 'hi'\n\nOLD_HELPER = 1\n" + needle + "\n"
    )
    _commit(repo, "add the shared comment")
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "pkg" / "widget.py").write_text("def greet():\n    return 'hi'\n\nOLD_HELPER = 1\n")
    _commit(repo, "remove the shared comment")
    code, line = nt.run(repo, base, "HEAD", python=Path(sys.executable))
    assert code == 1
    assert line.startswith(TOO_BROAD)
    assert "rc 1" in line
    assert "tier 1: 14 files > cap 3.5" in line
    assert "top needles:" in line
    assert needle in line
    # The needle's OWN count, not the "tier 1: 14 files" text (r1 must-fix 1).
    assert f"'{needle}' (14 files)" in line
    assert "(13 files)" not in line
    # --list is also a refusal, not an empty success.
    code, line = nt.run(repo, base, "HEAD", python=Path(sys.executable), list_only=True)
    assert code == 1
    assert line.startswith(TOO_BROAD)
    assert needle in line


def test_dropped_tier2_is_nonzero_and_first_in_the_line(tmp_path):
    """A dropped tier must never read like a pass (must-fix 1)."""
    repo = _init_repo(tmp_path)
    # 17 test files -> cap 4.25. Tier 1 = the two changed test files; tier 2 =
    # the three /<name>.js tests. Combined 5 > cap, tier 1 fits.
    (repo / "app" / "static").mkdir(parents=True)
    (repo / "app" / "static" / "frame.js").write_text("export const frame = 1;\n")
    (repo / "app" / "static" / "model.js").write_text("export const model = 1;\n")
    (repo / "app" / "static" / "vulns.js").write_text("export const vulns = 1;\n")
    for name in ("frame", "model", "vulns"):
        (repo / "tests" / f"test_{name}_view.py").write_text(
            f"def test_path():\n    assert '/{name}.js' or True\n"
        )
    _commit(repo, "add static files")
    base = _git(repo, "rev-parse", "HEAD").strip()
    for name in ("frame", "model", "vulns"):
        (repo / "app" / "static" / f"{name}.js").write_text(f"export const {name} = 2;\n")
    (repo / "tests" / "test_extra_0.py").write_text("def test_ok_0():\n    assert 'changed' or True\n")
    (repo / "tests" / "test_extra_1.py").write_text("def test_ok_1():\n    assert 'changed' or True\n")
    _commit(repo, "change frame")
    code, line = nt.run(repo, base, "HEAD", python=Path("/bin/true"))
    assert code != 0
    assert line.startswith(
        "tier 2 (path-qualified basename/stem) too broad: 3 files not run; neighbour-tests:"
    )
    assert "rc 1" in line


def test_list_prints_the_selection_and_runs_nothing(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "--short", "HEAD").strip()
    (repo / "pkg" / "widget.py").write_text("def greet():\n    return 'hello'\n\nOLD_HELPER = 1\n")
    _commit(repo, "change widget")
    code, line = nt.run(repo, base, "HEAD", python=Path(sys.executable), list_only=True)
    assert code == 0
    files = [l for l in line.splitlines() if l.startswith("tests/")]
    assert "tests/test_widget.py" in files
    assert "neighbour-tests:" not in line
    assert not (repo / ".pytest_cache").exists()


def test_a_collection_error_is_reported_as_failed(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    path = repo / "tests" / "test_widget.py"
    path.write_text("def test_broken(\n")
    _commit(repo, "break the test file")
    code, line = nt.run(repo, base, "HEAD", python=Path(sys.executable))
    assert code != 0
    assert "errors" in line and "rc " in line
    assert "0 passed, 0 failed, 0 errors" not in line


def test_the_script_does_not_write_to_the_worktree(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "--short", "HEAD").strip()
    (repo / "pkg" / "widget.py").write_text("def greet():\n    return 'hello'\n\nOLD_HELPER = 1\n")
    _commit(repo, "change widget")

    def worktree_files():
        return {p: (p.stat().st_mtime_ns, p.stat().st_ino, p.stat().st_size)
                for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts}

    before = _git(repo, "status", "--porcelain")
    stamps = worktree_files()
    env = os.environ.copy()
    env["NEIGHBOUR_TESTS_PYTHON"] = sys.executable
    script = tmp_path / "neighbour-tests.py"
    script.write_text((ROOT / "scripts" / "neighbour-tests.py").read_text())
    result = subprocess.run(
        [sys.executable, str(script), base],
        cwd=str(repo), env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert result.stdout.strip().startswith("neighbour-tests:")
    assert "\n" not in result.stdout.strip()
    assert _git(repo, "status", "--porcelain") == before
    assert worktree_files() == stamps
    assert not (repo / ".pytest_cache").exists()
    assert not list(repo.rglob("__pycache__"))


def test_names_still_in_head_is_one_git_grep(tmp_path, monkeypatch):
    """Batch removed-identifier checks: one process, not one per identifier."""
    repo = _init_repo(tmp_path)
    calls = []
    real_run = subprocess.run

    def counting_run(argv, *a, **k):
        if "grep" in argv:
            calls.append(argv)
        return real_run(argv, *a, **k)

    monkeypatch.setattr(nt.subprocess, "run", counting_run)
    got = nt._names_still_in_head(repo, "HEAD", ["greet", "OLD_HELPER", "ABSENT_NAME"])
    assert got == {"greet", "OLD_HELPER"}
    assert len(calls) == 1


def test_too_broad_with_only_changed_test_files_names_no_needle(tmp_path):
    """A tier 1 made only of changed test files has no needle to name."""
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    for path in (repo / "tests").glob("test_*.py"):
        path.write_text(path.read_text() + "\n# changed test file\n")
    _commit(repo, "touch every test")
    code, line = nt.run(repo, base, "HEAD", python=Path(sys.executable))
    assert code == 1
    assert line.startswith(TOO_BROAD)
    assert "tier 1: 14 files > cap 3.5 of 14 test files" in line
    assert "top needles: none" in line
    assert "\n" not in line


def test_one_line_flattens_control_characters_and_caps_length():
    """Input shapes for the reported needle: control characters, long text."""
    assert nt._one_line("a\nb\tc") == "a b c"
    out = nt._one_line("x" * 200)
    assert len(out) == 80
    assert out.endswith("...")
    line = nt._too_broad_line("abc1234", 9, 3.5, 14, {"a\nb": 9})
    assert "\n" not in line
    assert "'a b' (9 files)" in line


def test_needle_counts_is_one_git_grep(tmp_path, monkeypatch):
    """Attribution is one batched git grep, not one process per needle."""
    repo = _init_repo(tmp_path)
    calls = []
    real_run = subprocess.run

    def counting_run(argv, *a, **k):
        if "grep" in argv:
            calls.append(argv)
        return real_run(argv, *a, **k)

    monkeypatch.setattr(nt.subprocess, "run", counting_run)
    counts = nt._needle_counts(repo, "HEAD", ["greet", "OLD_HELPER", "not present"])
    assert counts["greet"] == 1       # tests/test_widget.py
    assert counts["OLD_HELPER"] == 1  # tests/test_pin.py
    assert "not present" not in counts
    assert len(calls) == 1


def test_needle_counts_single_match_is_not_dropped(tmp_path):
    """r1 must-fix: one match must count 1 (the old split returned {})."""
    repo = _init_repo(tmp_path)
    counts = nt._needle_counts(
        repo, "HEAD", ["unique leftover sentence about the helper"]
    )
    assert counts == {"unique leftover sentence about the helper": 1}


def test_needle_counts_counts_every_file_and_overlapping_needles(tmp_path):
    """r1 must-fix: pin the real `git grep -o -z` multi-match shape.

    Fourteen files share one line -> exactly 14 (the shifted pairing said
    13); two needles in the same files each get their own count; a test
    path with a space is one path, not a split or a quoted name.
    """
    repo = _init_repo(tmp_path)
    shared = "shared needle line here"
    for p in (repo / "tests").glob("test_*.py"):
        p.write_text(p.read_text() + f"{shared}\nneedle_alpha\nneedle_beta\n")
    (repo / "tests" / "test_space name.py").write_text(
        "def test_space():\n    assert 'needle_alpha' or True\n"
    )
    _commit(repo, "shared and overlapping needles")
    counts = nt._needle_counts(
        repo, "HEAD", [shared, "needle_alpha", "needle_beta"]
    )
    assert counts == {shared: 14, "needle_alpha": 15, "needle_beta": 14}


def test_z_keeps_a_path_with_non_ascii_and_spaces(tmp_path):
    """Without -z, git C-quotes this path and the needle is wrong (nit 4)."""
    repo = _init_repo(tmp_path)
    odd = "pkg/café menu.py"
    (repo / odd).write_text("VALUE = 'old unique line for neighbour tests'\n")
    (repo / "tests" / "test_odd.py").write_text(
        "def test_odd():\n    assert 'pkg/café menu.py' or True\n"
    )
    _commit(repo, "add odd path")
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / odd).write_text("VALUE = 'new'\n")
    _commit(repo, "change odd path")
    changed = [p for p in nt._git(
        repo, "diff", "--name-only", "--no-renames", "-z", "--end-of-options",
        f"{base}..HEAD", "--",
    ).split("\0") if p]
    assert odd in changed
    assert "tests/test_odd.py" in nt.select_tests(repo, base, "HEAD")


def test_z_keeps_a_newline_path_as_one_entry(tmp_path):
    """A newline in a path must not split it into two changed paths (nit 4)."""
    repo = _init_repo(tmp_path)
    odd = "pkg/odd\nname.py"
    (repo / odd).write_text("VALUE = 1\n")
    _commit(repo, "add odd path")
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / odd).write_text("VALUE = 2\n")
    _commit(repo, "change odd path")
    changed = [p for p in nt._git(
        repo, "diff", "--name-only", "--no-renames", "-z", "--end-of-options",
        f"{base}..HEAD", "--",
    ).split("\0") if p]
    assert changed == [odd]


def test_revs_starting_with_dash_are_refused_not_parsed_as_options(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    code, line = nt.run(repo, "--help", "HEAD", python=Path(sys.executable))
    assert code == 2
    assert "unknown base" in line
    assert nt._rev_exists(repo, "HEAD") is True
    assert nt._rev_exists(repo, "--help") is False


def test_no_office_specific_venv_path_is_hardcoded():
    """The default venv must not be one machine's directory (NEXT 498 finding 5)."""
    source = (ROOT / "scripts" / "neighbour-tests.py").read_text()
    assert "/data/agentic/venvs" not in source
    assert "/root/" not in source
    assert "scan-console-" not in source


def test_venv_argument_and_env_select_the_python(tmp_path, monkeypatch):
    repo = _init_repo(tmp_path)
    fake = tmp_path / "venv" / "bin" / "python"
    fake.parent.mkdir(parents=True)
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.delenv("NEIGHBOUR_TESTS_VENV", raising=False)
    monkeypatch.delenv("UV_PROJECT_ENVIRONMENT", raising=False)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    assert nt.find_python(repo) is None
    assert nt.find_python(repo, venv=tmp_path / "venv") == fake
    monkeypatch.setenv("NEIGHBOUR_TESTS_VENV", str(tmp_path / "venv"))
    assert nt.find_python(repo) == fake
    (repo / ".venv" / "bin").mkdir(parents=True)
    (repo / ".venv" / "bin" / "python").write_text("#!/bin/sh\n")
    (repo / ".venv" / "bin" / "python").chmod(0o755)
    # An explicit --venv beats the repo .venv.
    assert nt.find_python(repo, venv=tmp_path / "venv") == fake
    monkeypatch.delenv("NEIGHBOUR_TESTS_VENV")
    assert nt.find_python(repo) == repo / ".venv" / "bin" / "python"
