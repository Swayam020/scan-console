"""NEXT 475: neighbour-tests.sh selects the tests that read what a branch changed.

Acceptance cases replay two real misses and skip cleanly if those commits are
absent from this repo. Unit tests use a temporary git repo of made-up files only.
"""
from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "neighbour-tests.sh"
# Import the helper next to the shell wrapper without writing to the worktree.
import importlib.util

def _load():
    path = ROOT / "scripts" / "neighbour-tests.py"
    spec = importlib.util.spec_from_file_location("neighbour_tests", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

nt = _load()

TOO_BROAD = "too broad: the hand-off full suite covers it"


def _has(*revs: str) -> bool:
    for rev in revs:
        r = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
            capture_output=True,
        )
        if r.returncode != 0:
            return False
    return True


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
        "    assert 'ui.js' or True\n"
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
    got = nt.select_tests(repo, base, "HEAD")
    assert "tests/test_widget.py" in got


def test_selects_a_test_that_names_the_changed_basename(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "app" / "ui.js").write_text("export function productText(p) { return p.name; }\n")
    _commit(repo, "change ui.js")
    got = nt.select_tests(repo, base, "HEAD")
    assert "tests/test_pin.py" in got


def test_selects_a_test_that_names_a_removed_identifier(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "pkg" / "widget.py").write_text("def greet():\n    return 'hi'\n")
    _commit(repo, "drop OLD_HELPER")
    got = nt.select_tests(repo, base, "HEAD")
    assert "tests/test_pin.py" in got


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
    got = nt.select_tests(repo, base, "HEAD")
    assert "tests/test_pin.py" in got


def test_includes_the_changed_test_file_itself(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    path = repo / "tests" / "test_widget.py"
    path.write_text(path.read_text() + "\ndef test_more():\n    assert True\n")
    _commit(repo, "extend test")
    got = nt.select_tests(repo, base, "HEAD")
    assert "tests/test_widget.py" in got


def test_too_broad_prints_the_message_and_runs_nothing(tmp_path):
    repo = _init_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    # A line that every extra test file also contains would exceed 25%.
    # Instead, change a token present in every dummy test file.
    for i in range(12):
        # already "assert True" in each — add a shared needle via a module all tests import? 
        pass
    (repo / "pkg" / "widget.py").write_text(
        "def greet():\n    return 'hi'\n\nSHARED_TOKEN_FOR_EVERY_EXTRA_TEST = 1\n"
    )
    # put the token into every extra test so selection is huge
    for i in range(12):
        p = repo / "tests" / f"test_extra_{i}.py"
        p.write_text(f"SHARED_TOKEN_FOR_EVERY_EXTRA_TEST = {i}\ndef test_ok_{i}():\n    assert True\n")
    _commit(repo, "broad change")
    code, line = nt.run(repo, base, "HEAD", python=Path(sys.executable))
    assert code == 0
    assert line.strip() == TOO_BROAD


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


@pytest.mark.skipif(not _has("f1ac077b", "8a65d984"), reason="acceptance commits absent")
def test_accept_461_selects_item4_polish():
    got = nt.select_tests(ROOT, "f1ac077b", "8a65d984")
    assert "tests/test_ui_item4_polish.py" in got


@pytest.mark.skipif(not _has("25bfd8f4", "512367fd"), reason="acceptance commits absent")
def test_accept_458a_selects_feed_and_role_tests():
    """C12: the 458a branch at 512367fd missed these two neighbours.

    The brief wrote base 3cb9562a..512367fd, but that range is only the later
    trim of test_next432_wazuh_leftovers.py and does not include these files.
    The miss is replayed against main 25bfd8f4..512367fd, which is the branch
    as the suite at 512367fd saw it.
    """
    got = nt.select_tests(ROOT, "25bfd8f4", "512367fd")
    assert "tests/test_next235_feed_worst_node.py" in got
    assert "tests/test_next319_role_words.py" in got
