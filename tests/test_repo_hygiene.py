import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", [".coverage", ".coverage.hostname.4242"])
def test_coverage_files_are_gitignored(name):
    """NEXT 618: a pytest --cov run without COVERAGE_FILE leaves .coverage (and parallel
    .coverage.*) in the repo root, which blocks train.sh's clean-tree build."""
    probe = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "--is-inside-work-tree"],
        capture_output=True, text=True,
    )
    if probe.returncode != 0:
        pytest.skip("not a git work tree")
    ignored = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "check-ignore", "-q", name],
        capture_output=True, text=True,
    )
    assert ignored.returncode == 0, f"{name} is not ignored by the repo .gitignore"
