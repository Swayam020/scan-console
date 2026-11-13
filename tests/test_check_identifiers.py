"""scripts/check-identifiers.sh: publish.sh's identifier grep, run over BASE...HEAD of a branch.

Every test builds a throwaway git repo under tmp_path. The planted identifier is a neutral token
("plantedcorp") fed through a fixture publish.sh written in the same shape as the real one, so the
test proves the mechanism (content, file names, renames, commit messages, case, base exclusion)
without any real identifier in this file. One extra test uses the real publish.sh when it sits next
to the repo, building its identifier by concatenation; it is skipped elsewhere.
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check-identifiers.sh"
REAL_PUBLISH = ROOT.parent / "publish" / "publish.sh"

# Same shape as the real publish.sh check line: the script must pull the pattern out of it.
FIXTURE_PUBLISH = """#!/bin/bash
set -euo pipefail
left=$( (git log -p --format='%B'; git log --format='%B') | grep -c -i -E 'plantedcorp|10\\.99\\.' || true)
[ "$left" = 0 ] || { echo "REFUSED"; exit 1; }
"""

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def _env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
    env.update(extra)
    return env


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, env=_env(), check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    """A repo with one clean commit on main and a feature branch checked out."""
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "README.md").write_text("clean product readme\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "initial")
    git(r, "checkout", "-q", "-b", "feat/x")
    pub = tmp_path / "publish.sh"
    pub.write_text(FIXTURE_PUBLISH)
    return r, pub


def commit(r, msg="change"):
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", msg)


def run(r, *args, publish=None, **env):
    if publish is not None:
        env["PUBLISH_SH"] = str(publish)
    return subprocess.run(["bash", str(SCRIPT), *args], cwd=r, env=_env(**env),
                          capture_output=True, text=True)


def test_clean_branch_passes(repo):
    r, pub = repo
    (r / "theme-navy.css").write_text("body { color: navy }\n")
    commit(r, "add a neutral theme")
    p = run(r, publish=pub)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "0 hits" in p.stdout


def test_no_commits_ahead_passes(repo):
    r, pub = repo
    assert run(r, publish=pub).returncode == 0


def test_identifier_in_content_is_caught(repo):
    r, pub = repo
    (r / "notes.txt").write_text("line one\nbuilt for PlantedCorp staff\n")
    commit(r)
    p = run(r, publish=pub)
    assert p.returncode == 1
    assert "diff:" in p.stdout and "+built for PlantedCorp staff" in p.stdout
    assert "publish.sh would refuse" in p.stdout


def test_ip_pattern_in_content_is_caught(repo):
    r, pub = repo
    (r / "hosts.txt").write_text("target 10.99.4.7\n")
    commit(r)
    p = run(r, publish=pub)
    assert p.returncode == 1 and "10.99.4.7" in p.stdout


def test_identifier_in_file_name_only_is_caught(repo):
    r, pub = repo
    d = r / "static" / "themes"
    d.mkdir(parents=True)
    (d / "plantedcorp.css").write_text("body { color: navy }\n")  # clean content
    commit(r, "add theme")
    p = run(r, publish=pub)
    assert p.returncode == 1
    assert "name:" in p.stdout and "static/themes/plantedcorp.css" in p.stdout


def test_identifier_in_renamed_file_name_is_caught(repo):
    r, pub = repo
    git(r, "mv", "README.md", "README-plantedcorp.md")
    commit(r, "rename")
    p = run(r, publish=pub)
    assert p.returncode == 1 and "README-plantedcorp.md" in p.stdout


def test_identifier_in_binary_file_name_is_caught(repo):
    r, pub = repo
    (r / "plantedcorp-logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00binary")
    commit(r, "logo")
    p = run(r, publish=pub)
    assert p.returncode == 1 and "plantedcorp-logo.png" in p.stdout


def test_identifier_in_commit_message_is_caught(repo):
    r, pub = repo
    (r / "a.txt").write_text("neutral\n")
    commit(r, "theme for plantedcorp")
    p = run(r, publish=pub)
    assert p.returncode == 1 and "message:" in p.stdout


def test_match_is_case_insensitive(repo):
    r, pub = repo
    (r / "a.txt").write_text("PLANTEDCORP\n")
    commit(r)
    assert run(r, publish=pub).returncode == 1


def test_every_hit_is_listed_with_count(repo):
    r, pub = repo
    (r / "plantedcorp.txt").write_text("plantedcorp one\nplantedcorp two\n")
    commit(r)
    p = run(r, publish=pub)
    assert p.returncode == 1
    listed = [ln for ln in p.stdout.splitlines() if ln.startswith(("diff:", "name:", "message:"))]
    assert len(listed) >= 4  # 2 content lines, the diff headers, the name-status line
    assert f"{len(listed)} identifying hit(s)" in p.stdout


def test_identifier_already_on_base_is_not_reported(repo):
    r, pub = repo
    git(r, "checkout", "-q", "main")
    (r / "old.txt").write_text("plantedcorp legacy\n")
    commit(r, "legacy")
    git(r, "checkout", "-q", "-b", "feat/y")
    (r / "new.txt").write_text("neutral\n")
    commit(r)
    assert run(r, publish=pub).returncode == 0


def test_explicit_base_and_head_refs(repo):
    r, pub = repo
    (r / "plantedcorp.txt").write_text("x\n")
    commit(r)
    git(r, "checkout", "-q", "main")
    assert run(r, publish=pub).returncode == 0            # main...HEAD is empty
    assert run(r, "main", "feat/x", publish=pub).returncode == 1


def test_missing_publish_sh_is_a_setup_error(repo, tmp_path):
    r, _ = repo
    p = run(r, publish=tmp_path / "nope.sh")
    assert p.returncode == 2 and "publish.sh not found" in p.stderr


def test_publish_sh_without_a_grep_line_is_a_setup_error(repo, tmp_path):
    r, _ = repo
    bad = tmp_path / "bad.sh"
    bad.write_text("#!/bin/bash\necho no check here\n")
    p = run(r, publish=bad)
    assert p.returncode == 2 and "exactly one" in p.stderr


def test_unknown_base_is_a_setup_error(repo):
    r, pub = repo
    assert run(r, "no-such-branch", publish=pub).returncode == 2


def test_pattern_override(repo):
    r, _ = repo
    (r / "a.txt").write_text("othertoken\n")
    commit(r)
    p = run(r, CHECK_IDENTIFIERS_PATTERN="othertoken")
    assert p.returncode == 1 and "CHECK_IDENTIFIERS_PATTERN" in p.stdout


@pytest.mark.skipif(not REAL_PUBLISH.is_file(), reason="real publish.sh not next to this repo")
def test_real_publish_pattern_catches_a_brand_file_name(repo):
    r, _ = repo
    d = r / "themes"
    d.mkdir()
    (d / ("ed" + "spl.css")).write_text("body { color: navy }\n")
    commit(r)
    p = run(r, publish=REAL_PUBLISH)
    assert p.returncode == 1 and "name:" in p.stdout
