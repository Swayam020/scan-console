"""run.json records which engine built a run (`engine_commit`), read from the checkout's own .git files: no subprocess, no
network, None outside a git checkout (an installed package) or when .git can't be read. ACC1's index quotes it per run."""
from pathlib import Path

from scanengine import engineversion

SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER = "fedcba9876543210fedcba9876543210fedcba98"


def repo(tmp_path: Path, head: str) -> Path:
    (tmp_path / ".git" / "refs" / "heads").mkdir(parents=True)
    (tmp_path / ".git" / "HEAD").write_text(head)
    return tmp_path


def test_a_branch_checkout_gives_the_branch_tip(tmp_path):
    root = repo(tmp_path, "ref: refs/heads/main\n")
    (root / ".git" / "refs" / "heads" / "main").write_text(SHA + "\n")
    assert engineversion.engine_commit(root) == SHA


def test_a_packed_ref_is_read_when_the_loose_ref_is_absent(tmp_path):
    root = repo(tmp_path, "ref: refs/heads/feat/x\n")
    (root / ".git" / "packed-refs").write_text(f"# pack-refs with: peeled fully-peeled sorted\n{OTHER} refs/heads/main\n"
                                               f"{SHA} refs/heads/feat/x\n^{OTHER}\n")
    assert engineversion.engine_commit(root) == SHA


def test_a_detached_head_is_its_own_commit(tmp_path):
    assert engineversion.engine_commit(repo(tmp_path, SHA + "\n")) == SHA


def test_a_worktree_reads_head_from_its_gitdir_and_refs_from_the_common_dir(tmp_path):
    main_git = tmp_path / "main" / ".git"
    wt_git = main_git / "worktrees" / "wt"
    wt_git.mkdir(parents=True)
    (main_git / "refs" / "heads").mkdir(parents=True)
    (main_git / "refs" / "heads" / "feat-y").write_text(SHA + "\n")
    (wt_git / "HEAD").write_text("ref: refs/heads/feat-y\n")
    (wt_git / "commondir").write_text("../..\n")
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / ".git").write_text(f"gitdir: {wt_git}\n")
    assert engineversion.engine_commit(wt) == SHA


def test_no_git_checkout_is_none(tmp_path):
    assert engineversion.engine_commit(tmp_path) is None


def test_garbage_is_none_never_a_crash(tmp_path):
    assert engineversion.engine_commit(repo(tmp_path, "not a ref\n")) is None
    root = tmp_path / "b"
    root.mkdir()
    repo(root, "ref: refs/heads/../../../../etc/passwd\n")      # a ref may not leave the git dir
    assert engineversion.engine_commit(root) is None
    root2 = tmp_path / "c"
    root2.mkdir()
    repo(root2, "ref: refs/heads/main\n")
    (root2 / ".git" / "refs" / "heads" / "main").write_text("xyz\n")
    assert engineversion.engine_commit(root2) is None


def test_this_checkout_reports_a_full_sha_or_none():
    got = engineversion.engine_commit()
    assert got is None or (len(got) == 40 and all(c in "0123456789abcdef" for c in got))
