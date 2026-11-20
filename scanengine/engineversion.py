"""Which engine built a run: the git commit of this checkout, read from its own .git files (run.json `engine_commit`).

No subprocess and no network: HEAD, a loose ref, packed-refs, and a worktree's `gitdir:` / `commondir` pointers are plain files.
None outside a git checkout (an installed package carries no .git) and for anything that doesn't read as a full 40-hex sha:
an engine that can't say which commit it is says nothing rather than something wrong. A dirty tree isn't detected (that would
need `git status`); the commit is what ACC1's index compares runs by."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REF_RE = re.compile(r"^refs/[A-Za-z0-9._/-]+$")


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None


def _git_dirs(root: Path) -> tuple[Path, Path] | None:
    """(the dir holding HEAD, the common dir holding refs): the same dir in a plain checkout, two in a worktree."""
    dot = root / ".git"
    if dot.is_dir():
        return dot, dot
    text = _read(dot) if dot.is_file() else None
    if not text or not text.startswith("gitdir:"):
        return None
    gitdir = Path(text[len("gitdir:"):].strip())
    if not gitdir.is_absolute():
        gitdir = (root / gitdir)
    common = _read(gitdir / "commondir")
    return gitdir, ((gitdir / common).resolve() if common else gitdir)


def _resolve_ref(common: Path, ref: str) -> str | None:
    # a ref is a name under refs/ with no `..` part: it may not point a read outside the git dir
    if not REF_RE.fullmatch(ref) or ".." in ref.split("/"):
        return None
    loose = _read(common / ref)
    if loose is not None:
        return loose
    for line in (_read(common / "packed-refs") or "").splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1] == ref:
            return parts[0]
    return None


def engine_commit(root: Path | None = None) -> str | None:
    """The full commit sha this checkout is at, or None (see the module docstring)."""
    dirs = _git_dirs(Path(root) if root is not None else ROOT)
    if dirs is None:
        return None
    head = _read(dirs[0] / "HEAD")
    if head is None:
        return None
    sha = _resolve_ref(dirs[1], head[len("ref:"):].strip()) if head.startswith("ref:") else head
    return sha if sha and SHA_RE.fullmatch(sha) else None
