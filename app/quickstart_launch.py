"""The console's launcher for `scan quickstart --json --site-per-network` (P3 "Scan this network").

It follows the contract's "Launching it (S-4)" (docs/superpowers/specs/2026-11-24-quickstart-json.md):
the engine runs only as a child process, never inside the console; stdout is its own file (the one
JSON object arrives there at exit) and stderr goes to a log file, never an unread pipe (a scan can
run for hours, and a full pipe would stall the engine with its tools running). The argv is a list
built here from checked parts (R's 65ec382 §6.3), never a string and never through a shell.

This module is the seam ARCH1's `scanengine/launch.py` will take over: the manager calls `launch`
through the `QuickstartLauncher` protocol, so a test hands it a fake and the move changes no caller.

`is_engine_argv` is the one engine-identity check (M5): the manager's "is that pid an engine" and
the tests' fakes-only guard (tests/conftest.py, P3-C2-25N) both use it.
"""
import ipaddress
import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Protocol

from scanengine.run import private_mkdir, run_id_ok
from scanengine.site import NAME_RE

# The folder under the runs root where a call's files live until its site is known. It starts with
# a dot, so it never matches NAME_RE and is never taken for a site.
QUICKSTART_DIR = ".quickstart"
ENGINE_MODULE = "scanengine.cli"
ENGINE_SCRIPT = "scan"                          # the console script, pyproject.toml [project.scripts]
ENGINE_COMMANDS = ("run", "quickstart")         # the `scan` subcommands that can start a scan
TEST_FAKES = ("fake_quickstart.py", "fake_engine.py")    # tests/<name> inside this repo
# python's short flags may be joined: `-Im scanengine.cli` and `-mscanengine.cli` both run the module
_JOINED_M = re.compile(r"^-[A-Za-z]*?m(?P<module>.*)$")


REPO_ROOT = Path(__file__).resolve().parents[1]        # the engine is launched from the repo root
ENGINE_FILE = ("scanengine", "cli.py")          # the module's own file run as a script
SHELL_PUNCTUATION = "();<>|&"                   # shlex's punctuation_chars: what glues shell words
SHELL_DEPTH = 4                                 # text inside text (sh -c "sh -c '…'"): looked into this deep


def build_argv(python: str, run_id: str, *, remove: tuple[str, ...] = (), use_site: str | None = None,
               new_site: bool = False, token: str | None = None) -> list[str]:
    """The quickstart argv: `[python, -m, scanengine.cli, quickstart, --json, --site-per-network,
    --run-id, R]`, then one `--remove C` per CIDR in the order given, then `--use-site NAME` or
    `--new-site`, then `--i-am-authorised T`. No `--profile` (quickstart's own default). Every part
    is checked first; a bad one is a ValueError and nothing is built."""
    if not isinstance(run_id, str) or not run_id_ok(run_id):
        raise ValueError(f"not a run id: {run_id!r}")
    if isinstance(remove, (str, bytes)):
        raise ValueError("remove must be a sequence of CIDRs, not one string")
    remove = tuple(remove)
    for cidr in remove:
        if not isinstance(cidr, str):
            raise ValueError(f"not a CIDR: {cidr!r}")
        try:
            canonical = str(ipaddress.ip_network(cidr, strict=True))
        except ValueError as exc:
            raise ValueError(f"not a CIDR: {cidr!r}") from exc
        if canonical != cidr:                   # only the text the engine itself prints is sent
            raise ValueError(f"not a CIDR as written: {cidr!r} (the engine writes {canonical})")
    # the engine's token is lower-case hex (8 characters today, no length pinned here): nothing that could read as a flag
    if token is not None and (not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]+", token)):
        raise ValueError(f"not a token: {token!r}")
    if not isinstance(new_site, bool):
        raise ValueError(f"new_site must be a bool, got {new_site!r}")
    if use_site is not None:
        if not isinstance(use_site, str) or not NAME_RE.fullmatch(use_site):
            raise ValueError(f"not a site name: {use_site!r}")
        if new_site:
            raise ValueError("use_site and new_site are two different choices: give one")
        if token is None:
            raise ValueError("use_site needs that site's token")
    argv = [python, "-m", ENGINE_MODULE, "quickstart", "--json", "--site-per-network", "--run-id", run_id]
    for cidr in remove:
        argv += ["--remove", cidr]
    if use_site is not None:
        argv += ["--use-site", use_site]
    elif new_site:
        argv.append("--new-site")
    if token is not None:
        argv += ["--i-am-authorised", token]
    return argv


@dataclass(frozen=True)
class CallPaths:
    answer: Path        # the child's stdout: the one JSON object
    log: Path           # the child's stderr
    pid: Path           # the child's pid, the busy marker
    start: Path         # csec F8: the child's start record beside the marker (scanengine.startrecord)


def call_paths(runs_root: Path, run_id: str) -> CallPaths:
    """A call's files, in `runs_root/.quickstart/`, named by its run id."""
    if not isinstance(run_id, str) or not run_id_ok(run_id):
        raise ValueError(f"not a run id: {run_id!r}")
    base = Path(runs_root) / QUICKSTART_DIR
    return CallPaths(answer=base / f"{run_id}.json", log=base / f"{run_id}.engine.log",
                     pid=base / f"{run_id}.pid", start=base / f"{run_id}.start")


class QuickstartLauncher(Protocol):
    def __call__(self, argv: list[str], out_path: Path, log_path: Path, env: dict) -> subprocess.Popen: ...


def launch(argv: list[str], out_path: Path, log_path: Path, env: dict) -> subprocess.Popen:
    """Start the call detached in its own session (so a stop's killpg reaches every tool it spawns),
    stdout truncated into `out_path`, stderr appended to `log_path`, stdin closed, from the repo
    root, with exactly `env`. The folder is made owner-only when this call creates it (SAFE3)."""
    out_path, log_path = Path(out_path), Path(log_path)
    private_mkdir(out_path.parent, exist_ok=True)
    with open(out_path, "wb") as out, open(log_path, "ab") as log:   # Popen dups the fds
        return subprocess.Popen(argv, stdout=out, stderr=log, stdin=subprocess.DEVNULL,
                                start_new_session=True, cwd=REPO_ROOT, env=env)


def _text(item) -> str:
    """An argv item as text: str, bytes and path-likes as the OS would read them."""
    try:
        return os.fsdecode(item)
    except TypeError:
        return str(item)


def _shell_words(text: str) -> list[str]:
    """`text` as a shell reads it into words, punctuation split off (`scan run>log`, `(scan run)`,
    `cd x&&scan run`); an unbalanced quote still gives its whitespace words."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=SHELL_PUNCTUATION)
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        return text.split()


def is_engine_argv(argv: list[str], _depth: int = 0) -> bool:
    """True when `argv` would run the engine CLI, or names it:
    - the items `-m`, `scanengine.cli` next to each other anywhere (also joined short flags,
      `-Im scanengine.cli`, `-mscanengine.cli`);
    - an item that is the module's own file, `…/scanengine/cli.py` (`python scanengine/cli.py run`);
    - an item whose basename is `scan` followed by `run` or `quickstart`;
    - any of these inside an item that is shell text (`sh -c "…"`, a shell=True command), read as
      the shell would split it, punctuation included.
    The fakes' argv (`python tests/fake_quickstart.py -m scanengine.cli …`) counts too, on purpose:
    the manager's identity check must see a fake child as an engine. Erring to "engine" only ever
    blocks a start or refuses a test's launch; nothing is killed on it."""
    items = [_text(a) for a in argv]
    for i, item in enumerate(items):
        nxt = items[i + 1] if i + 1 < len(items) else None
        joined = _JOINED_M.match(item) if not item.startswith("--") else None
        if joined and (joined["module"] == ENGINE_MODULE or (joined["module"] == "" and nxt == ENGINE_MODULE)):
            return True
        if PurePath(item).parts[-2:] == ENGINE_FILE:
            return True
        if os.path.basename(item) == ENGINE_SCRIPT and nxt in ENGINE_COMMANDS:
            return True
    if _depth < SHELL_DEPTH:
        for item in items:
            if any(c.isspace() or c in SHELL_PUNCTUATION for c in item):
                words = _shell_words(item)
                if words != [item] and is_engine_argv(words, _depth + 1):
                    return True
    return False


def is_test_fake_argv(argv: list[str], cwd: str | Path | None = None) -> bool:
    """True when argv[1] is one of this repo's fake engines (tests/fake_quickstart.py,
    tests/fake_engine.py). A relative path is resolved against `cwd` (the child's working folder;
    None = this process's), as the child would resolve it."""
    if len(argv) < 2:
        return False
    script = Path(os.fsdecode(argv[1]))
    if not script.is_absolute():
        script = Path(cwd if cwd is not None else os.getcwd()) / script
    tests = REPO_ROOT / "tests"
    try:
        resolved = script.resolve()
    except (OSError, RuntimeError):
        return False
    return any(resolved == (tests / name).resolve() for name in TEST_FAKES)
