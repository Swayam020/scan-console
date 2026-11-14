"""What a site's folder holds, what class each file is, and how old each run is: the reading half of
`scan purge` (M7b Task 6; the keep rules are Task 7, the plan Task 8, the delete Task 9).

Every path here is site-relative and POSIX-shaped — `20261113_133041/tls/192.0.2.1_443.log`,
`.20261113_133041.engine.log` (app/manager.py:256), `audit.jsonl` — because that is what a plan line
and an audit line name, and the only form in which two runs' `ports.xml` are two entries.

Classification is pattern-first (D2, plan §1): a file is **raw** by pattern or by the raw name list,
**derived** or **record** only by an explicit name, and anything else is **unclassified** — a file
this plan has never heard of is kept, and printed, never purged. The audit log and its rotations,
the site lock, the plan file and the trash are **never** touched: the never rule is also the skip
rule, so `site_files` hands back nothing a purge may not put on its plan.

Age comes from the run id and `run.json`, and from nothing else (D10) — never `st_mtime`, so a tree
copied or restored with `cp -a` ages exactly as the original did. The basis is the **latest** of the
three sources, so every odd stamp errs towards keeping: a bogus future `started` (an import-harness
run's is caller-supplied, scanengine/cli.py:359-361) protects the run instead of purging a week of
raw, and a bogus ancient one cannot purge today's.
"""
import fnmatch
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from scanengine.auditlog import AUDIT, ROTATED_GLOB
from scanengine.run import RUN_ID_RE, RunState
from scanengine.sitelock import LOCK_FILE

# Raw is a pattern first, because that is how roadmap §5 :123 defines the class: every stage's log,
# every tool's raw XML, and the half-written `.tmp` an atomic save left behind (scanengine/run.py:55).
RAW_SUFFIXES = (".xml", ".log", ".tmp")
RAW_DIRS = ("tls/", "ssh/", ".nxc/")      # a raw tool's own working directory (plan §1)
RAW_NAMES = ("arp.txt", "naabu.json", "httpx.json", "nuclei.jsonl", "nuclei-pass-a.jsonl",
             "nuclei-pass-b.jsonl", "nuclei-carried.jsonl", "wazuh_agents.txt",
             "wazuh_agents.json", "tool-pgids", "engine.pid")
# Derived is a name list and nothing else, so a new tool's output is never deleted by accident
# (plan §1). `vulns.stale.json` is a set-aside `vulns.json` (scanengine/vulns.py:144-147) and so
# takes its class; `inventory.json` and `findings.json` are derived, not records, because
# `scan rebuild` regenerates them from this run's own raw (D3).
DERIVED_NAMES = ("hosts.json", "ports.json", "versions.json", "smb.json", "tls.json", "ssh.json",
                 "wazuh.json", "web-services.json", "inventory.json", "findings.json", "diff.json",
                 "vulns.json", "vulns.stale.json", "analyst.json", "analyst.md", "analyst.raw.txt",
                 "analyst.status")
RECORD_NAMES = ("run.json", "report.html", "report.pdf")     # what nothing can rebuild (D3)
PLAN_FILE = ".purge-plan.json"          # what a dry run writes and `--apply` re-checks (Task 8)
TRASH = ".trash"                        # the site's own trash, filled by a purge (Task 10)
# Never purged: the audit log and every rotation of it (global constraint 4), the lock that keeps a
# purge and a scan apart, the plan file itself, and the trash.
NEVER_NAMES = (AUDIT, LOCK_FILE, PLAN_FILE)
NEVER_GLOBS = (ROTATED_GLOB,)
# `.<run id>.engine.log`: the id's own body from RUN_ID_RE (run.py:13) between a dot and the fixed
# tail, the name app/manager.py:256 writes and :381 reads back. Raw, and it belongs to that run. The
# anchors are what make it the exact name, so a `.bak` of it is not raw but unclassified.
ENGINE_LOG_RE = re.compile(r"^\.\d{8}_\d{6}(?:-\d+)?\.engine\.log$")

AGE_BASIS_STAMPS = ("started", "finished")     # run.py:31 and :39, in the order they are weighed


@dataclass(frozen=True)
class RunDir:
    """One run folder as a purge sees it: what it is, how old it is, and which of the three sources
    said so. `state` is None for a folder with no readable `run.json`: a purge must still see it
    (Task 7 keeps it), and its age then comes from its id alone."""
    id: str
    dir: Path
    state: RunState | None
    profile: str | None
    engagement: str | None
    age_days: int
    age_basis: str


def run_id_time(run_id: str) -> datetime:
    """The id's own 15 characters as local wall time. A `-2` collision suffix (run.py:71-79) reads
    its base id, so it ages exactly as the run it collided with does."""
    return datetime.strptime(run_id[:15], "%Y%m%d_%H%M%S")


def _without_run_id(rel: str) -> str:
    """`20261113_133041/tls/x.log` as `tls/x.log`. The raw-directory and never rules read the path
    after the run id, so a run folder's file classifies as itself and not as a stray."""
    head, sep, rest = rel.partition("/")
    return rest if sep and RUN_ID_RE.fullmatch(head) else rel


def _never(path: str, name: str) -> bool:
    """The audit log, its rotations, the lock, the plan, and anything under the trash."""
    return (name in NEVER_NAMES or any(fnmatch.fnmatchcase(name, g) for g in NEVER_GLOBS)
            or path == TRASH or path.startswith(TRASH + "/"))


def _raw(path: str, name: str) -> bool:
    return (name.endswith(RAW_SUFFIXES) or path.startswith(RAW_DIRS) or name in RAW_NAMES
            or bool(ENGINE_LOG_RE.fullmatch(name)))


def classify(rel: str) -> str:
    """`raw` | `derived` | `record` | `unclassified` | `never` for a site-relative POSIX path. A run
    folder's file may also be given run-relative (`tls/x.log`): a leading run id is read off first,
    so both forms give one answer. Never (rule 1) is weighed before anything, and the two explicit
    name lists (rules 2-3) before the raw patterns, so a name this plan knows outranks a suffix:
    `run.json.tmp` is a record's half-written bytes and so raw, `analyst.raw.txt` derived."""
    path = _without_run_id(rel)
    name = path.rsplit("/", 1)[-1]
    if _never(path, name):
        return "never"
    if name in RECORD_NAMES:
        return "record"
    if name in DERIVED_NAMES:
        return "derived"
    if _raw(path, name):
        return "raw"
    return "unclassified"                       # kept, and printed (D2)


def _aware(value: datetime) -> datetime:
    """A purge compares offset-aware times, so a naive one is read as local wall time rather than
    raising where it meets `now`."""
    return value if value.tzinfo else value.astimezone()


def _stamp(value) -> datetime | None:
    """An offset-aware ISO stamp of the shape run.py:67-68 writes, or None for a missing stamp and
    for one that will not parse: an unreadable stamp says nothing, it ages nothing out."""
    try:
        return _aware(datetime.fromisoformat(value))
    except (TypeError, ValueError):
        return None


def _age_basis(run_id: str, state: RunState | None) -> tuple[datetime, str]:
    """The latest of the id, `started` and `finished` (D10), with the name of the winner: an age can
    only shrink against the id, so a wrong stamp keeps data rather than deleting it."""
    best, basis = _aware(run_id_time(run_id)), "run_id"
    for name in AGE_BASIS_STAMPS:
        got = _stamp(getattr(state, name, None)) if state is not None else None
        if got is not None and got > best:
            best, basis = got, name
    return best, basis


def _state(run_dir: Path) -> RunState | None:
    """The folder's `run.json`, or None: missing, half-written and corrupt all read the same way, and
    a purge that cannot read a run still has to see it (the load errors diff.py:91 swallows)."""
    try:
        return RunState.load(run_dir)
    except (ValueError, TypeError, KeyError, OSError):
        return None


def run_dirs(site_dir: Path, *, now: datetime | None = None) -> list[RunDir]:
    """The site's run folders, oldest id first: a name `RUN_ID_RE` fullmatches, a real directory, not
    a symlink, resolving inside this site — the three checks scanengine/diff.py:84-87 applies,
    without that file's extra demand for `inventory.json` + `run.json` (`diff.py:87`), because a
    purge has to see a run whose derived files already went and one whose `run.json` will not load.
    `now` is the age's reference time, defaulting to this moment."""
    if not site_dir.is_dir():
        return []
    root = site_dir.resolve()
    at = _aware(now) if now is not None else datetime.now().astimezone()
    found = []
    for entry in sorted(site_dir.iterdir(), key=lambda p: p.name):
        # a symlinked run folder is not a run: it would let one folder stand for another's bytes
        if not RUN_ID_RE.fullmatch(entry.name) or entry.is_symlink() or not entry.is_dir():
            continue
        if entry.resolve().parent != root:
            continue
        state = _state(entry)
        basis, age_basis = _age_basis(entry.name, state)
        found.append(RunDir(id=entry.name, dir=entry, state=state,
                            profile=state.profile if state else None,
                            engagement=state.engagement if state else None,
                            # an age is never negative: a future stamp protects, it says nothing else
                            age_days=max(0, (at - basis).days), age_basis=age_basis))
    return found


def _regular_files(root: Path, *, top_only: bool = False) -> list[Path]:
    """Regular files under `root`, a symlink included by neither reading of it; `top_only` looks at
    `root`'s own entries and never descends. Sorted, so an enumeration repeats."""
    if top_only:
        return [p for p in sorted(root.iterdir()) if p.is_file() and not p.is_symlink()]
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        here = Path(dirpath)
        found += [p for name in sorted(filenames) for p in [here / name]
                  if p.is_file() and not p.is_symlink()]
    return found


def site_files(site_dir: Path) -> list[tuple[str, Path]]:
    """Every file a purge may plan: the site's own top-level files, and the files of every run folder
    `run_dirs` enumerates, each keyed by its site-relative POSIX path — so two runs' `ports.xml` are
    two entries and a site-level engine log sits beside them under its own name. A `never` file is
    skipped here rather than flagged: an audit log, a rotation, the lock, the plan and the trash are
    not candidates, and neither is a symlink, which is not a regular file and so is kept. An absent
    site dir simply has nothing, so a caller needs no existence check of its own."""
    if not site_dir.is_dir():
        return []
    found = []
    for base in (site_dir, *(r.dir for r in run_dirs(site_dir))):
        for path in _regular_files(base, top_only=base == site_dir):
            rel = path.relative_to(site_dir).as_posix()
            if classify(rel) != "never":
                found.append((rel, path))
    return found
