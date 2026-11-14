"""What a site's folder holds, what class each file is, how old each run is, and which whole runs a
purge may not touch: the reading half of `scan purge` (M7b Tasks 6-7; the plan is Task 8, the delete
Task 9).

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

The keep rules (`protected`) read exactly what this module read, and they keep a whole run — every
file of its folder, whatever its class or its age — while its engine is still writing, while its
engagement holds it, while the site's `keep_last` quota reaches it, while a run that survives still
names it as its diff baseline or the source it carried web findings from, and whenever its
`run.json` cannot be read at all.
"""
import fnmatch
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml

from scanengine.auditlog import AUDIT, ROTATED_GLOB
from scanengine.engagement import EngagementError, _engagement_path
from scanengine.run import COMPLETE, RUN_ID_RE, RunState
from scanengine.sitelock import LOCK_FILE
from scanengine.site import Site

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


# --- the keep rules (Task 7): the whole runs a purge may not touch -------------------------------

# The reasons, in the order the rules are weighed; the first that applies decides the line a dry run
# prints for that run. A run listed under any of them contributes no entries to the plan at all.
RUNNING = "running"                     # rule 1: the state word, which is the whole reason
UNREADABLE_RUN = "unreadable run.json"  # rule 5: what app/views.py prints as "unreadable run"
HELD = "legal_hold in engagement {eid}"         # rule 2: a strict `true` in the approval
NOT_A_BOOL = HELD + " is not true or false"     # ... and one written as neither true nor false
NOT_READABLE = "engagement {eid} not readable"  # ... and an approval that is gone or unreadable
BASELINE = "baseline of"                # rule 4, with the referring run's id after it
# Rule 2's answer for a run no approval could ever have covered: said for a run that is otherwise
# selected (Task 8), so it is a reason a dry run gives, never one that keeps a run whole.
NO_ENGAGEMENT = "no engagement recorded, so no legal hold"
ENGINE_PID = "engine.pid"               # raw by name above; scanengine/cli.py:210 writes it


def _pid_alive(pid: int) -> bool:
    """Signal 0, the question app/manager.py:83-89 asks: only `no such process` says an engine is
    gone, because a purge may not be permitted to look at another user's process at all."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _engine_alive(run_dir: Path) -> bool:
    """Rule 1's other half, the read-and-probe of app/manager.py:482-488: no pid file, a pid that is
    not a number, and a pid that was reaped all prove nothing, while a live one says this run is
    still being written — whatever its `run.json` says about it (D1)."""
    try:
        pid = int((run_dir / ENGINE_PID).read_text().strip())
    except (OSError, ValueError):
        return False
    return _pid_alive(pid)


def _legal_hold(site: Site, eid: str | None) -> str | None:
    """Rule 2: why this run's approval holds it, or None when nothing holds it.

    The hold is read from the raw YAML document and never through `load_engagement`, and that is
    necessary rather than tidy: the loader refuses a file whose recomputed checksum differs
    (scanengine/engagement.py:186-192), while that checksum covers only the fields `_engagement`
    reads (:217-236) — a `legal_hold:` key changes no hash, so a hold outlives an edit that makes
    the whole file stale, and losing it along with the refusal would purge data an approval still
    covers. Strict `true` holds and strict `false` releases; any other value, and any approval that
    cannot be read, holds the run too, because a hold nobody can read is not a hold that was
    lifted. A run that recorded no approval at all (D10: `engagement` is None or "", run.py:41, an
    M1 or an imported run) could never have had one, and `NO_ENGAGEMENT` says why it is not held.
    """
    if not eid:
        return None
    try:
        f = _engagement_path(site, eid)                  # the one path rule, engagement.py:170-174
    except EngagementError:                              # an id that could not name an approval
        return NOT_READABLE.format(eid=eid)
    try:
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError):         # gone, or not a YAML document at all
        return NOT_READABLE.format(eid=eid)
    if not isinstance(doc, dict):                        # a document that is a list or a word
        return NOT_READABLE.format(eid=eid)
    if "legal_hold" not in doc:                          # an ordinary approval holds nothing
        return None
    hold = doc["legal_hold"]
    if hold is True:
        return HELD.format(eid=eid)
    if hold is False:
        return None
    return NOT_A_BOOL.format(eid=eid)


def _keep_last(runs: list[RunDir], keep_last: int) -> dict[str, str]:
    """Rule 3: the newest `keep_last` runs of each profile, so a purge can never leave a site with
    nothing to look at. The quota is one per profile, so a busy quick profile cannot crowd a site's
    full runs out, and only a complete run fills a place: `done`, `partial` and `imported` all
    finished with their artefacts (D4), while a `stopped` or `interrupted` run holds nothing worth
    reading and so makes the room (D1). Newest = greatest id, as app/console.py:57-63 lists them."""
    by_profile: dict[str, list[str]] = {}
    for r in runs:
        if r.state is not None and r.state.state in COMPLETE:
            by_profile.setdefault(r.state.profile, []).append(r.id)
    out: dict[str, str] = {}
    for profile, ids in by_profile.items():
        for run_id in sorted(ids, reverse=True)[:keep_last]:
            out[run_id] = f"keep_last {keep_last} of profile {profile}"
    return out


def _json(path: Path):
    """A run file as parsed JSON, or None for one that is gone or will not parse: a keep rule that
    cannot read a reference reads it as nothing, only ever looking for a reason to keep."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _json_objects(path: Path) -> list:
    """A JSONL file's objects: a line that will not parse says nothing, and so does no file."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return []
    out = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _an_id(value) -> str | None:
    """A reference as a run id, or None: a name the engine could not have written names no run."""
    return value if isinstance(value, str) and RUN_ID_RE.fullmatch(value) else None


def _references(site_dir: Path, run: RunDir) -> set[str]:
    """The other runs whose files this run still reads, the only four places the engine writes one:
    `diff.json`'s `previous` (scanengine/analyse.py:60-64), the baseline a compare page diffs
    against; the web stage's `counts["carried_from"]` in `run.json` (scanengine/stages/web.py:213),
    `web-services.json`'s `checked_in` / `carried_from` (scanengine/webcarry.py:404-415) and a
    `nuclei-carried.jsonl` `carried_from` tag (:400), the three records of where carried web
    findings came from. This run's own id is no reference, and an unreadable artefact names none."""
    here = site_dir / run.id
    named = []
    doc = _json(here / "diff.json")
    if isinstance(doc, dict):
        named.append(doc.get("previous"))
    stage = run.state.stages.get("web") if run.state is not None else None
    if stage is not None and isinstance(stage.counts, dict):
        named.append(stage.counts.get("carried_from"))
    services = _json(here / "web-services.json")
    if isinstance(services, dict):
        for record in services.values():
            if isinstance(record, dict):
                named += [record.get("checked_in"), record.get("carried_from")]
    for line in _json_objects(here / "nuclei-carried.jsonl"):
        if isinstance(line, dict):
            named.append(line.get("carried_from"))
    return {i for i in (_an_id(v) for v in named) if i is not None and i != run.id}


def protected(site_dir: Path, runs: list[RunDir], *, site: Site,
              now: datetime) -> dict[str, str]:
    """{run id: the reason a whole run is never touched}, for the runs `run_dirs` enumerated. The
    rules, in order; the first that applies decides the reason, and that reason is the line the dry
    run prints:

    1. `running` — its `run.json` says so, or its `engine.pid` is a live process. Never deleted at
       any age (D1), and the pid is what decides when the two disagree.
    2. `legal_hold` — the approval this run recorded holds it (`_legal_hold`).
    3. `keep_last` — the newest runs of its own profile that the site's quota keeps.
    4. `baseline of <run>` — a run a surviving run still names as its diff baseline or its carry
       source. Collected as a **fixed point**, because a reference from a run whose every file is on
       this plan protects nobody (roadmap §5 :133-135, "until that newer run is itself purged"), and
       a pass can only add protections, so the loop ends with at most one pass per run.
    5. `unreadable run.json` — a folder whose record cannot be read is kept, not deleted: it is also
       what a folder becomes once a record purge has taken its `run.json` (Task 9's husk rule).

    Nothing is written and nothing is deleted here, so a run this lists contributes no entries to a
    plan, files and all. A run it does not list is a candidate, and the dry run says why it is not
    held: `NO_ENGAGEMENT` for one that recorded no approval, and each file's class and age for the
    rest (Task 8). `now` is the instant `run_dirs` was given: the rules read the ages off the
    RunDirs, so it is taken here only to pin a call to that one instant."""
    kept: dict[str, str] = {}
    for r in runs:
        here = site_dir / r.id               # the folder as this site's, not as the RunDir names it
        writing = (r.state is not None and r.state.state == "running") or _engine_alive(here)
        if writing:
            kept[r.id] = RUNNING                                      # rule 1
        elif r.state is None:
            # rule 5, before the hold: a run whose record cannot be read records no approval either
            kept[r.id] = UNREADABLE_RUN
        else:
            held = _legal_hold(site, r.engagement)                    # rule 2
            if held is not None:
                kept[r.id] = held
    for run_id, reason in _keep_last(runs, site.retention.keep_last).items():
        kept.setdefault(run_id, reason)                               # rule 3
    ids = {r.id for r in runs}
    while True:                                                       # rule 4, to its fixed point
        added = False
        # newest referrer first: it is the one whose diff and carries are live today, and a run it
        # protects is older still, so it is read for its own references in this same pass
        for r in sorted(runs, key=lambda each: each.id, reverse=True):
            if r.id not in kept:
                continue
            for src in _references(site_dir, r):
                if src in ids and src not in kept:
                    kept[src] = f"{BASELINE} {r.id}"
                    added = True
        if not added:
            return kept
