"""What a site's folder holds, what class each file is, how old each run is, which whole runs a purge
may not touch, and what one purge would therefore take: the reading half of `scan purge` (M7b
Tasks 6-8; the delete is Task 9).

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

The plan (`build_plan`) is what a dry run prints and what `--apply` re-checks: one entry per file the
site's policy ages out, carrying the rule line that selected it (`raw>90d`), the age that satisfied
it, and the size the delete re-checks before unlinking (Task 9); one line per run the keep rules hold,
rather than one per file of it; and the files this plan knows no class for, listed whatever the
operator's filters say, because the operator is owed the "we left this alone" line. `plan_hash`
covers the tree, the policy and the filters and nothing else — no timestamp, no age — so the same
tree hashes the same at two times and a promise survives the gap between the dry run and the apply.
`write_plan` leaves it as `run.json` is left: a `.tmp`, then `os.replace`.

The walk behind a plan is `_sweep`, and `retention_gap` is that same walk with no filters and only
raw kept, so the dashboard's "raw is past its keep" line and a dry run's `totals:` cannot disagree
about what is overdue in a site (Task 14, D9).
"""
import fnmatch
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path

import yaml

from scanengine.auditlog import AUDIT, ROTATED_GLOB
from scanengine.engagement import EngagementError, _engagement_path
from scanengine.run import COMPLETE, RUN_ID_RE, RunState, now_iso
from scanengine.sitelock import LOCK_FILE, print_held
from scanengine.site import Retention, Site

# Raw is a pattern first, because that is how roadmap §5 :123 defines the class: every stage's log,
# every tool's raw XML, and the half-written `.tmp` an atomic save left behind (scanengine/run.py:55).
RAW_SUFFIXES = (".xml", ".log", ".tmp")
RAW_DIRS = ("tls/", "ssh/", "winreg/", ".nxc/", ".tool-config/", ".chrome-")   # a raw tool's own working directory (plan §1)
RAW_NAMES = ("arp.txt", "naabu.json", "naabu-extra.json", "naabu-extra-fragile.json",
             "httpx.json", "nuclei.jsonl", "nuclei-pass-a.jsonl",
             "nuclei-pass-b.jsonl", "nuclei-carried.jsonl", "wazuh_agents.txt",
             "wazuh_agents.json", "tool-pgids", "engine.pid",
             "nuclei-outputs")      # NEXT 361: the guard's list of the run's nuclei -jle files
# Derived is a name list and nothing else, so a new tool's output is never deleted by accident
# (plan §1). `vulns.stale.json` is a set-aside `vulns.json` (scanengine/vulns.py:144-147) and so
# takes its class; `inventory.json` and `findings.json` are derived, not records, because
# `scan rebuild` regenerates them from this run's own raw (D3).
DERIVED_NAMES = ("hosts.json", "ports.json", "filtered.json",  # NEXT 512: ports the ports stage saw filtered
                 "versions.json", "smb.json", "winreg.json", "patch-plan.json",
                 "tls.json", "ssh.json",
                 "wazuh.json", "login.json", "web-services.json", "inventory.json", "findings.json", "diff.json",
                 "rule-stats.json",      # scanengine/rulestats.py: `scan rebuild` rewrites it (E9)
                 "accuracy.json",        # scanengine/accuracy.py: `scan validate` rewrites it from inventory + truth
                 # `scan validate --site S --all`, at the site's top level: it belongs to no run, so a purge keeps
                 # it with the NO_AGE reason (never planned, never "unclassified"); --all rewrites it
                 "accuracy-index.json",
                 "vulns.json", "vulns.stale.json", "analyst.json", "analyst.md", "analyst.raw.txt",
                 "analyst.status")
# What nothing can rebuild (D3). NEXT 209(a) (NEXT 168 R8): the technical annex (scanengine/report.py ANNEX_HTML, ANNEX_PDF) is
# written beside the report from the same context, so it ages out with it; test_purge_plan pins every page the report writes here
RECORD_NAMES = ("run.json", "report.html", "report.pdf", "annex.html", "annex.pdf")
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
              now: datetime, check_print: bool = False) -> dict[str, str]:
    """{run id: the reason a whole run is never touched}, for the runs `run_dirs` enumerated. The
    rules, in order; the first that applies decides the reason, and that reason is the line the dry
    run prints:

    1. `running` — its `run.json` says so, or its `engine.pid` is a live process, or (`check_print`, which
       only a caller holding the site exclusive passes: `build_plan`) a print lock is held on its folder, as it
       is by a browser that outlived its engine. Never deleted at any age (D1), and the pid is what decides
       when the two disagree.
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
        writing = ((r.state is not None and r.state.state == "running") or _engine_alive(here)
                   or (check_print and print_held(here)))          # a browser outliving its engine still writes (NEXT 109)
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


# --- the plan (Task 8): what one purge would take, what it left alone, and the hash of both -------

# The three classes a policy can age out, each with the `retention:` knob that says how long it is
# kept (scanengine/site.py:137-148). A knob of None is "never purge this class", which is a keep
# reason and not an age, and it is the product default for records (D3).
CLASS_DAYS = {"raw": "raw_days", "derived": "derived_days", "record": "record_days"}
# The filters `scan purge` passes through (Task 11). Read with `.get` and stored normalised, so an
# absent key and an explicit None are the same "no filter" to a plan and to its hash.
FILTER_KEYS = ("older_than_days", "class", "run")
RUN_CLASS = "run"             # a whole protected run's `kept` line: the folder, not one of its files
NO_AGE = "not part of a run folder, so this plan has no age to measure it by"
NEVER_KEPT = "{cls} is never purged"        # this site's policy gives that class no age at all
NO_RUN_JSON = "run {run_id} has no readable run.json in site {site}"


@dataclass(frozen=True)
class Entry:
    """One file a purge would take. `site_rel` is the path relative to the site dir, so a run
    folder's file is `20261113_133041/ports.xml` and a site-level engine log is
    `.20261113_133041.engine.log`, its `run_id` read out of its own name; two runs' `ports.xml` are
    two entries. `size_bytes` is what the delete re-checks before it unlinks (Task 9), `rule` is the
    line the dry run prints (`raw>90d`), `age_days` the age that satisfied it."""
    site_rel: str
    run_id: str | None
    cls: str
    size_bytes: int
    rule: str
    age_days: int


@dataclass(frozen=True)
class Kept:
    """One line under the dry run's `kept:` heading: something the plan refused to touch. Either a
    whole run the keep rules hold — `site_rel` is then the run folder, `cls` is `run`, and the run
    gets one line rather than one per file of it, engine log included — or a single file whose class
    this site's policy never purges. A file that is simply not due yet is neither of these: it is
    nothing."""
    site_rel: str
    cls: str
    reason: str


@dataclass(frozen=True)
class Plan:
    """One purge's whole answer, as the dry run prints it and `--apply` re-checks it: the entries,
    sorted by `site_rel`; what was refused, and why; the files this plan knows no class for; and the
    hash of the tree, the policy and the filters. `filters` is the normalised filter triple, so a
    plan reads back out of its own plan file unchanged."""
    site: str
    policy: Retention
    filters: dict
    entries: list[Entry]
    kept: list[Kept]
    unclassified: list[str]
    plan_hash: str


def _log_run_id(name: str) -> str | None:
    """The run id out of a site-level engine log's name: the id's own body between the leading dot
    and the fixed tail, the name app/manager.py:256 writes and :381 reads back."""
    got = name.removeprefix(".").removesuffix(".engine.log")
    return got if RUN_ID_RE.fullmatch(got) else None


def _belongs_to(rel: str) -> tuple[str | None, bool]:
    """(the run this site-relative file belongs to, whether it is that run's site-level engine log).
    A run folder's file is led by its run id; an engine log names its run inside its own name, so it
    shares that run's protection while ageing by itself (D2); a stray beside the run folders belongs
    to no run, so it has no age, and a file with no age can only ever be kept."""
    head, sep, _ = rel.partition("/")
    if sep and RUN_ID_RE.fullmatch(head):
        return head, False
    if ENGINE_LOG_RE.fullmatch(rel):
        return _log_run_id(rel), True
    return None, False


def _own_age(run_id: str, now: datetime) -> int:
    """How old a site-level engine log is, from its own id: the run folder it belongs to may already
    be gone, and an age read from an id is never negative."""
    return max(0, (now - _aware(run_id_time(run_id))).days)


def _sweep(site_dir: Path, runs: list[RunDir], held: dict[str, str], *, policy: Retention,
           want: dict, at: datetime) -> tuple[list[Entry], list[Kept], list[str]]:
    """The one walk `build_plan` and `retention_gap` share: every file `site_files` will hand over,
    classified, aged and weighed against this policy and these filters, so a file is overdue for one
    reader exactly when it is overdue for the other.

    `want` is the normalised filter triple (`FILTER_KEYS`, all three keys present); `held` is the
    `protected` answer for the same `runs` at the same `at`, and a held run contributes nothing here
    at all — its own `kept` line is the caller's to write, because a whole folder is one line. The
    size of an entry is one `stat`, never a read and never a hash: the point of the walk being shared
    is that the dashboard can afford to do it on a page load."""
    entries, kept, unclassified = [], [], []
    ages = {r.id: r.age_days for r in runs}
    for rel, path in site_files(site_dir):
        cls = classify(rel)
        run_id, is_log = _belongs_to(rel)
        if cls == "unclassified":
            unclassified.append(rel)             # kept, and printed, whatever the filters say (D2)
            continue
        if run_id in held:
            continue                             # the whole run is kept, and named once, by the caller
        days = getattr(policy, CLASS_DAYS[cls])
        if days is None:
            kept.append(Kept(site_rel=rel, cls=cls, reason=NEVER_KEPT.format(cls=cls)))
            continue
        if is_log:
            age = _own_age(run_id, at)           # belongs to that run, ages by its own id
        elif run_id in ages:
            age = ages[run_id]
        else:
            kept.append(Kept(site_rel=rel, cls=cls, reason=NO_AGE))
            continue
        floor = days if want["older_than_days"] is None else max(days, want["older_than_days"])
        if age < floor:
            continue
        if want["class"] is not None and cls != want["class"]:
            continue
        if want["run"] is not None and run_id != want["run"]:
            continue
        entries.append(Entry(site_rel=rel, run_id=run_id, cls=cls, size_bytes=path.stat().st_size,
                             rule=f"{cls}>{days}d", age_days=age))
    return entries, kept, unclassified


def build_plan(site: Site, site_dir: Path, *, policy: Retention, filters: dict,
               now: datetime) -> Plan:
    """The plan one `scan purge` of this site would carry out, read from disk at `now`, touching
    nothing.

    A file becomes an entry when its class has an age (its `*_days` is not None), its run's age — or,
    for a site-level engine log, its own age from its own id — has reached that age, its run is not
    one the keep rules hold, and the operator's filters allow it. `older_than_days` is a floor on top
    of the class age, never a widening of it, so `0` adds nothing and a large number only narrows.
    `class` and `run` say which files are looked at at all: an unlisted class contributes no entries,
    and a `run` takes that folder plus the engine log that belongs to it.

    What the plan refuses is listed whether or not a filter excludes it, because the operator is owed
    the "we left this alone" line: a held run, once for the whole folder, a file whose class this
    site's policy never purges, and every unclassified file. A `run` naming a folder whose `run.json`
    cannot be read is a refusal rather than an empty plan — the keep rules hold that run whole anyway
    (rule 5), so silence there would read as "nothing to do"; Task 11 prints the line and exits 2.

    The age an entry carries is the one that selected it, and neither the age nor `now` is in the
    hash, so a dry run and an apply a day apart over an unchanged tree agree."""
    at = _aware(now)
    want = {k: filters.get(k) for k in FILTER_KEYS}
    runs = run_dirs(site_dir, now=at)
    named = [r for r in runs if r.id == want["run"]]
    if want["run"] is not None and (not named or named[0].state is None):
        raise ValueError(NO_RUN_JSON.format(run_id=want["run"], site=site.name))
    held = protected(site_dir, runs, site=site, now=at, check_print=True)   # the caller holds the site exclusive
    entries, kept, unclassified = _sweep(site_dir, runs, held, policy=policy, want=want, at=at)
    for run_id, reason in held.items():
        kept.append(Kept(site_rel=run_id, cls=RUN_CLASS, reason=reason))
    plan = Plan(site=site.name, policy=policy, filters=want,
                entries=sorted(entries, key=lambda e: e.site_rel),
                kept=sorted(kept, key=lambda k: k.site_rel),
                unclassified=sorted(unclassified), plan_hash="")
    _assert_plan(plan)
    return replace(plan, plan_hash=plan_hash(plan))


def retention_gap(site: Site, site_dir: Path, *, policy: Retention,
                  now: datetime) -> dict | None:
    """What the dashboard says about this site's raw: `{"runs": n, "files": n, "bytes": n,
    "raw_days": d}` for the raw that is past this site's own keep, or None when there is none of it.

    This is `build_plan`'s raw half and nothing more — the same `run_dirs`, the same `protected`, the
    same `_sweep` with no operator filters — because the page's numbers and `scan purge`'s `totals:`
    line have to be the same numbers (Task 14, D9). Only raw is counted: it is the class that grows
    without anyone noticing, the one the notice nudges about, and the one that never has to be
    regenerated to be missed. A site whose `raw_days` is None never purges raw at all, so nothing of
    it can be overdue and no walk is taken for it.

    Cost is one directory walk, one `stat` per candidate and a `run.json` read per run — no file body
    opened, nothing hashed — which is what makes it honest to do on every page load (open issue 5).
    A site with no run folders has no raw to report either, and answers None like any other site with
    nothing overdue."""
    if policy.raw_days is None:
        return None                              # this site never purges raw, so raw is never overdue
    at = _aware(now)
    runs = run_dirs(site_dir, now=at)
    held = protected(site_dir, runs, site=site, now=at)
    entries, _, _ = _sweep(site_dir, runs, held, policy=policy,
                           want={k: None for k in FILTER_KEYS}, at=at)
    overdue = [e for e in entries if e.cls == "raw"]
    if not overdue:
        return None
    return {"runs": len({e.run_id for e in overdue}), "files": len(overdue),
            "bytes": sum(e.size_bytes for e in overdue), "raw_days": policy.raw_days}


def _assert_plan(plan: Plan) -> None:
    """The invariants a plan has to satisfy before anyone prints a line of it or deletes a byte of it:
    a site-relative path with no `..` and no leading `/`, either a site-level engine log or something
    at least two segments deep whose first segment is a run id, of a class a policy can age out and
    never `never`, naming a run that is a run id.

    The depth is not capped: `classify` is pattern-first and `site_files` walks a whole run folder, so
    a stage's own working directory two folders down (`20261113_133041/.nxc/certs/notary.pem`) is an
    ordinary raw candidate, and a rule that admitted three segments and refused four would abort a
    purge over a folder the engine wrote. A run id as the first segment is what makes a path this
    site's, whatever follows it.

    A failure here is a bug in this module, and a bug is refused like any other refusal: a ValueError,
    which `cli.py` answers with one line and exit 2. A bare `assert` was worse than a traceback —
    under `python -O` it was no check at all, and a plan that promised somebody else's bytes would
    have gone out the door."""
    for e in plan.entries:
        parts = e.site_rel.split("/")
        shaped = (len(parts) >= 2 and RUN_ID_RE.fullmatch(parts[0])
                  or len(parts) == 1 and ENGINE_LOG_RE.fullmatch(e.site_rel))
        if not (".." not in parts and not e.site_rel.startswith("/") and shaped
                and e.cls in CLASS_DAYS and classify(e.site_rel) != "never"
                and (e.run_id is None or RUN_ID_RE.fullmatch(e.run_id))):
            raise ValueError(f"purge plan invariant broken: {e.site_rel}")


def plan_hash(plan: Plan) -> str:
    """What this plan promises, hashed: the site, the policy, the filters and every entry as
    `[site_rel, class, size]` — the payload style of a signed approval
    (scanengine/engagement.py:217-236), so the same bytes hash the same way. `now` is not in it and
    no `age_days` is, so an unchanged tree hashes identically at two times, while one more file, one
    changed size, one moved policy number or one different filter changes it: that is the promise
    `--apply` re-checks before it deletes anything (roadmap §5 :141-142, Task 12)."""
    payload = {"version": 1, "site": plan.site, "policy": asdict(plan.policy),
               "filters": plan.filters,
               "entries": sorted([e.site_rel, e.cls, e.size_bytes] for e in plan.entries)}
    return hashlib.sha256(json.dumps(payload, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def write_plan(site_dir: Path, plan: Plan) -> Path:
    """The plan as the file `--apply` will re-check: `site_dir/.purge-plan.json`, written by
    `os.replace` of a `.tmp` (the pattern of scanengine/run.py:54-57), so a crash leaves the previous
    plan or this one and never half of either. `ts` says when the dry run ran and is not hashed; the
    file itself is a `never` file, so writing it changes no entry and no hash."""
    f = site_dir / PLAN_FILE
    doc = {"site": plan.site, "plan_hash": plan.plan_hash, "ts": now_iso(),
           "policy": asdict(plan.policy), "filters": plan.filters,
           "entries": [asdict(e) for e in plan.entries]}
    tmp = f.with_name(f.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    os.replace(tmp, f)
    return f
