"""`scanengine/purge_delete.py`: the delete half of `scan purge` (M7b Tasks 9-10).

`check` answers one question about one planned file, and answers it before a single byte goes: may
these exact bytes go? `os.lstat` must succeed and say a regular file — a symlink fails the `S_ISREG`
test on the *lstat*, so a link is never followed, the same stance as `scanengine/site.py:69-73` and
the `O_NOFOLLOW` open of `scanengine/grammar.py:356-357`; `st_nlink == 1`, because a second name for
those bytes, one of them outside this site, keeps them; the realpath inside the site, because a path
is not a location and `<run id>/../` is somebody else's file; and `st_size` equal to the size the
plan promised, because the tree may have moved since the dry run. Any failure keeps the file, printed,
counted and audited under its keep reason (one `purge_keep` line, the reason where a `purge` line has
its hash): a plan covers one set of bytes, and keeping is the only answer that never deletes bytes
nobody hashed.

`apply` works the plan deepest path first, so a run folder empties from the inside out. It rotates
the audit log before anything else, so this purge's lines land below the handover line (Task 2) and
the log a reader opens reads as one event, then drains the trash (`expire_trash`, and run whether or
not this purge uses the trash, so a site that later sets `trash: false` still sheds the trash it left
behind). Per file that leaves: `check`, the bytes hashed as a stream — the value audited, and no
reason to hold a site's own raw XML in memory to audit it —, the move into the trash or the unlink,
then one `purge` line naming the run whose file went, `null` for one of a site's own (roadmap §5
:147-148). Then D8's folder rule: a raw tool's own folder this purge emptied is
`rmdir`'d, and the run folder with it, only if it is now empty; a folder that still
holds anything — an unclassified stray, a rotated file, a file another process just wrote — is a
husk, and stays visibly: one printed line says how many files it keeps. Such a folder has no
readable `run.json`, so the next purge holds it whole (`purge.protected`, rule 5) and the listings
never saw it (app/manager.py:400-403). One `purge_summary` line closes every apply, the empty one
included (roadmap §5 :152: a purge run twice does what it did the first time, which is nothing the
second). A per-file failure — a read-only directory, a file that vanished between the plan and the
apply — aborts nothing: counted, printed, and what makes the command exit 1 (Task 11). The operator
is `--operator` else `$USER` else `unknown`, so an audit line always names somebody, even from a
cron entry with no environment at all.

Under `trash: true` (D3, the product default) a file that leaves is moved rather than ended:
`trash_dir` names it `.trash/<YYYY-MM-DD>/<run id or "_site">/<basename>` — the day this purge ran,
so a folder's own name is its expiry and no file's `st_mtime` is trusted (D10); the run folder the
file lived in, or `_site` for one that lived beside them and so in none; the basename alone, so a
`tls/` and an `ssh/` log of one name are two parked files and not one overwrite. A name already taken
is bumped `-2`, `-3` … to `-100`, and a hundred taken names keep the source file where it is (D7):
overwriting a parked file would leave the audit line that claims it naming bytes nobody has, so a
full folder is a keep reason, printed and counted, exactly as a failed check is. The move is
`os.rename`, and a cross-device one is answered as the failure it is — printed, `failed`, and never a
silent copy of data that may not leave the host. `expire_trash` is the other half: a dated folder
older than the site's cap has the files it parked removed and itself `rmdir`'d only when nothing is
left, never a non-empty one, while a folder holding a file the trash did not park, or a name that is
no date at all, is left standing and printed: a name that says nothing of its age ages nothing out. A
`retention: {trash_days: null}` is no cap at all, so nothing is compared and nothing is expired. A day
that does go is one `trash_expire` line — the day, how many files it held and what they weighed,
counted on the way out, because these are bytes nobody will ever re-read.
"""
import os
import stat
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

from scanengine import auditlog
from scanengine.auditlog import AUDIT
from scanengine.purge import RAW_DIRS, TRASH, Entry, Plan, _aware
from scanengine.run import RUN_ID_RE
from scanengine.site import Retention

# The keep reasons a check gives. None of them is a verdict on the file, only on this moment: a
# retired reason at the next purge is an ordinary file, and a dry run says nothing about any of them.
GONE = "gone since the plan was built"              # lstat found nothing, or nothing it could follow
NOT_A_FILE = "not a regular file"                   # a folder, a link, a device: never followed
LINKED = "hard-linked to another name"              # st_nlink > 1: these bytes outlive this one name
OUTSIDE = "outside the site folder"                 # its realpath is somebody else's location
CHANGED = "size changed since the plan was built"   # not the bytes the operator agreed to
TRASH_FULL = "the trash's hundred names for this file are all taken"   # D7's answer to a full one
UNKNOWN_OPERATOR = "unknown"                        # neither --operator nor $USER was given
# D8's one line: an empty folder is removed, a non-empty one is left, and the operator is told why.
HUSK = ("husk: {run_id} keeps {n} file(s) this plan will not touch; an empty folder is removed, "
        "a non-empty one is left")
# The trash's own naming: the folder for a file that lived in no run folder, the format a dated
# folder is named by (`strftime` at the move, `strptime` at the expiry — one format, both halves),
# and D7's cap on one basename's bumps: the plain name plus `-2` … `-100`.
SITE_TRASH = "_site"
TRASH_DATE = "%Y-%m-%d"
TRASH_NAMES = 100
# The two lines the expiry prints: a folder nothing here may age out, and a folder the files it holds
# keep alive. Both name it, so the operator can find the bytes again.
NOT_A_DATE = "trash: {name}: no date in its name, so nothing here can tell its age"
NOT_EMPTY = ("trash: {day} keeps {n} file(s) it did not park; an empty folder is removed, "
             "a non-empty one is left")


@dataclass(frozen=True)
class Summary:
    """What one apply did, as the command reads it to decide its exit code: the files that went and
    their bytes, the entries a check refused, the ones a move or an unlink could not take, and the
    promise they were all taken under. `failed` is what makes `scan purge` exit 1; `kept` is no
    failure, and a purge that took nothing and refused nothing is a purge that had nothing to do."""
    site: str
    files: int = 0
    bytes: int = 0
    kept: int = 0
    failed: int = 0
    plan_hash: str = ""


def check(site_dir: Path, site_rel: str, want_size: int) -> str | None:
    """The reason this one planned file is kept, or None when exactly these bytes may go. Read off an
    `lstat`, so a symlink is answered as the link it is and not as its target, and off a realpath, so
    a `site_rel` that walks out of the site through its own `..` is answered as what it is: not this
    site's bytes. The size is the plan's own, so a file rewritten since the dry run is a different
    file. Nothing is opened and nothing is followed here: every answer comes from one `lstat`."""
    path = site_dir / site_rel
    try:
        st = os.lstat(path)
    except OSError:                             # gone, or a parent of it is no longer a folder
        return GONE
    if not stat.S_ISREG(st.st_mode):
        return NOT_A_FILE                       # the lstat's own type: a link is no regular file
    if st.st_nlink != 1:
        return LINKED
    if not os.path.realpath(path).startswith(str(site_dir.resolve()) + os.sep):
        return OUTSIDE
    if st.st_size != want_size:
        return CHANGED
    return None


def trash_dir(site_dir: Path, *, date: str, run_id: str | None,
              site_rel: str) -> Path | str:
    """Where one parked file goes: `.trash/<date>/<run id or `_site">/<basename>`, the parents made
    rather than assumed, and nothing moved — naming a target takes no byte. `date` is the day this
    purge ran, so a trash folder's own name is its expiry date and no `st_mtime` is read (D10);
    `run_id` is the run folder the file lived in, None for one of a site's own, and only the basename
    follows it, so two runs' `ports.xml` and a `tls/` plus an `ssh/` log of one name are four files
    and not three overwrites. Never overwrite (D7): a name already taken — a file, or a link left
    where one stood — belongs to a purge whose audit line still claims it, so this one takes `-2`,
    then `-3`, up to `-100`; when all hundred are taken no name is free, and the answer is the keep
    reason a caller prints and counts rather than a move that would lose somebody's bytes."""
    folder = site_dir / TRASH / date / (run_id or SITE_TRASH)
    folder.mkdir(parents=True, exist_ok=True)
    name = Path(site_rel).name
    stem, suffix = Path(name).stem, Path(name).suffix
    for n in range(1, TRASH_NAMES + 1):
        target = folder / (name if n == 1 else f"{stem}-{n}{suffix}")
        if not os.path.lexists(target):
            return target
    return TRASH_FULL


def _trash_home(site_rel: str) -> str | None:
    """The run folder this file lived in, which is not always the run its audit line names: a
    site-level engine log records a run inside its own name, but it sits beside the run folders, in
    none of them, so its bytes wait under `_site` where no run's own log can be overwritten by them."""
    head, sep, _ = site_rel.partition("/")
    return head if sep and RUN_ID_RE.fullmatch(head) else None


def _day_name(name: str) -> date | None:
    """A dated folder's own claim as the day it says, or None for a name that claims none: a folder
    whose name is no date says nothing about its age, and nothing here may age out what it cannot
    read. Only the fixed `%Y-%m-%d` a move wrote counts, so `bananas` and `2026-4-2` are both left."""
    try:
        return datetime.strptime(name, TRASH_DATE).date()
    except ValueError:
        return None


def _rm_parked(folder: Path) -> tuple[int, int]:
    """The bytes one purge parked inside one dated folder: its files, deepest first, then every folder
    those files left empty. Everything under here is a move's own target, so `os.remove` of it loses
    nothing nobody audited, and a folder that is not empty — something dropped in since — is left.
    Returns the count and the total size of what went, read off each `lstat` before the unlink: the
    expiry ends bytes nobody is going to re-read, so the numbers have to be taken on the way out."""
    files = total = 0
    for f in sorted((p for p in folder.rglob("*") if p.is_file()), reverse=True):
        try:
            size = os.lstat(f).st_size
            os.remove(f)
        except OSError:                     # vanished under us: gone, and no byte to claim for it
            continue
        files, total = files + 1, total + size
    for d in sorted((p for p in folder.rglob("*") if p.is_dir()), reverse=True):
        _rmdir_empty(d)
    _rmdir_empty(folder)
    return files, total


def _expire_day(day_dir: Path) -> tuple[int, int, int]:
    """One dated trash folder, emptied: the run folders inside it drained and removed, and the dated
    folder itself removed when nothing is left. Returns `(files, bytes, left)`: what the parked files
    this pass removed counted and weighed, and how many files sat in the folder itself — no move's
    target, since a parked file always lives inside a run folder or `_site`. Those stay, they keep
    that day's folder alive, and a caller prints the folder when the third number is not zero."""
    files = total = 0
    for folder in (p for p in sorted(day_dir.iterdir()) if p.is_dir()):
        n, size = _rm_parked(folder)
        files, total = files + n, total + size
    left = sum(1 for p in day_dir.iterdir() if not p.is_dir())
    if left == 0:
        _rmdir_empty(day_dir)
    return files, total, left


def expire_trash(site_dir: Path, *, site: str, trash_days: int | None,
                 now: datetime) -> list[str]:
    """Drain the trash, and return the names of the dated folders emptied. Age is a folder's own name
    against this site's cap: the day a purge parked these bytes, never an `st_mtime` a `cp -a` rewrote
    (D10), and a folder standing exactly at the cap is not yet older than it, so every reading errs
    towards keeping. `trash_days: null` is no cap at all, so nothing is compared and nothing is
    expired: a date minus a date has no answer next to `None`, and the reading that keeps the bytes is
    the one the site asked for. A day that goes is one `trash_expire` line — these are bytes nobody
    will ever re-read, and the log is the only place a reader can learn they were ever there. `apply`
    calls this on every purge, whether or not this purge used the trash, so a site that later sets
    `trash: false` still sheds the trash it left behind. A dated folder holding a file the trash itself
    did not park keeps its files, its folder, a printed line and no audit line, because what it lost is
    not lost; a folder whose name is no date is left whole and printed too. An absent trash folder is a
    site that has never trashed, and needs no existence check from its caller."""
    root = site_dir / TRASH
    if not root.is_dir() or trash_days is None:
        return []                            # never trashed, or a trash that has no expiry at all
    today = _aware(now).date()
    stamp = _ts(_aware(now))                 # the same instant the purge lines carry, if this is one
    emptied = []
    for day_dir in (p for p in sorted(root.iterdir()) if p.is_dir()):
        day = _day_name(day_dir.name)
        if day is None:
            print(NOT_A_DATE.format(name=day_dir.name))
            continue
        if (today - day).days <= trash_days:
            continue                          # not yet older than this site's cap: a day kept
        files, size, left = _expire_day(day_dir)
        if left:
            print(NOT_EMPTY.format(day=day_dir.name, n=left))
        else:
            emptied.append(day_dir.name)
            auditlog.append(site_dir / AUDIT,
                            {"ts": stamp, "action": "trash_expire", "site": site,
                             "day": day_dir.name, "files": files, "bytes": size})
    return emptied


def _ts(value: datetime) -> str:
    """A purge line's stamp, in the one format the log already writes (auditlog.py:92), so a
    rotation's handover line and this purge's lines carry one and the same instant."""
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _deepest_first(entry: Entry) -> tuple[int, str]:
    """Deepest path first, so a raw tool's own folder is empty before the pass that may remove it and
    a run's files before its own record; ties by name, so one plan always deletes in one order."""
    return (-entry.site_rel.count("/"), entry.site_rel)


def _rmdir_empty(path: Path) -> None:
    """The folder, when it is there and holds nothing at all. A folder that is not empty, or is gone,
    or is not ours to remove is left exactly as it is: a purge removes the folders it emptied and
    nothing else, so every answer here other than the removal needs none."""
    if path.is_dir() and not any(path.iterdir()):
        try:
            path.rmdir()
        except OSError:
            pass


def _sweep(site_dir: Path, run_id: str) -> None:
    """D8, for one run folder this purge took a byte out of: a raw tool's own folder it emptied
    (`tls/`, `ssh/`, `.nxc/`) goes first, then the run folder itself, which `rmdir` removes only when
    it is now empty. Anything left in it is something this plan will not touch, so the folder stays
    and says so once. A folder this purge took nothing out of is not looked at: it cannot have become
    empty here, and a purge has no business commenting on a run it never changed."""
    run_dir = site_dir / run_id
    for sub in RAW_DIRS:
        top = run_dir / sub.rstrip("/")
        if top.is_dir() and not top.is_symlink():
            for here, dirs, _files in os.walk(top, topdown=False, followlinks=False):
                for name in dirs:                       # the emptied subfolders first, bottom-up (NEXT 105 MINOR-1)
                    _rmdir_empty(Path(here) / name)
        _rmdir_empty(top)
    if not run_dir.is_dir():
        return                                  # the folder went whole, which is all D8 wanted
    try:
        run_dir.rmdir()
    except OSError:                             # non-empty: a husk, and a husk is announced
        left = sum(1 for p in run_dir.rglob("*") if p.is_file())
        print(HUSK.format(run_id=run_id, n=left))


def apply(site_dir: Path, plan: Plan, *, policy: Retention, now: datetime,
          operator: str | None, trash: bool) -> Summary:
    """Carry out one plan against the tree as it stands, and audit every byte that went.

    The order is the design. Rotate first, so the purge lines land below the handover line and one
    purge reads as one file (Task 2; a dry run never gets here). Drain the trash next, trash or no
    trash. Then the entries, deepest first: a check with a reason keeps that file, printed, counted and
    audited — one `purge_keep` line carrying the reason in place of a hash, because nothing went — and a
    check with none hashes the bytes it just checked, as a stream, and moves them into the trash or
    unlinks them, each one that leaving as one `purge` line carrying the sha256 of the bytes as they
    were read, the rule that selected them, the plan's own hash and the operator's own name. A name
    that cannot be had — a hundred of this basename's names all taken — is a keep reason, and a move
    that cannot be a rename (`EXDEV`) a failure: either way the file stands where it stood, printed,
    and nothing is copied over to a device nobody agreed to. Then the folders (D8), then the one
    summary line.
    `policy`, not `plan.policy`, is what the rotation cap and the trash read: either knob may have
    been retaken between the dry run and the apply, and the apply obeys what it stands under. Nothing
    here is fatal but a log that will not rotate: a file that cannot go is counted, printed, and left
    for the next purge to try again."""
    at = _aware(now)
    stamp = _ts(at)
    day = at.strftime(TRASH_DATE)      # the day this purge ran, which names the folders it makes
    who = operator or os.environ.get("USER") or UNKNOWN_OPERATOR
    auditlog.rotate(site_dir, max_bytes=policy.audit_max_bytes, ts=at, site=plan.site)
    expire_trash(site_dir, site=plan.site, trash_days=policy.trash_days, now=at)
    files = total = kept = failed = 0
    touched: set[str] = set()          # the run folders this purge took a byte out of: D8's lot
    for entry in sorted(plan.entries, key=_deepest_first):
        reason = check(site_dir, entry.site_rel, entry.size_bytes)
        target = None
        if reason is None and trash:   # a free name to move to, or the reason this file is kept
            target = trash_dir(site_dir, date=day, run_id=_trash_home(entry.site_rel),
                               site_rel=entry.site_rel)
            if isinstance(target, str):
                reason = target
        if reason is not None:
            kept += 1
            print(f"kept: {entry.site_rel}: {reason}")
            # A keep is as much a fact about this purge as a delete, and the log is where a reader
            # finds out what a plan did not do: the reason, beside the path, in place of a hash.
            auditlog.append(site_dir / AUDIT,
                            {"ts": stamp, "action": "purge_keep", "site": plan.site,
                             "run": entry.run_id, "file": entry.site_rel, "reason": reason,
                             "operator": who})
            continue
        path = site_dir / entry.site_rel
        try:
            # The bytes as they now are, hashed as a stream: one run's raw XML is tens of megabytes,
            # and an audit is no reason to hold a site's own data in memory to make it.
            size, sha256 = auditlog._hash(path)   # size and hash of the same bytes, read once
            if target is None:
                os.unlink(path)
            else:
                os.rename(path, target)    # D7: this name was free a moment ago, so nothing is lost
        except OSError as exc:         # vanished, EXDEV, or the folder gave no leave to move it
            failed += 1
            print(f"failed: {entry.site_rel}: {exc}")
            continue
        auditlog.append(site_dir / AUDIT,
                        {"ts": stamp, "action": "purge", "site": plan.site, "run": entry.run_id,
                         "path": entry.site_rel, "class": entry.cls, "bytes": size,
                         "sha256": sha256, "rule": entry.rule,
                         "operator": who, "plan_hash": plan.plan_hash, "trash": trash})
        files += 1
        total += size
        if entry.run_id is not None:
            touched.add(entry.run_id)
    for run_id in sorted(touched):
        _sweep(site_dir, run_id)
    auditlog.append(site_dir / AUDIT,
                    {"ts": stamp, "action": "purge_summary", "site": plan.site, "files": files,
                     "bytes": total, "kept": kept, "failed": failed,
                     "plan_hash": plan.plan_hash, "trash": trash})
    return Summary(site=plan.site, files=files, bytes=total, kept=kept, failed=failed,
                   plan_hash=plan.plan_hash)
