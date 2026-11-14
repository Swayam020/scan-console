"""`scanengine/purge_delete.py`: the delete half of `scan purge` (M7b Task 9).

`check` answers one question about one planned file, and answers it before a single byte goes: may
these exact bytes go? `os.lstat` must succeed and say a regular file — a symlink fails the `S_ISREG`
test on the *lstat*, so a link is never followed, the same stance as `scanengine/site.py:69-73` and
the `O_NOFOLLOW` open of `scanengine/grammar.py:356-357`; `st_nlink == 1`, because a second name for
those bytes, one of them outside this site, keeps them; the realpath inside the site, because a path
is not a location and `<run id>/../` is somebody else's file; and `st_size` equal to the size the
plan promised, because the tree may have moved since the dry run. Any failure keeps the file, printed
and counted under its keep reason: a plan covers one set of bytes, and keeping is the only answer
that never deletes bytes nobody hashed.

`apply` works the plan deepest path first, so a run folder empties from the inside out. It rotates
the audit log before anything else, so this purge's lines land below the handover line (Task 2) and
the log a reader opens reads as one event, then drains the trash (`expire_trash`, Task 10's hook, a
documented no-op here, and run whether or not this purge uses the trash, so a site that later sets
`trash: false` still sheds the trash it left behind). Per file that leaves: `check`, the bytes hashed
— the value audited —, the unlink, then one `purge` line naming the run whose file went, `null` for
one of a site's own (roadmap §5 :147-148). Then D8's folder rule: a raw tool's own folder this
purge emptied is `rmdir`'d, and the run folder with it, only if it is now empty; a folder that still
holds anything — an unclassified stray, a rotated file, a file another process just wrote — is a
husk, and stays visibly: one printed line says how many files it keeps. Such a folder has no
readable `run.json`, so the next purge holds it whole (`purge.protected`, rule 5) and the listings
never saw it (app/manager.py:400-403). One `purge_summary` line closes every apply, the empty one
included (roadmap §5 :152: a purge run twice does what it did the first time, which is nothing the
second). A per-file failure — a read-only directory, a file that vanished between the plan and the
apply — aborts nothing: counted, printed, and what makes the command exit 1 (Task 11). The operator
is `--operator` else `$USER` else `unknown`, so an audit line always names somebody, even from a
cron entry with no environment at all.
"""
import hashlib
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from scanengine import auditlog
from scanengine.auditlog import AUDIT
from scanengine.purge import RAW_DIRS, Entry, Plan, _aware
from scanengine.site import Retention

# The keep reasons a check gives. None of them is a verdict on the file, only on this moment: a
# retired reason at the next purge is an ordinary file, and a dry run says nothing about any of them.
GONE = "gone since the plan was built"              # lstat found nothing, or nothing it could follow
NOT_A_FILE = "not a regular file"                   # a folder, a link, a device: never followed
LINKED = "hard-linked to another name"              # st_nlink > 1: these bytes outlive this one name
OUTSIDE = "outside the site folder"                 # its realpath is somebody else's location
CHANGED = "size changed since the plan was built"   # not the bytes the operator agreed to
TRASH_NOT_YET = "trash support is not in yet"       # Task 10's answer for a policy that uses trash
UNKNOWN_OPERATOR = "unknown"                        # neither --operator nor $USER was given
# D8's one line: an empty folder is removed, a non-empty one is left, and the operator is told why.
HUSK = ("husk: {run_id} keeps {n} file(s) this plan will not touch; an empty folder is removed, "
        "a non-empty one is left")


@dataclass(frozen=True)
class Summary:
    """What one apply did, as the command reads it to decide its exit code: the files that went and
    their bytes, the entries a check refused, the ones an unlink could not take, and the promise they
    were all taken under. `failed` is what makes `scan purge` exit 1; `kept` is no failure, and a
    purge that took nothing and refused nothing is a purge that had nothing to do."""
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


def expire_trash(site_dir: Path, *, trash_days: int, now: datetime) -> list[str]:
    """The trash's own expiry — Task 10's hook, and a documented no-op until then: it drains nothing
    and returns the empty list of folder names it emptied. `apply` calls it on every purge, whether or
    not this purge used the trash, so a site that later sets `trash: false` still sheds the trash it
    left behind; `trash_days` is that site's own cap and `now` this purge's own instant, the two the
    body will need."""
    return []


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
        _rmdir_empty(run_dir / sub.rstrip("/"))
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
    trash. Then the entries, deepest first: a check with a reason keeps that file and prints why, a
    check with none hashes the bytes it just checked and unlinks them, and each unlink is one `purge`
    line carrying the sha256 of the bytes as they were read, the rule that selected them, the plan's
    own hash and the operator's own name. Then the folders (D8), then the one summary line.
    `policy`, not `plan.policy`, is what the rotation cap and the trash read: either knob may have
    been retaken between the dry run and the apply, and the apply obeys what it stands under. Nothing
    here is fatal but a log that will not rotate: a file that cannot go is counted, printed, and left
    for the next purge to try again."""
    at = _aware(now)
    stamp = _ts(at)
    who = operator or os.environ.get("USER") or UNKNOWN_OPERATOR
    auditlog.rotate(site_dir, max_bytes=policy.audit_max_bytes, ts=at, site=plan.site)
    expire_trash(site_dir, trash_days=policy.trash_days, now=at)
    files = total = kept = failed = 0
    touched: set[str] = set()          # the run folders this purge took a byte out of: D8's lot
    for entry in sorted(plan.entries, key=_deepest_first):
        reason = check(site_dir, entry.site_rel, entry.size_bytes)
        if reason is None and trash:
            reason = TRASH_NOT_YET     # Task 10 answers this one branch with the move, nothing else
        if reason is not None:
            kept += 1
            print(f"kept: {entry.site_rel}: {reason}")
            continue
        path = site_dir / entry.site_rel
        try:
            data = path.read_bytes()   # the bytes as they now are, which are the bytes audited
            os.unlink(path)
        except OSError as exc:         # vanished, or the folder gave no leave to unlink
            failed += 1
            print(f"failed: {entry.site_rel}: {exc}")
            continue
        auditlog.append(site_dir / AUDIT,
                        {"ts": stamp, "action": "purge", "site": plan.site, "run": entry.run_id,
                         "path": entry.site_rel, "class": entry.cls, "bytes": len(data),
                         "sha256": hashlib.sha256(data).hexdigest(), "rule": entry.rule,
                         "operator": who, "plan_hash": plan.plan_hash, "trash": trash})
        files += 1
        total += len(data)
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
