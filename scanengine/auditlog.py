"""The one writer of a site's audit log, `runs/<site>/audit.jsonl` (cli.py:64-69), and its size
rotation (M7b).

Every audit line goes through `append`: the guard's per-call record (scanengine/guard.py) and, from
M7b, a purge's per-file lines (scanengine/purge_delete.py). The write is exactly the one the guard
has always done — make the parent, then one `json.dumps(record)` line in append mode — so moving it
here changes no record and no byte.

`rotate` moves an over-large log aside and leaves one handover line naming it, so a site's
`retention: audit_max_bytes:` cap (scanengine/site.py:144-149) bounds the file the scope page reads
without losing a line. The order is the design: rename, then hash, then append, never truncate. A
guard opens the log per line, so a guard writing while a purge rotates either gets its line into the
renamed file before the hash (the hash counts it) or into the new file, above or below the handover
line. Renaming first is what makes a torn line impossible, and a rotated file is never opened for
writing again, so the hash a later reader re-checks stays true.

Rotation is reached only from `scan purge`, under the site's exclusive lock (Task 3): never from a
scan, and never from a dry run.
"""
import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from scanengine.run import private_mkdir

AUDIT = "audit.jsonl"
ROTATED_GLOB = "audit-*.jsonl"   # every name rotated_name gives; never matches AUDIT
ROTATED_MAX = 100                # first free of 1..100 for one second, then refuse
_APPEND_LOCK = threading.Lock()  # many guard calls in flight (scan speed): one line at a time
CHUNK = 1024 * 1024              # a big log is hashed as a stream, never read all at once


class RotateRefused(ValueError):
    """Every rotated name for that second exists: the log is kept whole, unread and untruncated. A
    ValueError, so cli.py:494-498 already answers it with one message and exit 2."""


def append(path: Path, record: dict) -> None:
    """One audit line, created parents included (owner-only, like every folder the engine makes for
    a site's data: SAFE3); append mode, so nothing already written moves."""
    private_mkdir(path.parent, exist_ok=True)
    line = json.dumps(record) + "\n"
    with _APPEND_LOCK, open(path, "a") as f:
        f.write(line)                     # one write per record, so a line is never interleaved


def rotated_name(ts: datetime, n: int) -> str:
    """`audit-<YYYYMMDDTHHMMSSZ>-<n>.jsonl`: the rotation's own second, and which rotation of that
    second it was. Sorted by name, the rotated files are in the order they were rotated."""
    return f"audit-{ts.astimezone(timezone.utc).strftime('%Y%m%d%H%M%SZ')}-{n}.jsonl"


def audit_files(site_dir: Path) -> list[Path]:
    """The live log and every rotated one, oldest name first: what a purge lists and never purges.
    An absent site dir simply has none, so a caller needs no existence check of its own."""
    if not site_dir.is_dir():
        return []
    found = [site_dir / AUDIT] if (site_dir / AUDIT).is_file() else []
    return sorted([*found, *(p for p in site_dir.glob(ROTATED_GLOB) if p.is_file())],
                  key=lambda p: p.name)


def _hash(path: Path) -> tuple[int, str]:
    size, digest = 0, hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def _free_name(site_dir: Path, ts: datetime) -> Path | None:
    """The first free rotated name for this second, or None once all 100 of them are taken."""
    for n in range(1, ROTATED_MAX + 1):
        name = site_dir / rotated_name(ts, n)
        if not name.exists():
            return name
    return None


def rotate(site_dir: Path, *, max_bytes: int, ts: datetime, site: str) -> dict | None:
    """Rename an over-large `audit.jsonl` aside, hash what was moved, then append the handover line
    to the new log and return it; None when there is nothing to rotate, in which case the log is not
    even opened. The site dir is always `runs_dir()/<site>` and is created here, owner-only, if
    it is absent."""
    private_mkdir(site_dir, exist_ok=True)
    live = site_dir / AUDIT
    if not live.is_file() or live.stat().st_size <= max_bytes:
        return None                       # strictly over the cap rotates; at it, nothing happens
    moved = _free_name(site_dir, ts)
    if moved is None:                     # a second that already holds 100 rotations
        raise RotateRefused(f"site {site}: all {ROTATED_MAX} audit log names for "
                            f"{ts.astimezone(timezone.utc).strftime('%Y%m%d%H%M%SZ')} exist under "
                            f"{site_dir}; {AUDIT} is kept whole")
    live.rename(moved)                    # first: no writer is left inside a half-written file
    size, sha256 = _hash(moved)           # the bytes as they now stand, this second included
    record = {"ts": ts.astimezone(timezone.utc).isoformat(timespec="seconds"),
              "action": "audit_rotate", "site": site, "prev": moved.name,
              "prev_bytes": size, "prev_sha256": sha256}
    append(live, record)                  # appends, never truncates: a line already there survives
    return record
