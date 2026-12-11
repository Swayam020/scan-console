"""csec F8: the start record beside a pid file (a run's engine.pid, a `.quickstart/<id>.pid` busy marker).

One ASCII line `<pid> <starttime ticks> <boot_id>\\n`: the pid the pid file names, field 22 of /proc/<pid>/stat (set at
fork, kept across exec) and this boot's id. The one writer and the one parser, used by the engine (scanengine/cli.py)
and the console (app/manager.py) alike, so the two can never read the fields differently. No wall clock is read. No
procfs (macOS), or any read that fails: no record (the caller logs it and goes on; no record = argv-only identity)."""
from __future__ import annotations

import os
import re
from pathlib import Path

RECORD_MAX = 128                       # the longest record is 69 bytes
RECORD_RE = re.compile(rb"([1-9][0-9]{0,9}) ([0-9]{1,20}) ([0-9a-f-]{36})\n")
BOOT_ID_RE = re.compile(r"[0-9a-f-]{36}")
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")


def start_ticks(pid: int) -> int | None:
    """Field 22 of /proc/<pid>/stat (starttime, clock ticks since boot), parsed after the last ')' (comm may hold any
    byte); None when it cannot be read or parsed."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    parts = raw.rsplit(b")", 1)
    fields = parts[1].split() if len(parts) == 2 else []
    if len(fields) < 20 or not fields[19].isdigit():
        return None
    return int(fields[19])


def boot_id() -> str | None:
    """This boot's id, 36 chars of [0-9a-f-]; None when it cannot be read or has another shape."""
    try:
        text = BOOT_ID_PATH.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    return text if BOOT_ID_RE.fullmatch(text) else None


def record_line(pid: int) -> bytes:
    """The record for that pid now; ValueError when its ticks or this boot's id cannot be read."""
    ticks, boot = start_ticks(pid), boot_id()
    if ticks is None or boot is None:
        raise ValueError(f"no start record for pid {pid}: /proc cannot tell its start")
    line = f"{pid} {ticks} {boot}\n".encode("ascii")
    if parse_record(line) is None:
        raise ValueError(f"no start record for pid {pid}: not a record")
    return line


def write_record(path: Path, pid: int) -> None:
    """Write the record for `pid` at `path`: O_CREAT|O_EXCL|O_NOFOLLOW, 0600, so an existing file (or link) is never
    written through. Raises OSError or ValueError; a file this call created and could not fill is removed."""
    line = record_line(pid)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if os.write(fd, line) != len(line):
            raise OSError(f"short write of {path}")
    except OSError:
        _remove(path)                                      # only the file this call created (O_EXCL)
        raise
    finally:
        os.close(fd)


def _remove(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def parse_record(raw: bytes) -> tuple[int, int, str] | None:
    """(pid, ticks, boot_id) of a record that is exactly one well-formed line; else None (cannot tell)."""
    if len(raw) > RECORD_MAX:
        return None
    match = RECORD_RE.fullmatch(raw)
    if match is None:
        return None
    return int(match[1]), int(match[2]), match[3].decode("ascii")
