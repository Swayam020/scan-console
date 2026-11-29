"""Live's per-stage live counter (feat/ui-live3 items 2+3, Swayam 29 Nov): what the running stage has finished so far, read from
files the engine already writes while it runs. Read only; writes nothing; never raises (anything unreadable: no field).

`read(run_dir, stages, devices)` -> None, or
  {"stage", "done", "of", "unit": "devices", "now": [device id], "pct", "ports"}
- discover (scanengine/stages/discover.py `_ping_families`): after hosts.json lands, one TTL ping per device, one at a time, each
  logged to `ping/<ip>.log` (the guard opens the log as the call starts): a log with its statistics line is done, one without is
  in flight. Counted per drawn device (a device with two addresses counts once); `of`: the drawn devices among the hosts.json rows (a row in
  scope only through a name is never pinged, so `done` may stop short of it).
- ports (scanengine/stages/ports.py): naabu `-json -silent` streams one JSON line per open port to its stdout log, `naabu.log`
  (and `naabu-extra.log`); naabu.json is only written at its end. `ports`: distinct (ip, port) on drawn devices; `done`: drawn
  devices with an open port so far, `of`: the drawn devices.
- versions (scanengine/stages/versions.py): per host (`versions/<ip>.xml` ending `</nmaprun>` = done, a log with no finished xml
  = in flight) with `pct` from the newest "About x% done" (nmap --stats-every) of those in flight; one call (`versions.log`):
  `pct` only. `of`: drawn devices with an open port that are not fragile (the engine's own target list).
`now` names drawn devices only: an address with no device in `devices` is never named, so no light is lit before it answered.
Files: regular files inside run_dir only (no symlink is followed), at most TAIL_BYTES from a log's end, at most MAX_FILES listed."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

TAIL_BYTES = 256 * 1024
MAX_FILES = 2048
STAGES = ("discover", "ports", "versions")
PCT = re.compile(rb"About (\d{1,3}(?:\.\d+)?)% done")


def read(run_dir, stages, devices) -> dict | None:
    try:
        name = next((n for n, s in (stages or {}).items() if isinstance(s, dict) and s.get("state") == "running"), None)
        if name not in STAGES or not isinstance(devices, list):
            return None
        ids = {}
        for d in devices:
            if isinstance(d, dict) and isinstance(d.get("id"), str):
                for ip in d.get("ips") or [d["id"]]:
                    if isinstance(ip, str):
                        ids.setdefault(ip, d["id"])
        return {"discover": _discover, "ports": _ports, "versions": _versions}[name](Path(run_dir), ids, devices)
    except Exception:                                            # a live view never breaks the feed
        return None


def _out(stage, done, of, now, pct=None, ports=None):
    return {"stage": stage, "done": done, "of": of, "unit": "devices", "now": now, "pct": pct, "ports": ports}


def _regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _tail(path: Path, size: int = TAIL_BYTES) -> bytes | None:
    """The last `size` bytes of a regular file (never through a link), or None."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        end = os.lseek(fd, 0, os.SEEK_END)
        os.lseek(fd, max(0, end - size), os.SEEK_SET)
        return os.read(fd, size)
    except OSError:
        return None
    finally:
        os.close(fd)


def _logs(folder: Path, suffix: str) -> dict[str, Path] | None:
    """ip -> path of each regular `<ip><suffix>` in folder (a real folder, not a link), or None."""
    try:
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            return None
        out = {}
        with os.scandir(folder) as it:
            for i, e in enumerate(it):
                if i >= MAX_FILES:
                    break
                if e.name.endswith(suffix) and e.is_file(follow_symlinks=False):
                    out[e.name[: -len(suffix)]] = Path(e.path)
        return out
    except OSError:
        return None


def _discover(run_dir: Path, ids: dict, devices: list):
    raw = _tail(run_dir / "hosts.json", 8 * 1024 * 1024)
    logs = _logs(run_dir / "ping", ".log")
    if raw is None or logs is None:
        return None
    rows = json.loads(raw)
    asked = {ids[r["ip"]] for r in rows if isinstance(r, dict) and r.get("ip") in ids} if isinstance(rows, list) else set()
    done, now = set(), set()
    for ip, path in logs.items():
        if ip not in ids:
            continue
        body = _tail(path, 4096) or b""
        (done if b" ping statistics ---" in body else now).add(ids[ip])
    return _out("discover", len(done), len(asked) or None, sorted(now - done))


def _ports(run_dir: Path, ids: dict, devices: list):
    seen, read_any = set(), False
    for log in ("naabu.log", "naabu-extra.log"):
        body = _tail(run_dir / log)
        if body is None:
            continue
        read_any = True
        for line in body.splitlines():
            try:
                x = json.loads(line)
            except ValueError:
                continue                                         # a half-written last line, a cut first line, a banner
            if isinstance(x, dict) and x.get("ip") in ids and isinstance(x.get("port"), int) and not isinstance(x.get("port"), bool):
                seen.add((ids[x["ip"]], x["port"]))
    if not read_any:
        return None
    return _out("ports", len({d for d, _ in seen}), len(set(ids.values())), [], ports=len(seen))


def _pct(body: bytes | None) -> float | None:
    found = PCT.findall(body or b"")
    if not found:
        return None
    v = float(found[-1])
    return v if 0 <= v <= 100 else None


def _versions(run_dir: Path, ids: dict, devices: list):
    xmls, logs = _logs(run_dir / "versions", ".xml"), _logs(run_dir / "versions", ".log")
    if xmls is None:                                             # one call over every target: its own percent only
        pct = _pct(_tail(run_dir / "versions.log", 64 * 1024))
        return None if pct is None else _out("versions", None, None, [], pct=pct)
    of = sum(1 for d in devices if isinstance(d, dict) and d.get("ports") and not d.get("fragile"))
    done, now, pcts = 0, [], []
    for ip in set(xmls) | set(logs or {}):
        if ip not in ids:
            continue
        x = _tail(xmls[ip], 256) if ip in xmls else None
        if x is not None and x.rstrip().endswith(b"</nmaprun>"):
            done += 1
        else:
            now.append(ids[ip])
            p = _pct(_tail(logs[ip], 64 * 1024)) if logs and ip in logs else None
            if p is not None:
                pcts.append(p)
    return _out("versions", done, of, sorted(now), pct=min(pcts) if pcts else None)
