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
  = in flight), counted per device; one call (`versions.log`): nothing (nmap's "About x% done" is its own estimate, and Live's
  count shows counts only). `of`: drawn devices with an open port that are not fragile (the engine's own target list; the engine
  probes confirmed ports only, so `done` may stop short of it). `pct` stays in the shape, always None.
`now` names drawn devices only: an address with no device in `devices` is never named, so no light is lit before it answered.
Files: regular files inside run_dir only (no symlink is followed), at most TAIL_BYTES from a log's end (NAABU_BYTES for naabu's), at most MAX_FILES listed."""
from __future__ import annotations

import html
import json
import os
import re
import stat
import threading
import time
from datetime import datetime
from pathlib import Path

TAIL_BYTES = 256 * 1024
NAABU_BYTES = 8 * 1024 * 1024                                     # one JSON line per open port: room for ~60,000
MAX_FILES = 2048
STAGES = ("discover", "ports", "versions")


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
    except Exception:                                            # a live view never breaks the feed; broad: a live view never breaks the feed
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
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)   # review 43a9ea57 S3: a FIFO never blocks the poll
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
        per_ip = _naabu(run_dir / log)                           # review 43a9ea57 S4: one memoised, incremental parse with events()
        if per_ip is None:
            continue
        read_any = True
        seen |= {(ids[ip], port) for ip, ports in per_ip.items() if ip in ids for port in ports}
    if not read_any:
        return None
    return _out("ports", len({d for d, _ in seen}), len(set(ids.values())), [], ports=len(seen))


def _versions(run_dir: Path, ids: dict, devices: list):
    xmls, logs = _logs(run_dir / "versions", ".xml"), _logs(run_dir / "versions", ".log")
    if xmls is None:                                             # one call over every target: no per-device count (nmap's % is an estimate)
        return None
    of = sum(1 for d in devices if isinstance(d, dict) and d.get("ports") and not d.get("fragile"))
    done, now = set(), set()                                     # per device: a device with two probed addresses counts once
    for ip in set(xmls) | set(logs or {}):
        if ip not in ids:
            continue
        x = _tail(xmls[ip], 256) if ip in xmls else None
        (done if x is not None and x.rstrip().endswith(b"</nmaprun>") else now).add(ids[ip])
    return _out("versions", len(done), max(of, len(done)), sorted(now - done))


# ---------- Live's "Happening now" events (Swayam 29 Nov 19:05, build 5: "Happening now showed only '22 devices found' for 5
# minutes": stream real events as they happen, from the run's files, as in the frame) ----------
# `events(run_dir, devices, started, now=None)` -> None, or up to MAX_EVENTS dicts, newest first:
#   {"t": seconds into the scan, "kind", "device": a drawn device id, ...}; kinds and what each file proves:
#   "ports"     naabu.log / naabu-extra.log JSON lines (one per open port): "ports" (sorted, at most MAX_LIST), "more"; t = its newest line
#   "services"  versions/<ip>.xml ending </nmaprun>: "services" [{port, name, product, version, guess}] (at most MAX_LIST), "more";
#               t = nmap's <finished time=>; guess = nmap named the service from its port table only (method="table", no product)
#   "checking"  versions/<ip>.xml not finished yet: "what" = "services"; t = nmap's <nmaprun start=>
#   "web"       httpx.json (httpx's -o results file; NEXT 388(c): never its log) JSON lines: "port", "status" (int),
#               "server"; t = its timestamp. Only those four fields (and the address, for the device) are read
#   "tls"       tls/[<name>_]<ip>_<port>[.retry].json usable as the engine counts it (tls.py usable_testssl_json, not interrupted):
#               "port"; t = the JSON's modification time. A log with no "Done" line yet, written within TLS_FRESH seconds: kind
#               "checking", what "tls" (review 43a9ea57 S1: a target the engine gave up on stops reading "checking"; a .retry
#               file is the same target, and its answer wins)
#   "ssh"       ssh/<ip>_<port>.log holding ssh-audit's whole JSON: "port"; t = the file's modification time
# Same rules as read(): read only, never raises, regular files in run_dir only (no link followed, a FIFO never blocks), bounded reads
# and listings; only drawn devices are named (an address with no device in `devices` gives no event). Strings from the files are cut
# to MAX_TEXT and are escaped by the page. Review 43a9ea57 M1/S4: each file's REDUCED result is kept in memory under its path alone
# (one entry per path, replaced when the file changes; at most MEMO_PATHS paths), and naabu's logs are read incrementally (only the
# bytes added since the last poll), shared with read()'s ports count.
MAX_EVENTS = 14
MAX_LIST = 8
MAX_TEXT = 60
MEMO_PATHS = 4096
TLS_FRESH = 300                    # scanengine/stages/tls.py TARGET_TIMEOUT: past it the guard has killed that target's testssl
TLS_JSON_BYTES = 4 * 1024 * 1024   # a testssl JSON larger than this is not read (never counted as checked here)
_MEMO: dict = {}                   # path -> (ino, size, mtime_ns, value, mtime)
_NAABU: dict = {}                  # path -> [ino, offset, {ip: {port: newest t or None}}]
NAABU_PATHS = 16                   # review 57678386 NIT: a finished run's port map is not kept for long (two logs per run)
_NAABU_LOCK = threading.Lock()     # review 57678386 S6: the feed route runs on a threadpool; one reader at a time (as FileMemo.audit_tail)


def events(run_dir, devices, started, now=None) -> list | None:
    try:
        run_dir, ids = Path(run_dir), _ids(devices)
        t0 = started.timestamp() if started is not None else None
        if not ids or t0 is None:
            return None
        now = time.time() if now is None else now
        out = _ev_ports(run_dir, ids) + _ev_versions(run_dir, ids) + _ev_web(run_dir, ids) + _ev_tls(run_dir, ids, now) + _ev_ssh(run_dir, ids)
        out = [e for e in out if isinstance(e.get("t"), (int, float))]
        out.sort(key=lambda e: e["t"], reverse=True)
        return [{**e, "t": round(max(0.0, e["t"] - t0), 1)} for e in out[:MAX_EVENTS]]
    except Exception:                                            # a live view never breaks the feed; broad: a live view never breaks the feed
        return None


def _ids(devices) -> dict:
    ids = {}
    for d in devices if isinstance(devices, list) else []:
        if isinstance(d, dict) and isinstance(d.get("id"), str):
            for ip in d.get("ips") or [d["id"]]:
                if isinstance(ip, str):
                    ids.setdefault(ip, d["id"])
    return ids


def _cut(v) -> str:
    return v[:MAX_TEXT] if isinstance(v, str) else ""


def _when(ts):
    try:
        return datetime.fromisoformat(ts).timestamp() if isinstance(ts, str) else None
    except ValueError:
        return None


def _remember(table: dict, key, val):
    if key not in table and len(table) >= MEMO_PATHS:
        table.clear()
    table[key] = val


def _memo(path: Path, size: int, parse):
    """(parse(bytes), mtime) for a regular file, kept under its path until it changes; None when it cannot be read.
    parse returns the reduced result (never the raw rows), so one entry per path is small."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    key = str(path)
    old = _MEMO.get(key)
    if old and old[:3] == (st.st_ino, st.st_size, st.st_mtime_ns):
        return old[3], old[4]
    body = _tail(path, size)
    if body is None:
        return None
    val = parse(body)
    _remember(_MEMO, key, (st.st_ino, st.st_size, st.st_mtime_ns, val, st.st_mtime))
    return val, st.st_mtime


def _json_lines(body: bytes) -> list:
    rows = []
    for line in body.splitlines():
        try:
            x = json.loads(line)
        except ValueError:
            continue                                             # a half-written last line, a cut first line, a banner
        if isinstance(x, dict):
            rows.append(x)
    return rows


def _naabu(path: Path) -> dict | None:
    with _NAABU_LOCK:
        got = _naabu_locked(path)
        return {ip: dict(ports) for ip, ports in got.items()} if got is not None else None   # a copy: callers iterate it unlocked


def _naabu_locked(path: Path) -> dict | None:
    """{ip: {port: newest t or None}} from a naabu stdout log, read incrementally: a first read takes the last NAABU_BYTES, a
    later one only the whole lines added since (at most NAABU_BYTES of them); a new file (other inode, or shorter) starts over.
    None when it cannot be read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        key = str(path)
        memo = _NAABU.get(key)
        if not memo or memo[0] != st.st_ino or st.st_size < memo[1]:
            start = max(0, st.st_size - NAABU_BYTES)
            memo = [st.st_ino, start, {}]
            cut_first = start > 0                                # the tail's first line may be cut
        else:
            cut_first = False
            if st.st_size - memo[1] > NAABU_BYTES:               # fell far behind: keep what we have, read the newest part
                memo[1], cut_first = st.st_size - NAABU_BYTES, True
        if st.st_size > memo[1]:
            os.lseek(fd, memo[1], os.SEEK_SET)
            body = os.read(fd, st.st_size - memo[1])
            end = body.rfind(b"\n") + 1                          # only whole lines; a half-written last line waits for the next poll
            chunk = body[:end]
            if cut_first:
                chunk = chunk[chunk.find(b"\n") + 1:] if b"\n" in chunk else b""
            per = memo[2]
            for x in _json_lines(chunk):
                ip, port = x.get("ip"), x.get("port")
                if isinstance(ip, str) and isinstance(port, int) and not isinstance(port, bool):
                    t, ports = _when(x.get("timestamp")), per.setdefault(ip, {})
                    if port not in ports or (t is not None and (ports[port] is None or t > ports[port])):
                        ports[port] = t
            memo[1] += end
        _NAABU.pop(key, None)                                    # re-inserted last: the dict's order is the use order
        while len(_NAABU) >= NAABU_PATHS:
            _NAABU.pop(next(iter(_NAABU)))                       # review b92160a0 N1: drop the least recently read path, never all
        _NAABU[key] = memo                                       # append-only logs (scanengine/guard.py opens them "ab")
        return memo[2]
    except OSError:
        return None
    finally:
        os.close(fd)


def _ev_ports(run_dir: Path, ids: dict) -> list:
    per = {}                                                     # device -> [newest t, {ports}]
    for log in ("naabu.log", "naabu-extra.log"):
        for ip, ports in (_naabu(run_dir / log) or {}).items():
            if ip not in ids:
                continue
            ts = [t for t in ports.values() if t is not None]
            if not ts:
                continue
            p = per.setdefault(ids[ip], [max(ts), set()])
            p[0] = max(p[0], max(ts)); p[1] |= {port for port, t in ports.items() if t is not None}
    return [{"t": t, "kind": "ports", "device": d, "ports": sorted(ps)[:MAX_LIST], "more": max(0, len(ps) - MAX_LIST)}
            for d, (t, ps) in per.items()]


_PORT = re.compile(rb'<port protocol="tcp" portid="(\d+)">(.*?)</port>', re.S)
_SVC = re.compile(rb'<service ([^>]*)>')
_ATTR = re.compile(rb'(\w+)="([^"]*)"')


def _nmap(body: bytes) -> dict:
    head = re.search(rb'<nmaprun [^>]*start="(\d+)"', body)
    end = re.search(rb'<finished time="(\d+)"', body)
    svcs = []
    for port, block in _PORT.findall(body):
        if b'state="open"' not in block:
            continue
        m = _SVC.search(block)
        a = {k.decode(): html.unescape(v.decode("utf-8", "replace")) for k, v in _ATTR.findall(m.group(1))} if m else {}
        svcs.append({"port": int(port), "name": _cut(a.get("name")), "product": _cut(a.get("product")), "version": _cut(a.get("version")),
                     "guess": a.get("method") == "table" and not a.get("product")})   # review 43a9ea57 S5: nmap's port-table name only
    return {"start": int(head.group(1)) if head else None, "end": int(end.group(1)) if end else None,
            "done": body.rstrip().endswith(b"</nmaprun>"), "services": svcs}


def _ev_versions(run_dir: Path, ids: dict) -> list:
    out, seen = [], set()
    for ip, path in (_logs(run_dir / "versions", ".xml") or {}).items():
        if ip not in ids or ids[ip] in seen:
            continue
        got = _memo(path, TAIL_BYTES, _nmap)
        if not got:
            continue
        x = got[0]
        if x["done"] and x["end"]:
            seen.add(ids[ip])
            s = [v for v in x["services"] if v["name"] or v["product"]]
            out.append({"t": x["end"], "kind": "services", "device": ids[ip], "services": s[:MAX_LIST], "more": max(0, len(s) - MAX_LIST)})
        elif x["start"]:
            out.append({"t": x["start"], "kind": "checking", "what": "services", "device": ids[ip]})
    return out


def _web_rows(body: bytes) -> list:
    rows = []
    for x in _json_lines(body):
        try:
            port = int(x.get("port"))
        except (TypeError, ValueError):
            continue
        st, ip = x.get("status_code"), x.get("host_ip") or x.get("host")
        if isinstance(ip, str):
            rows.append((ip, port, st if isinstance(st, int) and not isinstance(st, bool) else None, _cut(x.get("webserver")), _when(x.get("timestamp"))))
    return rows


def _ev_web(run_dir: Path, ids: dict) -> list:
    got = _memo(run_dir / "httpx.json", TAIL_BYTES, _web_rows)     # NEXT 388(c): -o streams as stdout did
    return [{"t": t, "kind": "web", "device": ids[ip], "port": port, "status": st, "server": server}
            for ip, port, st, server, t in (got[0] if got else []) if ip in ids and t is not None]


def _ip_port(stem: str):
    """(ip, port) of a `[<name>_]<ip>_<port>` result stem, or (None, None)."""
    parts = stem.rsplit("_", 2)
    if len(parts) < 2 or not parts[-1].isdigit():
        return None, None
    return parts[-2], int(parts[-1])


def _usable_tls(body: bytes) -> bool:
    """scanengine/stages/tls.py usable_testssl_json and not interrupted_testssl_json, on a bounded read."""
    try:
        data = json.loads(body)
    except ValueError:
        return False
    if not isinstance(data, list):
        return False
    rows = [r for r in data if isinstance(r, dict)]
    return (any(r.get("id") not in (None, "scanProblem") for r in rows)
            and not any(r.get("id") == "scanTime" and "interrupted" in str(r.get("finding", "")).lower() for r in rows))


def _ev_tls(run_dir: Path, ids: dict, now: float) -> list:
    out, folder = [], run_dir / "tls"
    logs, jsons = _logs(folder, ".log") or {}, _logs(folder, ".json") or {}
    targets = {}                                                 # base stem -> [stems], the .retry one last (its answer wins)
    for stem in sorted(set(logs) | set(jsons), key=lambda x: x.endswith(".retry")):
        targets.setdefault(stem[: -len(".retry")] if stem.endswith(".retry") else stem, []).append(stem)
    for base, stems in targets.items():
        ip, port = _ip_port(base)
        if ip not in ids:
            continue
        checked = None
        for stem in stems:
            if stem in jsons:
                try:
                    small = os.lstat(jsons[stem]).st_size <= TLS_JSON_BYTES
                except OSError:
                    small = False
                got = _memo(jsons[stem], TLS_JSON_BYTES, _usable_tls) if small else None
                if got and got[0]:
                    checked = got[1]
        if checked is not None:
            out.append({"t": checked, "kind": "tls", "device": ids[ip], "port": port})
            continue
        last = stems[-1]                                         # the newest attempt: the retry when there is one
        got = _memo(logs[last], 4096, lambda b: b"Done " in b) if last in logs else None
        if got and not got[0] and now - got[1] <= TLS_FRESH:
            out.append({"t": got[1], "kind": "checking", "what": "tls", "device": ids[ip], "port": port})
    return out


def _whole_json(body: bytes) -> bool:
    try:
        return isinstance(json.loads(body), dict)
    except ValueError:
        return False


def _ev_ssh(run_dir: Path, ids: dict) -> list:
    out = []
    for stem, path in (_logs(run_dir / "ssh", ".log") or {}).items():
        ip, port = _ip_port(stem)
        got = _memo(path, TAIL_BYTES, _whole_json) if ip in ids else None
        if got and got[0]:
            out.append({"t": got[1], "kind": "ssh", "device": ids[ip], "port": port})
    return out
