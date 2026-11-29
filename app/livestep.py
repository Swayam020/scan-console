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
        body = _tail(run_dir / log, NAABU_BYTES)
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
# `events(run_dir, devices, started)` -> None, or up to MAX_EVENTS dicts, newest first:
#   {"t": seconds into the scan, "kind", "device": a drawn device id, ...}; kinds and what each file proves:
#   "ports"     naabu.log / naabu-extra.log JSON lines (one per open port): "ports" (sorted, at most MAX_LIST), "more"; t = its newest line
#   "services"  versions/<ip>.xml ending </nmaprun>: "services" [{port, name, product, version}] (at most MAX_LIST), "more";
#               t = nmap's <finished time=>
#   "checking"  versions/<ip>.xml not finished yet: "what" = "services"; t = nmap's <nmaprun start=>
#   "web"       httpx.log JSON lines: "port", "status" (int), "server"; t = its timestamp
#   "tls"       tls/<ip>_<port>.json beside its log's "Done" line: "port"; a log with no Done line yet: kind "checking", what "tls"
#   "ssh"       ssh/<ip>_<port>.log holding ssh-audit's whole JSON: "port"; t = the file's modification time
# Same rules as read(): read only, never raises, regular files in run_dir only (no link followed), bounded reads and listings;
# only drawn devices are named (an address with no device in `devices` gives no event). Strings from the files are cut to
# MAX_TEXT and are escaped by the page. A parsed file is kept in memory by (path, size, mtime) so a poll re-reads only what changed.
MAX_EVENTS = 14
MAX_LIST = 8
MAX_TEXT = 60
_MEMO: dict = {}


def events(run_dir, devices, started) -> list | None:
    try:
        run_dir, ids = Path(run_dir), _ids(devices)
        t0 = started.timestamp() if started is not None else None
        if not ids or t0 is None:
            return None
        out = _ev_ports(run_dir, ids) + _ev_versions(run_dir, ids) + _ev_web(run_dir, ids) + _ev_tls(run_dir, ids) + _ev_ssh(run_dir, ids)
        out = [e for e in out if isinstance(e.get("t"), (int, float))]
        out.sort(key=lambda e: e["t"], reverse=True)
        return [{**e, "t": round(max(0.0, e["t"] - t0), 1)} for e in out[:MAX_EVENTS]]
    except Exception:                                            # a live view never breaks the feed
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


def _memo(path: Path, size: int, parse):
    """parse(bytes) for a regular file, memoised on (path, size, mtime); None when it cannot be read."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    key = (str(path), st.st_size, st.st_mtime_ns)
    if key in _MEMO:
        return _MEMO[key]
    body = _tail(path, size)
    if body is None:
        return None
    if len(_MEMO) > 4096:
        _MEMO.clear()
    _MEMO[key] = val = (parse(body), st.st_mtime)
    return val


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


def _ev_ports(run_dir: Path, ids: dict) -> list:
    per = {}                                                     # device -> [newest t, {ports}]
    for log in ("naabu.log", "naabu-extra.log"):
        got = _memo(run_dir / log, NAABU_BYTES, _json_lines)
        for x in (got[0] if got else []):
            port, t = x.get("port"), _when(x.get("timestamp"))
            if x.get("ip") in ids and isinstance(port, int) and not isinstance(port, bool) and t is not None:
                p = per.setdefault(ids[x["ip"]], [t, set()])
                p[0] = max(p[0], t); p[1].add(port)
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
        svcs.append({"port": int(port), "name": _cut(a.get("name")), "product": _cut(a.get("product")), "version": _cut(a.get("version"))})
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


def _ev_web(run_dir: Path, ids: dict) -> list:
    got = _memo(run_dir / "httpx.log", TAIL_BYTES, _json_lines)
    out = []
    for x in (got[0] if got else []):
        ip, t = x.get("host_ip") or x.get("host"), _when(x.get("timestamp"))
        try:
            port = int(x.get("port"))
        except (TypeError, ValueError):
            continue
        st = x.get("status_code")
        if ip in ids and t is not None:
            out.append({"t": t, "kind": "web", "device": ids[ip], "port": port,
                        "status": st if isinstance(st, int) and not isinstance(st, bool) else None, "server": _cut(x.get("webserver"))})
    return out


def _ip_port(stem: str):
    ip, _, port = stem.rpartition("_")
    return (ip, int(port)) if ip and port.isdigit() else (None, None)


def _ev_tls(run_dir: Path, ids: dict) -> list:
    out, folder = [], run_dir / "tls"
    jsons = _logs(folder, ".json") or {}
    for stem, path in (_logs(folder, ".log") or {}).items():
        ip, port = _ip_port(stem)
        if ip not in ids:
            continue
        got = _memo(path, 4096, lambda b: b"Done " in b)
        if not got:
            continue
        if got[0] and stem in jsons:
            out.append({"t": os.lstat(jsons[stem]).st_mtime, "kind": "tls", "device": ids[ip], "port": port})
        elif not got[0]:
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
