"""A finished run folder as the approved UI's recording: the analyst shape of `GET /api/runs/.../feed`.

`snapshot` reads one run folder (never writes into it: no cache files, no marks; the memo below is
in memory only) and returns the dict the UI's `model.js` replays: `events` (one `device` per
inventory row, then `update`s per area, `vuln`, `finding`, `diff`, guard `audit` lines, each at the
second it happened, counted from `run.json`'s `started`), the `totals` the report prints (one Python
function, `report_vulns.vuln_totals`, so the console and the report cannot disagree) and the
`coverage` words, worked out here for every run state and stage state (spec §5.4) so the page never
decides them. A number that was not checked is `None`, never 0.

Stage files are not written atomically: a JSON decode error means "not yet". `FileMemo` keeps the
last good parse of a file keyed on (path, mtime, size) and returns `NOT_YET` when there never was
one, and the site's `audit.jsonl` is tailed by byte offset, filtered on the run id. Task 3's
`lan_view` makes the client's filtered copy of this shape; nothing here is sent to a client as is.
"""
import json
import re
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from app.manager import STAGE_LOGS
from app.rundata import run_dir_for
from app.web_runs import RUN_FILES
from scanengine.auditlog import audit_files
from scanengine.engagement import EngagementError, load_engagement
from scanengine.report_vulns import addr_key, vuln_totals, vulns_context
from scanengine.run import StageState
from scanengine.site import SiteError, load_site, sites_dir
from scanengine.vulns import UNREADABLE, kb_path
from scanengine.vulnkb.store import VulnStore

LOG_LINES = 200
LOG_BYTES = 65536                      # how far back from a log's end the last lines are looked for
NO_AUDIT_NOTE = "No guard record for this run."
TOTALS_KEYS = tuple(vuln_totals([], [], None))      # P0's keys, never a hand copy

# Analyst-only: what each stage is called, which tool runs it and what it does. Copied from the
# drafts' catalog; never sent on LAN (a client page names no stage, tool or command).
STAGE_CATALOG = {'discover': {'plain': 'Finding devices on the network',
              'tool': 'nmap -sn, arp-scan',
              'does': 'Finds which addresses in the approved range answer.'},
 'ports': {'plain': 'Checking which network doors are open',
           'tool': 'naabu, nmap -sT',
           'does': 'Finds the open TCP ports on every live device.'},
 'versions': {'plain': 'Identifying the services on each device',
              'tool': 'nmap -sV',
              'does': 'Reads the product and version behind each open port, and device names.'},
 'smb': {'plain': 'Checking Windows file sharing',
         'tool': 'nxc (NetExec)',
         'does': 'Reads Windows file-sharing settings: signing, SMBv1, domain controller.'},
 'web': {'plain': 'Checking web pages and exposed services',
         'tool': 'httpx, nuclei',
         'does': 'Confirms web services, then runs exposure, misconfiguration and AI-service '
                 'checks.'},
 'tls': {'plain': 'Checking encryption (SSL / TLS)',
         'tool': 'testssl.sh',
         'does': 'Checks encryption: legacy protocols and known TLS weaknesses.'},
 'ssh': {'plain': 'Checking remote sign-in (SSH)',
         'tool': 'ssh-audit',
         'does': 'Lists weak SSH key-exchange, host-key, cipher and MAC algorithms.'},
 'wazuh': {'plain': 'Checking monitoring coverage',
           'tool': 'SIEM API (read-only)',
           'does': 'Reads which devices have an active SIEM agent, and whether the SIEM alerted on '
                   'this scan.'},
 'vulns': {'plain': 'Matching known vulnerabilities',
           'tool': 'local knowledge base',
           'does': 'Matches products and versions to known vulnerabilities (NVD, Ubuntu OVAL, CISA '
                   'KEV, EPSS). No network call.'},
 'analyse': {'plain': 'Scoring the findings',
             'tool': 'rules engine',
             'does': 'Builds the inventory, gives each device a role, runs the rules, compares '
                     'with the previous run.'},
 'analyst': {'plain': 'Writing analyst notes',
             'tool': 'analyst endpoint (optional)',
             'does': 'Writes analyst notes from the findings. Optional per site.'},
 'report': {'plain': 'Building the report',
            'tool': 'report builder',
            'does': 'Builds the HTML and PDF report.'}}

# -- coverage words (spec §5.4) -------------------------------------------------------------------
CHECKED, BEING, WAITING, PARTLY, NOT_CHECKED = (
    "checked", "being checked", "waiting", "partly checked", "not checked in this scan")
AREA_STAGE = {"devices": "discover", "ports": "ports", "services": "versions", "smb": "smb",
              "web": "web", "tls": "tls", "ssh": "ssh", "agent": "wazuh", "vulns": "vulns",
              "findings": "analyse"}
LIVE = ("starting", "running")
# the run states whose stage words the table gives; any other word (unreadable, failed, one that
# is not known at all) reads "not checked" for every area: fail closed
TABLE_STATES = (*LIVE, "done", "partial", "stopped", "interrupted", "imported")
# the stage files each area stands on: a stage that says done with its file missing or unreadable
# is not "checked"
AREA_FILE = {**dict.fromkeys(("devices", "ports", "services", "smb", "web", "tls", "ssh", "agent"),
                             "inventory.json"), "vulns": "vulns.json", "findings": "findings.json"}


def _word(table: bool, live: bool, state, reason) -> dict:
    nc = {"word": NOT_CHECKED, "reason": None}
    if not table or not isinstance(state, str):
        return nc
    if state == "done":
        return {"word": CHECKED, "reason": None}
    if state == "running":
        return {"word": BEING, "reason": None} if live else nc
    if state == "queued":
        return {"word": WAITING, "reason": None} if live else nc
    why = reason if isinstance(reason, str) and reason else None
    if state == "partial":
        return {"word": PARTLY, "reason": why}
    if state in ("failed", "stopped", "skipped"):
        return {"word": NOT_CHECKED, "reason": why}
    return nc


def coverage_words(run_state: str, stages: dict[str, dict]) -> dict[str, dict]:
    """Per area, `{"word", "reason"}` by the spec's table. `reason` is the stage's own (raw) one, for
    the analyst; a missing or unknown stage, and every area of a run that is `unreadable`, `failed`
    or in a state this table does not know, reads "not checked in this scan"."""
    table, live = run_state in TABLE_STATES, run_state in LIVE
    out = {}
    for area, stage in AREA_STAGE.items():
        entry = stages.get(stage) if isinstance(stages, dict) else None
        entry = entry if isinstance(entry, dict) else {}
        out[area] = {**_word(table, live, entry.get("state"), entry.get("reason")),
                     # analyst only: what decided the word (the stage's state, or the run's own
                     # when the whole run reads "not checked"); Task 3 picks its plain reason by it
                     "state": entry.get("state") if table else run_state}
    return out


# -- reading files that may still be written --------------------------------------------------------
class _NotYet:
    """A stage file the run wrote that cannot be parsed (yet), with no earlier good read to show."""

    def __repr__(self) -> str:
        return "NOT_YET"


NOT_YET = _NotYet()


@dataclass
class _AuditState:
    ino: int
    offset: int = 0
    lines: list = field(default_factory=list)


class FileMemo:
    """In-memory only. `read_json` parses a file once per (mtime, size); a decode error returns the
    last good value (a half-written file is "not yet", never 0), else NOT_YET, and a missing file
    returns None. The audit tails are kept per (file, run id) with the offset they have read to."""

    def __init__(self, max_entries: int = 512):
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._json: dict[Path, tuple] = {}
        self._good: dict[Path, object] = {}
        self._audit: dict[tuple, _AuditState] = {}

    def _evict(self, table: dict) -> None:
        while len(table) > self.max_entries:
            table.pop(next(iter(table)))

    def read_json(self, path: Path):
        path = Path(path)
        try:
            st = path.stat()
        except OSError:
            return None
        key = (st.st_mtime_ns, st.st_size)
        with self._lock:
            hit = self._json.get(path)
            if hit is not None and hit[0] == key:
                return hit[1]
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                self._good[path] = value
            except (OSError, ValueError, RecursionError):      # RecursionError: absurdly nested JSON
                value = self._good.get(path, NOT_YET)
            self._json[path] = (key, value)
            self._evict(self._json)
            self._evict(self._good)
            return value

    def audit_tail(self, path: Path, run_id: str) -> list[dict]:
        try:
            st = path.stat()
        except OSError:
            return []
        with self._lock:
            state = self._audit.get((path, run_id))
            if state is None or state.ino != st.st_ino or st.st_size < state.offset:
                state = _AuditState(st.st_ino)          # a new or truncated file: read it whole
            if st.st_size > state.offset:
                try:
                    with open(path, "rb") as f:
                        f.seek(state.offset)
                        while True:
                            raw = f.readline()
                            if not raw.endswith(b"\n"):
                                break                   # end of file or a line still being written
                            state.offset += len(raw)
                            try:
                                record = json.loads(raw.decode("utf-8", "replace"))
                            except (ValueError, RecursionError):
                                continue
                            if isinstance(record, dict) and record.get("run") == run_id:
                                state.lines.append(record)
                except OSError:
                    pass
            self._audit[(path, run_id)] = state
            self._evict(self._audit)
            return list(state.lines)


_MEMO = FileMemo()


def audit_lines(site_dir: Path, run_id: str, memo: FileMemo) -> list[dict]:
    """This run's guard lines (ALLOWED, REFUSED, ...) from the site's live and rotated audit logs,
    each file read by byte offset and filtered on `record["run"]`. Oldest file first."""
    out: list[dict] = []
    for path in audit_files(Path(site_dir)):
        out.extend(memo.audit_tail(path, run_id))
    return out


# -- vulnerability titles (spec §5.4, m2) -----------------------------------------------------------
_KB_LOCK = threading.Lock()
_KB: dict = {"key": None, "titles": {}}


def kb_titles(cves: set[str]) -> dict[str, str]:
    """CVE id -> `cves.description` from the knowledge base the console would use (SCAN_VULNKB or
    the default), opened read-only and closed before returning. Memoised on (path, mtime); a CVE
    the KB lacks is simply absent. No KB, or one that cannot be read: {}."""
    path = kb_path()
    try:
        key = (str(path), path.stat().st_mtime_ns)
    except OSError:
        return {}
    wanted = {c for c in cves if isinstance(c, str)}
    with _KB_LOCK:
        if _KB["key"] != key:
            _KB["key"], _KB["titles"] = key, {}
        todo = wanted - _KB["titles"].keys()
        if todo:
            store = None
            try:
                store = VulnStore.open_readonly(path)
                for cve in sorted(todo):
                    rec = store.get_cve(cve)
                    text = rec.description.strip() if rec is not None and isinstance(
                        rec.description, str) else ""
                    _KB["titles"][cve] = text or None
            except (sqlite3.Error, OSError, ValueError, TypeError, KeyError):
                return {}
            finally:
                if store is not None:
                    store.close()
        return {c: _KB["titles"][c] for c in wanted if _KB["titles"].get(c)}


# -- time -------------------------------------------------------------------------------------------
_NO_COLON = re.compile(r"([+-])(\d{2})(\d{2})$")


def _parse(ts) -> datetime | None:
    """An ISO stamp as an aware datetime. `audit.jsonl` writes `+0530`: a colon goes in first."""
    if not isinstance(ts, str):
        return None
    try:
        when = datetime.fromisoformat(_NO_COLON.sub(r"\1\2:\3", ts))
    except ValueError:
        return None
    return when if when.tzinfo else when.astimezone()      # a naive stamp is this machine's time


def _seconds(start: datetime | None, ts) -> float:
    """Seconds from `start` to `ts`; 0 when either is missing."""
    when = _parse(ts)
    return 0.0 if start is None or when is None else round((when - start).total_seconds(), 2)


# -- the snapshot -----------------------------------------------------------------------------------
def _usable(value) -> bool:
    return value is not None and value is not NOT_YET


def _dict_rows(value) -> list[dict] | None:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else None


def _unread(value):
    """What an unusable file stands for: None when never written, NOT_YET when written but not a
    shape this reads."""
    return None if value is None else NOT_YET


def _problem(name: str, value) -> str:
    return f"{name} is not readable yet" if value is NOT_YET else f"{name} is missing"


def _stage_entry(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    return {"state": raw.get("state"), "reason": raw.get("reason"), "started": raw.get("started"),
            "finished": raw.get("finished"), "counts": raw.get("counts") or {}}


def _site_meta(sites_root: Path, site: str, status: dict | None) -> tuple[dict, dict | None, dict]:
    """The site block, the engagement block (or None) and the scope (allow, deny and fragile, the
    auto-fragile hosts of this run among them) as CIDR strings."""
    status = status or {}
    eid = status.get("engagement") if isinstance(status.get("engagement"), str) else None
    auto = status.get("auto_fragile")
    auto = sorted(ip for ip in auto if isinstance(ip, str)) if isinstance(auto, dict) else []
    try:
        loaded = load_site(site, sites_root)
        scope = loaded.scope()
        scope_out = {"allow": [str(n) for n in scope.allow], "deny": [str(n) for n in scope.deny],
                     "fragile": [str(n) for n in scope.fragile] + [f"{ip}/32" for ip in auto]}
        site_out = {"id": site, "display_name": loaded.display_name or site,
                    "timezone": loaded.timezone}
    except (SiteError, OSError, ValueError):
        loaded = None
        scope_out = None                            # unknown, which is not an empty scope
        site_out = {"id": site, "display_name": site, "timezone": None}
    engagement = None
    if eid is not None:
        engagement = {"id": eid, "from": None, "to": None}
        if loaded is not None:
            try:
                eng = load_engagement(loaded, eid)
                engagement.update({"from": eng.start.isoformat(), "to": eng.end.isoformat()})
            except (EngagementError, OSError, ValueError):
                pass
    return site_out, engagement, scope_out


def _log_tail(run_dir: Path, patterns) -> list[str]:
    """The last LOG_LINES lines of a stage's logs, oldest file first; only files inside the run."""
    root = run_dir.resolve()
    files = []
    for pattern in patterns:
        for p in run_dir.glob(pattern):
            try:
                if p.is_file() and p.resolve().is_relative_to(root):
                    files.append((p.stat().st_mtime, p))
            except OSError:
                continue
    lines: list[str] = []
    for _, p in sorted(files, key=lambda f: (f[0], f[1].name)):
        try:
            with open(p, "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - LOG_BYTES))
                lines.extend(f.read().decode("utf-8", "replace").splitlines())
        except OSError:
            continue
    return lines[-LOG_LINES:]


def _plain(value) -> bool:
    """A value a diff entry may name a device or port by: a string or a number, never a dict or list."""
    return isinstance(value, (str, int)) and not isinstance(value, bool)


def _lst(value) -> list:
    return value if isinstance(value, list) else []


def _diff_event(diff: dict, devices: list[dict]) -> dict:
    """diff.json in the feed's shape: `changes[]` are `{id, opened, closed}` with `{port, proto,
    product}` entries (the engine writes `device` and bare port numbers; proto and product come from
    the inventory when it still lists the port, else None)."""
    ports = {(d["id"], p.get("port")): p for d in devices if _plain(d["id"])
             for p in d.get("ports") or [] if isinstance(p, dict) and _plain(p.get("port"))}

    def entry(dev, port):
        known = ports.get((dev, port)) or {}
        return {"port": port, "proto": known.get("proto"),
                "product": known.get("product") or known.get("service") or None}

    changes = []
    for c in diff.get("changes") if isinstance(diff.get("changes"), list) else []:
        if not isinstance(c, dict):
            continue
        dev = c.get("device", c.get("id"))
        if not _plain(dev):
            continue
        changes.append({"id": dev,
                        "opened": [entry(dev, p) for p in _lst(c.get("opened")) if _plain(p)],
                        "closed": [entry(dev, p) for p in _lst(c.get("closed")) if _plain(p)]})
    return {"previous": diff.get("previous"), "new": diff.get("new") or [],
            "gone": diff.get("gone") or [], "agents": diff.get("agents"), "changes": changes}


def snapshot(runs_root: Path, site: str, run_id: str, status: dict | None, *,
             memo: FileMemo | None = None, lan: bool = False,
             sites_root: Path | None = None) -> dict | None:
    """The run as the UI's recording, analyst shape. None for a bad name or a folder with no
    run.json; `status` None on a folder that has one is an `unreadable` run (a snapshot, I3).
    `lan=True` reads neither the audit log nor the stage logs. Writes nothing."""
    run_dir = run_dir_for(Path(runs_root), site, run_id)
    if run_dir is None or not (run_dir / "run.json").is_file():
        return None
    memo = _MEMO if memo is None else memo
    status = status if isinstance(status, dict) else None
    state = status.get("state") if status is not None else None
    state = state if isinstance(state, str) else "unreadable"
    raw_stages = (status or {}).get("stages")
    stages = {n: _stage_entry(s) for n, s in raw_stages.items()} if isinstance(raw_stages, dict) else {}
    reads = state in TABLE_STATES                  # any other state: no file is read or shown
    started = _parse((status or {}).get("started"))
    finished = (status or {}).get("finished")
    run_end = max(0.0, _seconds(started, finished))         # 0 when either stamp is missing
    duration = run_end

    def read(name):
        return memo.read_json(run_dir / name) if reads else None

    inv, vdata, fdata, ddata = (read(n) for n in
                                ("inventory.json", "vulns.json", "findings.json", "diff.json"))
    devices = None
    if isinstance(inv, list):
        devices = sorted((d for d in inv if isinstance(d, dict) and isinstance(d.get("id"), str)),
                         key=lambda d: addr_key(d["id"]))
    findings = _dict_rows(fdata.get("findings") if isinstance(fdata, dict) else fdata)

    # the vulns step, as load_vulns / load_ruled_out / load_kb_as_of read it, off the memo
    if vdata is NOT_YET:
        rows, ruled_out, kb = UNREADABLE, None, None
    elif vdata is None:
        rows, ruled_out, kb = None, None, None
    else:
        body = vdata if isinstance(vdata, dict) else {}
        rows = _dict_rows(vdata.get("vulns") if isinstance(vdata, dict) else vdata)
        ruled_out = _dict_rows(body.get("ruled_out"))
        kb = body.get("knowledge_base") if isinstance(body.get("knowledge_base"), dict) else None
    vstage = stages.get("vulns")
    vulns_ran = vstage is None or vstage["state"] in ("done", "partial")
    totals = dict.fromkeys(TOTALS_KEYS)
    vctx = None
    if reads and vulns_ran:
        try:
            stage_obj = None if vstage is None else StageState(
                state=vstage["state"], reason=vstage["reason"], counts=vstage["counts"])
            vctx = vulns_context(rows, devices or [], stage_obj, (kb or {}).get("line"), ruled_out)
        except (KeyError, TypeError, ValueError, AttributeError):
            vctx = None
    if vctx and isinstance(vctx.get("totals"), dict):
        totals.update(vctx["totals"])
    else:
        rows = None                                # no totals: no vuln events either
    # devices_found counts the inventory, whatever the vulns step did; None when there is none
    totals["devices_found"] = len(devices) if devices is not None else None
    totals["findings"] = len(findings) if findings is not None else None

    # coverage: the table's words, then any area whose file cannot be read reads "not checked"
    coverage = coverage_words(state, stages)
    if reads:
        files = {"inventory.json": devices if devices is not None else _unread(inv),
                 "vulns.json": vdata,
                 "findings.json": findings if findings is not None else _unread(fdata)}
        for area, name in AREA_FILE.items():
            if coverage[area]["word"] in (CHECKED, PARTLY) and not _usable(files[name]):
                coverage[area] = {"word": NOT_CHECKED, "reason": _problem(name, files[name]),
                                  "state": "missing" if files[name] is None else "unreadable"}
        if state == "imported":
            # an import records files, not stages: an area with no stage record reads checked when
            # its file is there to read (a recorded stage, the vulns step, keeps its own state)
            has_ports = any(isinstance(d.get("ports"), list) and d["ports"] for d in devices or [])
            recorded = {"devices": bool(devices), "ports": has_ports, "services": has_ports,
                        "findings": findings is not None}
            for area, ok in recorded.items():
                if ok and AREA_STAGE[area] not in stages:
                    coverage[area] = {"word": CHECKED, "reason": None, "state": "recorded"}
        if totals["matches"] is None and coverage["vulns"]["word"] == CHECKED:
            coverage["vulns"] = {"word": NOT_CHECKED, "state": "unreadable",
                                 "reason": "the vulnerability results cannot be read"}

    # events
    def at(stage):
        entry = stages.get(stage)
        return _seconds(started, entry["finished"]) if entry and entry["finished"] else run_end

    def shown(stage):
        """An area's updates appear when its stage finished, or the run records no stages at all
        (an import, or a run from before stages were recorded): its files are all there is."""
        entry = stages.get(stage)
        if entry is None:       # an import records only its vulns step: its files are all there is
            return state == "imported" or not stages
        return entry["state"] in ("done", "partial")

    events: list[dict] = [{"t": 0.0, "type": "run", "state": state, "finished": finished}]
    for name, entry in stages.items():
        began = _seconds(started, entry["started"])
        if entry["started"]:
            events.append({"t": began, "type": "stage", "name": name, "state": "running",
                           "reason": None, "counts": {}})
        if entry["state"] not in ("running", "queued"):        # a queued stage never ran
            end = _seconds(started, entry["finished"]) if entry["finished"] else began
            events.append({"t": end, "type": "stage", "name": name, "state": entry["state"],
                           "reason": entry["reason"], "counts": entry["counts"]})
    hosts = read("hosts.json")                      # discover's own list: ip -> how it was seen
    seen_by = {h["ip"]: h["seen_by"] for h in hosts if isinstance(h, dict) and isinstance(
        h.get("ip"), str) and isinstance(h.get("seen_by"), str)} if isinstance(hosts, list) else {}
    for d in devices or []:
        did, fragile = d["id"], d.get("fragile") is True
        events.append({"t": at("discover"), "type": "device", "id": did, "record": {
            "id": did, "ips": d.get("ips") or [], "macs": d.get("macs") or [],
            "vendor": d.get("vendor") or "", "fragile": fragile, "service": "lan",
            "seen_by": (seen_by.get(next((i for i in (did, *_lst(d.get("ips"))) if isinstance(i, str)
                               and i in seen_by), None)) or None)}})
        ports = [p for p in d.get("ports") or [] if isinstance(p, dict)]
        probed = not fragile                        # a fragile host got no version, web or TLS probe
        wanted = (
            ("ports", "ports", bool(ports),
             {"ports": [{"port": p.get("port"), "proto": p.get("proto")} for p in ports]}),
            ("services", "versions", probed and bool(ports),
             {"ports": [{k: p.get(k) for k in ("port", "proto", "service", "product", "version")}
                        for p in ports], "names": d.get("names")}),
            ("smb", "smb", probed and (d.get("smb") is not None or d.get("smb_signing") is not None),
             {"smb": d.get("smb"), "smb_signing": d.get("smb_signing")}),
            ("web", "web", probed and bool(d.get("http") or d.get("web")),
             {"http": d.get("http") or [], "web": d.get("web") or []}),
            ("tls", "tls", probed and bool(d.get("tls_issues")),
             {"tls_issues": d.get("tls_issues")}),
            ("ssh", "ssh", probed and bool(d.get("ssh")), {"ssh": d.get("ssh")}),
            ("agent", "wazuh", d.get("wazuh") is not None or d.get("wazuh_checked") is True,
             {"wazuh": d.get("wazuh"), "wazuh_checked": d.get("wazuh_checked")}),
            ("role", "analyse", bool(d.get("role")),
             {"role": d.get("role"), "role_provisional": False}))
        for what, stage, present, patch in wanted:
            if present and shown(stage):
                events.append({"t": at(stage), "type": "update", "id": did, "what": what,
                               "port": None, "patch": patch})
    if rows:                                        # only a lookup that ran and read cleanly
        titles = kb_titles({r.get("cve") for r in rows})
        for r in rows:
            events.append({"t": at("vulns"), "type": "vuln",
                           "row": {**r, **({"title": titles[r["cve"]]} if r.get("cve") in titles
                                           else {})}})
    for f in findings or []:
        events.append({"t": at("analyse"), "type": "finding", "finding": f})
    if isinstance(ddata, dict):
        events.append({"t": at("analyse"), "type": "diff", "diff": _diff_event(ddata, devices or [])})

    audit, logs = [], {}
    if not lan:
        spans = [(n, _parse(e["started"]), _parse(e["finished"])) for n, e in stages.items()
                 if _parse(e["started"])]
        for record in audit_lines(Path(runs_root) / site, run_id, memo):
            when = _parse(record.get("ts"))
            stage = next((n for n, s, e in spans
                          if when and s <= when and (e is None or when <= e)), None)
            audit.append({"t": _seconds(started, record.get("ts")), "type": "audit",
                          "stage": stage, "line": record})
        events.extend(audit)
        logs = {n: lines for n, patterns in STAGE_LOGS.items()
                if (lines := _log_tail(run_dir, patterns))}

    events.sort(key=lambda e: e["t"])               # stable: insertion order breaks ties
    if state not in LIVE:
        events.append({"t": max(duration, events[-1]["t"]), "type": "done"})

    site_out, engagement, scope = _site_meta(
        Path(sites_root) if sites_root is not None else sites_dir(), site, status)
    run = {"id": run_id, "profile": None, "started": None, "finished": None, "stage_order": [],
           "state": state}
    if status is not None:
        run.update({"profile": status.get("profile"), "started": status.get("started"),
                    "finished": finished, "stage_order": list(stages), "range": status.get("range"),
                    "scanner_ip": status.get("scanner_ip"), "privileged": status.get("privileged"),
                    "tools": status.get("tools") or {}})
    return {"id": f"{site}/{run_id}", "label": f"{site_out['display_name']} · {run_id}",
            "sample": False, "site": site_out, "engagement": engagement, "scope": scope, "run": run,
            "knowledge_base": kb if reads else None, "external": None, "duration": duration,
            "events": events, "totals": totals, "coverage": coverage, "shape": "analyst",
            "meta": {"stages": STAGE_CATALOG}, "stages": stages, "logs": logs,
            "files": [n for n in RUN_FILES if (run_dir / n).is_file()],
            "audit_note": None if (lan or audit) else NO_AUDIT_NOTE}
