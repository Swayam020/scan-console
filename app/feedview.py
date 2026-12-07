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
one, and the site's `audit.jsonl` is tailed by byte offset, filtered on the run id. `lan_view`
(below) makes the client's copy of this shape; nothing else here is sent to a client as is.

A live run (P2b, spec §5.4 "Live device events"): while the run is `starting` or `running` and has no
readable `inventory.json` yet (analyse writes it), its devices are built from the per-stage files as
they land (`hosts.json`, `ports.json`, `versions.json`, ...) by the engine's own `inventory.build`,
memoised on every input's (mtime, size), so a poll of an unchanged run builds nothing. A device appears
when hosts.json lists it, an area's updates when its stage is done; no event is invented. A stage file
that cannot be parsed yet keeps the last good build, else reads "not yet" (never 0, never a 500).
"""
import ipaddress
import json
import math
import os
import re
import sqlite3
import stat
import string
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from app import livestep
from app.manager import STAGE_LOGS, STOP_MARKER, web_log_lines
from app.rundata import PRODUCT_RULES, run_dir_for
from app.web_runs import RUN_FILES
from scanengine import acktext, inventory, likely_roles, oui, samehost, seenview
from scanengine import roles as role_rules
from scanengine.area_words import (AREA_FILE, AREA_STAGE, BEING, CHECKED, LIVE, NOT_CHECKED,  # noqa: F401 (re-exported)
                                   PARTLY, PLAIN_REASON, RECORDED, TABLE_STATES, WAITING, _FILE_REASONS,
                                   _STAGE_REASONS, _not_checked_reason, _word, area_words, coverage_words)
from scanengine.authority import FREE_RUN_MAX
from scanengine.auditlog import audit_files
from scanengine.engagement import EngagementError, load_engagement
from scanengine.report import FALLBACKS, is_plain_file, plain_fragile_reason
from scanengine.report_plan import kev_list_missing
from scanengine.roles import likely_role, unknown_reason
from scanengine.vulnkb.match_banner import parse_cpe
from scanengine.report_vulns import addr_key, vuln_totals, vulns_context
from scanengine import rules as rules_mod
from scanengine.rules import SEVERITIES
from scanengine.run import COUNTS_NOT_SHOWN, StageState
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

# -- live runs (P2b) ---------------------------------------------------------------------------------
OUI_PATH = oui.DEFAULT_OUI             # the vendor table the engine's analyse reads (scan update-oui)
# every file inventory.build reads, and run.json (its `started`, the auto-fragile record): the key a
# live build is memoised on
LIVE_INPUTS = ("run.json", "hosts.json", "ports.json", "filtered.json", "versions.json", "smb.json",
               "tls.json", "ssh.json", "nuclei.jsonl", "httpx.json", inventory.AGENTS_JSON,
               inventory.AGENTS_TXT)
SCOPE_FILES = ("site.yml", "scope.allow", "scope.deny", "scope.fragile")
# what inventory.build raises on a stage file that is half written or not the shape it reads
LIVE_BUILD_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError)
LIVE_ENTRIES = 4                       # live builds kept: one run is live at a time, a past one never read


class _Unjudged(Exception):
    """The fragile list of a live run cannot be made: no device is drawn (fail closed)."""


def _live_scope(sites_root: Path, site: str, auto) -> object:
    """The site's scope with this run's auto-fragile hosts, for the one thing a live device takes
    from it: its fragile flag (a fragile host gets no version, web or TLS probe, and is drawn so).
    The record is checked as `scanengine.cli.run_scope` checks it (a mapping of entries, each with a
    non-blank `signature` and `why`); one that cannot be applied whole is `_Unjudged`, never a device
    drawn as an ordinary one. The app does not import the CLI (it pulls in the guard)."""
    try:
        scope = load_site(site, sites_root).scope()
    except (SiteError, OSError, ValueError) as exc:
        raise _Unjudged from exc
    if auto is None:
        return scope
    if not isinstance(auto, dict) or not all(
            isinstance(e, dict) and all(isinstance(e.get(k), str) and e[k].strip() for k in ("signature", "why"))
            for e in auto.values()):
        raise _Unjudged
    try:
        return scope.with_auto_fragile(list(auto))
    except (TypeError, ValueError) as exc:
        raise _Unjudged from exc


def _auto_key(auto) -> str:
    """The auto-fragile record in canonical form, for the live memo's key: the build follows the
    record the poll's status carries, not only run.json's stat (the status is read before the stat)."""
    try:
        return json.dumps(auto, sort_keys=True)
    except (TypeError, ValueError, RecursionError) as exc:
        raise _Unjudged from exc


_OUI_LOCK = threading.Lock()
_OUI: dict = {"key": None, "table": {}}


def _oui_table() -> dict:
    """The vendor table at OUI_PATH (3.8 MB as `scan update-oui` installs it), read once per
    (path, mtime, size): a web step's growing nuclei.jsonl rebuilds the devices at every poll, never
    the table. No table, or one that cannot be read: {} (vendors read "Unknown vendor")."""
    path = Path(OUI_PATH)
    key = (path, _stat_key(path))
    with _OUI_LOCK:
        if _OUI["key"] == key:
            return _OUI["table"]
        try:
            table = oui.load_oui(path)
        except (OSError, ValueError, UnicodeDecodeError):
            table = {}
        _OUI.update(key=key, table=table)
        return table


def _stat_key(path: Path):
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


# -- coverage words (spec §5.4): scanengine/area_words.py (NEXT 168 C1), imported back above -----------


# -- reading files that may still be written --------------------------------------------------------
def _no_constant(_name):
    """json's NaN, Infinity and -Infinity, read as None."""
    return None


def _finite(text: str):
    """A JSON number as a float, None when it does not fit one (1e999 reads as inf)."""
    value = float(text)
    return value if math.isfinite(value) else None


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

    def __init__(self, max_entries: int = 512, live_entries: int = LIVE_ENTRIES):
        self.max_entries = max_entries
        self.live_entries = live_entries
        self._lock = threading.Lock()
        self._json: dict[Path, tuple] = {}
        self._good: dict[Path, object] = {}
        self._audit: dict[tuple, _AuditState] = {}
        self._live: dict[Path, tuple] = {}
        self._live_good: dict[Path, list] = {}
        self._hints: dict[Path, tuple] = {}     # NEXT 275: run dir -> (key, role_hint events, build), the last pre-freeze ones
        self._role_tables: tuple | None = None  # NEXT 275: (the three yml files' stat keys, (likely table, role rules))

    def _evict(self, table: dict, limit: int | None = None) -> None:
        while len(table) > (self.max_entries if limit is None else limit):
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
                # NaN / Infinity / 1e999 read as None: a non-finite float is not JSON a browser parses
                value = json.loads(path.read_text(encoding="utf-8"), parse_constant=_no_constant,
                                   parse_float=_finite)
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
                                record = json.loads(raw.decode("utf-8", "replace"),
                                                    parse_constant=_no_constant, parse_float=_finite)
                            except (ValueError, RecursionError):
                                continue
                            # NEXT 443: keep lines where result is present (every guard call has one). An engine
                            # line such as report_remade also carries a result, so an `event` key still marks a
                            # non-guard record and is skipped: the Pipeline view counts every non-ALLOWED line refused.
                            if (isinstance(record, dict) and record.get("run") == run_id
                                    and "result" in record and "event" not in record):
                                state.lines.append(record)
                except OSError:
                    pass
            self._audit[(path, run_id)] = state
            self._evict(self._audit)
            return list(state.lines)

    def live_devices(self, run_dir: Path, sites_root: Path, site: str, auto):
        """A live run's devices from its stage files (`inventory.build`), memoised on every input's
        (mtime, size) and the auto-fragile record: None before hosts.json exists; a build that trips on
        a half-written file is the last good one if it was made with the same fragile list (scope files
        and record), else NOT_YET; a fragile list that cannot be made is NOT_YET, never an earlier
        build (fail closed). A good build is read back as a stage file is (NaN, Infinity: None)."""
        run_dir = Path(run_dir)
        try:
            auto_key = _auto_key(auto)
        except _Unjudged:
            return NOT_YET
        judged_by = (tuple(_stat_key(Path(sites_root) / site / n) for n in SCOPE_FILES), auto_key)
        key = (tuple(_stat_key(run_dir / n) for n in LIVE_INPUTS), judged_by, _stat_key(Path(OUI_PATH)))
        with self._lock:
            hit = self._live.get(run_dir)
            if hit is not None and hit[0] == key:
                return hit[1]
        if key[0][LIVE_INPUTS.index("hosts.json")] is None:
            value, good = None, False
        else:
            try:
                scope = _live_scope(Path(sites_root), site, auto)
                try:
                    # NEXT 419: the devices analyse will write (samehost.merge, as analyse.py:71), display only: the
                    # guard, the probe lists and the fragile marks read inventory.build themselves, never this view
                    built = samehost.merge(inventory.build(run_dir, _oui_table(), scope))
                    value = json.loads(json.dumps(built), parse_constant=_no_constant, parse_float=_finite)
                    good = True
                except LIVE_BUILD_ERRORS:
                    value, good = None, None             # half written: the last good build, if any
            except _Unjudged:
                value, good = NOT_YET, False
        with self._lock:
            if good:
                self._live_good[run_dir] = (judged_by, value)
            elif good is None:
                last = self._live_good.get(run_dir)
                value = last[1] if last is not None and last[0] == judged_by else NOT_YET
            self._live[run_dir] = (key, value)
            self._evict(self._live, self.live_entries)
            self._evict(self._live_good, self.live_entries)
            return value

    def role_hints(self, run_dir: Path, key, devices: list, compute, *, frozen: bool) -> list[dict]:
        """NEXT 275 (spec §3, R-1, R-2): a live run's role_hint events. `devices` is the current build as the pass reads it (each
        device stripped to the done stages, _role_hint_events; ids and fragile flags kept). Frozen (a Stop out or unconfirmed):
        the last pre-freeze events, filtered to the ids of `devices`, and nothing computed; none held: none (fails closed).
        Else the events for (`key`, `devices`), `compute()` run only when either changed (compared by content, so a run.json
        progress save, or findings of a stage not done yet, cost one compare); a compute that raises gives the held ones (no
        new hint, never a feed failure). One entry per run, overwritten (popped and reinserted, so the live run survives
        eviction), evicted at live_entries; it holds the views it was made from."""
        run_dir = Path(run_dir)
        ids = {d["id"] for d in devices}
        with self._lock:
            hit = self._hints.get(run_dir)
        if frozen or (hit is not None and hit[0] == key and (hit[2] is devices or hit[2] == devices)):
            events = hit[1] if hit is not None else []
            if frozen and hit is not None:        # a device made fragile during the hold loses its replayed hint (S4; NIT-2)
                was = {d["id"] for d in hit[2] if d.get("fragile")}
                ids -= {d["id"] for d in devices if d.get("fragile") and d["id"] not in was}
        else:
            try:
                events = compute()
            except Exception:                    # never a feed failure: the Stop UI reads this feed; broad: a feed view degrades per source, never breaks the feed
                events = hit[1] if hit is not None else []
            else:
                with self._lock:
                    self._hints.pop(run_dir, None)
                    self._hints[run_dir] = (key, events, devices)
                    self._evict(self._hints, self.live_entries)
        return [{**e, "patch": {"role_likely": dict(e["patch"]["role_likely"])}} for e in events if e["id"] in ids]

    def role_tables(self, stats: tuple, load) -> tuple:
        """NEXT 275 (review 2365e647 SHOULD-1): the likely table and the role rules, `load()` run only when a stat key of the
        three yml files changed (one entry: the product's files and the one site the live run reads)."""
        with self._lock:
            hit = self._role_tables
        if hit is not None and hit[0] == stats:
            return hit[1]
        value = load()
        with self._lock:
            self._role_tables = (stats, value)
        return value


_MEMO = FileMemo()


def audit_lines(site_dir: Path, run_id: str, memo: FileMemo) -> list[dict]:
    """This run's guard lines (ALLOWED, REFUSED, ...) from the site's live and rotated audit logs,
    each file read by byte offset and filtered on `record["run"]`, without the engine's own `event` lines
    (NEXT 438: a re-made report is no guard call). Oldest file first."""
    out: list[dict] = []
    for path in audit_files(Path(site_dir)):
        out.extend(memo.audit_tail(path, run_id))
    return out


# -- vulnerability titles (spec §5.4, m2) -----------------------------------------------------------
_KB_LOCK = threading.Lock()
_KB: dict = {"key": None, "titles": {}, "facts": {}}
# ui-plain (Swayam 29 Nov, pen's conditions): public NVD facts the Vulnerabilities page builds its plain title and fix line
# from, keyed by the CVE id the row already carries; each validated or dropped. Vector: CVSS 3.x only. Fixed: a short version.
# review 0456ef20 MUST 3: the strict base order, then linear optional extras (no overlapping alternatives: no backtracking blow-up)
CVSS3_VECTOR = re.compile(r"CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN](?:/[A-Z]{1,3}:[A-Z])*")
VECTOR_MAX = 200
KB_FACT_KEYS = ("vector", "fixed")
FIXED_VERSION = re.compile(r"[0-9][0-9A-Za-z._+~-]{0,23}")


def _vector_ok(vec: str) -> bool:
    """A CVSS 3.x vector in the strict base order, capped, each metric named once (review 3bf05c60 SHOULD 1: the extras could
    repeat a base metric after A:, and the page reads the last copy)."""
    if len(vec) > VECTOR_MAX or not CVSS3_VECTOR.fullmatch(vec):
        return False
    names = [part.split(":", 1)[0] for part in vec.split("/")[1:]]
    return len(names) == len(set(names))


def _first_fixed(matches) -> str | None:
    """The first fixed version, only when the CVE's vulnerable NVD application rows are all one product (vendor + product, as the
    engine's own parse_cpe reads them), each a range (version '*', update '' or '-'; never a listed single version such as 9.3p1
    or an update-qualified range) ending at one version_end_excluding. Anything else: None. Never a guess.
    Vulnerable 'o'/'h' rows are left out because every vulnerability row the console shows comes from a banner hit on an
    application CPE (scanengine/vulns.py builds services with cpe=None; match_banner.application_cpe): the ranged 'a' product is
    the one the device's banner matched (review 0456ef20 SHOULD 1). If a layer ever matches OS CPEs, revisit this."""
    apps = []
    for m in matches:                                                # `matches` may be a one-pass iterator
        c = parse_cpe(str(m.criteria)) if m.vulnerable else None
        if c is not None and c.part == "a":
            apps.append((c, m))
    if not apps or len({(c.vendor, c.product) for c, _ in apps}) != 1:
        return None
    if any(c.version != "" or c.update not in ("", "-") for c, _ in apps):
        return None
    ends = {(m.version_end_excluding, m.version_end_including) for _, m in apps}
    if len(ends) != 1:
        return None
    end, incl = next(iter(ends))
    return end if incl is None and isinstance(end, str) and FIXED_VERSION.fullmatch(end) else None


def kb_facts(cves: set[str]) -> dict[str, dict]:
    """CVE id -> {"vector", "fixed"} (each only when present and valid) from the same KB and memo as kb_titles."""
    return {c: f for c, f in _kb_read(cves)[1].items() if f}


def kb_titles(cves: set[str]) -> dict[str, str]:
    """CVE id -> `cves.description` from the knowledge base the console would use (SCAN_VULNKB or
    the default), opened read-only and closed before returning. Memoised on (path, mtime); a CVE
    the KB lacks is simply absent. No KB, or one that cannot be read: {}."""
    return _kb_read(cves)[0]


def _kb_read(cves: set[str]) -> tuple[dict[str, str], dict[str, dict]]:
    path = kb_path()
    try:
        key = (str(path), path.stat().st_mtime_ns)
    except OSError:
        return {}, {}
    wanted = {c for c in cves if isinstance(c, str)}
    with _KB_LOCK:
        if _KB["key"] != key:
            _KB["key"], _KB["titles"], _KB["facts"] = key, {}, {}
        todo = wanted - _KB["titles"].keys()
        if todo:
            store = None
            try:
                store = VulnStore.open_readonly(path)
                for cve in sorted(todo):
                    rec = store.get_cve(cve)
                    text = rec.description.strip() if rec is not None and isinstance(
                        rec.description, str) else ""
                    vec = rec.cvss_vector if rec is not None and isinstance(rec.cvss_vector, str) else ""
                    facts = {"vector": vec} if _vector_ok(vec) else {}
                    fixed = _first_fixed(store.iter_cpe_matches_for_cve(cve)) if rec is not None else None
                    if fixed:
                        facts["fixed"] = fixed
                    _KB["titles"][cve], _KB["facts"][cve] = text or None, facts
            except (sqlite3.Error, OSError, ValueError, TypeError, KeyError, AttributeError):
                return {}, {}
            finally:
                if store is not None:
                    store.close()
        return ({c: _KB["titles"][c] for c in wanted if _KB["titles"].get(c)},
                {c: _KB["facts"].get(c) or {} for c in wanted})


# -- time -------------------------------------------------------------------------------------------
_NO_COLON = re.compile(r"([+-])(\d{2})(\d{2})$")


def _parse(ts) -> datetime | None:
    """An ISO stamp as an aware datetime, or None. `audit.jsonl` writes `+0530`: a colon goes in
    first. A naive stamp is this machine's time; one at the edge of time (year 1, year 9999) that
    cannot be moved into this zone reads as no time, like a stamp that does not parse."""
    if not isinstance(ts, str):
        return None
    try:
        when = datetime.fromisoformat(_NO_COLON.sub(r"\1\2:\3", ts))
        return when if when.tzinfo else when.astimezone()
    except (ValueError, OverflowError):
        return None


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


def _severity(value):
    """A finding's severity, closed to the engine's own set (rules.SEVERITIES); anything else is None.
    Both shapes: the page puts it in a class attribute (the pen's XSS audit F1, 25 Nov)."""
    return value if isinstance(value, str) and value in SEVERITIES else None


def _site_meta(sites_root: Path, site: str, status: dict | None, lan: bool = False) -> tuple[dict, dict | None, dict]:
    """The site block, the engagement block (or None) and the scope (allow, deny and fragile, the
    auto-fragile hosts of this run among them) as CIDR strings. `lan=True`: no approver (NEXT 175)."""
    status = status or {}
    eid = status.get("engagement") if isinstance(status.get("engagement"), str) else None
    record = status.get("auto_fragile")
    auto = sorted(ip for ip in record if isinstance(ip, str)) if isinstance(record, dict) else []
    # UI polish #8 (28 Nov): the engine's own reason each auto-fragile host was judged so (a string only); the
    # analyst view's Scope page shows it. Not in LAN_SCOPE: the client view gets nothing new
    # (review 44de95f1 SHOULD 1) only when every entry has one: else None, and the page draws no column, so a device the
    # scanner judged is never said to be on the site's list. No record: no auto-fragile host, an empty map is true
    # NEXT 511: the analyst views read the same plain words the report prints (report.plain_fragile_reason);
    # no new field: the map keeps its shape and its validation, only the wording is rendered.
    # A fallback's why is the classifier's own failure text, not rule text (report.auto_rows keeps it
    # raw for Appendix J): it is carried verbatim, never re-worded (r1 minor 4).
    why = {ip: (r.get("why") if r.get("signature") in FALLBACKS
                else plain_fragile_reason(r.get("why"))) if isinstance(r, dict) else None
           for ip, r in record.items()} \
        if isinstance(record, dict) else ({} if record is None else None)
    if why and not all(isinstance(ip, str) and isinstance(w, str) and w.strip() for ip, w in why.items()):
        why = None
    # sweep 2 #25 (28 Nov): the signature each host matched (its id), so the page can say it in plain words; sent only beside
    # a valid why map and only when every entry names one (else None: the page falls back to the plain word for "judged")
    sig = {ip: r.get("signature") for ip, r in record.items()} if why else ({} if why == {} else None)
    if sig and not all(isinstance(g, str) and g.strip() for g in sig.values()):
        sig = None
    try:
        loaded = load_site(site, sites_root)
        scope = loaded.scope()
        scope_out = {"allow": [str(n) for n in scope.allow], "deny": [str(n) for n in scope.deny],
                     "fragile": [str(n) for n in scope.fragile] + [f"{ip}/32" for ip in auto],
                     "fragile_why": why, "fragile_sig": sig}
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
                # NEXT 175 (29 Nov): who approved the engagement, for Settings' "Approved by" on loopback. Name and role
                # only (never the email). The client view keeps "Not read" (showing it there is Swayam's exposure call):
                # never added to a LAN snapshot (review 0b2f0793 SHOULD 1), and not in LAN_ENGAGEMENT either
                if not lan:
                    engagement["approver"] = {"name": eng.approver_name, "role": eng.approver_role}
            except (EngagementError, OSError, ValueError):
                pass
    return site_out, engagement, scope_out


def stage_logs(run_dir: Path) -> dict[str, list[str]]:
    """Each stage's log tail (_log_tail), a stage with none left out. NEXT 388(c): the web stage's per-call logs show
    their stderr-side lines only (manager.web_log_lines), never an httpx row or a nuclei finding line, also from a run
    written before 388; filtered to nothing, the stage is left out."""
    out = {}
    for name, patterns in STAGE_LOGS.items():
        lines = _log_tail(run_dir, patterns)
        if name == "web":
            lines = web_log_lines(lines)
        if lines:
            out[name] = lines
    return out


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


def _entry_order(entry: dict) -> tuple:
    """NEXT 512 r3: a total order for LAN diff entries, whatever `_plain` let through.

    The engine writes int ports, but a hand-edited diff.json can hold a string port beside an int
    one; sorting those with a bare `(port, proto)` raises TypeError and the LAN feed answers 500.
    Ints sort first (in numeric order), then anything else by its text; proto is text for the same
    reason. For an engine-written row the order is exactly the base `(port, proto)` order."""
    port = entry.get("port")
    return (not isinstance(port, int), port if isinstance(port, int) else 0,
            str(port), str(entry.get("proto") or ""))


def _http_rows(value) -> list:
    """The device's httpx rows, `status_code` filled from the engine's `status` (an int only) when
    the row has none (scanengine/inventory.py:262). New dicts: the memo's rows stay as read."""
    out = []
    for row in _lst(value):
        if isinstance(row, dict) and "status_code" not in row:
            code = row.get("status")
            row = {**row, "status_code": code if isinstance(code, int) and not isinstance(code, bool)
                   else None}
        out.append(row)
    return out


def _lst(value) -> list:
    return value if isinstance(value, list) else []


def _diff_event(diff: dict, devices: list[dict], named=None, lan: bool = False) -> dict:
    """diff.json in the feed's shape: `changes[]` are `{id, opened, closed}` with `{port, proto,
    product}` entries (the engine writes `device` and bare port numbers; proto and product come from
    the inventory when it still lists the port, else None). `named` (review fb8f15f0 MUST-B): when not
    None, only these devices' entries name a product or service (both are -sV's): with versions
    stopped, the devices that get their services patch (none while the Stop is held). Accepted (pen, r4 NIT 4): after a
    confirmed Stop an unfinished or fragile device's entry also drops the port listing's -sT name (fails closed).

    NEXT 512: the analyst sees a port that became filtered under its own `filtered` key, added only
    when non-empty. The LAN shape gains no key: `lan=True` folds those ports into `closed`, which is
    exactly the base "no longer seen open" reading and makes LAN JSON equal the base for the same
    diff (MF1)."""
    ports = {(d["id"], p.get("port")): p for d in devices if _plain(d["id"])
             for p in d.get("ports") or [] if isinstance(p, dict) and _plain(p.get("port"))}

    def entry(dev, port):
        known = ports.get((dev, port)) or {}
        product = known.get("product") or known.get("service") or None
        return {"port": port, "proto": known.get("proto"),
                "product": product if named is None or dev in named else None}

    changes = []
    for c in diff.get("changes") if isinstance(diff.get("changes"), list) else []:
        if not isinstance(c, dict):
            continue
        dev = c.get("device", c.get("id"))
        if not _plain(dev):
            continue
        # NEXT 512: a port that became filtered: the host answered, a filter gave no reply. It is
        # not closed; the analyst key stays out when empty so an unchanged diff reads as it did
        # before.
        filtered = [entry(dev, p) for p in _lst(c.get("filtered")) if _plain(p)]
        closed = [entry(dev, p) for p in _lst(c.get("closed")) if _plain(p)]
        if lan and filtered:
            # MF1: the LAN allow-list stays exactly the base shape. Fold the filtered ports into
            # closed ("no longer seen open", true) in the base diff's (port, proto) order, so the
            # LAN JSON equals what base produced when every lost port read as closed. A row with
            # nothing filtered is not touched at all: a hand-edited unsorted closed list keeps the
            # base order, and a mixed str/int port cannot be sorted into a TypeError (r3 MINOR 1).
            closed = sorted([*closed, *filtered], key=_entry_order)
            filtered = []
        changes.append({"id": dev,
                        "opened": [entry(dev, p) for p in _lst(c.get("opened")) if _plain(p)],
                        "closed": closed,
                        **({"filtered": filtered} if filtered else {})})
    return {"previous": diff.get("previous"), "new": diff.get("new") or [],
            "gone": diff.get("gone") or [], "agents": diff.get("agents"), "changes": changes}


# review 2f6613f0 r4 MUST (pen: an allow-list, to end the leak hunt): the rule conditions a Stop in versions does NOT hold, each
# because the data it reads is written by no step the Stop cut short: the ports listing (ports_*), the MAC maker (vendor_regex,
# discover), the SIEM (wazuh*) and the smb, tls and ssh stages' own answers (smbv1 and smb_dc read nxc's `smb` only; tls_* the
# TLS stage's tls_issues; ssh_fail the SSH stage's). EVERY other condition is held, including any added later (fails closed):
# product_regex and vuln_* (-sV products and the CVE rows), name_regex (names come from versions' nbstat, rdp-ntlm-info and
# ssl-cert: review fb8f15f0 MUST-A2) and smb_signing (with the smb stage stopped it is versions' smb2-security-mode, a default
# script: scanengine/inventory.py smb_signing). role_in is judged by the roles it names (_held_by).
# NEXT 332 (pen 1 Dec, review 892f29da SHOULD 2): the role-only ports_only and mac_private are safe too. They read only data
# collected before versions (the ports listing, as ports_any/ports_none do; discover's MACs, as vendor_regex does), so they
# change what is shown after a Stop and never what is probed. Held, a confirmed iPhone would read "Not identified yet" after a
# Stop where main showed its likely label.
# NEXT 494 r1: vendor_not_regex (a role's maker exclusion) reads the same discover-time OUI maker as vendor_regex, so it
# is safe too: it changes what is shown after a Stop in versions, never what is probed.
SAFE_CONDITIONS = frozenset({"ports_all", "ports_any", "ports_none", "ports_only", "mac_private", "vendor_regex",
                             "vendor_not_regex", "wazuh", "wazuh_status", "smbv1", "smb_dc", "tls_ids_any",
                             "tls_severity_at_least", "ssh_fail"})
# every condition a role or finding rule may carry (ROLE_CONDITIONS: the role-only ones too, NEXT 332 review 892f29da MUST 1)
HELD_CONDITIONS = frozenset(rules_mod.ROLE_CONDITIONS) - SAFE_CONDITIONS - {"role_in"}


def _held_by(when: dict, held_roles) -> bool:
    """Whether a rule's conditions read held data: any condition not in SAFE_CONDITIONS (role_in aside), or a role_in that
    names a held role."""
    role_in = when.get("role_in")
    names = set(role_in) if isinstance(role_in, (list, tuple)) else set()
    return bool(set(when) - SAFE_CONDITIONS - {"role_in"}) or bool(names & set(held_roles))


def _rules_without_products(sites_path: Path, site: str) -> tuple[frozenset, frozenset]:
    """(rule ids, role names) that read nothing a Stop in versions holds, in the product's rules with the site's own on top, the
    two layers analyse evaluates (review cc5b300f MUST-A). Held: a role any role rule with a held condition (HELD_CONDITIONS)
    gives, and, followed until nothing changes, a role any role rule whose role_in names a held role gives (review fb8f15f0
    MUST-A2: analyse gives roles first, then checks role_in); a rule with a held condition or a role_in naming a held role.
    Fails closed: rules that will not load, or load with any error, give two empty sets, so every such finding hit and role is
    held; a finding whose rule is not in today's rules (an edited site file) is not in the set either.
    Accepted (pen, review 2f6613f0 r4 NITs 3, 6): a device merged by inventory._groups from versions data (NetBIOS name plus
    certificate SHA-1) keeps its merged `ips` and devices_found count while held (no name or product shows); and hits are
    judged by today's rules, so a rule id kept but edited from a held condition to a safe one during the hold reads as safe."""
    own = Path(sites_path) / site / "rules.yml"
    try:
        rs = rules_mod.load_layers(PRODUCT_RULES, own if own.is_file() else None)
    except Exception:  # broad: an unreadable rules file gives no held roles, never breaks the feed
        return frozenset(), frozenset()
    if rs.errors:
        return frozenset(), frozenset()
    held_roles: set = set()
    while True:
        more = {r.role for r in rs.roles if _held_by(r.when, held_roles)} - held_roles
        if not more:
            break
        held_roles |= more
    return (frozenset(r.id for r in rs.rules if not _held_by(r.when, held_roles)),
            frozenset(r.role for r in rs.roles if r.role not in held_roles) | {"unknown"})


LIKELY_TABLE = Path(PRODUCT_RULES).parent / "likely-roles.yml"     # analyse reads config_dir / "likely-roles.yml"


def _role_hint_events(memo: FileMemo, run_dir: Path, status: dict, stages: dict, devices: list[dict],
                      sites_path: Path, site: str, at, stop_held: bool) -> list[dict]:
    """NEXT 275 (spec briefs/next275/SPEC-4315224d-APPROVED.md §2-§3): one `update` event `what: "role_hint"` per change of a
    device's likely role, stamped with the end of the stage that made it. A stage counts once it is done or partial and its
    end parses (R-4). The fragile judgement is read from `status`, the dict whose auto_fragile built these devices (never a
    second read of run.json). Frozen while a Stop is out or unconfirmed: the last pre-freeze events, nothing new."""
    frozen = stop_held or stop_unconfirmed(run_dir) or any(e.get("state") == "stopped" for e in stages.values())
    ready = tuple(n for n, e in stages.items() if e.get("state") in likely_roles.DONE and _parse(e.get("finished")) is not None)
    judged = likely_roles.fragile_judged(status)
    if not judged:
        return []                                  # ruling B: no hint without the judgement, a held one included (NIT-2)
    own = Path(sites_path) / site / "rules.yml"
    stats = tuple(_stat_key(p) for p in (LIKELY_TABLE, Path(PRODUCT_RULES), own))
    auto = status.get("auto_fragile")              # NEXT 300: fragile_ok reads it; in the key, so a changed map recomputes
    # NEXT 300 review 6c31d070 B1: the site's own fragile list blocks the lift (it wins, as report.fragile_reason); its files'
    # stats are in the key, and a list that cannot be read is None (S4 holds)
    scope_stats = tuple(_stat_key(Path(sites_path) / site / n) for n in SCOPE_FILES)
    key = (tuple((n, stages[n]["finished"]) for n in ready), judged, "smb" in stages, stats,
           json.dumps(auto, sort_keys=True, default=str), scope_stats)

    def load():
        try:
            table, _ = likely_roles.load(LIKELY_TABLE)        # the entries analyse would use
        except Exception:  # broad: an unreadable table gives no hints, never breaks the feed
            table = []
        try:
            role_rules = rules_mod.load_layers(PRODUCT_RULES, own if own.is_file() else None).roles
        except Exception:  # broad: an unreadable rules file gives no T3, never breaks the feed
            role_rules = None                                  # no T3; the T2 hint stays
        return table, role_rules

    done = frozenset(ready)

    def view(d):
        """The device as the pass reads it: timeline's every step strips to a prefix of `ready`, the same as stripping this view
        to it, so equal views give equal hints (r3, review 4dd79ada SHOULD-1). One that will not strip is compared whole."""
        try:
            return likely_roles.strip(d, done)
        except (TypeError, ValueError, AttributeError):  # a device that will not strip is compared whole
            return d

    def site_fragile():
        try:
            return load_site(site, Path(sites_path)).scope().fragile
        except Exception:  # broad: an unreadable site gives no fragile list, never breaks the feed
            return None

    def compute():
        table, role_rules = memo.role_tables((own, stats), load)
        steps = likely_roles.timeline(devices, ready=ready, fragile_judged=judged, rules=table, role_rules=role_rules,
                                      smb_in_run="smb" in stages, auto_fragile=auto, site_fragile=site_fragile())
        return [{"t": at(stage), "type": "update", "id": d["id"], "what": "role_hint", "port": None,
                 "patch": {"role_likely": hint}} for d in devices for stage, hint in steps.get(d["id"], [])]

    return memo.role_hints(run_dir, key, [view(d) for d in devices], compute, frozen=frozen)


# -- NEXT 467: the target-name panel's data (REFUSED-NAMES-PORT-3D) ------------------------------------
# What the old run page showed about a run aimed at hostnames: one row per name target — the name, the addresses
# it resolved to in the run's own scan order, when they were resolved, the `scope.hosts` entry that admitted it,
# and the addresses the resolver refused, each with its reason (run.json `targets`, scanengine.resolve.Target.
# as_json) — then one row per name that got no scan at all (`targets_refused`, scanengine.resolve.Targets.
# refused_names). Loopback only: a name is client data, so `snapshot` builds these rows only when `lan` is False
# and the keys are not in LAN_TOP. Junk in run.json reads as nothing, as every run-file record does here; a run
# with no names reads as [].

def _utf8_ok(value: str) -> bool:
    """Whether this server can write a string as strict UTF-8: a lone surrogate cannot, and one would turn the whole
    feed into a 500 (web_ui._json encodes strict UTF-8; NEXT 467 r1, safety r0 m1)."""
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _field_text(item: dict, key: str) -> str:
    """A target record's string field, or "": a record may hold a null, a list, nothing at all — and a string that
    does not encode as UTF-8 is no text to print (m1)."""
    value = item.get(key)
    return value if isinstance(value, str) and _utf8_ok(value) else ""


def _field_strings(item: dict, key: str) -> list[str]:
    """A target record's list-of-strings field, junk and all: only the UTF-8 strings survive, and they keep
    run.json's order, which for a target's addresses IS this run's scan order."""
    values = item.get(key)
    return [v for v in values if isinstance(v, str) and _utf8_ok(v)] if isinstance(values, list) else []


def _field_records(item: dict, key: str) -> list[dict]:
    """A target record's list-of-records field: only the records survive."""
    values = item.get(key)
    return [v for v in values if isinstance(v, dict)] if isinstance(values, list) else []


def _day_words(dt: datetime, now: datetime) -> str:
    """Today, Yesterday, 3 Nov, or 3 Nov 2020 for another year: the old run page's words (views.day_label)."""
    days = (now.date() - dt.date()).days
    if days == 0:
        return "Today"
    if days == 1:
        return "Yesterday"
    return f"{dt.day} {dt:%b}" if dt.year == now.year else f"{dt.day} {dt:%b %Y}"


def _target_stamps(iso: str) -> tuple[str, str]:
    """A resolution stamp as the panel prints it and as its hover spells it; one this reader cannot read prints
    the text run.json held rather than raising a 500 on the feed."""
    try:
        dt = datetime.fromisoformat(iso)
        return f"{_day_words(dt, datetime.now())}, {dt:%H:%M}", f"{dt.day} {dt:%b %Y}, {dt:%H:%M:%S}"
    except (TypeError, ValueError):
        return iso, iso


def _target_rows(status: dict | None) -> list[dict]:
    """The names this run was pointed at, as its panel shows them (the old run page's `_target_rows`): each name,
    the addresses it resolved to in the order this run scans them, when they were resolved, the `scope.hosts`
    entry that admitted it, and the addresses this run would not probe, each with the resolver's own reason.
    Empty for a run with no name targets — every range-only run, and every run written before names — which is
    what leaves the page as it was; junk in run.json reads as nothing, as every other run file does here."""
    rows = []
    values = (status or {}).get("targets")
    for target in values if isinstance(values, list) else []:
        if not isinstance(target, dict) or not _field_text(target, "name"):
            continue
        when, exact = _target_stamps(_field_text(target, "resolved_at"))
        refused = []
        for record in _field_records(target, "refused"):
            address = _field_text(record, "address")
            if address:                     # n3: no address, no row — never a half row the page could dress up
                refused.append({"address": address, "reason": _field_text(record, "reason")})
        rows.append({"name": _field_text(target, "name"),
                     "addresses": _field_strings(target, "addresses"),
                     "resolved": when, "resolved_exact": exact,
                     "matched": _field_text(target, "matched"),
                     "refused": refused})
    return rows


def _refused_rows(status: dict | None) -> list[dict] | None:
    """The name targets this run refused outright, each with the reason it got no scan (the old run page's
    `_refused_rows`): a run that went ahead on the names that did resolve is still `done`, and these are the hole
    in what it looked at. [] when the key is null or absent (a range-only or older run: what the engine writes) or
    an empty list. None, fail closed (n1), when it is anything else that is not a list, or a list that holds records
    but not one this reader can read: the panel then says the list could not be read, never that every name
    resolved."""
    values = (status or {}).get("targets_refused")
    if values is None:
        return []
    if not isinstance(values, list):
        return None
    rows = []
    for refused in values:
        if not isinstance(refused, dict) or not _field_text(refused, "name"):
            continue
        rows.append({"name": _field_text(refused, "name"), "reason": _field_text(refused, "reason")})
    if values and not rows:
        return None
    return rows


def snapshot(runs_root: Path, site: str, run_id: str, status: dict | None, *,
             memo: FileMemo | None = None, lan: bool = False,
             sites_root: Path | None = None, stop_held: bool = False) -> dict | None:
    """The run as the UI's recording, analyst shape. None for a bad name or a folder with no
    run.json; `status` None on a folder that has one is an `unreadable` run (a snapshot, I3).
    `lan=True` reads neither the audit log nor the stage logs. `stop_held` (the loopback console's
    manager says a stop is out or failed, web_ui._stop_held) holds what a Stop in versions kept. Writes nothing."""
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

    sites_path = Path(sites_root) if sites_root is not None else sites_dir()
    inv, vdata, fdata, ddata = (read(n) for n in
                                ("inventory.json", "vulns.json", "findings.json", "diff.json"))
    live_built = False                              # NEXT 275: whether the devices are the live build (hints only then)
    if state in LIVE and not isinstance(inv, list):  # before analyse: the devices the stages found so far
        inv = memo.live_devices(run_dir, sites_path, site, (status or {}).get("auto_fragile"))
        live_built = True
    devices = None
    if isinstance(inv, list):
        devices = sorted((d for d in inv if isinstance(d, dict) and isinstance(d.get("id"), str)),
                         key=lambda d: addr_key(d["id"]))
    findings = _dict_rows(fdata.get("findings") if isinstance(fdata, dict) else fdata)

    # NEXT 255 [SAFETY: the Stop path]: a Stop during the per-host versions calls keeps the hosts that finished
    # (counts.finished, stages/versions.py _stopped_with_finished); the stage stays "stopped". Their services patch is sent,
    # and no other device's, only once the run ended stopped with the Stop confirmed (no stop-not-confirmed marker, and on
    # loopback the manager reports no stop out or failed: `stop_held`, review ac9e0d6a S6): while a Stop is out or
    # unconfirmed nothing more reads as checked (pen 30 Nov). A finished list that is not a list of strings (an older run, a
    # torn record) sends nothing. The coverage words and the Stop's own words are untouched.
    v_entry = stages.get("versions") or {}
    v_stopped = v_entry.get("state") == "stopped"
    v_fin = (v_entry.get("counts") or {}).get("finished") if v_stopped else None
    v_settled = state == "stopped" and not stop_held and not stop_unconfirmed(run_dir)    # the Stop is done and confirmed
    versions_finished = frozenset(v_fin) if (
        v_settled and isinstance(v_fin, list) and v_fin and all(isinstance(i, str) for i in v_fin)) else frozenset()
    # the devices that get that services patch: probed (not fragile), with ports, in the finished list
    v_patched = frozenset(d["id"] for d in devices or [] if d.get("fragile") is not True
                          and any(isinstance(p, dict) for p in d.get("ports") or [])
                          and versions_finished & {d["id"], *_lst(d.get("ips"))})

    # review cc5b300f MUST-A (pen: the hold covers findings): while held, a device not in v_patched (every device, while held)
    # gets no finding hit whose rule reads a product or a CVE row, and no role a product_regex role rule gives
    v_held = v_stopped and not v_settled
    safe, safe_roles = _rules_without_products(sites_path, site) if v_held else (frozenset(), frozenset())
    if v_held and findings is not None:
        kept = []
        for f in findings:
            hits = [h for h in _lst(f.get("devices")) if f.get("rule") in safe
                    or (isinstance(h, dict) and h.get("id") in v_patched)]
            # review fb8f15f0 SHOULD-1: a hit's name is the device's first name (rules.py), which versions read: blank
            hits = [{**h, "name": ""} if isinstance(h, dict) and "name" in h and h.get("id") not in v_patched else h
                    for h in hits]
            if hits:
                kept.append({**f, "devices": hits})
        findings = kept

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
        if v_stopped:
            # review ac9e0d6a MUST-1: with versions stopped, a CVE row (or a ruled-out one) stands only for a device that gets
            # its services patch; any other device's rows are neither sent nor counted (the hold, a window end, an older run)
            rows, ruled_out = ([r for r in lst if r.get("device") in v_patched] if isinstance(lst, list) else lst
                               for lst in (rows, ruled_out))
    vstage = stages.get("vulns")
    vulns_ran = vstage is None or vstage["state"] in ("done", "partial")
    totals = dict.fromkeys(TOTALS_KEYS)
    vctx = None
    if reads and vulns_ran:
        try:
            stage_obj = None if vstage is None else StageState(
                state=vstage["state"], reason=vstage["reason"], counts=vstage["counts"])
            vctx = vulns_context(rows, devices or [], stage_obj, (kb or {}).get("line"), ruled_out,
                                 kev_unlisted=kev_list_missing(kb))      # NEXT 374
        except (KeyError, TypeError, ValueError, AttributeError):
            vctx = None
    if vctx and isinstance(vctx.get("totals"), dict):
        totals.update(vctx["totals"])
    else:
        rows = None                                # no totals: no vuln events either
    # devices_found counts the inventory, whatever the vulns step did; None when there is none
    totals["devices_found"] = len(devices) if devices is not None else None
    totals["findings"] = len(findings) if findings is not None else None

    # coverage: the table's words, then any area whose file cannot be read reads "not checked" (scanengine/area_words.py)
    if reads:
        files = {"inventory.json": devices if devices is not None else _unread(inv),
                 "vulns.json": vdata,
                 "findings.json": findings if findings is not None else _unread(fdata)}
        coverage = area_words(
            state, stages, devices=devices, findings_read=findings is not None,
            matches_known=totals["matches"] is not None,
            file_problems={name: None if _usable(v) else ("missing" if v is None else "unreadable", _problem(name, v))
                           for name, v in files.items()})
    else:
        coverage = area_words(state, stages)
    # NEXT 255 (pen 30 Nov, after round 1): with versions stopped, while the hold is on (run.json not yet stopped, which a
    # window end also leaves, the marker, the manager's stopping/stop_failed) no CVE row is sent, so the vulns word follows
    # the services word (the held one), never "checked"; once the Stop is confirmed it reads as the vulns step recorded,
    # over the finished hosts' rows (none when none finished: the lookup ran over nothing, test_b10_noversion_node)
    if v_stopped and not v_settled and coverage["vulns"]["word"] in (CHECKED, PARTLY):
        coverage["vulns"] = dict(coverage["services"])

    # NEXT 496 r1 (product review must-fix 1) + r2 (safety review minor 1): one ports-stage
    # answer per snapshot, for the unknown-role reason, from the very same predicate the report,
    # the unknowns page and feed.js use — roles.ports_were_checked on this run's state and stages
    # (area_words' own "Open ports" word, so a partial ports stage and a live run agree here).
    # Fail closed: a failed/stopped/interrupted/skipped/absent ports stage — and an imported run,
    # which records another tool's findings rather than a scan of each device — proves nothing
    # about an empty port list, so "no open ports" is never claimed there.
    ports_checked = role_rules.ports_were_checked(state, stages)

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
    # UI polish #21, review 44de95f1 MUST 1: a fragile device's port names come from ports.json only (the port listing's
    # nmap -sT names, written before any probe; `scan import` writes it from the harness's ports.xml), never from the inventory: a device merged from a fragile address and a
    # probed one (same MAC) carries the probed address's -sV names there
    listed = read("ports.json")
    listed_names = {(ip, p.get("port"), p.get("proto")): p["service"] for ip, rows in listed.items()
                    if isinstance(ip, str) and isinstance(rows, list) for p in rows
                    if isinstance(p, dict) and isinstance(p.get("service"), str) and p["service"]} \
        if isinstance(listed, dict) else {}
    seen_by = {h["ip"]: h["seen_by"] for h in hosts if isinstance(h, dict) and isinstance(
        h.get("ip"), str) and isinstance(h.get("seen_by"), str)} if isinstance(hosts, list) else {}
    for d in devices or []:
        did, fragile = d["id"], d.get("fragile") is True
        events.append({"t": at("discover"), "type": "device", "id": did, "record": {
            "id": did, "ips": d.get("ips") or [], "macs": d.get("macs") or [],
            "vendor": d.get("vendor") or "", "fragile": fragile, "service": "lan",
            # NEXT 496 r2 (safety review M1): the record is sent from the live build too, before
            # analyse has run any role rule; a reason computed here claimed "services seen, no
            # matching rule" on every device with an open port mid-scan. Explicit null (the key
            # stays, minor 6): only the role patch below carries the reason, and it is gated on
            # analyse having run (shown("analyse") + the hold).
            "unknown_why": None,
            "seen_by": (seen_by.get(next((i for i in (did, *_lst(d.get("ips"))) if isinstance(i, str)
                               and i in seen_by), None)) or None)}})
        ports = [p for p in d.get("ports") or [] if isinstance(p, dict)]
        probed = not fragile                        # a fragile host got no version, web or TLS probe
        wanted = (
            # UI polish #21 (28 Nov): a fragile host gets no services patch (no version probe), so its port list
            # carries the port's name as the port listing gave it (listed_names above; no probe on a scan, an import's
            # ports.xml is the harness's own); never a product or version. A probed host's names come with its versions stage, as before
            ("ports", "ports", bool(ports),
             {"ports": [{"port": p.get("port"), "proto": p.get("proto"),
                         **({"service": name} if fragile and (name := next(
                             (listed_names[k] for k in ((i, p.get("port"), p.get("proto")) for i in (did, *_lst(d.get("ips"))))
                              if k in listed_names), None)) else {})} for p in ports]}),
            # pen 30 Nov (3b): a port's CPEs ride along, so the UI's "nothing to match" rule (model.noVersionRead) is the
            # engine's own (scanengine/vulns.py _matchable: a product or a CPE). Analyst view only: LAN_PORT does not list
            # them, so the LAN view reads a CPE-only port as unmatched (fails closed: "not checked", never "none found")
            ("services", "versions", probed and bool(ports),
             {"ports": [{**{k: p.get(k) for k in ("port", "proto", "service", "product", "version")},
                         "cpes": [c for c in _lst(p.get("cpes")) if isinstance(c, str) and c]}
                        for p in ports], "names": d.get("names")}),
            ("smb", "smb", probed and (d.get("smb") is not None or d.get("smb_signing") is not None),
             {"smb": d.get("smb"), "smb_signing": d.get("smb_signing")}),
            ("web", "web", probed and bool(d.get("http") or d.get("web")),
             {"http": _http_rows(d.get("http")), "web": d.get("web") or []}),
            ("tls", "tls", probed and bool(d.get("tls_issues")),
             {"tls_issues": d.get("tls_issues")}),
            ("ssh", "ssh", probed and bool(d.get("ssh")), {"ssh": d.get("ssh")}),
            ("agent", "wazuh", d.get("wazuh") is not None or d.get("wazuh_checked") is True,
             {"wazuh": d.get("wazuh"), "wazuh_checked": d.get("wazuh_checked")}),
            # NEXT 270: the likely role of a device no rule named ({rule, label, why, source}, scanengine/likely_roles.py):
            # analyst view only, LAN_PATCH does not list it, so the LAN view keeps "Not identified yet" (fails closed).
            # NEXT 275 (RED 8): always carried, None when analyse gave none, so the record clears a mid-scan hint
            ("role", "analyse", bool(d.get("role")),
             {"role": d.get("role"), "role_provisional": False, "role_likely": likely_role(d),
              # NEXT 495c (§9.1, §9.2): what the listener heard, a display label only: analyse's `seen` step writes it
              # from listen.json, and seenview guarantees it only sits on an unknown device with no likely role. A class
              # word and a rule id only, validated again here; None clears it.
              "seen": _seen_fact(d.get("seen")),
              # NEXT 496: the fixed reason the role is unknown (None for a named role); LAN may show it
              "unknown_why": unknown_reason(d, ports_checked),
              # NEXT 395/406 (report/UI batch): devicewords' display words, analyst view only (LAN_PATCH lists neither)
              "gateway": _words(d.get("gateway"), 160), "brand": _words(d.get("brand"), 40)}))
        v_finished = did in v_patched
        role_held = v_held and not v_finished and d.get("role") not in safe_roles
        for what, stage, present, patch in wanted:
            if what == "role" and role_held:
                continue                            # review cc5b300f MUST-A: a product-based role, held with the products
            if present and (shown(stage) or (what == "services" and v_finished)):
                events.append({"t": at(stage), "type": "update", "id": did, "what": what,
                               "port": None, "patch": patch})
    # NEXT 275: likely roles while the scan runs, analyst view only, over the live build only (never once the record exists)
    if not lan and live_built and isinstance(devices, list) and state in LIVE \
            and (stages.get("analyse") or {}).get("state") not in ("done", "failed"):
        events.extend(_role_hint_events(memo, run_dir, status, stages, devices, sites_path, site, at, stop_held))
    if rows:                                        # only a lookup that ran and read cleanly
        titles, facts = _kb_read({r.get("cve") for r in rows})
        for r in rows:                              # review 0456ef20 MUST 2: vector/fixed come from the KB only, never the row
            own = {k: v for k, v in r.items() if k not in KB_FACT_KEYS}
            events.append({"t": at("vulns"), "type": "vuln",
                           "row": {**own, **({"title": titles[r["cve"]]} if r.get("cve") in titles
                                             else {}), **(facts.get(r.get("cve")) or {})}})
    for f in findings or []:                         # a copy: the memo's own finding keeps what the file says
        events.append({"t": at("analyse"), "type": "finding",
                       "finding": {**f, "severity": _severity(f.get("severity"))}})
    if isinstance(ddata, dict):
        events.append({"t": at("analyse"), "type": "diff",
                       "diff": _diff_event(ddata, devices or [], v_patched if v_stopped else None,
                                            lan=lan)})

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
        logs = stage_logs(run_dir)

    events.sort(key=lambda e: e["t"])               # stable: insertion order breaks ties
    if state not in LIVE:
        events.append({"t": max(duration, events[-1]["t"]), "type": "done"})

    site_out, engagement, scope = _site_meta(sites_path, site, status, lan=lan)
    run = {"id": run_id, "profile": None, "started": None, "finished": None, "stage_order": [],
           "state": state,
           # whether the report files exist now: the page probes /report only when this says so (T6 sweep S1)
           "report": {"html": is_plain_file(run_dir / "report.html"), "pdf": is_plain_file(run_dir / "report.pdf")}}
    if status is not None:
        run.update({"profile": status.get("profile"), "started": status.get("started"),
                    "finished": finished, "stage_order": list(stages), "range": status.get("range"),
                    "scanner_ip": status.get("scanner_ip"), "privileged": status.get("privileged"),
                    "tools": status.get("tools") or {}})
    return {"id": f"{site}/{run_id}", "label": f"{site_out['display_name']} · {run_id}",
            "sample": False, "site": site_out, "engagement": engagement, "scope": scope, "run": run,
            "knowledge_base": kb if reads else None, "external": None, "duration": duration,
            "events": events, "totals": totals, "coverage": coverage, "shape": "analyst",
            # NEXT 466(a): the counts no reader prints (scanengine.run.COUNTS_NOT_SHOWN: one tuple), so the Analyst
            # pipeline view can leave them out as the report does. Loopback only, like the catalogue
            # beside it: `meta` is not in LAN_TOP.
            "meta": {"stages": STAGE_CATALOG, "counts_not_shown": list(COUNTS_NOT_SHOWN)},
            "stages": stages, "logs": logs,
            "files": [n for n in RUN_FILES if (run_dir / n).is_file()],
            "audit_note": None if (lan or audit) else NO_AUDIT_NOTE,
            # NEXT 467 (REFUSED-NAMES-PORT-3D): the names this run was pointed at, and the ones it refused, for the
            # Live view's Targets panel: loopback only, never built for the LAN (a name is client data, and the LAN
            # view shows nothing new), and not in LAN_TOP.
            "targets": None if lan else _target_rows(status),
            "targets_refused": None if lan else _refused_rows(status),
            "authorisation": free_authorisation(status, engagement),       # SAFETY UI polish #16; not in LAN_TOP
            # feat/ui-live3 (Swayam 29 Nov): the running stage's live count from files the engine writes as it goes (app/livestep.py);
            # loopback only: not in LAN_TOP, and not even read for the LAN
            "live_step": livestep.read(run_dir, raw_stages, devices) if state in LIVE and not lan else None,
            # Swayam 29 Nov 19:05 (build 5): Live's "Happening now" from the same files as they land (ports per device, services
            # identified, a web page found, TLS and SSH checked; app/livestep.py events); loopback only, same rules as live_step
            "live_events": livestep.events(run_dir, devices, started) if state in LIVE and not lan else None,
            # SAFETY NEXT 162: the run's stop-not-confirmed marker; NEXT 187: on loopback too, which after a restart has no
            # record of that stop in its manager (memory only), so its pages hold that run by this flag as LAN's do
            "stop_unconfirmed": stop_unconfirmed(run_dir),
            # NEXT 278 (pen ruling (a)): both views' one source for the version-not-exact note (model.portVersionNote)
            "not_exact_recorded": reads and not_exact_recorded(raw_stages),
            # NEXT 624c2 (spec §8): the run page's operator list of what the self-fix classifier saw and
            # did. Loopback only: not in LAN_TOP and never built for the LAN (record-mode rows are not
            # client report material).
            "self_fix": None if lan else _self_fix_rows(status)}


def _self_fix_rows(status):
    """NEXT 624c2 (§8): run.json's `self_fix` as the console's operator list: mode and the three row
    lists, each row kept only as a dict. Junk reads as None, as every run-file record does here."""
    got = (status or {}).get("self_fix")
    if not isinstance(got, dict):
        return None
    return {"mode": got.get("mode"),
            "actions": [r for r in got.get("actions") or [] if isinstance(r, dict)],
            "not_checked": [r for r in got.get("not_checked") or [] if isinstance(r, dict)],
            "observed": [r for r in got.get("observed") or [] if isinstance(r, dict)]}


def not_exact_recorded(raw_stages) -> bool:
    """NEXT 278: whether the run's vulns step recorded counts.versions_not_exact as an int: the engine that writes the
    version-not-exact record ran the lookup, and it never matches a not-exact port, so the note's rule alone says it (274b).
    A run without it was looked up before the note existed. Anything else (no stage, torn counts, a bool) is False."""
    entry = raw_stages.get("vulns") if isinstance(raw_stages, dict) else None
    counts = entry.get("counts") if isinstance(entry, dict) else None
    return isinstance(counts, dict) and type(counts.get("versions_not_exact")) is int


def _words(value, cap: int) -> str | None:
    """A display word analyse wrote (scanengine/devicewords.py), as text and cut at `cap`; anything else None."""
    return value[:cap] if isinstance(value, str) and value.strip() else None


def free_authorisation(status: dict | None, engagement: dict | None) -> dict | None:
    """SAFETY (UI polish #16, 28 Nov; UI-EFFORT-1 authorisation words): what authorised a free run (D-24a), for the
    Settings page: the one sentence the report cover and the console's Settings page print (scanengine.acktext, so the two cannot
    word it differently) and the run's free-run limit in hours: run.json `free_run_hours` (NEXT 236, recorded at start), else
    today's authority.FREE_RUN_MAX (ONECLICK-1) with `free_run_hours_recorded` False. Display only: the guard enforces not_after.
    None for an engagement run (its approver is the engagement), and for a run whose record is missing or not a record:
    the page then reads "Not read" as before (fail closed). Not in LAN_TOP: the user and host stay off the client view."""
    if engagement is not None or not isinstance(status, dict) or status.get("engagement"):
        return None
    record = status.get("authorisation")
    words = acktext.sentence(record)
    # the acknowledged entry's network and the one range the run scanned (run.json ranges = auth.ranges, scope.allow[0]):
    # an entry also covers a narrower allow range inside it (review ecfda1d0 SHOULD), so the page names what was scanned
    acked = record.get("cidr") if isinstance(record, dict) else None
    ranges = status.get("ranges")
    scanned = ranges[0] if isinstance(ranges, list) and len(ranges) == 1 else None
    if not words or not all(isinstance(c, str) and _network(c) for c in (acked, scanned)):
        return None
    # (review 4863f4c2 NIT, pen follow-up a; review 8853bd60 SHOULD) the guard passes a free run only when the scanned range
    # lies inside the acknowledged entry (authorisation.py subnet_of), so a range outside it means run.json and the record
    # disagree (edited by hand, drifted): the whole block is None and the page reads "Not read", never the sentence beside a
    # range it did not authorise. Both in canonical form (review 8853bd60 NIT), so "the network acknowledged" is exact
    scan_net, ack_net = ipaddress.IPv4Network(scanned, strict=False), ipaddress.IPv4Network(acked, strict=False)
    if not scan_net.subnet_of(ack_net):
        return None
    # NEXT 236: the limit the run started under (run.json free_run_hours, schema 1.5, display only); an older run, or a value
    # that is not a positive whole number, falls back to today's FREE_RUN_MAX and says so (free_run_hours_recorded False)
    rec = status.get("free_run_hours")
    recorded = isinstance(rec, int) and not isinstance(rec, bool) and rec > 0
    return {"sentence": words, "free_run_hours": rec if recorded else int(FREE_RUN_MAX.total_seconds() // 3600),
            "free_run_hours_recorded": recorded, "cidr": str(scan_net), "acknowledged": str(ack_net)}


def stop_unconfirmed(run_dir: Path) -> bool:
    """Whether the loopback console marked this run's stop as not confirmed (manager.STOP_MARKER): a plain file there,
    looked at with lstat (a link is no marker), never opened or read. Anything unreadable is False: today's output."""
    try:
        return stat.S_ISREG(os.lstat(run_dir / STOP_MARKER).st_mode)
    except OSError:
        return False


# -- the LAN shape (I6, N2, B4, B5) -----------------------------------------------------------------
# What a client on the LAN receives: an allow-list copy of the analyst snapshot, built new at every
# depth (the snapshot's events hold the memo's own objects). A key, event type or area these lists
# do not name is not copied, so it is not sent; nothing is ever deleted from a deny list. Each list
# is the LAN_TOP / LAN_NESTED literal in tests/test_feedview_lan.py (the test pins each list, verbatim).
LAN_TOP = ("id", "label", "sample", "site", "engagement", "scope", "run", "knowledge_base", "external",
           "duration", "events", "totals", "coverage", "shape", "progress", "stop_unconfirmed",
           "not_exact_recorded")
# LAN live (LAN-LIVE-26N): the running step's estimate in plain words only. `step_name` passes only as
# one of STAGE_CATALOG's own `plain` sentences (a value allow-list: never a stage key, tool or count),
# `step_pct` only as a whole number 0-95 (the estimate's cap), `step_over` only as a bool
LAN_PROGRESS = ("step_name", "step_pct", "step_over")
LAN_SITE = ("id", "display_name", "timezone")
LAN_ENGAGEMENT = ("id", "from", "to")              # never "approver" (NEXT 175: the client view carries no approver)
LAN_SCOPE = ("allow", "fragile")                    # lists of CIDR strings; `deny` is not sent
# `stage_order` names stages (machinery words): LAN gets `steps`, its length, in its place (the pen, 24 Nov)
LAN_RUN = ("id", "profile", "started", "finished", "state", "report")
LAN_REPORT = ("html", "pdf")                     # two booleans: does the run have a report page, a PDF
LAN_RUN_STEPS = "steps"
LAN_KNOWLEDGE_BASE = ("line", "kev")       # NEXT 354 MF1: `kev` is the CISA feed's DATE only (DATE shape), so the console can tell
                                           # "no KEV list loaded" from a list that holds none; no other feed field is sent
# P0's vuln_totals keys plus `findings`, spelt out: a key P0 adds reaches LAN only by a change here
LAN_TOTALS = ("devices_found", "devices_matched", "matches", "cves", "kev", "likely", "by_severity",
              "possible", "possible_kev", "ruled_out", "findings")
LAN_BY_SEVERITY = ("critical", "high", "medium", "low", "unknown")       # SEVERITY_BANDS
LAN_COVERAGE_AREAS = ("devices", "ports", "services", "smb", "web", "tls", "ssh", "agent", "vulns",
                      "findings")
LAN_COVERAGE = ("word", "reason")                   # the analyst-only `state` is not sent
LAN_EVENTS = {"run": ("t", "type", "state", "finished"), "sweep": ("t", "type", "probed", "total"),
              "device": ("t", "type", "id", "record"), "update": ("t", "type", "id", "what", "port", "patch"),
              "vuln": ("t", "type", "row"), "finding": ("t", "type", "finding"), "diff": ("t", "type", "diff"),
              "done": ("t", "type")}
LAN_RECORD = ("id", "ips", "macs", "vendor", "seen_by", "fragile", "service", "unknown_why")
LAN_PATCH = ("role", "role_provisional", "unknown_why", "ports", "names", "smb", "smb_signing", "http", "web",
             "tls_issues", "ssh", "wazuh", "wazuh_checked")
# NEXT 275 (spec R-3): the update events LAN keeps, by `what`, an allow-list (exact str match, no folding): the `what` values
# of the base (snapshot `wanted`); any other (role_hint, a future analyst-only update, a near-miss) never reaches LAN
LAN_UPDATE_WHAT = ("ports", "services", "smb", "web", "tls", "ssh", "agent", "role")
LAN_PORT = ("port", "proto", "service", "product", "version")
LAN_NAMES = ("netbios", "rdp", "tls")
LAN_SMB = ("name", "domain", "os", "dc", "signing", "smbv1", "null_auth")
LAN_HTTP = ("port", "url", "status_code", "title", "webserver")
LAN_TLS_ISSUE = ("port", "id", "kind", "severity", "finding", "cve")
LAN_SSH = ("port", "fail")
LAN_WAZUH = ("name", "os", "status", "last_keepalive")
LAN_ROW = ("device", "port", "cve", "cvss", "kev", "epss", "confidence", "status", "source", "title",
           "vector", "fixed")   # ui-plain: public NVD facts by CVE id (kb_facts), validated there
LAN_FINDING = ("rule", "severity", "title", "action", "devices", "agents", "cve")   # NEXT 354 MF2: `cve` only as a CVE id (CVE shape)
LAN_FINDING_DEVICE = ("id", "name")
LAN_FINDING_AGENT = ("id", "name", "ip", "status", "age_days", "scope")
LAN_DIFF = ("previous", "new", "gone", "agents", "changes")
LAN_DIFF_AGENTS = ("before", "after")   # active-agent counts, ints only (the pen, 24 Nov)
LAN_DIFF_CHANGE = ("id", "opened", "closed")
LAN_DIFF_PORT = ("port", "proto", "product")
SEEN_BY = ("tcp", "arp", "tcp+arp", "name")         # the engine's own words (scanengine/discover.py:131-132)

# N2 plain reasons + _not_checked_reason: moved to scanengine/area_words.py (changed there since: r7d) (NEXT 168: the report prints them too)
# SAFETY NEXT 162: on LAN, while the loopback console marks the run's stop as not confirmed, a step's "was stopped" reads this instead
UNCONFIRMED_REASON = "This step was still running when the stop was asked, and the scan did not confirm it stopped."

# B5 client words: moved to scanengine/client_words.py (changed there since: the determiner rule) (NEXT 168 S3: the report prints them too)
from scanengine.client_words import (_THE, _TOOL_KEYS, _TOOL_SUBS, _TOOL_TABLE, _TOOL_WORDS,  # noqa: E402,F401
                                     _keep_the, client_text)
LAN_TEXT_MAX = 1000                                         # a longer LAN string: 999 characters + "…"


def _lan_text(s: str) -> str:
    """A LAN string value: client words, then at most LAN_TEXT_MAX characters."""
    return _cap(client_text(s))


# The copy's shape: SCALAR (a str, number, bool or None; anything else is None), TEXT (a str or
# None, as /api/sites keeps a run's `started`), STRINGS (a list
# keeping only its strings), ("obj", {key: shape}) or ("list", shape) (a list keeping only items
# of that shape's kind). A value of the wrong kind for its shape is None.
#
# Client words go by who wrote the text (UI-P1-B5-REV, the pen, 24 Nov): text a device or the
# client reported (names, vendor, products, versions, services, http titles/urls/servers, smb
# values, the SIEM agent's name and os, CVE titles) is RAW / RAW_STRINGS, sent as written so
# "wazuh.example.org" stays a device's name; every other string (what the engine or a tool wrote:
# finding titles and actions, the KB line, testssl ids and findings, ssh-audit's fail list, web
# template ids, and every id, state and word) is SCALAR / STRINGS, through client_text. Every
# string, either kind, is capped at LAN_TEXT_MAX.
SCALAR, STRINGS, BOOL, SEEN, INT, CIDRS = "scalar", "strings", "bool", "seen_by", "int", "cidrs"
_SEEN_RULE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
STEP_WORD, STEP_PCT = "step_word", "step_pct"     # LAN progress (LAN-LIVE-26N)
STEP_WORDS = frozenset(entry["plain"] for entry in STAGE_CATALOG.values())
STEP_PCT_MAX = 95                                 # app/scanprogress.py CAP: a live step never reads more
SEVERITY = "severity"         # a finding's severity: one of rules.SEVERITIES, else None (XSS audit F1)
TEXT = "text"                 # a string only, through client_text; anything else (a 5 in a stamp) is None
RAW, RAW_STRINGS = "raw", "raw_strings"
DATE, CVE = "date", "cve"      # NEXT 354: a feed date (YYYY-MM-DD) and a CVE id, each full-matched, else None: never target or feed text
DATE_TEXT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
CVE_TEXT = re.compile(r"CVE-[0-9]{4}-[0-9]{4,9}")


def _obj(keys: tuple, **sub) -> tuple:
    assert set(sub) <= set(keys), set(sub) - set(keys)        # a shape names only listed keys
    return ("obj", {k: sub.get(k, SCALAR) for k in keys})


def _list(item) -> tuple:
    return ("list", item)


_PORTS = _list(_obj(LAN_DIFF_PORT, port=INT, product=RAW))      # the inventory's ports[].product, as there
_LAN_EVENT_SHAPES = {
    "run": _obj(LAN_EVENTS["run"], finished=TEXT),     # a stamp: a string or None, as run.finished
    "sweep": _obj(LAN_EVENTS["sweep"]),
    "device": _obj(LAN_EVENTS["device"], record=_obj(
        LAN_RECORD, ips=STRINGS, macs=STRINGS, seen_by=SEEN, fragile=BOOL, vendor=RAW)),
    "update": _obj(LAN_EVENTS["update"], port=INT, patch=_obj(
        LAN_PATCH,
        ports=_list(_obj(LAN_PORT, port=INT, service=RAW, product=RAW, version=RAW)),
        names=_obj(LAN_NAMES, netbios=RAW, rdp=RAW, tls=RAW_STRINGS),
        smb=_obj(LAN_SMB, **dict.fromkeys(LAN_SMB, RAW)),
        http=_list(_obj(LAN_HTTP, port=INT, url=RAW, title=RAW, webserver=RAW, status_code=INT)),
        web=STRINGS, tls_issues=_list(_obj(LAN_TLS_ISSUE, port=INT)),
        ssh=_list(_obj(LAN_SSH, port=INT, fail=STRINGS)), wazuh=_obj(LAN_WAZUH, name=RAW, os=RAW))),
    "vuln": _obj(LAN_EVENTS["vuln"], row=_obj(LAN_ROW, port=INT, title=RAW)),
    "finding": _obj(LAN_EVENTS["finding"], finding=_obj(
        LAN_FINDING, severity=SEVERITY, cve=CVE, devices=_list(_obj(LAN_FINDING_DEVICE, name=RAW)),
        agents=_list(_obj(LAN_FINDING_AGENT, name=RAW)))),
    "diff": _obj(LAN_EVENTS["diff"], diff=_obj(
        LAN_DIFF, new=STRINGS, gone=STRINGS, agents=_obj(LAN_DIFF_AGENTS, before=INT, after=INT),
        changes=_list(_obj(LAN_DIFF_CHANGE, opened=_PORTS, closed=_PORTS)))),
    "done": _obj(LAN_EVENTS["done"]),
}
assert set(_LAN_EVENT_SHAPES) == set(LAN_EVENTS)
_LAN_PARTS = {"site": _obj(LAN_SITE), "engagement": _obj(LAN_ENGAGEMENT),
              "scope": _obj(LAN_SCOPE, allow=CIDRS, fragile=CIDRS),
              "run": _obj(LAN_RUN, started=TEXT, finished=TEXT,
                           report=_obj(LAN_REPORT, html=BOOL, pdf=BOOL)),          # stamps: strings or None
              "knowledge_base": _obj(LAN_KNOWLEDGE_BASE, kev=DATE),
              "progress": _obj(LAN_PROGRESS, step_name=STEP_WORD, step_pct=STEP_PCT, step_over=BOOL),
              "stop_unconfirmed": BOOL,                    # NEXT 162: True or False, nothing else
              "not_exact_recorded": BOOL,                  # NEXT 278: True or False, nothing else
              # every total is a count: an int or None, never a string, float or bool (XSS audit F2)
              "totals": _obj(LAN_TOTALS, **{**dict.fromkeys(LAN_TOTALS, INT), "by_severity": _obj(
                  LAN_BY_SEVERITY, **dict.fromkeys(LAN_BY_SEVERITY, INT))})}


def _network(value) -> bool:
    """An IPv4 network, as the engine's scope holds (scanengine/scope.py:30)."""
    try:
        ipaddress.IPv4Network(value, strict=False)
    except (TypeError, ValueError):
        return False
    return True


_WORD_CHARS = string.ascii_letters + string.digits + "_"       # ASCII \w, as the patterns' \b


def _cap(s: str) -> str:
    """At most LAN_TEXT_MAX characters: a longer text is cut to 999 and ends in "…". A cut inside a
    word backs off to that word's start, so a cut never leaves a fragment ("nmapper" -> "nmap")
    that reads as a tool name; a text that is one word from the start is cut where it is."""
    if len(s) <= LAN_TEXT_MAX:
        return s
    cut = s[:LAN_TEXT_MAX - 1]
    if s[LAN_TEXT_MAX - 1] in _WORD_CHARS:           # the first character cut off is mid-word ...
        head = cut.rstrip(_WORD_CHARS)                # ... so drop that word's start (linear)
        if head:
            cut = head
    return cut + "…"


def _scalar(value, raw: bool = False):
    if isinstance(value, str):
        return _cap(value) if raw else _lan_text(value)
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value if value is None or isinstance(value, (bool, int, float)) else None


def _seen_fact(value) -> dict | None:
    """NEXT 495c: the listener's hint as the analyst page may show it — {"class", "rule"} only, the class of the closed
    §8.4 vocabulary (scanengine.seenview) and the rule a plain id — else None. The live record's role patch passes
    through here, so a hand-built or torn `seen` can never carry another key or another word to a page. The LAN copy
    never carries it (MUST-FIX-1: the spec puts the hint on the console host page only)."""
    if not isinstance(value, dict):
        return None
    cls, rule = value.get("class"), value.get("rule")
    if not isinstance(cls, str) or cls not in seenview.SEEN_CLASSES:
        return None
    if not isinstance(rule, str) or not _SEEN_RULE.fullmatch(rule):
        return None
    return {"class": cls, "rule": rule}


def _copy(value, shape):
    """A new object holding only what `shape` names, every string in client words."""
    if shape in (SCALAR, RAW):
        return _scalar(value, raw=shape == RAW)
    if shape == RAW_STRINGS:
        return [_cap(v) for v in value if isinstance(v, str)] if isinstance(value, list) else None
    if shape == BOOL:
        return value is True
    if shape == SEEN:
        return value if value in SEEN_BY else None
    if shape == SEVERITY:
        return _severity(value)
    if shape == STEP_WORD:
        return value if isinstance(value, str) and value in STEP_WORDS else None
    if shape == STEP_PCT:
        return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= STEP_PCT_MAX \
            else None
    if shape == INT:
        return value if isinstance(value, int) and not isinstance(value, bool) else None
    if shape in (DATE, CVE):
        pat = DATE_TEXT if shape == DATE else CVE_TEXT
        return value if isinstance(value, str) and len(value) <= 20 and pat.fullmatch(value) else None
    if shape == TEXT:
        return _lan_text(value) if isinstance(value, str) else None
    if shape == STRINGS:
        return [_lan_text(v) for v in value if isinstance(v, str)] if isinstance(value, list) else None
    if shape == CIDRS:
        return [_lan_text(v) for v in value if isinstance(v, str) and _network(v)] \
            if isinstance(value, list) else None
    kind, inner = shape
    if kind == "obj":
        if not isinstance(value, dict):
            return None
        return {k: _copy(value[k], sub) for k, sub in inner.items() if k in value}
    if not isinstance(value, list):                 # kind == "list"
        return None
    wanted = dict if isinstance(inner, tuple) and inner[0] == "obj" else list
    return [_copy(v, inner) for v in value if isinstance(v, wanted)]


def _lan_coverage(coverage, run_state, unconfirmed: bool = False) -> dict:
    """Per area `{word, reason}`: the analyst's word, the reason a plain sentence chosen by the
    analyst-only `state`; a word this console does not use, or a missing area, reads not checked.
    SAFETY NEXT 162: `unconfirmed` (the stop-not-confirmed marker) swaps "was stopped" for UNCONFIRMED_REASON."""
    coverage = coverage if isinstance(coverage, dict) else {}
    out = {}
    for area in LAN_COVERAGE_AREAS:
        entry = coverage.get(area)
        entry = entry if isinstance(entry, dict) else {}
        word, state = entry.get("word"), entry.get("state")
        if word in (CHECKED, BEING, WAITING):
            reason = None
        elif word == RECORDED:
            reason = PLAIN_REASON["recorded"]
        elif word in (PARTLY, NOT_CHECKED):
            reason = _not_checked_reason(run_state, state, entry.get("reason"))
        else:
            word, reason = NOT_CHECKED, PLAIN_REASON["not checked"]
        if unconfirmed and reason == PLAIN_REASON["stopped"]:
            reason = UNCONFIRMED_REASON
        out[area] = {"word": client_text(word), "reason": reason}
    return out


def lan_view(snap: dict) -> dict:
    """The client's copy of `snapshot(...)`: only what the LAN lists name, at every depth, as new
    dicts and lists (`snap` is never changed); every string in client words; coverage reasons
    from PLAIN_REASON; no stages, logs, files or guard lines; `shape: "lan"`."""
    out = {}
    for key in LAN_TOP:
        if key in ("events", "coverage", "shape", "external"):
            continue
        if key not in snap:
            continue
        shape = _LAN_PARTS.get(key, SCALAR)
        out[key] = _copy(snap[key], shape)
    if isinstance(out.get("run"), dict):
        order = snap["run"].get("stage_order")
        out["run"][LAN_RUN_STEPS] = len(order) if isinstance(order, list) else None
    events = snap.get("events") if isinstance(snap.get("events"), list) else []
    out["events"] = [_copy(e, _LAN_EVENT_SHAPES[e["type"]]) for e in events
                     if isinstance(e, dict) and isinstance(e.get("type"), str) and e["type"] in LAN_EVENTS
                     and (e["type"] != "update" or (type(e.get("what")) is str and e["what"] in LAN_UPDATE_WHAT))]
    run = snap.get("run") if isinstance(snap.get("run"), dict) else {}
    out["coverage"] = _lan_coverage(snap.get("coverage"), run.get("state"), snap.get("stop_unconfirmed") is True)
    out["external"] = None                          # P1: no external view
    out["shape"] = "lan"
    return {k: out[k] for k in LAN_TOP if k in out}
