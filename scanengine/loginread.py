"""NEXT 409 (CAM-DEFLOGIN-1N): the one default-login read — the table, the request, the verdict.
Pure: this module never opens a connection. The guard (`Guard.loginread`) is the only door, the way
`Guard.hvread` is the door for the hypervisor read: it vets the read, sends exactly `request_bytes`
once through `scanengine/loginwire.py` (imported by the guard alone), and hands the answer here.

The table (scanengine/vulnkb/defaults.yml, dated header like eol.yml): a row is read only with
`verified: true` and a named `source` (the R20 gate from NEXT 403); a candidate row is skipped in
silence, so an unpinned table checks nothing and the stage says so. A row's maker is matched against
a device's vendor name by substring, first row wins.

A read is one authenticated GET of the device's own root page, basic style, one try per
(address, port), never a retry, never a second row: 200/201/204 is `works`, 401/403 is `no`,
anything else (a timeout, a reset, 5xx, a redirect) is `unknown` — the run learned nothing and says
exactly that, never a guess. A device the check never reached gets a not-checked word (the honesty
rule), never silence.

The credential pair never appears in an audit line or a run file: only the row's sha256 prefix
does, so a report cites the table version without repeating what it held.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from ipaddress import IPv4Address
from pathlib import Path

import yaml

TABLE = Path(__file__).resolve().parent / "vulnkb" / "defaults.yml"
RULE_PREFIX = "default-login:"
USER_AGENT = "SecureWatchScan-loginread/1"
STATUS_PATH = "/"                       # the device's own root: answering it authenticated is the proof
MAX_ROWS = 64                           # a table longer than this is a hand-edit accident
MAKER = re.compile(r"[a-z][a-z0-9-]{1,30}")
MAX_LOGIN_READS = 32              # one run tries at most this many default logins (the stage and the guard share it)
# a credential token as the file may hold it: printable, no space, no CR or LF, bounded — so a
# value can never forge a header line or a second request
TOKEN = re.compile(r"[!-~]{0,64}")


class TableError(Exception):
    """The table cannot be read as the rules say; the check says so and reads nothing."""


def load(path: Path = TABLE) -> dict:
    """`{rows, errors, table_sha256}`. A file that does not parse or has no rows list is a
    TableError; one row the rules refuse is dropped into `errors` and the table stands (a bad row
    guesses nothing). A candidate row (`verified` not the word true, or no named source) is not an
    error and not a row: it waits for the reviewer's pin, silently."""
    try:
        body = path.read_bytes()
        cfg = yaml.safe_load(body)
    except FileNotFoundError as exc:
        raise TableError("the vendor default-login table is missing") from exc
    except yaml.YAMLError as exc:
        raise TableError(f"the vendor default-login table does not parse ({type(exc).__name__})") from None
    rows_in = cfg.get("rows") if isinstance(cfg, dict) else None
    if not isinstance(rows_in, list) or len(rows_in) > MAX_ROWS:
        raise TableError("the vendor default-login table has no rows list or too many rows")
    seen: set[str] = set()
    rows, errors = [], []
    for raw in rows_in:
        if not isinstance(raw, dict):
            errors.append("default-login table: a row is not a mapping")
            continue
        if raw.get("verified") is not True or not isinstance(raw.get("source"), str) \
                or not raw["source"].strip():
            continue                                       # a candidate: unread until pinned
        maker = raw.get("maker")
        if not isinstance(maker, str) or not MAKER.fullmatch(maker):
            errors.append(f"default-login table: maker {str(maker)[:30]!r} is not a slug")
            continue
        user, password, ports = raw.get("user"), raw.get("password"), raw.get("ports")
        if not isinstance(user, str) or not user or not TOKEN.fullmatch(user):
            errors.append(f"default-login table[{maker}]: the user is not a bounded printable token")
            continue
        if not isinstance(password, str) or not TOKEN.fullmatch(password):
            errors.append(f"default-login table[{maker}]: the password is not a bounded printable token")
            continue
        if (not isinstance(ports, list) or not ports
                or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)):
            errors.append(f"default-login table[{maker}]: ports must be a non-empty list of port numbers")
            continue
        if maker in seen:
            errors.append(f"default-login table: duplicate maker {maker!r}")
            continue
        seen.add(maker)
        rows.append({"maker": maker, "user": user, "password": password, "ports": list(ports),
                     "source": raw["source"].strip(),
                     "sha": hashlib.sha256(json.dumps(
                         {"maker": maker, "user": user, "password": password},
                         sort_keys=True).encode()).hexdigest()[:12]})
    return {"rows": rows, "errors": errors, "table_sha256": hashlib.sha256(body).hexdigest()}


def row_for(hints, rows: list[dict]) -> dict | None:
    """The first row whose maker appears in one of the device's vendor hints (lower-cased); None
    when no hint names a table maker (unknown maker: the check never touches the device)."""
    for hint in hints or ():
        text = (hint or "").lower()
        hit = next((r for r in rows if r["maker"] in text), None)
        if hit is not None:
            return hit
    return None


def request_bytes(row: dict, ip: str, port: int, scheme: str) -> bytes:
    """The one request: `GET /`, Host ip:port, Connection: close, our User-Agent, and
    `Authorization: Basic` of the row's pair. ValueError for anything the wire must not carry: a
    scheme that is not plain http, an address that is not an IPv4 literal, a bad port, a row whose
    pair the token rules refuse (a file edited after load())."""
    if scheme != "http":
        raise ValueError("the login read speaks plain HTTP only")
    try:
        if str(IPv4Address(ip)) != ip:
            raise ValueError(ip)
    except Exception:
        raise ValueError(f"login read target {ip!r} is not an IPv4 literal") from None
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError(f"login read port {port!r} is not a port number")
    user, password = row.get("user"), row.get("password")
    if (not isinstance(user, str) or not user or not isinstance(password, str)
            or not TOKEN.fullmatch(user) or not TOKEN.fullmatch(password)):
        raise ValueError("login read row carries a pair the token rules refuse")
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return (f"GET {STATUS_PATH} HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\n"
            f"User-Agent: {USER_AGENT}\r\nAuthorization: Basic {token}\r\n\r\n").encode("ascii")


WORKS, NO, UNKNOWN = "works", "no", "unknown"


def judge(answer) -> str:
    """One word from one answer: works (200/201/204), no (401/403), unknown (anything else — the
    read learned nothing, which is never reported as either of the other two)."""
    if getattr(answer, "error", "x") is not None:
        return UNKNOWN
    status = getattr(answer, "status", None)
    if status in (200, 201, 204):
        return WORKS
    if status in (401, 403):
        return NO
    return UNKNOWN


NOT_CHECKED = {
    "fragile": "Default login on {name}: not checked, the site lists this device fragile.",
    "auto-fragile": "Default login on {name}: not checked, the scan judged this device fragile.",
    "no-web": "Default login on {name}: not checked, no web login service answered for it.",
    "unknown-maker": "Default login on {name}: not checked, its maker is unknown and the table names makers only.",
    "no-row": "Default login on {name}: not checked, no pinned table row names its maker.",
    "lockout": "Default login on {name}: not checked, a failed web login was already recorded for it this run.",
    "no-table": "Default login on {name}: not checked, the vendor default-login table has no pinned row yet.",
    "cap": "Default login on {name}: not checked, the run's cap of login reads was reached.",
    "error": "Default login on {name}: not checked, the read did not complete.",
}
NOT_VERIFIED = ("Default login on {name}: not verified, one try was made and the device's answer "
                "did not say either way.")


def apply(findings, devices: list, run_dir: Path) -> tuple[list, list]:
    """findings plus one high `Vendor default login works` finding per device the read answered
    works, and the not-checked / not-verified words for every other entry, as notes. A missing or
    unreadable login.json adds nothing or one note: the stage said its piece in run.json."""
    path = Path(run_dir) / "login.json"
    if not path.exists():
        return findings, []
    try:
        body = json.loads(path.read_text())
    except (OSError, ValueError):
        return findings, [NOT_CHECKED["error"].format(name="the run")]
    if not isinstance(body, dict) or not isinstance(body.get("entries"), list):
        return findings, [NOT_CHECKED["error"].format(name="the run")]
    made, notes = [], []
    by_ip = {ip: d for d in devices if isinstance(d, dict)
             for ip in (d.get("ips") or [])}
    for entry in body["entries"]:
        if not isinstance(entry, dict):
            continue
        dev = by_ip.get(entry.get("id"))
        if dev is None:
            continue
        nnames = dev.get("names") if isinstance(dev.get("names"), dict) else {}
        name = next((x for x in (nnames.get("netbios"), nnames.get("rdp"),
                                 *(nnames.get("tls") or [])) if x), dev["id"])
        verdict = entry.get("verdict")
        if verdict == WORKS and isinstance(entry.get("maker"), str) \
                and re.fullmatch(r"[a-z0-9-]{1,40}", entry["maker"]):
            made.append({
                "rule": f"{RULE_PREFIX}{entry['maker']}", "severity": "high",
                "devices": [{"id": dev["id"], "name": dev.get("display_name") or ""}],
                "title": f"Vendor default login works on {name}",
                "action": (f"A login with the vendor's shipped default for {entry['maker']} opened "
                           f"{entry.get('url', '')} (table {entry.get('table_sha', '?')}, row "
                           f"{entry.get('row_sha', '?')}): anyone who knows the model knows this login. "
                           "Set a site-specific password, then scan again. High: a full web control "
                           "panel behind a published default."),
            })
        elif verdict == UNKNOWN:
            notes.append(NOT_VERIFIED.format(name=name))
        elif verdict == "skipped" and entry.get("why") in NOT_CHECKED:
            notes.append(NOT_CHECKED[entry["why"]].format(name=name))
    return list(findings) + made, notes
