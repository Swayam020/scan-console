"""Incremental web (speed option A): which confirmed web services can skip nuclei this run, and
which of the previous run's findings come with them. Pure: reads run folders, starts nothing.

A service (`scheme://ip:port` that httpx answered) is unchanged when its httpx fingerprint equals
the one recorded for the same URL in the baseline: the previous finished, same-profile,
same-range run (diff.previous_run: a `done` or imported run (an import never matches a live
run: its profile is `imported`), or one whose only problem stage is
`versions` in `partial`, which stays a baseline, PARTIAL-1; a ports-partial run or any run with
another failed stage is no baseline) with the same
nuclei version and the same template set (templates_identity: the tree's templates-checksum.txt
hash and the Pass A selected count). The fingerprint
covers the status, title, Server header, tech list, redirect target, size/word/line counts, the
TLS certificate hash, the body's SHA-256 (httpx -hash sha256) and a canonical map of the response
headers (httpx -irh; volatile ones such as Date/ETag dropped, cookies reduced to name + flags). A
row without a body hash or a header object has no fingerprint, so a baseline that predates -hash is rescanned, never carried.

An unchanged service skips both nuclei passes, and the baseline's findings on its ip:port are
copied forward, each tagged carried_from=<baseline run id> and checked_in=<run of the last full
check>. A service whose last full check is more than 7 days old is scanned anyway; --full-web
scans everything. A service the baseline's nuclei gave up on (`gave_up`, GIVEUP-1), or that its
give-up budget struck from a later call (NEXT 440's `give_up_stopped` rows), was not tested to the
end: it is scanned again, whatever its fingerprint, on every run (457-DQ1-3D, Swayam 3 Dec: "Every
scan"; the 25 Nov "report-only; no extra scan time" ruling is superseded). That costs about one
give-up, 90-300 s per socket, per run while a service keeps failing (NEXT 456 may cut it later). A
record that does not say the tool finished the service (`gave_up` None) is scanned too, with its
own reason, unless the baseline's give-ups were not checked at all for its nuclei version
(`give_up_check`): then None is what every scanned service looks like. A run that carried everything
makes no nuclei call, so its counts have no `give_up_check`; a None it carried forward (`carried_from`
set) still carries while its version is unchecked, since such a None can only descend from an
unchecked-version baseline (NEXT 480, 457 critical r1 N3). A B3 shared copy (no call of its own; the
web stage records its representative as `shared_from`) takes its answer from this run's giveups pass
(NEXT 476): True when its own (host, port) is in the give-up set, so it is scanned, else its
representative's answer from that pass, True when the page it shares was given up on, so it is
scanned, False when that page was finished, so it may carry. It is None when the giveups pass did not
run or did not check give-ups for the nuclei version, when it got no answer for its representative,
or when the copy's own URL does not parse. A finding of the host on a port
that is not a web service (Pass B's network templates) is carried only when
every web service of that host is carried AND the host's open ports and nmap products equal the
baseline's; otherwise the host's Pass B runs again and would produce it afresh. The device must be
the same: the MAC for the IP (hosts.json) of both runs must be known and equal, so a host seen
without a MAC (routed, no ARP) is always scanned. Every miss errs towards a rescan: it costs time,
never a check.
"""
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from scanengine import giveups, outside_fetch
from scanengine.grammar import NUCLEI_RAW_KEYS
from scanengine.diff import _product_key, baseline_gap, previous_run
from scanengine.nuclei_pass_a import PASS_A_RULE
from scanengine.nuclei_pass_b import PASS_B_AS_RULE, PASS_B_FALLBACK_RULE, PASS_B_RULE
from scanengine.parsers import SCANNED_TEXT_MAX, httpx_pairs, jsonl, nuclei_line_address, nuclei_line_ip, nuclei_port
from scanengine.run import RunState

PASS_A_SPLIT_RULE = "A-recommended/v10"  # scale's Pass A, split per service by httpx tech (B2), + PASS_A_DETECT
SERVICES_JSON = "web-services.json"     # this run's per-service record, written every nuclei run
CARRIED_JSONL = "nuclei-carried.jsonl"  # the baseline lines carried into this run, tagged
MAX_AGE = timedelta(days=7)
_DEFAULT_PORT = {"http": 80, "https": 443}


def service_url(row: dict) -> str:
    """A service's key: its name URL when the row carries a name (a probe made as that name is
    that service; the bare IP address of a CDN is a different answer), else the IP URL."""
    return f"{row['scheme']}://{row.get('name') or row['ip']}:{row['port']}"


# Response headers that change on every request or on every cache hop without the service
# changing (the reviewer 21:23). Dropped from the header map; an unlisted volatile header only means
# "always rescan" (fail-safe). content_length is its own fingerprint field already.
VOLATILE_HEADERS = frozenset({
    "date", "expires", "age", "last_modified", "etag", "x_request_id", "request_id",
    "x_amzn_trace_id", "x_amzn_requestid", "cf_ray", "x_runtime", "server_timing", "x_cache",
    "x_cache_hits", "x_served_by", "x_timer", "report_to", "nel", "content_length"})
MAX_HEADERS = 64
_COOKIE_VALUED = ("samesite", "path", "domain")
# httpx -irh joins several Set-Cookie headers into one string with ", " (v1.12.0 on 127.0.0.1, kit transcript
# reviews-verbatim/next383-r2-httpx-cookie-joiner-kit.txt). NEXT 383 r2 (pen ruling on 389 NIT-1): a cookie is kept only
# by an RFC 6265 token name directly followed by "="; a new cookie starts only at that exact joiner followed by such a
# name, never at a bare comma inside a value (`sid=x,S3CRETv4lue==` is one cookie, sid) and never inside an Expires date
# (`Wed, 02 Dec` / `02-Dec-2026` are followed by a space or ";", never "=")
_COOKIE_TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_COOKIE_SPLIT = re.compile(rf", (?={_COOKIE_TOKEN}=)")
_COOKIE_NAMED = re.compile(rf"\s*({_COOKIE_TOKEN})=")


def _ascii_lower(text: str) -> str:
    """text with ASCII A-Z lowercased and every other character kept (NEXT 422)."""
    return text.encode("utf-8", "surrogatepass").lower().decode("utf-8", "surrogatepass")


def _cookie(value: str) -> str:
    """One Set-Cookie reduced to `name=` and its attribute flags: value, expires, max-age dropped. The "=" stays, so the
    reduced item is itself a named cookie and reduces to itself (cookie_list is idempotent)."""
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0].strip() + "="
    attrs = []
    for p in parts[1:]:
        key, _, val = p.partition("=")
        key = key.strip().lower()
        if key in ("secure", "httponly"):
            attrs.append(key)
        elif key in _COOKIE_VALUED:
            val = val.strip()
            # NEXT 422 (383 r2 NIT-2): ASCII letters only; str.lower() turns U+212A KELVIN SIGN into 'k', so a joiner could
            # appear after the reduction and cookie_list was not idempotent. bytes.lower() lowercases A-Z only, at C speed
            # (safety r0 MINOR-1: a per-character loop cost ~200x on a hostile megabyte Domain); surrogatepass keeps a lone
            # surrogate from the JSON as it is
            attrs.append(f"{key}={val if key == 'path' else _ascii_lower(val)}")
    return "; ".join([name, *sorted(attrs)])


def cookie_list(values) -> list[str]:
    """One Set-Cookie header's value(s), a string or a list, as the reduced cookies it holds: split at httpx's joiner,
    and every item that does not start with a token name and "=" dropped (a value fragment is never kept as a name)."""
    values = values if isinstance(values, list) else [values]
    values = [v if isinstance(v, str) else json.dumps(v, sort_keys=True) for v in values]
    return [_cookie(c) for v in values for c in _COOKIE_SPLIT.split(v) if _COOKIE_NAMED.match(c)]


def header_map(headers) -> dict[str, list[str]] | None:
    """httpx -irh's header object as a canonical map: names lower-cased and sorted, values sorted
    and cut to SCANNED_TEXT_MAX, VOLATILE_HEADERS dropped, Set-Cookie reduced to name + flags.
    None (never carried) when there is no header object or it has more than MAX_HEADERS names."""
    if not isinstance(headers, dict) or len(headers) > MAX_HEADERS:
        return None
    out: dict[str, list[str]] = {}
    for key, value in headers.items():
        name = str(key).lower().replace("-", "_")
        if name in VOLATILE_HEADERS:
            continue
        values = value if isinstance(value, list) else [value]
        values = [v if isinstance(v, str) else json.dumps(v, sort_keys=True) for v in values]
        if name == "set_cookie":
            values = cookie_list(values)
        out.setdefault(name, []).extend(v[:SCANNED_TEXT_MAX] for v in values)
    return {k: sorted(out[k]) for k in sorted(out)}


def fingerprint(raw: dict) -> str | None:
    """sha256 over a canonical JSON of the fields that say what the service serves; None when the
    row carries no body hash or no usable header object (an older run, httpx without -irh, more
    than MAX_HEADERS headers): such a service is never carried. The headers are in because Pass A
    has header-only templates (Set-Cookie flags, CSP, HSTS, X-Backend-Server): a header change with
    a byte-identical body must rescan. httpx's hash.header_sha256 is NOT used: it hashes the raw
    headers, Date included, so it differs on every request (checked on 127.0.0.1, 13 Nov)."""
    hashes = raw.get("hash") if isinstance(raw.get("hash"), dict) else {}
    body = hashes.get("body_sha256")
    if not isinstance(body, str) or not body:
        return None
    headers = header_map(raw.get("header"))
    if headers is None:
        return None
    tls = raw.get("tls") if isinstance(raw.get("tls"), dict) else None
    tech = raw.get("tech") if isinstance(raw.get("tech"), list) else []
    canon = {"status": raw.get("status_code"), "title": raw.get("title"),
             "webserver": raw.get("webserver"),
             "tech": sorted(t for t in tech if isinstance(t, str)),
             "location": raw.get("location"), "content_length": raw.get("content_length"),
             "words": raw.get("words"), "lines": raw.get("lines"),
             "tls": tls is not None, "tls_cert": tls.get("fingerprint_hash") if tls else None,
             "body_sha256": body, "headers": headers}
    return hashlib.sha256(json.dumps(canon, sort_keys=True, default=str).encode()).hexdigest()


def current_fingerprints(httpx_json: Path) -> dict[str, str | None]:
    """url -> fingerprint for every row parse_httpx would keep (the same rows, the same urls; the
    count of the rows it dropped is the web stage's to publish, not something to fingerprint)."""
    return {service_url(row): fingerprint(raw)
            for row, raw in httpx_pairs(httpx_json)[0]}


def finding_address(obj: dict) -> tuple[str, int | None]:
    """(ip, port) of one raw nuclei line, as parsers.parse_nuclei reads it; "" for an ip or host the reader would refuse
    (NEXT 423 safety r0 MUST-1: never raises, whatever the line holds)."""
    ip = nuclei_line_address(obj) or ""
    port = obj.get("port")
    return ip, nuclei_port(port)                      # NEXT 423: ASCII digits only, never raises


def host_ports(run_dir: Path) -> dict[str, dict]:
    """ip -> {"ports": sorted open ports, "products": {port: product without nmap's clock}} from
    ports.json and versions.json: what the diff compares, for the non-web carry rule."""
    def load(name):
        path = run_dir / name
        try:
            return json.loads(path.read_text()) if path.exists() else {}
        except (OSError, ValueError):
            return None
    ports, versions = load("ports.json"), load("versions.json")
    # valid JSON of the wrong shape (a truncated copy, a hand edit) loses the carry, never raises
    if not isinstance(ports, dict) or not isinstance(versions, dict):
        return {}
    if not all(isinstance(e, list) for e in ports.values()) or not all(
            isinstance(e, dict) and isinstance(e.get("ports", []), list) for e in versions.values()):
        return {}
    out: dict[str, dict] = {}
    for ip, entries in ports.items():
        rec = out.setdefault(ip, {"ports": set(), "products": {}})
        rec["ports"] |= {p.get("port") for p in entries if isinstance(p, dict)}
    for ip, entry in versions.items():
        rec = out.setdefault(ip, {"ports": set(), "products": {}})
        for p in entry.get("ports") or []:
            if isinstance(p, dict):
                rec["ports"].add(p.get("port"))
                rec["products"][str(p.get("port"))] = _product_key(p.get("product") or "")
    return {ip: {"ports": sorted(r["ports"], key=str), "products": r["products"]}
            for ip, r in out.items()}


def host_macs(run_dir: Path) -> dict[str, str]:
    """ip -> MAC (lower case) from the run's hosts.json; a host without a MAC is left out, and an
    unreadable or malformed file is {}: no device identity, so nothing on it is carried."""
    try:
        data = json.loads((run_dir / "hosts.json").read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, list):
        return {}
    return {h["ip"]: h["mac"].lower() for h in data
            if isinstance(h, dict) and isinstance(h.get("ip"), str)
            and isinstance(h.get("mac"), str) and h["mac"]}


@dataclass
class Baseline:
    run_id: str
    run_dir: Path
    services: dict[str, dict]          # url -> {fingerprint, checked_in, checked_at, gave_up}
    lines: list[dict]                  # the baseline's merged nuclei.jsonl objects
    hosts: dict[str, dict]             # host_ports() of the baseline
    macs: dict[str, str] = field(default_factory=dict)   # host_macs() of the baseline
    stopped: frozenset[str] = field(default_factory=frozenset)   # NEXT 440 rows' skipped URLs: not tested to the end
    # NEXT 457 r1 MINOR-1: every give_up_stopped row's own (address, port), stopped as a whole, so a
    # skipped URL written in another form still fails towards scanning (never a silent carry).
    stopped_sockets: frozenset[tuple[str, int]] = field(default_factory=frozenset)
    # MUST-FIX-1 option A': the baseline's giveups pass did not check give-ups for its nuclei version
    # (give_up_check, GIVEUP-1). Only then is a `gave_up` None "the tool's answer is missing"; any
    # other None (a failed write, a B3 copy whose representative got no answer) must be scanned.
    gave_up_unchecked: bool = False
    # NEXT 480 (457 critical r1 N3): the baseline's own nuclei version is one giveups does not check
    # (version_check is not None), recorded in its counts or not. A run whose every service was
    # carried makes no nuclei call, so its counts have no give_up_check; a record it carried forward
    # (carried_from) then holds a None that can only descend from an unchecked-version root, and the
    # next run carries it too (plan_carry).
    version_unchecked: bool = False


def _valid_line(obj: dict) -> bool:
    """A baseline line the next run may carry: one parsers.nuclei_lines would read (NEXT 423: an ip or host that is not
    text, or a host that will not split, is no line to carry, and would take finding_address down)."""
    return nuclei_line_ip(obj) is not None


CARRIED_LIST_MAX = 20    # items kept per list in a carried line (extracted-results and the like)
_CARRIED_KEYS_MAX = 64   # keys kept per object
_CARRIED_DEPTH = 4       # nesting kept; deeper containers become empty


def _bounded(value, depth: int = 0):
    """A baseline nuclei line bounded the way parse_httpx bounds scanned text: every string (keys
    too) cut to SCANNED_TEXT_MAX, lists and objects capped, nesting capped. A carried line is
    copied run after run, so whatever the target put in it must not grow the record."""
    if isinstance(value, str):
        return value[:SCANNED_TEXT_MAX]
    if isinstance(value, list):
        return [] if depth >= _CARRIED_DEPTH else \
            [_bounded(v, depth + 1) for v in value[:CARRIED_LIST_MAX]]
    if isinstance(value, dict):
        return {} if depth >= _CARRIED_DEPTH else \
            {str(k)[:SCANNED_TEXT_MAX]: _bounded(v, depth + 1)
             for k, v in list(value.items())[:_CARRIED_KEYS_MAX]}
    return value


TEMPLATES_CHECKSUM = "templates-checksum.txt"   # shipped in every nuclei-templates release


def templates_identity(templates_dir: Path | None, selected: int) -> dict:
    """What says which nuclei template set this run used. nuclei -version prints the engine only,
    so the tree's own templates-checksum.txt (one checksum per template, rewritten by every
    `nuclei -ut`) is hashed; with the count Pass A selected. No file = None = never carried.
    NEXT 352: and which filter makes this engine's nuclei exclusion list (outside_fetch.filter_id); None when its deny
    or allow file cannot be read (that run calls no nuclei anyway, and is never a baseline)."""
    try:
        template_filter = outside_fetch.filter_id()
    except outside_fetch.OutsideFetchError:
        template_filter = None
    digest = None
    if templates_dir is not None:
        try:
            digest = hashlib.sha256((Path(templates_dir) / TEMPLATES_CHECKSUM).read_bytes()).hexdigest()
        except OSError:
            digest = None
    return {"pass_a_templates_selected": selected, "templates_sha256": digest, "template_filter": template_filter}


TEMPLATES_CONFIG = ".templates-config.json"     # nuclei's own record of the set `nuclei -ut` installed
TEMPLATES_MAX_AGE_DAYS = 30                       # NEXT 355: the report and the doctor warn past this
TEMPLATES_VERSION_RE = re.compile(r"v?\d{1,4}(?:\.\d{1,4}){1,3}")          # a plain release tag, e.g. v10.5.3


def nuclei_config_dir() -> Path:
    """The operator's nuclei config folder, the one guard._pinned_config_home copies its data files from."""
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "nuclei"


def templates_stamp(templates_dir: Path | None, config_dir: Path | None = None) -> dict:
    """NEXT 355: which template set and since when, for run.json and the doctor; never part of the carry key
    (templates_sha256 is). No network: `templates_version` is nuclei's `.templates-config.json` version, only while its
    `nuclei-templates-directory` is this very tree (a tree swapped in by hand never borrows another's version);
    `templates_installed` is the UTC time on the tree's templates-checksum.txt, which every `nuclei -ut` rewrites (an
    install date: no release date is kept locally). Each is None when it cannot be read."""
    version = installed = None
    if templates_dir is not None:
        root = Path(templates_dir)
        try:
            mtime = (root / TEMPLATES_CHECKSUM).stat().st_mtime
            installed = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(timespec="seconds")
        except (OSError, ValueError, OverflowError):
            installed = None
        try:
            cfg = Path(config_dir) if config_dir is not None else nuclei_config_dir()
            data = json.loads((cfg / TEMPLATES_CONFIG).read_text(encoding="utf-8"))
            tag, where = data.get("nuclei-templates-version"), data.get("nuclei-templates-directory")
            if (isinstance(tag, str) and TEMPLATES_VERSION_RE.fullmatch(tag) and isinstance(where, str) and where
                    and Path(where).expanduser().resolve() == root.resolve()):
                version = tag
        except (OSError, ValueError, AttributeError, RuntimeError):
            version = None
    return {"templates_version": version, "templates_installed": installed}


def load_baseline(run_dir: Path, target_range: str, profile: str | None,
                  nuclei_version: str | None, templates: dict | None = None,
                  scope_sha256: str | None = None, pass_b_rule: str = PASS_B_AS_RULE,
                  pass_b_map_sha256: str | None = None, pass_a_rule: str = PASS_A_RULE,
                  pass_a_map_sha256: str | None = None) -> tuple[Baseline | None, str | None]:
    """The baseline, or None and why not (that reason goes into the stage counts). `templates` is
    templates_identity() of this run: a template update under the same nuclei binary is no
    baseline, as is a run (either side) whose template set was not recorded. The baseline is bound
    to the approval: its run.json scope_sha256 must equal this run's (`scope_sha256`); a scope edit
    or another engagement's scope is no baseline."""
    if not profile:
        return None, "no profile name for this run"
    prev = previous_run(run_dir, target_range, profile)
    if prev is None:
        gap = baseline_gap(run_dir, target_range, profile)     # an earlier run exists but is no baseline: say why
        if gap:
            return None, gap
        return None, "no previous same-profile, same-range run"
    try:
        state = RunState.load(prev)
    except (AttributeError, ValueError, TypeError, KeyError, OSError):
        # NEXT 457 N4: a run.json whose `stages` is not a mapping raises AttributeError in RunState.load
        return None, f"run {prev.name}: unreadable run.json"
    if not scope_sha256 or not state.scope_sha256:
        return None, f"approved scope not recorded for run {prev.name} or this run"
    if state.scope_sha256 != scope_sha256:
        return None, f"run {prev.name} ran under another approved scope"
    web = state.stages.get("web")
    if web is None or web.state != "done":
        return None, f"run {prev.name} did not run nuclei"
    # NEXT 477: the counts are data too. Counts of another type (a list, a string, a number) are no
    # baseline, never an AttributeError that fails this run's web stage before nuclei could run.
    counts = web.counts
    if not isinstance(counts, dict):
        return None, f"run {prev.name}: unreadable run.json"
    if "findings" not in counts:
        return None, f"run {prev.name} did not run nuclei"
    # v2 (main's list) and v4 (split per service by tech, + PASS_A_DETECT; v3 before 24 Nov) cover different templates per service,
    # so the baseline's rule must be this run's own, never the module constant
    if counts.get("pass_a_rule") != pass_a_rule:
        return None, f"run {prev.name} used another Pass A rule"
    if counts.get("pass_a_map_sha256") != pass_a_map_sha256:
        return None, f"run {prev.name} used another Pass A tag map"
    # Pass B is `-as` under today and httpx's tech list under scale (and that list depends on
    # config/pass-b-tags.yml): coverage differs, so a baseline of the other kind is no baseline
    rule_b = counts.get("pass_b_rule")
    if rule_b not in (PASS_B_AS_RULE, PASS_B_RULE, PASS_B_FALLBACK_RULE) or rule_b != pass_b_rule:
        return None, f"run {prev.name} used another Pass B rule"
    if counts.get("pass_b_map_sha256") != pass_b_map_sha256:
        return None, f"run {prev.name} used another Pass B tag map"
    # NEXT 457 N4: `tools` is data too. A non-mapping `tools`, or a `nuclei` entry that is not a
    # mapping, is no baseline, never an AttributeError (the same class as NEXT 477's counts).
    tools = state.tools if isinstance(state.tools, dict) else None
    nuclei = tools.get("nuclei") if tools is not None else None
    if tools is None or not isinstance(nuclei, (dict, type(None))):
        return None, f"run {prev.name}: unreadable run.json"
    before = (nuclei or {}).get("version")
    if before is None or nuclei_version is None:
        return None, f"nuclei version not recorded for run {prev.name} or this run"
    if before != nuclei_version:
        return None, f"run {prev.name} used another nuclei version"
    then = {k: counts.get(k) for k in ("pass_a_templates_selected", "templates_sha256")}
    if "pass_a_tree_selected" in counts:    # v3/v4 record the union of their per-call picks
        then["pass_a_templates_selected"] = counts["pass_a_tree_selected"]    # beside the tree's count
    if templates is None or not templates.get("templates_sha256") or not then["templates_sha256"]:
        return None, f"nuclei template set not recorded for run {prev.name} or this run"
    # NEXT 352: a baseline made under another template filter, or before 352 (none recorded), may hold matches of a
    # template this run's exclusion list removes (an unsafe or state-changing one): never carried forward
    then_filter = counts.get("template_filter")
    # NEXT 412: the note names the side with no filter. This run's comes first: without one it calls no nuclei either.
    if not templates.get("template_filter"):
        return None, "nuclei template filter not recorded for this run (a template safety list is unreadable)"
    if not then_filter:
        return None, f"nuclei template filter not recorded for run {prev.name}; this run records it, so the next run can carry"
    if then_filter != templates["template_filter"]:
        return None, f"run {prev.name} used another nuclei template filter"
    if then != {k: templates.get(k) for k in then}:
        return None, f"run {prev.name} used another nuclei template set"
    if not (prev / "nuclei.jsonl").is_file():
        return None, f"run {prev.name} has no nuclei.jsonl"
    services: dict[str, dict] = {}
    record = prev / SERVICES_JSON
    if record.exists():
        try:
            data = json.loads(record.read_text())
        except (OSError, ValueError):
            return None, f"run {prev.name}: unreadable {SERVICES_JSON}"
        if not isinstance(data, dict):
            return None, f"run {prev.name}: unreadable {SERVICES_JSON}"
        for url, rec in data.items():
            if isinstance(rec, dict) and all(isinstance(rec.get(k), str)
                                             for k in ("checked_in", "checked_at")):
                carried = rec.get("carried_from")
                services[url] = {"fingerprint": rec.get("fingerprint"),
                                 "checked_in": rec["checked_in"], "checked_at": rec["checked_at"],
                                 # GIVEUP-1: did the tool give up on it in the run that last checked
                                 # it; absent (an older run) or odd = None = not known
                                 "gave_up": rec["gave_up"] if isinstance(rec.get("gave_up"), bool) else None,
                                 # NEXT 480: this record was itself carried into the baseline run
                                 # (service_records writes the run it came from; None = scanned there).
                                 # Only a non-empty string is a carry mark; any other value is none.
                                 "carried_from": carried if isinstance(carried, str) and carried else None}
    elif (prev / "httpx.json").is_file():   # a run from before this file: fully scanned then
        services = {url: {"fingerprint": fp, "checked_in": prev.name, "checked_at": state.started,
                          "gave_up": None}
                    for url, fp in current_fingerprints(prev / "httpx.json").items()}
    else:
        return None, f"run {prev.name} has no httpx.json"
    # NEXT 457: the services NEXT 440's give-up budget struck from a later call, each row's
    # `skipped` list: they were not tested to the end. The row's own (address, port) is stopped as a
    # whole too (457 r1 MINOR-1), so a skipped URL written in another form cannot slip through. The
    # counts are data: a row or entry of another shape is no mark, never an error.
    stopped: set[str] = set()
    stopped_sockets: set[tuple[str, int]] = set()
    budget_rows = counts.get("give_up_stopped")
    for row in budget_rows if isinstance(budget_rows, list) else ():
        if not isinstance(row, dict):
            continue
        if isinstance(row.get("ip"), str) and type(row.get("port")) is int:
            stopped_sockets.add((row["ip"], row["port"]))
        if isinstance(row.get("skipped"), list):
            stopped.update(url for url in row["skipped"] if isinstance(url, str))
    # MUST-FIX-1 option A' (457-R0-3D): `gave_up` None is carryable only when the baseline's own
    # counts say the giveups pass did not check give-ups for its nuclei version: giveups.version_check
    # returns exactly the words it writes into give_up_check there. Any other None is not known to
    # have finished (a failed write, a B3 copy whose representative got no answer, an older run), and
    # is scanned; a give_up_check of another kind ("no readable list of the web targets") may hide a
    # give-up, so it scans too (457 r1 choice: fail towards scanning).
    unchecked = giveups.version_check("nuclei", before)
    gave_up_unchecked = unchecked is not None and counts.get("give_up_check") == unchecked
    version_unchecked = unchecked is not None    # NEXT 480: the version itself, counts or no counts
    # NEXT 361: a run from before the guard dropped the raw keys kept them, and a carried line is copied run after run
    raw, torn = jsonl(prev / "nuclei.jsonl")
    lines = [_bounded({k: v for k, v in o.items() if k not in NUCLEI_RAW_KEYS}) for o in raw]
    # NEXT 423 safety r0 SHOULD-1 + MINOR-1: a line the reader drops (torn, a non-text ip or host, ...), whole or once bounded,
    # is a finding no carry can bring forward while its service would still be carried: no baseline, the web check runs again
    # (critical r1 NEW-1: and a line whose service URL the bound cuts, a long name losing its port, names no service to carry)
    if torn or not all(_valid_line(o) and _valid_line(b) and line_service_url(o) == line_service_url(b)
                       for o, b in zip(raw, lines)):
        return None, f"run {prev.name} has unreadable nuclei lines"
    return Baseline(prev.name, prev, services, lines, host_ports(prev), host_macs(prev),
                    frozenset(stopped), frozenset(stopped_sockets),
                    gave_up_unchecked=gave_up_unchecked, version_unchecked=version_unchecked), None


@dataclass
class Plan:
    scan: list[str]
    carried: list[str]
    reasons: dict[str, str] = field(default_factory=dict)   # url -> why it is scanned


def _age(checked_at: str, now: datetime) -> timedelta | None:
    try:
        then = datetime.fromisoformat(checked_at)
        return now - then
    except (TypeError, ValueError):
        return None


def _url_socket(url: str, url_ips: dict[str, str] | None = None) -> tuple[str, int] | None:
    """The (address, port) a service URL asks: its name url's pinned address when url_ips names one
    (NEXT 457 r1 MINOR-1), else its own host. None for a URL whose host or port cannot be read."""
    try:
        parts = urlsplit(url)
        port = parts.port or _DEFAULT_PORT.get(parts.scheme)
    except ValueError:
        return None
    host = (url_ips or {}).get(url) or parts.hostname
    return (host, port) if host and port else None


def plan_carry(urls: list[str], fingerprints: dict[str, str | None], baseline: Baseline | None,
               now: datetime, full: bool = False, max_age: timedelta = MAX_AGE,
               current_macs: dict[str, str] | None = None,
               url_ips: dict[str, str] | None = None) -> Plan:
    """Split this run's confirmed urls (order kept) into the ones nuclei scans and the ones it
    skips. A url is carried only when every test passes; any doubt scans it. A service the baseline
    gave up on (`gave_up` True), that its give-up budget struck (`stopped`: the exact URL string or
    the row's whole (address, port) socket), or whose record does not say the tool finished it
    (`gave_up` None, unless the baseline's giveups pass did not check give-ups for its nuclei
    version: `gave_up_unchecked`; or, when that version itself is unchecked, the record was itself
    carried forward: `carried_from`, NEXT 480) is never carried. The device must be the same one: the MAC for the
    url's IP in this run (current_macs, host_macs of this run) and in the baseline must both be
    known and equal, else a swapped device with a byte-identical root page would inherit the old
    device's findings. `url_ips` maps a url whose host is a name to the address that name was
    pinned to, so the MAC test and the stopped-socket test run on the device, not on the hostname."""
    plan = Plan([], [])
    macs_now = current_macs or {}
    for url in urls:
        base = baseline.services.get(url) if baseline is not None else None
        fp = fingerprints.get(url)
        if full:
            why = "full web check forced"
        elif baseline is None:
            why = "no baseline"
        elif base is None:
            why = "new service"
        elif base.get("gave_up") is True:       # GIVEUP-1: the baseline's tool did not finish it
            why = "nuclei gave up on it in the baseline run"
        elif url in baseline.stopped or _url_socket(url, url_ips) in baseline.stopped_sockets:
            why = "nuclei's give-up budget stopped it in the baseline run"   # NEXT 440 + 457 r1 MINOR-1
        # MUST-FIX-1 A': a None is not known to have finished. NEXT 480 (457 r1 N3): except a record
        # the baseline itself carried (carried_from) while its version is unchecked. A run that
        # carried everything makes no nuclei call and records no give_up_check, so A' alone would
        # rescan everything next run; under the same version such a None can only descend from an
        # unchecked-version baseline. A checked version never takes this path, and every gate below
        # still runs.
        elif base.get("gave_up") is None and not baseline.gave_up_unchecked \
                and not (baseline.version_unchecked and base.get("carried_from")):
            why = "not known whether nuclei finished it in the baseline run"   # A' + NEXT 480
        elif fp is None or base.get("fingerprint") is None:
            why = "no body hash to compare"
        elif fp != base["fingerprint"]:
            why = "changed"
        else:
            age = _age(base["checked_at"], now)
            if age is None or age < timedelta(0):   # unreadable, or later than this run: doubt
                why = "last full check time unusable"
            elif age > max_age:
                why = "last full check over 7 days ago"
            else:
                ip = (url_ips or {}).get(url) or urlsplit(url).hostname or ""
                now_mac, base_mac = macs_now.get(ip), baseline.macs.get(ip)
                if not now_mac or not base_mac:
                    why = "device identity unknown (no MAC)"
                elif now_mac != base_mac:
                    why = "different device at this IP (MAC changed)"
                else:
                    why = None
        if why is None:
            plan.carried.append(url)
        else:
            plan.scan.append(url)
            plan.reasons[url] = why
    return plan


def line_service_url(obj: dict) -> str | None:
    """The service (`scheme://ip:port`) one raw nuclei line was matched on, read from its
    matched-at (else host) URL; None for a line without an http(s) URL (a network template).
    Two services on one port (http and https on 443) are two keys, never one bucket."""
    for key in ("matched-at", "host"):
        value = obj.get(key)
        if not isinstance(value, str) or "://" not in value:
            continue
        try:
            parts = urlsplit(value)
            port = parts.port or _DEFAULT_PORT.get(parts.scheme)
        except ValueError:
            return None
        _ip, line_port = finding_address(obj)
        if parts.netloc.endswith(":") or (line_port is not None and line_port != port):
            return None                     # an empty or disagreeing port: no service to tie it to
        if parts.scheme in _DEFAULT_PORT and parts.hostname and port:
            return f"{parts.scheme}://{parts.hostname}:{port}"
        return None
    return None


def carry_findings(baseline: Baseline, plan: Plan, current_hosts: dict[str, dict]) -> list[dict]:
    """The baseline lines that come forward with the carried services, each tagged. A line is
    keyed by the full service URL it was matched on (scheme included)."""
    carried = set(plan.carried)
    current = {*plan.scan, *plan.carried}
    by_host: dict[str, list[str]] = {}
    for url in [*plan.scan, *plan.carried]:
        by_host.setdefault(urlsplit(url).hostname or "", []).append(url)
    out = []
    for obj in baseline.lines:
        ip, _port = finding_address(obj)
        url = line_service_url(obj)
        if url in current:
            take = url in carried
        elif url is not None and url in baseline.services:
            take = False                    # that web service is gone this run
        else:                               # another port of the host (Pass B network templates)
            host_urls = by_host.get(ip, [])
            take = (bool(host_urls) and all(u in carried for u in host_urls)
                    and ip in current_hosts and ip in baseline.hosts
                    and current_hosts[ip] == baseline.hosts[ip])
        if take:
            checked = obj.get("checked_in") if isinstance(obj.get("checked_in"), str) \
                else baseline.run_id
            out.append(dict(obj) | {"carried_from": baseline.run_id, "checked_in": checked})
    return out


def service_records(run_id: str, started: str, fingerprints: dict[str, str | None],
                    plan: Plan, baseline: Baseline | None) -> dict[str, dict]:
    """This run's web-services.json: a scanned service was checked here; a carried one keeps the
    baseline's last full check, so a chain of carries never outlives MAX_AGE."""
    out = {}
    for url in plan.scan:
        out[url] = {"fingerprint": fingerprints.get(url), "checked_in": run_id,
                    "checked_at": started, "carried_from": None,
                    "gave_up": None}     # GIVEUP-1: the web stage's reader fills this after nuclei ran
    for url in plan.carried:
        base = baseline.services[url]
        out[url] = {"fingerprint": fingerprints.get(url), "checked_in": base["checked_in"],
                    "checked_at": base["checked_at"], "carried_from": baseline.run_id,
                    "gave_up": base.get("gave_up")}     # the gap follows the carry chain like checked_in
    return out
