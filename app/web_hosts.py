"""The hosts pages: every device one run saw, and everything that run knows about one of them.

Both pages read the run through app/rundata.py, so the count on a row and the list on the device's
own page come from the same read of the same files, recounted on every request: the table can never
disagree with the inventory it was built from, and a run folder that changed while a page was open
shows the new numbers on the next reload instead of the ones this process happened to remember.
Nothing here writes, launches or caches.

The table filters in the query string — `role`, `agent` and a free-text `q` — because a filtered
list has to stay a link someone can paste, and the role select offers only the roles this run
actually assigned. An agent has three states, not two: `wazuh_checked` is the whole difference
between "this device has no agent" and "nobody looked", so a run that skipped the wazuh stage, and
an inventory written before that key existed, read as `not checked` rather than as an unmonitored
network. A site whose `siem:` type is `none` has no agents to ask about at all, and neither page
shows an agent column, an agent filter or an agent block for it — that is read from the site's own
site.yml, and a site that will not load keeps the pages as they are, because a load error says
nothing about what the site has got.

A device's own page carries the CVEs table too: every CVE this run's lookup checked against the
device, each with its verdict — a distro-patched unverified or a backport-ruled-out row is a
decision the lookup came to, and this page hides none of them — filtered by plain `?tier=` links. A
run whose `vulns.json` exists and cannot be parsed says that in the same panel rather than hiding it,
because "we could not read it" is not the same fact as "this run decided nothing here"; a run that
wrote no file at all has no panel, because it decided nothing.

A device's own page ends with its history: its presence and open ports in every run this one may
be compared with (same range, same profile, finished), matched by MAC when the device shows one —
an address changes, a hardware address rarely does — and by its id when it shows none. So a device
that moved between runs reads as the same device having moved, which is a fact worth seeing, rather
than as two devices, one of them new.

`device_id` is checked as a dotted quad before anything is opened, so a URL can name neither a
folder above the run nor a device the run never saw; both are a 404, as everywhere else in the
console. Everything a run file holds is text a tool parsed off a scanner and is escaped by the
template, a vendor string from an OUI lookup as much as a finding's title.
"""
from datetime import datetime

from fastapi import APIRouter, HTTPException, Request

from app import rundata, views
from app.console import Console, console
from scanengine import report
from scanengine.inventory import agent_active, agent_status_text, agent_status_unknown
# the engine's one role rule, under this module's own name: the table's filter and its select read
# `_role`, and so do the engine's KPI and statistics readers (`scanengine/roles.py`,
# `scanengine/unclassified.py`, `scanengine/rulestats.py`); only the list's role cell may instead
# show the ping TTL's family hint, labelled a guess (`role_or_guess`)
from scanengine.report_main import role_word
from scanengine.report_vulns import TIERS, cvss_label, ruled_out_rows, tier as _tier_of
from scanengine.roles import role as _role, role_or_guess as _role_or_guess, unknown_reason as _unknown_reason
from scanengine.rules import SEVERITIES
from scanengine.scope import parse_ipv4
from scanengine.site import SiteError, load_site
from scanengine.report_plan import kev_list_missing
# `VULNS_JSON` so the unreadable-results note names the file by the engine's own name for it, the way
# the run page's own note does (`scanengine/report_vulns.py`)
from scanengine.vulns import UNREADABLE, VULNS_JSON, load_kb_as_of, load_ruled_out, load_vulns

router = APIRouter()

PORTS_SHOWN = 8             # a row counts every open port and lists the first eight
# the agent states, as URL words: an active agent, one installed but silent, one whose status the scanner does not know
# (NEXT 432 N6: never filed under not-reporting), none, nobody looked
AGENT_STATES = ("yes", "not-reporting", "unknown", "no", "not-checked")
# The column says the briefed words; the select's values are slugs, because "not checked" in a URL
# is a space waiting to be lost.
AGENT_LABELS = {"yes": "yes", "not-reporting": "installed, not reporting", "unknown": "installed, status unknown", "no": "no",
                "not-checked": "not checked"}
# The CVE table's filter chips, in the order the page offers them: `all` is this device's page
# with nothing filtered, and each tier word keeps that one verdict's rows. Plain links carrying
# `?tier=`, so a filtered list stays a link someone can paste; a value that names no tier is the
# whole list, not an error.
CVE_CHIPS = (("all", "All"), ("confirmed", "Confirmed"), ("likely", "Likely"),
             ("possible", "Possible"), ("ruled_out", "Ruled out"))


def _run(c: Console, site: str, run_id: str) -> rundata.RunData:
    """The run's files, or a 404: a name that cannot be one, no folder, an unreadable run.json."""
    rd = rundata.load_run(c.runs_root, site, run_id, sites_root=c.sites_root)
    if rd is None:
        raise HTTPException(status_code=404, detail=f"no run {site}/{run_id} on record")
    return rd


def _siem_configured(c: Console, site: str) -> bool:
    """Whether this site has a SIEM at all, which both hosts pages ask before they print anything
    about agents: `siem: {type: none}` in site.yml says there is no register to read and no alert to
    show, so an agent column, an agent filter and a "this run read no register of agents" notice
    would each answer a question nobody asked. The run's own flags cannot say this — a site with no
    SIEM never looked, so every device reads `not checked` and the pages would spend a column and a
    notice saying a fact the site.yml states once.

    A site that will not load keeps today's behaviour: a load error is not an answer about what the
    site has got, and a page that hid its agent column on the strength of one would be guessing."""
    try:
        return load_site(site, c.sites_root).siem_type != "none"
    except (SiteError, OSError):               # no site folder, a bad site.yml, an unreadable one
        return True


def _port(item: dict):
    """A run file's port as an int, or "?" for anything else (a string, a bool, a float, nothing): NEXT 80."""
    value = item.get("port")
    return value if type(value) is int else "?"


def _text(item: dict, key: str) -> str:
    """A run file's string field, or "": a device may hold a null, a list or nothing at all."""
    value = item.get(key)
    return value if isinstance(value, str) else ""


def _str_list(item: dict, key: str) -> list[str]:
    """A run file's list-of-strings field, junk and all: only the strings survive."""
    values = item.get(key)
    return [v for v in values if isinstance(v, str)] if isinstance(values, list) else []


def _devices(rd: rundata.RunData) -> list[dict]:
    """The run's devices, in the order the inventory holds them, minus anything that is not a
    device: an inventory left by a half-finished analyse stage is a list of things."""
    return [d for d in rd.devices if isinstance(d, dict) and isinstance(d.get("id"), str)]


def _names(device: dict) -> list[str]:
    """Every name this run has for the device, netbios first, then rdp, then the TLS names — the
    order the page shows them in. An inventory written before devices carried names has none."""
    names = device.get("names")
    if not isinstance(names, dict):
        return []
    got = [names.get("netbios"), names.get("rdp")]
    got += _str_list(names, "tls")
    return [n for n in got if isinstance(n, str) and n]


def _macs(device: dict) -> list[str]:
    """Hardware addresses, lower-cased: the inventory writes them lower-case and a MAC is matched
    case-insensitively, so a device is not a different device because a tool printed capitals."""
    return [m.lower() for m in _str_list(device, "macs")]


def _ports(device: dict) -> list[dict]:
    ports = device.get("ports")
    return [p for p in ports if isinstance(p, dict)] if isinstance(ports, list) else []


def _port_text(port: dict) -> str:
    """One open port as one string: `2222/tcp`, plus what answered on it when the run learnt
    that, which is the difference between a port and a service."""
    proto = _text(port, "proto")
    label = f"{_port(port)}/{proto}" if proto else str(_port(port))
    product = _text(port, "product")
    return f"{label} · {product}" if product else label


def _agent_state(device: dict) -> str:
    """`yes` (an active agent), `not-reporting` (registered but silent), `unknown` (registered, a status the scanner
    does not know: NEXT 432 N6), `no`, or `not-checked` —
    the last of them for every run that did not look, a skipped wazuh stage and an inventory
    predating the key alike, so no page can report "no agent" as a fact about a device nobody
    looked at."""
    if not device.get("wazuh_checked"):
        return "not-checked"
    if not isinstance(device.get("wazuh"), dict):
        return "no"
    if agent_active(device):
        return "yes"
    return "unknown" if agent_status_unknown(device) else "not-reporting"


def _keepalive_text(epoch) -> str:
    """The register's last keepalive (epoch seconds) on this machine's clock; none is "never"."""
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch <= 0:
        return "never"
    try:
        return f"{datetime.fromtimestamp(epoch).astimezone():%Y-%m-%d %H:%M}"
    except (OverflowError, OSError, ValueError):
        return str(epoch)


def _haystack(device: dict) -> str:
    """What `q` may match: every address, every name, the vendor and the product strings the run
    read off its ports. Lower-cased, because a search box is not case-sensitive."""
    parts = (_str_list(device, "ips") + _names(device) + [_text(device, "vendor")]
             + [_text(p, "product") for p in _ports(device)])
    return " ".join(p for p in parts if p).lower()


def _worst(findings: list[dict]) -> str | None:
    """The highest severity among these findings, for the row's badge; None when there are
    none, so a device nothing flagged carries no badge at all."""
    ranks = [SEVERITIES.index(f["severity"]) for f in findings
             if isinstance(f.get("severity"), str) and f.get("severity") in SEVERITIES]
    return SEVERITIES[min(ranks)] if ranks else None


def _row(rd: rundata.RunData, device: dict) -> dict:
    """One device as the table shows it: what it is called, its three-state agent, how many ports
    are open and the first eight of them, and how many findings name it, badged at its worst."""
    ports = _ports(device)
    named = rundata.device_findings(rd, device["id"])
    names = _names(device)
    return {
        "id": device["id"],
        "other": [ip for ip in _str_list(device, "ips") if ip != device["id"]],
        "name": names[0] if names else "",
        "vendor": _text(device, "vendor"), "role": _role_or_guess(device),
        "role_why": _unknown_reason(device),
        "agent": AGENT_LABELS[_agent_state(device)],
        "port_count": len(ports), "ports_shown": [_port_text(p) for p in ports[:PORTS_SHOWN]],
        "ports_more": max(len(ports) - PORTS_SHOWN, 0),
        "findings": len(named), "worst": _worst(named),
        "fragile": bool(device.get("fragile"))}


def _kept(device: dict, role: str, agent: str, needle: str) -> bool:
    """Whether a device survives all three filters; every one left empty passes, and an agent word
    that is not one of the three states simply names no device."""
    return ((not role or _role(device) == role)
            and (not agent or _agent_state(device) == agent)
            and (not needle or needle in _haystack(device)))


def _agent_info(device: dict) -> dict:
    """The agent register's own words about this device, as far as they go: an entry that names no
    OS shows a blank, not a guess."""
    wazuh = device.get("wazuh")
    info = wazuh if isinstance(wazuh, dict) else {}
    return {"id": _text(info, "id"), "name": _text(info, "name"), "os": _text(info, "os"),
            "status": agent_status_text(device) if info else "",   # NEXT 429 O2: unknown (<word>)
            "last_keepalive": _keepalive_text(info.get("last_keepalive")) if info else "",
            # other registrations on the same address: recent ones a re-enrol or DHCP left behind
            "others": [{"id": _text(a, "id"), "name": _text(a, "name"),
                        "status": _text(a, "status"),
                        "last_keepalive": _keepalive_text(a.get("last_keepalive"))}
                       for a in _dicts(info, "other_agents")],
            # FM1: registrations too dark to be this device's agent, kept as the address's history:
            # {name, status, last_keepalive}, printed as "address last used by agent <name>"
            "previous": [{"id": _text(a, "id"), "name": _text(a, "name"),
                          "status": _text(a, "status"),
                          "last_keepalive": _keepalive_text(a.get("last_keepalive"))}
                         for a in _dicts(device, "previous_agents")]}


def _dicts(item: dict, key: str) -> list[dict]:
    """A run file's list-of-records field: only the records survive."""
    values = item.get(key)
    return [v for v in values if isinstance(v, dict)] if isinstance(values, list) else []


def _smb(device: dict) -> dict | None:
    """The smb stage's (NetExec) fingerprint, or None when this run holds none for the device."""
    smb = device.get("smb")
    if not isinstance(smb, dict):
        return None
    return {"domain": _text(smb, "domain"), "os": _text(smb, "os"),
            "smbv1": smb.get("smbv1") is True, "null_auth": smb.get("null_auth") is True,
            "dc": smb.get("dc") is True}


def _http(device: dict) -> list[dict]:
    # `name` is the name a name-target's call answered for, pinned to this address (Task 6); a
    # service reached on the bare address has none, and shows none.
    return [{"port": _port(h), "url": _text(h, "url"),
             "status": h.get("status") if type(h.get("status")) is int else None,
             "title": _text(h, "title"), "webserver": _text(h, "webserver"),
             "tech": _str_list(h, "tech"), "name": _text(h, "name")}
            for h in _dicts(device, "http")]


def _tls_issues(device: dict) -> list[dict]:
    return [{"port": _port(i), "id": _text(i, "id"),
             "severity": _text(i, "severity"), "finding": _text(i, "finding"), "cve": _text(i, "cve")}
            for i in _dicts(device, "tls_issues")]


def _ssh(device: dict) -> list[dict]:
    return [{"port": _port(a), "software": _text(a, "software"),
             "fail": _str_list(a, "fail"),
             "warn": a.get("warn") if type(a.get("warn")) is int else 0,
             "cves": _str_list(a, "cves")} for a in _dicts(device, "ssh")]


def _cvss_score(cvss) -> float:
    """A CVSS as a number to sort by; a CVE with no score yet sorts as 0."""
    return float(cvss) if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) else 0.0


def _cves(rd: rundata.RunData, device_id: str, tier: str, base: str) -> dict | None:
    """Everything this run's CVE lookup decided about this device, as the CVEs panel shows it: one
    row per checked CVE — the confirmed, the likely, the distro-patched unverified and the ones a
    distro backport rules out alike, because the point of the panel is that nothing the lookup
    decided is hidden. In Task 2's order: a known-exploited CVE first whatever its tier, then the
    tier order, then CVSS. `tier` keeps one verdict's rows; a value that names no tier is the
    whole list, not an error. None for a run that wrote no vulns.json at all: a run that looked
    nothing up has decided nothing to list. A run whose file this reader cannot parse gets the panel
    with a sentence saying the results cannot be read — the run page's own warning, for one device —
    because unreadable is a different fact from not-looked-up, and a panel that hid itself would
    state the wrong one (`scanengine/vulns.py`: `UNREADABLE`). `base` is this device's own page URL,
    the one the chips hang `?tier=` off."""
    rows = load_vulns(rd.dir)
    if rows is UNREADABLE:
        return {"unreadable": True,
                "note": f"CVE results unreadable: {VULNS_JSON} could not be read"}
    if not isinstance(rows, list):        # no vulns.json: nothing was looked up, so nothing decided
        return None
    mine = [r for r in rows if r.get("device") == device_id]
    mine += [r for r in ruled_out_rows(load_ruled_out(rd.dir)) if r.get("device") == device_id]
    order = sorted(mine, key=lambda r: (not r.get("kev"), TIERS.index(_tier_of(r)),
                                        -_cvss_score(r.get("cvss")), str(r.get("cve"))))
    keep = order if tier not in TIERS else [r for r in order if _tier_of(r) == tier]
    kev_unlisted = kev_list_missing(load_kb_as_of(rd.dir))       # NEXT 374: KEV list missing, no "no" cell
    counts = {key: len(mine) if key == "all"
              else sum(1 for r in mine if _tier_of(r) == key) for key, _ in CVE_CHIPS}
    return {
        "tier": tier if tier in TIERS else "all", "kev_unlisted": kev_unlisted,
        "rows": [{"port": _port(r), "cve": _text(r, "cve"),
                  "cvss_label": cvss_label(r.get("cvss")), "kev": bool(r.get("kev")),
                  "tier": _tier_of(r), "tier_label": _tier_of(r).replace("_", " ").capitalize()}
                 for r in keep],
        # a chip's figure is this device's whole count for its verdict, so a filtered page still
        # says what each other chip would show
        "chips": [{"words": words, "count": counts[key],
                   "href": base if key == "all" else f"{base}?tier={key}"}
                  for key, words in CVE_CHIPS]}


def _web_carried(device: dict) -> dict:
    """{template: {carried_from, checked_in}} for matches copied from an earlier run (incremental
    web); an inventory from before it, or anything malformed, carries nothing."""
    raw = device.get("web_carried")
    if not isinstance(raw, dict):
        return {}
    return {t: {"carried_from": tag["carried_from"], "checked_in": tag.get("checked_in")
                or tag["carried_from"]}
            for t, tag in raw.items() if isinstance(t, str) and isinstance(tag, dict)
            and isinstance(tag.get("carried_from"), str)}


def _cdn_lines(device: dict) -> list[str]:
    """What a CDN's edge says about itself: one line per name that edge answered for, the same words
    the report's inventory row uses. An unlabelled device, and every inventory written before the
    edge table, has nothing to say."""
    if not _text(device, "cdn"):
        return []
    return [f"CDN edge for {n}" for n in _str_list(device, "cdn_names")]


def _detail(device: dict) -> dict:
    """One device as its own page shows it: everything the inventory holds about it, in the order
    the page tells it, with the fields an older inventory never wrote shown as nothing. The role is
    the one the table's own cell shows, the TTL's labelled guess included, so clicking a row never
    walks a reader off the hint the row gave them; the filters and their select keep reading `_role`,
    so a hinted device stays the unknown it is bucketed as."""
    ips = _str_list(device, "ips")
    return {
        "id": device["id"], "ips": ips or [device["id"]], "macs": _macs(device),
        "names": _names(device), "vendor": _text(device, "vendor"),
        "role": _role_or_guess(device), "role_why": _unknown_reason(device),
        "cdn": _text(device, "cdn"), "cdn_edges": _cdn_lines(device),
        "fragile": bool(device.get("fragile")), "smb_signing": _text(device, "smb_signing"),
        "agent": _agent_state(device), "agent_label": AGENT_LABELS[_agent_state(device)],
        "agent_info": _agent_info(device),
        "ports": [{"port": _port(p), "proto": _text(p, "proto"),
                   "service": _text(p, "service"), "product": _text(p, "product")}
                  for p in _ports(device)],
        "web": _str_list(device, "web"), "evidence": _str_list(device, "evidence"),
        "web_carried": _web_carried(device),
        "web_where": report.web_where(device),     # NEXT 335: where each check matched, as Appendix C says it
        # M5 stages; an inventory written before them holds none of these, and shows none
        "smb": _smb(device), "http": _http(device), "tls_issues": _tls_issues(device),
        "ssh": _ssh(device)}


def _when(state: dict) -> str:
    """A comparable run's start time as a date line; a run.json whose stamp we cannot read leaves
    the row undated rather than raising a 500 on a device's page."""
    try:
        return views.when(state.get("started"))
    except (TypeError, ValueError):
        return ""


def _match(devices: list[dict], device_id: str, macs: set[str]) -> dict | None:
    """The device in another run that is this one: the same MAC when this device shows one, its
    address when it does not. A device that shows a MAC is never matched on address alone — that is
    how a printer that moved reads as the printer having moved, and not as two devices."""
    for candidate in devices:
        if macs:
            if macs & set(_macs(candidate)):
                return candidate
        elif candidate["id"] == device_id:
            return candidate
    return None


def _history(c: Console, rd: rundata.RunData, device: dict) -> list[dict]:
    """This device in every run it can be compared with, newest first: seen at which addresses with
    what open, or not seen at all — which is as much of a fact as a port that has closed."""
    macs, device_id = set(_macs(device)), device["id"]
    rows = []
    for run_id in rundata.comparable_runs(c.runs_root, rd.site, rd.run_id):
        past = rundata.load_run(c.runs_root, rd.site, run_id, sites_root=c.sites_root)
        match = _match(_devices(past), device_id, macs) if past is not None else None
        rows.append({
            "run_id": run_id, "seen": match is not None,
            "when": _when(past.state) if past is not None else "",
            "ids": _str_list(match, "ips") if match is not None else [],
            "ports": [_port_text(p) for p in _ports(match)] if match is not None else []})
    return rows


def _find(rd: rundata.RunData, device_id: str) -> dict | None:
    """The device this address belongs to, by its id or by any other address it was merged under:
    opening a merged device's second address opens the device, rather than a 404."""
    for device in _devices(rd):
        if device["id"] == device_id or device_id in _str_list(device, "ips"):
            return device
    return None


@router.get("/runs/{site}/{run_id}/hosts")
def hosts_table(request: Request, site: str, run_id: str, role: str = "", agent: str = "",
                q: str = ""):
    """One row per device this run saw. The role select holds the roles this run assigned, the
    agent select the three states, and `q` searches addresses, names, vendors and product
    strings; the counts line always says how many rows are shown out of how many there are.
    A site with no SIEM has no agent column, so its agent filter is dropped before the rows are
    kept: a query string can still carry one, but nothing on the page can offer it or clear it."""
    c = console(request)
    rd = _run(c, site, run_id)
    if _versions_held(c, site, run_id, rd):         # NEXT 255 r4 SHOULD-2: the notice in place of the table
        return held_page(c, request, site, run_id, rd, "Devices")
    siem = _siem_configured(c, site)
    devices = _devices(rd)
    needle = q.strip().lower()
    agent = agent if siem else ""            # no column to filter, so no filter either
    kept = [d for d in devices if _kept(d, role, agent, needle)]
    return c.render(request, "hosts.html", {
        "site": site, "run_id": run_id, "run": rd.state, **views.run_notice(rd.state),
        "rows": [_row(rd, d) for d in kept], "total": len(devices),
        # review 9f8e272a NIT-1: the options show words (role_words), so they are in the order of their words; the value stays the id
        "roles": sorted({_role(d) for d in devices}, key=lambda r: (role_word(r).casefold(), r)),
        "agents": AGENT_STATES, "agent_labels": AGENT_LABELS,
        "role": role, "agent": agent, "q": q, "siem_configured": siem,
        "filters_on": bool(role or agent or needle),
        "coverage": rundata.kpis(rd)})


def _fragile_why(c: Console, site: str, state, device: dict) -> str | None:
    """Why the page's device is fragile (DQ2): the site's own scope.fragile, or the scanner's
    signature and why (report.fragile_reason, the report's rule). None for a device that is not
    fragile, and for one neither list explains (the page says the reason was not recorded). A site
    that will not load lists nothing, so the scanner's reason is the one shown, as on the
    unclassified page."""
    if not device.get("fragile"):
        return None
    try:
        nets = load_site(site, c.sites_root).scope().fragile
    except (SiteError, OSError, ValueError):
        nets = ()
    got = state.get("auto_fragile") if isinstance(state, dict) else None
    return report.fragile_reason(got, nets, _str_list(device, "ips") or [device["id"]])


HELD_CVES = {"unreadable": True, "note": "CVE results wait until the stop is confirmed"}


def held_page(c: Console, request: Request, site: str, run_id: str, rd: rundata.RunData, what: str):
    """NEXT 255 review 2f6613f0 r4 SHOULD-2 (pen ruling b): a page held while a Stop in versions is held shows only the notice."""
    from app.web_runs import HELD_NOTICE
    return c.render(request, "held.html", {"site": site, "run_id": run_id, "run": rd.state, "what": what,
                                           "notice": HELD_NOTICE})


def _versions_held(c: Console, site: str, run_id: str, rd: rundata.RunData) -> bool:
    """NEXT 255 [SAFETY: the Stop path] (review cc5b300f): the feed's hold, for this page. With the versions stage stopped,
    nothing it kept is shown until the Stop is done and confirmed: run.json not yet "stopped" (a Stop still out, a window end),
    the stop-not-confirmed marker, or on loopback this console's own stop of this run out or failed (web_ui._stop_held)."""
    from app.web_runs import versions_held          # the one shared check (review 2f6613f0 r4 SHOULD-2)
    return versions_held(c, site, run_id, rd.state, rd.dir)


@router.get("/runs/{site}/{run_id}/hosts/{device_id}")
def host_page(request: Request, site: str, run_id: str, device_id: str, tier: str = ""):
    """One device: its identity, its agent (or either of the two reasons it may not have one) on a
    site that has a SIEM, its ports, the CVEs this run checked against it with the verdict each
    one earned (`?tier=` keeps one verdict's rows; anything else, nothing included, is the whole
    list), the web templates that hit it, the findings that name it, the evidence behind its
    identity, and its history in the runs of this site it can be compared with. A service the run
    reached by a name says which, and a device its own answers labelled a CDN's edge says what it
    is an edge for."""
    c = console(request)
    if parse_ipv4(device_id) is None:
        raise HTTPException(status_code=404,
                            detail=f"{device_id} is not an address this console can name")
    rd = _run(c, site, run_id)
    device = _find(rd, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail=f"this run saw no device at {device_id}")
    held = _versions_held(c, site, run_id, rd)
    detail = _detail(device)
    findings = rundata.device_findings(rd, device["id"])
    if held:
        # review cc5b300f: while the Stop is held, as the feed holds it, no product, no CVE row and no finding whose rule reads
        # a product or a CVE row (feedview._rules_without_products: fails closed)
        # review fb8f15f0 SHOULD-2: and no name, no service name (-sV's), no role a held rule gives (MUST-A2) and no identity
        # evidence (a merge's reason can quote a name or a certificate)
        from app.feedview import _rules_without_products
        safe, safe_roles = _rules_without_products(c.sites_root, site)
        detail["ports"] = [{**p, "product": None, "service": None} for p in detail["ports"]]
        detail["names"] = []
        detail["evidence"] = []
        detail["smb_signing"] = None               # review 2f6613f0 r4: versions' smb2-security-mode while smb is stopped
        if _role(device) not in safe_roles:
            detail["role"] = "unknown"                 # as the feed shows it while its role patch is held
        findings = [f for f in findings if f.get("rule") in safe]
    return c.render(request, "host.html", {
        "site": site, "run_id": run_id, "run": rd.state, "device": detail,
        "fragile_why": _fragile_why(c, site, rd.state, device),
        **views.run_notice(rd.state), "siem_configured": _siem_configured(c, site),
        "cves": HELD_CVES if held else _cves(rd, device["id"], tier, f"/runs/{site}/{run_id}/hosts/{device['id']}"),
        "findings": [{"severity": _text(f, "severity") or "unknown", "rule": _text(f, "rule"),
                      "title": _text(f, "title"), "action": _text(f, "action"),
                      "evidence": _str_list(f, "evidence")}
                     for f in findings],
        "history": _history(c, rd, device)})
