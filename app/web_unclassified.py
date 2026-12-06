"""The unclassified-device page: the devices one run gave no role to, and what to write for each.

The page reads the run through app/rundata.py and works its rows out on every request, so it cannot
fall out of step with /ui Devices. Which devices appear is the no-role answer — `scanengine/unclassified.py` and this page both ask
`scanengine/roles.py`: `role`, one rule rather than two restatements of it — and every address,
hardware address, vendor, name and open port on a row is the same field of the same
`inventory.json` /ui Devices prints. Nothing here writes, launches
or caches: a suggestion is a candidate for a person to paste, never a role the console acts on, and
no product file is ever opened for writing.

Each device is followed by its own suggestions, most specific answer first, as
`scanengine/unclassified.py` computes them from the role layer this run's roles came from —
`config/rules.yml` with this site's own `rules.yml` on top, the way `scanengine/analyse.py` reads
them — and printed as the lines that paste is, so what the page shows is what parses. A site layer
that will not read costs only its own suggestions: the shipped layer still answers, because a file
someone is mid-way through editing is not a reason to say nothing at all.

Below the rows the page names the two files that answer an unknown, as the paths a person edits
them at: the site's `rules.yml`, and `scope.fragile` for a host that must not be probed and will
therefore stay unnamed. Neither file is opened for writing here, and neither is changed: this page
explains a run and touches nothing in it.

Site and run id are checked before the disk is touched, as everywhere else in the console, and
every string a row shows — a vendor from an OUI lookup, a product off a banner, a name a probe
answered with — is text a tool parsed and is escaped by the template.
"""
import yaml
from fastapi import APIRouter, HTTPException, Request

from app import rundata, views
from app.console import Console, console
from scanengine import report, roles as role_rules, rules, unclassified
from scanengine.site import SiteError, load_site

router = APIRouter()

# The file a suggestion is pasted into, named on the page as `sites/<site>/rules.yml`.
# `scope.fragile` is only ever named in the template: this page reads one of these two and writes
# neither, so the other one has no key here.
RULES_FILE = "rules.yml"


def _run(c: Console, site: str, run_id: str) -> rundata.RunData:
    """The run's files, or a 404: a name that cannot be one, no folder, an unreadable run.json."""
    rd = rundata.load_run(c.runs_root, site, run_id, sites_root=c.sites_root)
    if rd is None:
        raise HTTPException(status_code=404, detail=f"no run {site}/{run_id} on record")
    return rd


def _roles(c: Console, site: str) -> list[rules.RoleRule]:
    """The layer the suggestions are read from: the product's rules with this site's own on top, the
    two layers analyse assigns roles off, so a suggestion is offered from the rules a paste joins.
    A site file that is not there, or is not YAML yet, costs only its own suggestions; with no
    product layer either there is nothing to suggest, and the page says only what is open."""
    own = c.sites_root / site / RULES_FILE
    try:
        got = rules.load_layers(rundata.PRODUCT_RULES, own if own.is_file() else None)
    except (OSError, ValueError, yaml.YAMLError):      # a site layer that will not read
        try:
            got = rules.load(rundata.PRODUCT_RULES)
        except (OSError, ValueError, yaml.YAMLError):  # no product rules to ask either
            return []
    return got.roles


def _text(item: dict, key: str) -> str:
    """A run file's string field, or "": a device may hold a null, a list or nothing at all."""
    value = item.get(key)
    return value if isinstance(value, str) else ""


def _str_list(item: dict, key: str) -> list[str]:
    """A run file's list-of-strings field, junk and all: only the strings survive."""
    values = item.get(key)
    return [v for v in values if isinstance(v, str)] if isinstance(values, list) else []


def _devices(rd: rundata.RunData) -> list[dict]:
    """The run's devices in the order the inventory holds them, minus anything that is not a device
    with an address — the same list /ui Devices builds its rows from."""
    return [d for d in rd.devices if isinstance(d, dict) and isinstance(d.get("id"), str)]


def _names(device: dict) -> list[str]:
    """Every name this run has for the device, netbios first, then rdp, then the TLS names: the
    order, and the fields, the feed reads them in."""
    names = device.get("names")
    if not isinstance(names, dict):
        return []
    got = [names.get("netbios"), names.get("rdp")]
    got += _str_list(names, "tls")
    return [n for n in got if isinstance(n, str) and n]


def _macs(device: dict) -> list[str]:
    """Hardware addresses, lower-cased, as the feed reads them: a device is not a
    different device because a tool printed capitals."""
    return [m.lower() for m in _str_list(device, "macs")]


def _ports(device: dict) -> list[dict]:
    """The open ports as this run recorded them: which port, over which protocol, the service named
    for it, and the product string when one was read off it."""
    ports = device.get("ports")
    if not isinstance(ports, list):
        return []
    return [{"port": p.get("port", "?"), "proto": _text(p, "proto"), "service": _text(p, "service"),
             "product": _text(p, "product")} for p in ports if isinstance(p, dict)]


def _auto(c: Console, site: str, state) -> frozenset:
    """The addresses this run's scanner judged fragile that the site's own scope.fragile does not
    list (report.auto_only, as the report's section reads them): their advice says so and never
    offers scope.fragile. A site that will not load lists nothing, so every auto address counts."""
    got = state.get("auto_fragile") if isinstance(state, dict) else None
    try:
        nets = load_site(site, c.sites_root).scope().fragile
    except (SiteError, OSError, ValueError):
        nets = ()
    return report.auto_only(got, nets)


def _block(device: dict, roles: list[rules.RoleRule], auto: frozenset = frozenset(),
           ports_checked: bool = False) -> dict:
    """One unclassified device as the page shows it: what it answers for, what is open on it, then
    its own suggestions and the block they paste as. `stub` is empty for a device nothing can be
    suggested for, which the template prints as no block rather than as an empty heading."""
    suggestions = unclassified.suggest(device, roles, auto)
    return {"id": device["id"], "ips": _str_list(device, "ips") or [device["id"]],
            "macs": _macs(device), "names": _names(device), "vendor": _text(device, "vendor"),
            "fragile": bool(device.get("fragile")), "ports": _ports(device),
            "why": role_rules.unknown_reason(device, ports_checked),
            "suggestions": [{"role": s["role"], "evidence": s["evidence"],
                             "because": s["because"]} for s in suggestions],
            "stub": unclassified.site_rule_stub(suggestions)}


@router.get("/runs/{site}/{run_id}/unclassified")
def unclassified_page(request: Request, site: str, run_id: str):
    """One block per device this run gave no role to, in inventory order, each with its own
    suggestions beside it; a run whose every device has a role says so and prints no table. The
    devices listed are the ones /ui Devices shows with no role, chosen off the same inventory by the
    same rule (scanengine/roles.py), so the two cannot give a reader two answers about one run."""
    c = console(request)
    rd = _run(c, site, run_id)
    from app.web_runs import HELD_NOTICE, versions_held      # the one shared check (review 2f6613f0 r4 SHOULD-2)
    if versions_held(c, site, run_id, rd.state, rd.dir):     # NEXT 255 r5 MUST: the notice in place of the blocks
        return c.render(request, "held.html", {"site": site, "run_id": run_id, "run": rd.state, "what": "Unknowns",
                                               "notice": HELD_NOTICE})
    devices = _devices(rd)
    role_list = _roles(c, site)
    auto = _auto(c, site, rd.state)
    unknown = unclassified.unknown(devices)
    # NEXT 496 r1: the run's own ports stage decides whether an empty port list proves anything
    ports_checked = role_rules.ports_were_checked(rd.state.get("state"), rd.state.get("stages"))
    reason_counts = role_rules.unknown_reason_counts(unknown, ports_checked)
    return c.render(request, "unclassified.html", {
        "site": site, "run_id": run_id, "run": rd.state, **views.run_notice(rd.state),
        "rows": [_block(d, role_list, auto, ports_checked) for d in unknown],
        "reason_counts": reason_counts,
        # NEXT 496 r1: how many of the unknowns a proven reason covers (an unproven empty port
        # list gets none); the template says so rather than implying the rows sum to the total
        "reason_total": sum(n for _, n in reason_counts),
        "total": len(devices)})
