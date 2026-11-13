"""The new-scan page: pick a site, an engagement, a range and stages, and start the run.

The page checks what the CLI checks — the site loads, the engagement is in window and covers the
range and profile, the range sits inside the site scope and leaves targets — using the engine's
own functions, so a refusal here says what the CLI would have said, before a run folder or a
child process exists. The engine re-checks everything anyway (spec §7 "M2 decisions").

STAGE_ORDER and profiles.yml: the app must not import the engine's pipeline — it pulls in
`scanengine.guard`, and the app only ever launches the CLI — so the stage names are mirrored
here (scanengine/pipeline.py defines the same tuple; keep them in sync) and the profiles file is
read directly, the way the CLI's own `run` command reads it."""
import ipaddress
from datetime import datetime
from pathlib import Path

import yaml
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from app.console import Console, console
from app.manager import RunInProgress, ScanRequest
from app.security import check_token
from scanengine.engagement import Engagement, EngagementError
from scanengine.engagement import check as engagement_check, load_engagement
from scanengine.run import local_ips
from scanengine.site import Site, SiteError, load_site

router = APIRouter()

REPO_ROOT = Path(__file__).resolve().parents[1]
PROFILES_FILE = REPO_ROOT / "config" / "profiles.yml"
# The same tuple scanengine/pipeline.py defines; see the docstring for why it is copied here.
STAGE_ORDER = ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh")
PREVIEW_LIST_LIMIT = 1024          # a wider range than this is counted, not listed host by host
PREVIEW_NAMED = 8                  # excluded addresses named on the line before "… N more"


def _profiles() -> dict:
    """config/profiles.yml as a dict; unreadable means no known profiles, not a 500."""
    try:
        doc = yaml.safe_load(PROFILES_FILE.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _profile_stages(profile: str) -> list[str]:
    """The stages one profile selects, as stage checkboxes on a first render of the form."""
    entry = _profiles().get(profile)
    stages = entry.get("stages", []) if isinstance(entry, dict) else []
    return [s for s in stages if s in STAGE_ORDER]


def _sites(c: Console) -> tuple[list[Site], list[dict]]:
    """Loadable sites for the selector, and the folders that will not load with the reason why."""
    loadable, broken = [], []
    for name in c.site_names():
        try:
            loadable.append(load_site(name, c.sites_root))
        except (SiteError, OSError) as exc:      # a bad site is a listed line, never a 500
            broken.append({"site": name, "error": str(exc)})
    return loadable, broken


def _engagements(site: Site, now: datetime) -> list[dict]:
    """One entry per engagement file, newest id first. The check runs over the engagement's own
    first range and profile, so what marks it not selectable is its window or a changed scope —
    never the half-filled form. `problems` are the engine's own lines, shown as written."""
    out = []
    d = site.engagements_dir()
    files = sorted(d.glob("*.yml"), reverse=True) if d.is_dir() else []
    for f in files:
        try:
            eng = load_engagement(site, f.stem)
        except EngagementError as exc:
            out.append({"id": f.stem, "selectable": False, "profiles": [], "ranges": [],
                        "problems": [str(exc)]})
            continue
        problems = engagement_check(eng, site, eng.ranges[0], eng.profiles[0], now=now)
        out.append({"id": eng.id, "selectable": not problems, "profiles": list(eng.profiles),
                    "ranges": list(eng.ranges), "problems": problems})
    return out


def _preview(site: Site, range_text: str) -> dict:
    """The preview line for a range: how many targets the scan would have, and who is left out —
    deny addresses, this machine's own addresses, and fragile hosts marked ports-only."""
    try:
        net = ipaddress.IPv4Network(range_text)
    except ValueError:
        return {"text": f"{range_text} is not an IPv4 CIDR", "lines": []}
    scope = site.scope()
    mine = local_ips()
    try:
        hosts = scope.hosts(str(net), exclude=mine)
    except ValueError as exc:                    # outside allow, or a range spanning two blocks
        return {"text": str(exc), "lines": []}
    text = f"{len(hosts)} in-scope target{'s' if len(hosts) != 1 else ''} in {net}"
    if net.num_addresses > PREVIEW_LIST_LIMIT:
        return {"text": text, "lines": ["too wide a range to list the excluded addresses"]}
    denied, own, fragile = [], [], []
    for addr in net.hosts():                     # the order the run itself would drop them in
        ip = str(addr)
        if ip in mine:
            own.append(ip)
        elif any(addr in d for d in scope.deny):
            denied.append(ip)
        elif scope.is_fragile(ip):
            fragile.append(ip)

    def named(label: str, ips: list[str], tail: str = "") -> str:
        shown = ", ".join(ips[:PREVIEW_NAMED])
        rest = f" … {len(ips) - PREVIEW_NAMED} more" if len(ips) > PREVIEW_NAMED else ""
        return f"{label}: {shown}{rest}{tail}"

    lines = []
    if denied:
        lines.append(named("excluded, scope.deny", denied))
    if own:
        lines.append(named("excluded, this machine", own))
    if fragile:
        lines.append(named("ports only, fragile", fragile))
    return {"text": text, "lines": lines}


def _render(request: Request, status_code: int, *, site_name: str, site: Site | None,
            engagements: list[dict], profiles: list[str], values: dict,
            errors: list[str], running: dict | None = None):
    """The whole page, from the values the caller holds: a fresh GET and a refused POST render
    the same form, the POST with its errors on top and what the user typed kept in the fields."""
    c = console(request)
    loadable, broken = _sites(c)
    return c.render(request, "new_scan.html", {
        "sites": loadable, "broken": broken, "site_name": site_name, "site": site,
        "engagements": engagements, "profiles": profiles,
        "stage_options": [{"name": s, "checked": s in values["stages"]} for s in STAGE_ORDER],
        "preview": _preview(site, values["range"])
                   if site is not None and values["range"] else None,
        "values": values,
        "show_baseline": site is not None and site.baseline_file is not None,
        # the analyst box only for a site that has one; a site without one skips the stage anyway
        "show_analyst": site is not None and site.analyst is not None,
        "errors": errors, "running": running,
    }, status_code)


@router.get("/scans/new")
def new_scan(request: Request, site: str = ""):
    """The form as it first opens: everything about the chosen site is read live, and a site
    query naming a site that will not load is an error line, not a crash."""
    c = console(request)
    now = datetime.now().astimezone()
    errors: list[str] = []
    chosen: Site | None = None
    if site:
        try:
            chosen = load_site(site, c.sites_root)
        except (SiteError, OSError) as exc:
            errors.append(str(exc))
    engagements = _engagements(chosen, now) if chosen is not None else []
    ready = next((e for e in engagements if e["selectable"]), None)
    profile = ready["profiles"][0] if ready is not None else ""
    return _render(request, 200, site_name=site, site=chosen, engagements=engagements,
                   profiles=ready["profiles"] if ready is not None else [],
                   values={"engagement": ready["id"] if ready is not None else "",
                           "range": ready["ranges"][0] if ready is not None else "",
                           "profile": profile, "stages": _profile_stages(profile),
                           "baseline": True, "analyst": True, "full_web": False},
                   errors=errors)


@router.post("/scans")
def create_scan(request: Request, token: str = Form(default=""), site: str = Form(default=""),
                engagement: str = Form(default=""), range: str = Form(default=""),
                profile: str = Form(default=""), stages: list[str] = Form(default_factory=list),
                baseline: str | None = Form(default=None),
                analyst: str | None = Form(default=None),
                full_web: str | None = Form(default=None)):
    """Check every promise the form makes, then hand the manager a command line to launch.

    Every problem is a line for the re-rendered form and nothing is launched; the CLI would
    refuse the same way, later and in a log file nobody is watching."""
    c = console(request)
    check_token(c, token)
    now = datetime.now().astimezone()
    errors: list[str] = []
    chosen: Site | None = None
    try:
        chosen = load_site(site, c.sites_root)
    except (SiteError, OSError) as exc:
        errors.append(str(exc))
    eng: Engagement | None = None
    if chosen is not None:
        try:
            eng = load_engagement(chosen, engagement)
        except EngagementError as exc:
            errors.append(str(exc))
    if eng is not None:
        errors.extend(engagement_check(eng, chosen, range, profile, now=now))
        profiles = list(eng.profiles)
    else:
        profiles = []
    known = _profiles()
    if profile not in known:                     # the CLI would KeyError on an unknown one
        errors.append(f"profile {profile!r} is not a known profile "
                      f"(choose {' or '.join(sorted(known))})")
    chosen_stages = list(stages)
    for s in [s for s in chosen_stages if s not in STAGE_ORDER]:
        errors.append(f"unknown stage {s!r}; choose from {', '.join(STAGE_ORDER)}")
    if not chosen_stages:
        errors.append("choose at least one stage: " + ", ".join(STAGE_ORDER))
    if chosen is not None:
        try:
            targets = chosen.scope().hosts(range, exclude=local_ips())
        except ValueError as exc:
            errors.append(str(exc))
        else:
            if not targets:
                errors.append("no in-scope addresses in that range")

    def re_render(status_code: int, running: dict | None = None):
        return _render(request, status_code, site_name=site, site=chosen,
                       engagements=_engagements(chosen, now) if chosen is not None else [],
                       profiles=profiles,
                       values={"engagement": engagement, "range": range, "profile": profile,
                               "stages": chosen_stages, "baseline": baseline is not None,
                               "analyst": analyst is not None, "full_web": full_web is not None},
                       errors=errors, running=running)

    if errors:
        return re_render(400)
    if c.manager is None:
        errors.append("this console has no scan manager, so it cannot start a run")
        return re_render(400)
    try:
        site_name, run_id = c.manager.start(ScanRequest(
            site=site, engagement=engagement, range=range, profile=profile,
            stages=chosen_stages, baseline=baseline is not None,
            # an unticked box posts nothing, so absent means off — but only where a box was shown
            analyst=analyst is not None or chosen is None or chosen.analyst is None,
            full_web=full_web is not None))
    except RunInProgress as exc:
        return re_render(409, running={"site": exc.site, "run_id": exc.run_id,
                                       "link": f"/runs/{exc.site}/{exc.run_id}"})
    return RedirectResponse(url=f"/runs/{site_name}/{run_id}", status_code=303)
