"""The new-scan page: pick a site, an engagement, a range, hostnames and stages, start the run.

The page checks what the CLI checks — the site loads, the engagement is in window and covers the
range, every typed hostname and the profile, the range sits inside the site scope and leaves
targets, the stages the form selected are ones the chosen profile runs, and this host can run
them — using the engine's own functions, so a refusal here says what the CLI would have said,
before a run folder or a child process exists.
The engine re-checks everything anyway (spec §7 "M2 decisions").

STAGE_ORDER and profiles.yml: the app must not import the engine's pipeline — it pulls in
`scanengine.guard`, and the app only ever launches the CLI — so the stage names are mirrored
here (scanengine/pipeline.py defines the same tuple; keep them in sync) and the profiles file is
read through the engine's own loader, `engagement.load_profiles`, so a profile the CLI would refuse
is refused here as well. The one guard answer the form needs, whether the fragile tiers are on
(`_tiers_on`), is a function-level import of that module, not the pipeline: the tiers are on
since T11; while they are off (shadow mode) there is no `fragile` stage, so the form offers no box for it (NEXT 343 T8 review r0 MF-2,
spec v6 §5.4)."""
import ipaddress
import logging
import threading
import time
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from app.console import Console, console
from app.manager import RunInProgress, ScanRequest, ToolLeftRunning
from app.security import check_token
from scanengine.authority import effective_time_budget
from app.web_scopelists import panel as scope_lists_panel
from scanengine import authorisation, doctor, tools, vulns
from scanengine import exceptions as site_exceptions
from scanengine.engagement import EID_RE, Engagement, EngagementError
from scanengine.engagement import check as engagement_check, load_engagement
from scanengine.engagement import load_profiles, stage_problems
from scanengine.engagement import ProfileError
from scanengine.hostscope import split_hosts
from scanengine.run import attached_links, local_ips
from scanengine.scope import link_edges
from scanengine.site import NAME_RE, SCOPE_FILES, Site, SiteError, load_site

router = APIRouter()

REPO_ROOT = Path(__file__).resolve().parents[1]
PROFILES_FILE = REPO_ROOT / "config" / "profiles.yml"
# The same tuple scanengine/pipeline.py defines; see the docstring for why it is copied here.
STAGE_ORDER = ("discover", "ports", "versions", "smb", "winreg", "web", "login", "tls", "ssh",
               "fragile", "wazuh")
PREVIEW_LIST_LIMIT = 1024          # a wider range than this is counted, not listed host by host
LOG = logging.getLogger("scan-console.scans")
# a refusal with no run to link (pen xhigh R3, MINOR-2): a SlotBusy, or another console's marker
# before its engine has a run folder; this console's own call before its run folder is the same
# 409 in other words (X NIT-5)
ANOTHER_CONSOLE = "another console's scan is starting: one scan at a time"
A_SCAN_STARTING = "a scan is starting: one scan at a time"
START_FAILED = "the scan could not be started: see the console's log"
PREVIEW_NAMED = 8                  # excluded addresses named on the line before "… N more"


def _profiles() -> dict:
    """config/profiles.yml as a dict, through the engine's own loader so a profile the CLI would
    refuse (a bad `extra_ports`, AI1) is refused here too; unreadable or invalid means no known
    profiles, which the form shows as its own error line, never as a 500."""
    try:
        return load_profiles(PROFILES_FILE)
    except (OSError, ProfileError):                 # ProfileError covers an unreadable file too
        return {}


def _tiers_on() -> bool:
    """Whether the fragile tiers are on, read through the guard (the module that owns tiers.FRAGILE_TIERS_ON; imported here,
    not at the top, so the console module keeps its own import graph). While they are off there is no `fragile` stage
    (NEXT 343 T8 review r0 MF-2, spec v6 §5.4), so the form offers no box for it and a stale POST naming it plans none."""
    from scanengine.guard import tiers_on
    return tiers_on()


def _shown_stages() -> list[str]:
    """The stage names the form may offer now: STAGE_ORDER, without `fragile` while the tiers are off."""
    return [s for s in STAGE_ORDER if s != "fragile" or _tiers_on()]


def _profile_stages(profile: str) -> list[str]:
    """The stages one profile selects, as stage checkboxes on a first render of the form."""
    entry = _profiles().get(profile)
    stages = entry.get("stages", []) if isinstance(entry, dict) else []
    return [s for s in stages if s in _shown_stages()]


def _default_stages(profile: str, cred_methods: tuple[str, ...] = ()) -> list[str]:
    """What the form ticks when it opens for this profile.

    `winreg` is left out unless the chosen engagement's `credentialed:` clause carries the method
    it logs in with (`scanengine.cli.CRED_METHOD`): the console always hands the ticked stages to
    the engine as `--stages` (app/manager.py), and the engine reads a winreg there as an ask, so a
    default that ticked it would refuse every standard run on an engagement written before the
    clause existed (must-fix 1). The box stays offered (`_profile_stages`), just not ticked."""
    from scanengine.cli import CREDENTIALED_STAGE, CRED_METHOD   # the engine's own names, once
    return [s for s in _profile_stages(profile)
            if s != CREDENTIALED_STAGE or CRED_METHOD in cred_methods]


def _stage_options(profile: str, checked: list[str]) -> list[dict]:
    """One checkbox per stage for the profile this page is rendered for (SAFE1 follow-up): a stage
    that profile does not run is `allowed: False`, which the template shows disabled and unticked,
    decided by the engine's own `stage_problems`, so the page greys out exactly what a POST and
    `scan run` would refuse. An unknown profile (no engagement yet, or a broken profiles.yml)
    disables nothing here: that profile is its own error line, and the POST refuses it anyway."""
    known = _profiles()
    def allowed(stage: str) -> bool:
        return profile not in known or not stage_problems(known, profile, [stage])
    return [{"name": s, "allowed": allowed(s), "checked": s in checked and allowed(s)}
            for s in _shown_stages()]


# A site folder that will not load is listed by its name and one of these fixed sentences. The engine's
# own text is never shown: every SiteError starts with the absolute site.yml (or scope file) path, and a
# setting's value can be an address or a credential's path (NEXT 582, "no path, address or secret in page
# text"). The full text goes to the console log, where the place a sentence points has the detail.
SITE_UNREADABLE = "its site.yml cannot be read; the console's log has the detail"
SITE_OR_SCOPE_UNUSABLE = ("its site.yml or one of its scope files cannot be used; the console's log "
                          "has the detail")
SCOPE_UNREADABLE = "this site's scope files cannot be read; the console's log has the detail"


def _engagement_reason(eid: str, exc: Exception) -> str:
    """The plain words an engagement that will not load is named with, never its exception's text.

    The loader prefixes its load errors with the file's absolute path (and a value in the file can be
    a path or an address), so the family is read from the words after that prefix. The id is echoed
    only when it is a valid engagement id; an empty one is "none chosen" and an invalid one is not
    repeated (it can be a path). The raw text goes to the console log (NEXT 582)."""
    text = str(exc)
    if text.startswith("/") and ": " in text:    # the loader's own "<file>: " prefix
        text = text.split(": ", 1)[1]
    if not isinstance(eid, str) or not eid:
        return "no engagement was chosen"
    if not EID_RE.fullmatch(eid):
        return "the engagement id is not valid; choose an engagement from the list"
    if "not found" in text:
        return f"engagement {eid!r}: its approval file is missing"
    if "edited after approval" in text:
        return f"engagement {eid!r}: it was edited after approval; write a new engagement"
    return f"engagement {eid!r}: its approval file cannot be used; the console's log has the detail"


def _site_reason(name: str, sites_root: Path, exc: Exception) -> str:
    """The plain words a site folder that will not load is listed with, never its exception's text.

    Which file is missing is read from the disk, not from the message; a SiteError whose file is all
    there is classified by the setting the loader names (a fixed field word), and anything else is the
    generic sentence. A name that is not a site name is said so without touching the disk."""
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        return "its folder name is not a valid site name"
    d = sites_root / name
    if not d.is_dir():
        return "its folder is missing"
    if not (d / "site.yml").is_file():
        return "its site.yml is missing"
    for fname in SCOPE_FILES:
        if not (d / fname).is_file():
            return f"its {fname} is missing"
    if isinstance(exc, OSError):                 # the file is there but could not be read
        return SITE_UNREADABLE
    text = str(exc)
    if text.startswith("/") and ": " in text:    # the loader's own "<file>: " prefix, not the setting's words
        text = text.split(": ", 1)[1]
    if "missing required key" in text:
        return "its site.yml is missing a required setting"
    if "timezone" in text:
        return "its site.yml names an invalid timezone"
    if "siem" in text:
        return "its site.yml has a SIEM setting the scanner cannot use"
    if "report." in text or "report must be" in text:
        return "its site.yml has a report setting the scanner cannot use"
    return SITE_OR_SCOPE_UNUSABLE


def _sites(c: Console) -> tuple[list[Site], list[dict]]:
    """Loadable sites for the selector, and the folders that will not load with the reason why."""
    loadable, broken = [], []
    for name in c.site_names():
        try:
            loadable.append(load_site(name, c.sites_root))
        except (SiteError, OSError) as exc:      # a bad site is a listed line, never a 500
            LOG.warning("site %r cannot be scanned: %s", name, exc)
            broken.append({"site": name, "error": _site_reason(name, c.sites_root, exc)})
    return loadable, broken


def _engagements(site: Site, now: datetime) -> list[dict]:
    """One entry per engagement file, newest id first. The check asks only whether the approval
    itself stands — its window, its first profile, the scope hash — given no range and no host to
    judge, so an approval of hostnames and no range is not answered by reading `ranges[0]`. What
    marks one not selectable is its window, its profiles or a changed scope, never the half-filled
    form. `problems` are the engine's own check lines, shown as written; a file that will not load
    is one fixed sentence, the raw error going to the console log (NEXT 582)."""
    out = []
    d = site.engagements_dir()
    files = sorted(d.glob("*.yml"), reverse=True) if d.is_dir() else []
    for f in files:
        try:
            eng = load_engagement(site, f.stem)
        except (EngagementError, UnicodeDecodeError, OSError) as exc:
            LOG.warning("engagement %s of site %s cannot be read: %s", f.stem, site.name, exc)
            out.append({"id": f.stem, "selectable": False, "profiles": [], "ranges": [],
                        "hosts": [], "problems": [_engagement_reason(f.stem, exc)]})
            continue
        # no needs_credentialed: this judges the approval itself, not a stage somebody named
        problems = engagement_check(eng, site, None, eng.profiles[0], now=now)
        out.append({"id": eng.id, "selectable": not problems, "profiles": list(eng.profiles),
                    "ranges": list(eng.ranges), "hosts": list(eng.hosts), "problems": problems,
                    # what the form's stage defaults may include (must-fix 1): winreg only when
                    # the clause carries the method it needs
                    "cred_methods": (tuple(eng.credentialed.methods)
                                     if eng.credentialed is not None else ())})
    return out


def _target_problems(eng: Engagement, site: Site, range_text: str, profile: str,
                     now: datetime, names: list[str],
                     needs_credentialed: str | None = None) -> list[str]:
    """Every reason this approval does not cover what the form posted to scan: the range once,
    then one host check per hostname — the same checks `scan run` runs, and it says a line the
    first time only, so a refusal here reads like the CLI's own. An empty range is no range to
    check: an approval of names alone carries none, and a names-only run has no addresses.
    `needs_credentialed` is the method a stage the form ticked logs in with, judged exactly as
    `scan run` judges a typed one (must-fix 1)."""
    target = range_text or None
    problems = engagement_check(eng, site, target, profile, now=now,
                                needs_credentialed=needs_credentialed)
    for name in names:
        problems += [p for p in engagement_check(eng, site, target, profile, now=now, host=name,
                                                 needs_credentialed=needs_credentialed)
                     if p not in problems]                    # the shared lines are said once
    return problems


def _preview(site: Site, range_text: str) -> dict:
    """The preview line for a range: how many targets the scan would have, and who is left out —
    deny addresses, this machine's own addresses, and fragile hosts marked ports-only."""
    try:
        net = ipaddress.IPv4Network(range_text)
    except ValueError:
        return {"text": f"{range_text} is not an IPv4 CIDR", "lines": []}
    try:
        scope = site.scope()                     # read again: a scope file can change under a loaded site
    except (ValueError, OSError) as exc:         # its own line starts with the file's path: plain words here
        LOG.warning("site %r scope cannot be read: %s", site.name, exc)
        return {"text": SCOPE_UNREADABLE, "lines": []}
    try:
        mine = local_ips()                       # NEXT 433 O3: own addresses not read is a ValueError, refused below
        links = attached_links()                 # NEXT 434: a link's broadcast or network address is never a target
        hosts = scope.hosts(str(net), exclude=mine, links=links)
    except ValueError as exc:                    # outside allow, or a range spanning two blocks
        return {"text": str(exc), "lines": []}
    text = f"{len(hosts)} in-scope target{'s' if len(hosts) != 1 else ''} in {net}"
    if net.num_addresses > PREVIEW_LIST_LIMIT:
        return {"text": text, "count": len(hosts), "lines": ["too wide a range to list the excluded addresses"]}
    denied, own, fragile, edged = [], [], [], []
    edges = link_edges(links)
    for addr in net.hosts():                     # the order the run itself would drop them in
        ip = str(addr)
        if ip in mine:
            own.append(ip)
        elif ip in edges:
            edged.append(ip)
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
    if edged:
        lines.append(named("excluded, link broadcast or network address", edged))
    if fragile:
        lines.append(named("ports only, fragile", fragile))
    return {"text": text, "count": len(hosts), "lines": lines}


NO_ESTIMATE_RANGE = ("No range, so the estimated time is not known: the figures count a range's addresses, and a hostname "
                     "is resolved only when the run starts.")
NO_ESTIMATE_READ = "The estimated time is not known: this range cannot be counted (see the line under the range)."


def _estimate_panel(site: Site | None, values: dict, targets: int | None) -> dict | None:
    """The page's estimated time and effective rates for what the form holds now (P5 G1), from the engine's own
    functions (`prestart.form_estimate`: estimate.py's models under the run's resolved intensity, `resolve_intensity(site,
    engagement)` as `scan run` calls it). None without a site or an engagement that loads. `unknown` is the one fixed
    sentence for a range that cannot be counted or a profile that cannot be read: no raw error text, never a 500.
    `targets` is the count `_preview` already made this render (None: no range, or one that cannot be counted)."""
    if site is None or not values.get("engagement") or not values.get("profile"):
        return None
    from scanengine import prestart                      # not at the top: it reads the estimate models, which read the guard
    try:
        eng = load_engagement(site, values["engagement"])
    except (EngagementError, UnicodeDecodeError, OSError):
        return None
    try:
        panel = prestart.form_estimate(
            targets, values["stages"], site_intensity=site.intensity, engagement_intensity=eng.intensity,
            profile_name=values["profile"], ports_extra=site.ports_extra(), site_rules=site.rules_file(),
            naabu=tools.find("naabu") is not None, config_dir=PROFILES_FILE.parent,
            budget_s=effective_time_budget(site.time_budget_s, eng.time_budget_s))
    except (ValueError, OSError, KeyError) as exc:
        LOG.warning("estimate for site %r could not be made: %s", site.name, exc)
        return None
    except Exception as exc:  # broad: fail closed, never a crash: display panel cannot 500
        LOG.warning("estimate for site %r could not be made: %s: %s", site.name, type(exc).__name__, exc)
        return None
    panel["unknown"] = None if panel["known"] else (NO_ESTIMATE_RANGE if not values["range"] else NO_ESTIMATE_READ)
    panel["names_added"] = bool(values.get("hosts"))
    return panel


# The probed tool inventory, read **once per console process**: the gate has to know what a run of
# this host could start, and the only way to know is to run each found tool's fixed version argv
# (`scanengine/tools.py`: `inventory`, side by side, each probe capped at 10 s and an identity probe
# that runs out of time asked once more under 30 s). A page view may not pay that on every request,
# so the first gate call probes the host and every later one reuses that answer — it is a property of
# this host, not of this request. Keyed on the identity of the seam itself, because a replaced
# `tools.inventory` *is* a different host (a test's fake, a reloaded module), and an inventory cached
# across that would tell a page about tools this machine has not got. An answer in which any tool's
# probe ran out of time (NEXT 393) is about that moment's load, not this host, so it is kept only for
# BUSY_REPROBE_AFTER_S after it came back (r1 MINOR-1: a probe costs 40 s+ and nine processes, and
# re-running it on every page view and POST loaded a machine that was already too busy), then the
# next gate call probes again; a clean answer is kept as before. A kept busy answer is still the
# rejected row (the tool stays out of `tools.paths`, the gate lists it), and `cmd_run` probes and
# gates again whatever this cache holds, so keeping it can refuse a run, never let one through.
# One lock: concurrent gate calls wait for the one probe in flight and share its answer.
BUSY_REPROBE_AFTER_S = 60
_clock = time.monotonic          # the seam a test turns; read at call time
_PROBE_LOCK = threading.Lock()
_PROBED: tuple[object, dict, float] | None = None      # (seam, answer, _clock() when it came back)


def _probed_inventory() -> dict:
    """This host's probing inventory: probed the first time the gate is asked and remembered after;
    an answer with a tool that could not be confirmed in time is remembered for BUSY_REPROBE_AFTER_S,
    and an elapsed time outside [0, that) (the clock ran back, or is not a number) is never read as
    inside it. An inventory that raises is never remembered: the error reaches the page that asked (its
    500, fail closed: no gate answer is made up, NEXT 415), the lock is let go, and each page waiting on
    it then probes in turn, one after another, not side by side. That serial wait (up to one probe per
    waiter) is the cost of an already failing host only; a remembered error would hide a host that
    recovered."""
    global _PROBED
    with _PROBE_LOCK:
        seam = tools.inventory
        if _PROBED is None or _PROBED[0] is not seam or (
                any(info.timed_out for info in _PROBED[1].values())
                and not 0 <= _clock() - _PROBED[2] < BUSY_REPROBE_AFTER_S):
            answer = seam(probe=True)
            _PROBED = (seam, answer, _clock())
        return _PROBED[1]


def _gate_lines(site: Site, now: datetime, stages: list[str], engagement: str = "") -> list[str]:
    """The lines `scan run` would refuse this site on (decision E1, the console's half of it), in the
    doctor's own words: a tool one of the chosen stages needs and this machine does not have or cannot
    prove it is, a KB whose newest feed is past `doctor.KB_HARD_MAX_AGE_DAYS` — that one answers a
    lookup **wrongly**, which is a wrong answer and not no answer, so it refuses — and a scope that
    would let a run scan nothing.

    The gate is handed the same three answers `cmd_run` refuses on: this host's probing inventory
    (`_probed_inventory`: a clean answer once per process, so a later page load spawns no probes; one
    with a tool too busy to confirm at most once a minute, shared by concurrent pages) and this host's
    KB meta rows (`scanengine/vulns.py`: `kb_meta_rows`, the very rows the run's gate dates). Without
    them the page cannot see two of the three blocking families: it shows no gap and no `--allow-gaps`
    box, starts the run, and the engine refuses it before the run folder exists — a 404 for a reason the
    operator can only read out of `runs/NAME/ID/.ID.engine.log`. The site's `exceptions.yml` problems
    are read in as well, the engine's one reading of them, so both gates ask the same questions of one
    folder; they annotate a run, never a launch, so they are no part of the lines returned here. An
    approval other than the one the form chose is another engagement's problem, and the chosen one is
    `engagement_check`'s, above — `doctor.for_run` drops the first, and the page has already printed the
    second."""
    checks = doctor.for_run(doctor.check_site(
        site, now=now, selected=stages, tools_infos=_probed_inventory(),
        kb_meta=vulns.kb_meta_rows(),
        exceptions=site_exceptions.problem_lines(site.dir)), engagement)
    return [c.fix for c in doctor.blocking(checks)]


def _render(request: Request, status_code: int, *, site_name: str, site: Site | None,
            engagements: list[dict], profiles: list[str], values: dict,
            errors: list[str], gaps: list[str], range_offered: bool,
            running: dict | None = None, submitted: bool = False):
    """The whole page, from the values the caller holds: a fresh GET and a refused POST render
    the same form, the POST with its errors on top and what the user typed kept in the fields.
    `gaps` is what a run of this host would be refused for, tick-the-box and start anyway, and
    `submitted` says whether this page is an answer to a launch attempt: only a POST has refused
    something, so only a POST says "This scan cannot start:". On a form nobody has posted to yet the
    same lines stand under "Before this scan can start:" — the one thing on this page the operator can
    still act on, and not a verdict on a submission that never happened."""
    c = console(request)
    loadable, broken = _sites(c)
    preview = _preview(site, values["range"]) if site is not None and values["range"] else None
    return c.render(request, "new_scan.html", {
        "sites": loadable, "broken": broken, "site_name": site_name, "site": site,
        "engagements": engagements, "profiles": profiles, "range_offered": range_offered,
        "quickstart": site is not None and authorisation.site_refusal(site) is None,
        "stage_options": _stage_options(values["profile"], values["stages"]),
        # the other profiles this page can be re-rendered for (`GET /scans/new?site=…&profile=…`): the
        # form has no script, so a new profile's stages are a page load away, not a live update
        "other_profiles": [p for p in profiles if p != values["profile"]],
        "preview": preview,
        "values": values,
        "estimate": _estimate_panel(site, values, preview.get("count") if preview else None),
        "show_baseline": site is not None and site.baseline_file is not None,
        # the analyst box only for a site that has one; a site without one skips the stage anyway
        "show_analyst": site is not None and site.analyst is not None,
        "errors": errors, "gaps": gaps, "running": running, "submitted": submitted,
        # NEXT 70 (b): a retired site.yml key, said here as the CLI says it (`scan: note:`); a note,
        # never a gap: it stops nothing
        "notices": list(site.notices) if site is not None else [],
        # P5 G3: the site's deny and fragile lists, read-only (the add form is on GET /scans/scope-lists)
        "scope_lists": scope_lists_panel(site, {}) if site is not None else None,
    }, status_code)


@router.get("/scans/new")
def new_scan(request: Request, site: str = "", profile: str = ""):
    """The form as it first opens: everything about the chosen site is read live, and a site
    query naming a site that will not load is an error line, not a crash. `profile` picks which of
    the first ready engagement's profiles the stages are shown for (the page's own links); one that
    engagement does not approve is not offered, and the form opens on its first profile."""
    c = console(request)
    now = datetime.now().astimezone()
    errors: list[str] = []
    chosen: Site | None = None
    if site:
        try:
            chosen = load_site(site, c.sites_root)
        except (SiteError, OSError) as exc:
            LOG.warning("site %r cannot be scanned: %s", site, exc)
            errors.append(_site_reason(site, c.sites_root, exc))
    engagements = _engagements(chosen, now) if chosen is not None else []
    ready = next((e for e in engagements if e["selectable"]), None)
    approved = ready["profiles"] if ready is not None else []
    profile = profile if profile in approved else (approved[0] if approved else "")
    stages = _default_stages(profile, ready["cred_methods"] if ready is not None else ())
    # what a run of the form as it opens would be refused for, said on the page that would start it —
    # as what to fix (`gaps`, under its own heading), not as a refusal: nothing has been refused yet
    gaps = (_gate_lines(chosen, now, stages,
                        ready["id"] if ready is not None else "")
            if chosen is not None else [])
    return _render(request, 200, site_name=site, site=chosen, engagements=engagements,
                   profiles=ready["profiles"] if ready is not None else [],
                   # range is offered while ANY selectable engagement approves one: the form can pick
                   # any of them, and a names-only first entry must not disable a working field (M1)
                   range_offered=any(e["ranges"] for e in engagements if e["selectable"]),
                   values={"engagement": ready["id"] if ready is not None else "",
                           # a names-only approval has no range to offer, only its hostnames
                           "range": ready["ranges"][0] if ready and ready["ranges"] else "",
                           "hosts": ",".join(ready["hosts"]) if ready is not None else "",
                           "profile": profile, "stages": stages,
                           "baseline": True, "analyst": True, "full_web": False,
                           "allow_gaps": False},
                   errors=errors, gaps=gaps)


@router.post("/scans")
def create_scan(request: Request, token: str = Form(default=""), site: str = Form(default=""),
                engagement: str = Form(default=""), range: str = Form(default=""),
                hosts: str = Form(default=""),
                profile: str = Form(default=""), stages: list[str] = Form(default_factory=list),
                baseline: str | None = Form(default=None),
                analyst: str | None = Form(default=None),
                full_web: str | None = Form(default=None),
                allow_gaps: str | None = Form(default=None)):
    """Check every promise the form makes, then hand the manager a command line to launch.

    Every problem is a line for the re-rendered form and nothing is launched; the CLI would
    refuse the same way, later and in a log file nobody is watching. A doctor gap is one of those
    lines unless the box that answers `--allow-gaps` was ticked, in which case the flag goes into
    the argv and the engine records what it started despite."""
    c = console(request)
    check_token(c, token)
    now = datetime.now().astimezone()
    errors: list[str] = []
    chosen: Site | None = None
    try:
        chosen = load_site(site, c.sites_root)
    except (SiteError, OSError) as exc:
        LOG.warning("site %r cannot be scanned: %s", site, exc)
        reason = _site_reason(site, c.sites_root, exc)
        # the subject only when it is a valid site name: an invalid one can be a path, never repeated
        errors.append(f"site {site!r}: {reason}" if isinstance(site, str) and NAME_RE.fullmatch(site)
                      else reason)
    eng: Engagement | None = None
    if chosen is not None:
        try:
            eng = load_engagement(chosen, engagement)
        except (EngagementError, UnicodeDecodeError, OSError) as exc:
            LOG.warning("engagement %r of site %r cannot be read: %s", engagement, site, exc)
            errors.append(_engagement_reason(engagement, exc))
    names, refused = split_hosts(hosts)              # the check the CLI's --target runs itself
    errors.extend(refused)
    if not range and not names:                             # a run has to have a target
        errors.append("give a range or at least one hostname")
    if eng is not None:
        # the form's checked stages reach the engine as `--stages`, so a ticked winreg IS an ask
        # and the engine's own sentence refuses it here, before a run folder exists (must-fix 1)
        from scanengine.cli import _needs_credentialed        # the one rule, not a second copy
        errors.extend(_target_problems(eng, chosen, range, profile, now, names,
                                       needs_credentialed=_needs_credentialed(",".join(stages))))
        profiles = list(eng.profiles)
    else:
        profiles = []
    known = _profiles()
    if profile not in known:                     # the CLI would KeyError on an unknown one
        errors.append(f"profile {profile!r} is not a known profile "
                      f"(choose {' or '.join(sorted(known))})")
    chosen_stages = list(stages)
    for s in [s for s in chosen_stages if s not in STAGE_ORDER]:
        errors.append(f"unknown stage {s!r}; choose from {', '.join(_shown_stages())}")
    if not _tiers_on():                 # MF-2: no fragile stage in shadow mode, even from a stale form
        chosen_stages = [s for s in chosen_stages if s != "fragile"]
    if not chosen_stages:
        errors.append("choose at least one stage: " + ", ".join(_shown_stages()))
    if profile in known:                         # an unknown profile is already its own line above
        # SAFE1: the stages the approved profile runs, never more — the engine's own check, so the
        # form refuses exactly what `scan run` would. The unknown names were refused just above.
        errors.extend(stage_problems(known, profile,
                                     [s for s in chosen_stages if s in STAGE_ORDER]))
    if chosen is not None and range:                 # no range typed: the names are the targets
        try:
            site_scope = chosen.scope()              # read again: a scope file can change under a loaded site
        except (ValueError, OSError) as exc:         # its own line starts with the file's path: plain words here
            LOG.warning("site %r scope cannot be read: %s", site, exc)
            errors.append(SCOPE_UNREADABLE)
        else:
            try:
                mine, links = local_ips(), attached_links()
                targets = site_scope.hosts(range, exclude=mine, links=links)
            except ValueError as exc:                # the range check's own words: a range, not a path
                errors.append(str(exc))
            else:
                if not targets:     # NEXT 434 nit 3: says the edge, as `scan run` does
                    errors.append("no in-scope addresses in that range" + site_scope.edges_said(range, mine, links=links))
    # the doctor's gate, one call before `manager.start` is reached, so a refusal never builds an
    # argv: the same lines `scan run` prints and exits 2 on, and the same one box that says the
    # operator read them and is starting anyway (`--allow-gaps`, which the run records).
    gaps = (_gate_lines(chosen, now, chosen_stages, eng.id if eng is not None else "")
            if chosen is not None else [])
    if gaps and allow_gaps is None:
        errors.extend(gaps)

    def re_render(status_code: int, running: dict | None = None):
        # a fields-off page would claim no engagement can be used while the select offers one: when
        # this POST's engagement did not load, show the first usable one's fields, as a GET would
        engs = _engagements(chosen, now) if chosen is not None else []
        ready = next((e for e in engs if e["selectable"]), None)
        return _render(request, status_code, site_name=site, site=chosen,
                       engagements=engs,
                       profiles=profiles or (ready["profiles"] if ready is not None else []),
                       range_offered=any(e["ranges"] for e in engs if e["selectable"]),
                       values={"engagement": engagement, "range": range, "hosts": hosts,
                               "profile": profile, "stages": chosen_stages,
                               "baseline": baseline is not None,
                               "analyst": analyst is not None, "full_web": full_web is not None,
                               "allow_gaps": allow_gaps is not None},
                       errors=errors, gaps=gaps, running=running, submitted=True)

    if errors:
        return re_render(400)
    if c.manager is None:
        errors.append("this console has no scan manager, so it cannot start a run")
        return re_render(400)
    try:
        site_name, run_id = c.manager.start(ScanRequest(
            site=site, engagement=engagement, range=range, profile=profile,
            stages=chosen_stages, baseline=baseline is not None,
            hosts=tuple(names),                      # the names as posted, one --target each
            # an unticked box posts nothing, so absent means off — but only where a box was shown
            analyst=analyst is not None or chosen is None or chosen.analyst is None,
            full_web=full_web is not None, allow_gaps=allow_gaps is not None))
    except ToolLeftRunning as exc:      # a failed stop's tool alive, or not checkable (O-1, F-3)
        return re_render(409, running={"site": exc.site, "run_id": exc.run_id, "note": str(exc),
                                       "link": f"/runs/{exc.site}/{exc.run_id}"})
    except RunInProgress as exc:
        if exc.site is None or exc.run_id is None:     # no run to name or link: never "None · None"
            errors.append(A_SCAN_STARTING if exc.here is True else ANOTHER_CONSOLE)
            return re_render(409)
        return re_render(409, running={"site": exc.site, "run_id": exc.run_id,
                                       "link": f"/runs/{exc.site}/{exc.run_id}"})
    except OSError as exc:              # the launch, or a busy marker that could not be written (NIT-2)
        LOG.error("scan on %s could not be started: %s", site, exc)
        errors.append(START_FAILED)
        failed = re_render(500)
        failed.headers["Cache-Control"] = "no-store"
        return failed
    return RedirectResponse(url=f"/runs/{site_name}/{run_id}", status_code=303)
