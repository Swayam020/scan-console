"""The analyst (M4b): its own page per run (loopback only; /ui Reports links it until 458c puts it in /ui) with the
Start button the old run page had (NEXT 458a), a background thread for the model call (minutes, and the console is one
process), and the validated notes on the same page — every item with its citations as plain tags, all of it
autoescaped. Advisory only."""
import json
import threading
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from app.console import console
from app.security import check_token
from app.web_runs import ANALYSIS, _held, _run_dir, _status
from scanengine import analyst
from scanengine.run import RUN_ID_RE
from scanengine.site import SiteError, load_site
from scanengine.sitelock import LockHeld, acquire

router = APIRouter()
_LOCK = threading.Lock()                    # one status transition at a time across requests
# run folders whose analyst thread this process started and has not finished: the only `running`
# statuses that are true. The engine's own analyst stage never writes `running` (see pipeline).
_STARTED: set = set()
RESTARTED = "failed: console restarted while the analyst was working"


def analyst_status(run_dir) -> str | None:
    """`running`, `done`, `failed: <reason>` or None (never asked)."""
    try:
        return (run_dir / "analyst.status").read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def _save_status(run_dir, status: str) -> None:
    """One line about where this run's analysis stands, as the analyst page and the poll read it."""
    (run_dir / "analyst.status").write_text(status, encoding="utf-8")


def _work(run_dir, site) -> None:
    """The thread's own work: the site lock first (M7b Task 5), so notes written minutes after the
    request cannot land in a folder a `scan purge` is emptying out from under them. A busy site is
    one more status line, the same channel as any other failure, so the operator sees a failed
    analyst the analyst page re-offers rather than a `running` nothing will ever end. Shared: only a
    purge is excluded; a scan of this site and the analyst still overlap as they did."""
    try:
        with acquire(run_dir.parent, shared=True):
            analyst.run_analyst(run_dir, site, datetime.now().astimezone())
            _save_status(run_dir, "done")       # inside the lock: the notes and the line saying they
                                                # are there arrive in the site as one unit
    except LockHeld:
        _save_status(run_dir, f"failed: site {site.name} is busy "
                              f"(a purge holds the site)")
    except Exception as exc:                    # any failure is a status line, never a dead thread; broad: any failure is a status line, never a dead thread
        _save_status(run_dir, f"failed: {exc}")
    finally:
        _STARTED.discard(run_dir)               # a status line this process no longer owns


def recover_analyst(runs_root) -> list[str]:
    """At console start: an analyst.status still `running` that no thread of this process owns was
    left by a console that died mid-call, and nothing will ever finish it — the analyst page would
    poll forever. Rewritten as failed, so Ask again is offered. Returns the "site/run" fixed.

    The rewrite is a write into a site, so it asks for that site's shared lock and a refusal skips
    the run: the line stays `running`, which is what it already said, and the next console start
    rewrites it, where writing here would be a write under a purge's feet for a status nobody is
    waiting on yet."""
    fixed = []
    for status in sorted(Path(runs_root).glob("*/*/analyst.status")):
        run_dir = status.parent
        if not RUN_ID_RE.fullmatch(run_dir.name) or run_dir in _STARTED:
            continue
        if analyst_status(run_dir) != "running":
            continue
        try:
            with acquire(run_dir.parent, shared=True):
                status.write_text(RESTARTED, encoding="utf-8")
        except LockHeld:
            continue                                        # this site is a purge's right now
        fixed.append(f"{run_dir.parent.name}/{run_dir.name}")
    return fixed


@router.post("/runs/{site}/{run_id}/analyst")
def start_analyst(request: Request, site: str, run_id: str, token: str = Form(default="")):
    c = console(request)
    check_token(c, token)
    run_dir = _run_dir(c, site, run_id)
    # NEXT 165 b S2: the analyst writes into the run folder; not while a stop of this run failed or is still out
    if (held := _held(c, site, run_id, ANALYSIS)) is not None:
        raise HTTPException(status_code=409, detail=held)
    if _status(c, site, run_id)["state"] == "running":
        raise HTTPException(status_code=409, detail=f"run {site}/{run_id} is still running")
    try:
        loaded = load_site(site, c.sites_root)
    except (SiteError, OSError) as exc:
        raise HTTPException(status_code=409, detail=f"site {site}: {exc}")
    if loaded.analyst is None:
        raise HTTPException(status_code=409, detail=f"no analyst configured for site {site}")
    try:
        with acquire(run_dir.parent, shared=True):        # `running` is a promise, so it is made
            with _LOCK:                                   # under the site lock, like its fulfilment
                if analyst_status(run_dir) == "running":
                    raise HTTPException(status_code=409,
                                        detail="the analyst is already working on this run")
                _save_status(run_dir, "running")
                _STARTED.add(run_dir)
    except LockHeld:
        raise HTTPException(status_code=409, detail=f"site {site} is busy: a purge holds the site; "
                                                   f"try again after it")
    threading.Thread(target=_work, args=(run_dir, loaded), daemon=True).start()
    return RedirectResponse(url=f"/runs/{site}/{run_id}/analyst", status_code=303)   # its own page: the working line


@router.get("/runs/{site}/{run_id}/analyst/status")
def analyst_state(request: Request, site: str, run_id: str):
    """What app.js polls on the analyst page while the analyst works: `running`, `done`, `failed: …` or null."""
    return {"status": analyst_status(_run_dir(console(request), site, run_id))}


def _analyst_info(c, site: str, run_dir) -> dict:
    """Whether this site has an analyst, and where this run's analysis stands (moved from the old run page, NEXT 458a). A
    run whose analyst.json exists but will not parse has no notes to show and no successful analysis either: the panel
    says the output is unreadable (audit item 10), and the failed word stands in for the run.json stage row, which the
    engine wrote before whatever truncated the file.

    A site that will not load is a third answer, beside configured and unconfigured: `error` holds the loader's own
    reason and the panel says so, rather than reporting "no analyst" for a site whose site.yml was never read (audit
    item 17). `data` is the notes themselves when they parse."""
    error = None
    try:
        configured = load_site(site, c.sites_root).analyst is not None
    except (SiteError, OSError) as exc:
        configured, error = False, f"site could not be loaded: {exc}"
    status = analyst_status(run_dir)
    data = None
    if (run_dir / "analyst.json").is_file():
        try:
            data = json.loads((run_dir / "analyst.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            if status in (None, "done"):        # the file is there, and nothing can read it
                status = f"failed: analyst output unreadable: {exc}"
    return {"configured": configured, "status": status, "notes": data is not None, "data": data, "error": error}


@router.get("/runs/{site}/{run_id}/analyst")
def analyst_page(request: Request, site: str, run_id: str):
    """The run's analyst: Start (a site with an analyst, a run that is not running), the working line while it reads
    (app.js polls /analyst/status and reloads), a failure, and the notes once there are some. A run this console has
    no record of is a 404 (`_status`)."""
    c = console(request)
    # 165 d: the notes page is the analysis of a run whose tools may still be running: held as its POST is (NEXT 165 b, 165 c)
    if (held := _held(c, site, run_id, ANALYSIS)) is not None:
        raise HTTPException(status_code=409, detail=held)
    state = _status(c, site, run_id)["state"]
    info = _analyst_info(c, site, _run_dir(c, site, run_id))
    return c.render(request, "analyst.html", {"site": site, "run_id": run_id, "a": info["data"], "analyst": info,
                                              "run_running": state == "running"})
