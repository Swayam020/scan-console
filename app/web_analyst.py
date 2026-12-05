"""The analyst (M4b): a button on a finished run's page, a background thread for the model call
(minutes, and the console is one process), and a page that shows the validated notes — every item
with its citations as links into the run's own pages, all of it autoescaped. Advisory only."""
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
    """One line about where this run's analysis stands, as the run page and the poll read it."""
    (run_dir / "analyst.status").write_text(status, encoding="utf-8")


def _work(run_dir, site) -> None:
    """The thread's own work: the site lock first (M7b Task 5), so notes written minutes after the
    request cannot land in a folder a `scan purge` is emptying out from under them. A busy site is
    one more status line, the same channel as any other failure, so the operator sees a failed
    analyst the run page re-offers rather than a `running` nothing will ever end. Shared: only a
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
    left by a console that died mid-call, and nothing will ever finish it — the run page would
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
    return RedirectResponse(url=f"/runs/{site}/{run_id}", status_code=303)


@router.get("/runs/{site}/{run_id}/analyst/status")
def analyst_state(request: Request, site: str, run_id: str):
    """What app.js polls while the analyst works: `running`, `done`, `failed: …` or null."""
    return {"status": analyst_status(_run_dir(console(request), site, run_id))}


def _cite_link(site: str, run_id: str, cite: str) -> str | None:
    if cite.startswith("F:"):
        return f"/runs/{site}/{run_id}/findings"
    if cite.startswith("D:"):
        return f"/runs/{site}/{run_id}/hosts/{cite[2:]}"
    return None


@router.get("/runs/{site}/{run_id}/analyst")
def analyst_page(request: Request, site: str, run_id: str):
    c = console(request)
    # 165 d: the notes page is the analysis of a run whose tools may still be running: held as its POST is (NEXT 165 b, 165 c)
    if (held := _held(c, site, run_id, ANALYSIS)) is not None:
        raise HTTPException(status_code=409, detail=held)
    try:
        data = json.loads((_run_dir(c, site, run_id) / "analyst.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise HTTPException(status_code=404, detail="no analyst notes for this run")
    return c.render(request, "analyst.html", {
        "site": site, "run_id": run_id, "a": data,
        "link": lambda cite: _cite_link(site, run_id, cite)})
