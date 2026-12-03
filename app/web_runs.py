"""A run's deliverables on the console: the report and its PDF, the technical annex, the CVE list, the run's raw data
files, and the server's own refusals behind the UI's held buttons. Every page a person reads is the new console (/ui,
app/web_ui.py); the old run page and its status poll were removed with the other old pages (NEXT 458a, 3 Dec).

Artefacts are served from a fixed allow-list: a run folder also holds `audit.jsonl` and the tools' raw output, and
the console has no business handing those out. The shared checks here (`_held`, `versions_held`, `_stop_failed`)
are read by the feed (app/web_ui.py), the analyst routes and the unknowns page, so a held run reads the same
everywhere."""
import json
import re
from datetime import datetime

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, Response

from app import rundata
from app.console import Console, console
from app.security import check_token
from app.manager import stop_fields
from scanengine.run import check_schema
from scanengine import cli, report, rulestats
from scanengine.site import SiteError, load_site
from scanengine.sitelock import LockHeld, acquire, acquire_print

router = APIRouter()

# What /files may serve, in the order /ui Reports lists them (loopback only). Everything else a run folder holds —
# audit.jsonl, the stage logs, run.json.tmp, the rule-stats.json.tmp its atomic write renames —
# stays inside it. `rule-stats.json` is the one artefact meant to leave the folder (E9, spec §8d
# `:483-485`: counts only, never hostnames), named by the writer so the two cannot drift.
RUN_FILES = ("run.json", "inventory.json", "findings.json", "diff.json", "wazuh.json",
             "login.json", rulestats.STATS_FILE)


def _run_dir(c: Console, site: str, run_id: str):
    """runs_root/<site>/<run id> for names that cannot climb, smuggle or overflow (rundata.run_name_ok);
    anything else is a 404."""
    if not rundata.run_name_ok(site, run_id):
        raise HTTPException(status_code=404, detail=f"no run {site}/{run_id} on record")
    return c.runs_root / site / run_id


def _gaps_as_recorded(status: dict, run_dir) -> list | None:
    """run.json's own `pre_run_gaps`, or None when the file never carried the key at all. The
    manager's state defaults an absent key to the same [] a host the doctor found nothing missing
    from writes, so only the file still tells a clean host from a run written before the pre-run
    check existed (M7 Task 10); the page prints a third sentence for that third case."""
    try:
        raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            check_schema(raw, run_dir / "run.json")    # a newer major reads as unreadable (SCH1)
    except (OSError, ValueError):
        return status.get("pre_run_gaps")        # unreadable here too, so the state's word stands
    gaps = raw.get("pre_run_gaps") if isinstance(raw, dict) else None
    return gaps if isinstance(gaps, list) else None


def _status(c: Console, site: str, run_id: str) -> dict:
    """The manager's status for this run, or a 404: a bad name, no folder, unreadable run.json.
    `pre_run_gaps` is replaced by what run.json itself holds, so an old run's page can say it
    recorded no check rather than claim a host passed one."""
    status = c.manager.status(site, run_id) if c.manager is not None else None
    if status is None:
        raise HTTPException(status_code=404, detail=f"no run {site}/{run_id} on record")
    status["pre_run_gaps"] = _gaps_as_recorded(status, _run_dir(c, site, run_id))
    return status


# NEXT 165 / 165 b: the server's own refusal behind the UI's held buttons, from the same facts (`_held`)
REPORT, CSV, ANALYSIS = "the report", "the CVE list", "the analysis"


def _held(c, site: str, run_id: str, what: str) -> str | None:
    """The 409 line when `what` (REPORT, CSV, ANALYSIS) of this run must wait, else None (NEXT 165, 165 b, 165 c): a stop of this run
    that did not confirm it stopped (`_stop_failed`, the feed's and the UI's fact), or this console's stop of this run still
    out (`manager.stop_out`: from the Stop click to its verdict, the finishing gap included), or (165 c, on BOTH consoles) the
    run folder's stop-not-confirmed marker (manager.STOP_MARKER, ui-1's NEXT 162), read as the LAN feed reads it
    (`feedview.stop_unconfirmed`: lstat + S_ISREG, never opened or followed). The in-memory facts are the loopback console's
    only; the marker is what the LAN instance can see, and what outlives a restart of the loopback console (its record lives
    in memory, P2 I-8): written with the record, removed when the record drops, so after a restart it stays (fail closed)."""
    if _stop_failed(c, site, run_id) is not None:
        return f"The scan did not confirm it stopped; {what} waits until its tools are gone."
    if not c.readonly and c.manager is not None and c.manager.stop_out(site, run_id):
        return f"The stop is still being confirmed; {what} waits until it is."
    from app.feedview import stop_unconfirmed      # here, not at the top: feedview imports this module
    if stop_unconfirmed(_run_dir(c, site, run_id)):
        return f"The scan did not confirm it stopped; {what} waits until its tools are gone."
    return None


# NEXT 255 review 2f6613f0 r4 SHOULD-2 (pen ruling b): what a held page or file says in place of what a Stop in versions kept
HELD_NOTICE = ("Held until the stop is confirmed: this run was stopped during the version check, and what that step kept is "
               "not shown until the stop is done and confirmed.")
HELD_FILES = ("inventory.json", "findings.json", "diff.json",      # the files that carry what versions kept, and the
              rulestats.STATS_FILE)                                 # per-rule counts over it (review c7291fb3 r5 NIT 2)


def versions_held(c, site: str, run_id: str, state, run_dir) -> bool:
    """NEXT 255 [SAFETY: the Stop path]: the one check the unknowns page and the held files read
    (review cc5b300f, 2f6613f0 r4 SHOULD-2). With the versions stage stopped, nothing it kept is shown until the Stop is done
    and confirmed: run.json not yet "stopped" (a Stop still out, a window end), the stop-not-confirmed marker, or on loopback
    this console's own stop of this run out or failed (web_ui._stop_held). Fails closed: any error reading those facts holds."""
    try:
        stages = state.get("stages") if isinstance(state, dict) else None
        v = stages.get("versions") if isinstance(stages, dict) else None
        if not isinstance(v, dict) or v.get("state") != "stopped":
            return False
        from app.feedview import stop_unconfirmed      # here, not at the top: feedview imports this module
        from app.web_ui import _stop_held
        return bool(state.get("state") != "stopped" or stop_unconfirmed(run_dir)
                    or (not c.readonly and _stop_held(c, site, run_id)))
    except Exception:                                   # noqa: BLE001  (any failure: hold)
        return True


def _stop_failed(c, site: str, run_id: str) -> dict | None:
    """`{note}` when a stop of this run did not confirm it stopped, else None (P2 final I-1, pen 26 Nov):
    this console's live run whose stop said not_stopped (`own`), or a failed
    stop's record of this run whose tool lives on or cannot be checked (`failed_stop`, after the slot
    has freed). The feed and the held refusals read it. Never on a read-only console."""
    if c.readonly or c.manager is None:
        return None
    note = c.manager.failed_stop(site, run_id)
    own = _own(c, site, run_id)
    if note is None and not (own is not None and own.get("stop_failed") is True):
        return None
    return {"note": note}


def _own(c, site: str, run_id: str) -> dict | None:
    """This console's own stop fields for a run (P2-AFTER-START-26N): the five stop fields of `quickstart_phase()`
    when this console's live child runs exactly this run (`active()`) and the phase says so too
    (`here` true, a non-null `kind`, this site and run id); else None (another console's run, a CLI
    run, a finished run, a held answer, a child that has exited but is not reaped yet, any other
    run). No pid, no path: only the five fields."""
    if c.manager is None or c.manager.active() != (site, run_id):
        return None
    phase = c.manager.quickstart_phase()
    if (phase.get("here") is not True or phase.get("kind") is None
            or phase.get("site") != site or phase.get("run_id") != run_id):
        return None
    return stop_fields(phase)


@router.get("/runs/{site}/{run_id}/files/{name}")
def run_file(request: Request, site: str, run_id: str, name: str):
    """A run's artefact as JSON, for /ui Reports' loopback "Run data" links — the allow-list only, so a run's
    audit log and a smuggled "../" are both just a 404."""
    c = console(request)
    if name not in RUN_FILES:
        raise HTTPException(status_code=404, detail=f"{name} is not a file this console serves")
    run_dir = _run_dir(c, site, run_id)
    if name in HELD_FILES:
        # NEXT 255 r4 SHOULD-2: while a Stop in versions is held, the raw files are not served (run.json read here; a run.json
        # that cannot be read or parsed holds too, fail closed)
        try:
            state = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        except FileNotFoundError:                    # no run.json: no versions stage to hold (written temp-then-replace)
            state = None
        except (OSError, ValueError):                # any other read error, or not JSON: hold (review c7291fb3 r5 NIT 3)
            state = {"state": "unreadable", "stages": {"versions": {"state": "stopped"}}}
        if versions_held(c, site, run_id, state, run_dir):
            raise HTTPException(status_code=409, detail=HELD_NOTICE)
    try:
        body = (run_dir / name).read_bytes()
    except OSError:                                  # a name on the list this run did not write
        raise HTTPException(status_code=404, detail=f"this run has no {name}")
    return Response(content=body, media_type="application/json")


@router.post("/runs/{site}/{run_id}/report")
def make_report(request: Request, site: str, run_id: str, token: str = Form(default="")):
    """Write report.html and report.pdf for a finished run, in the request (a print takes a
    second or two), and answer 204 with no body: /ui Reports reads the answer itself (net.js postForm). A run that cannot
    be reported is a JSON detail with the reason: 409 when the run's files cannot make one, 503 when this machine cannot
    print it. A site a
    purge is emptying is a third refusal, a 409 that says so and can be asked again after: the
    print writes into the run folder, and a purge moving its bytes out from under it would leave a
    page half written (M7b Task 5). Shared, so a scan of this site does not stop a report."""
    c = console(request)
    check_token(c, token)
    run_dir = _run_dir(c, site, run_id)
    # NEXT 165 / 165 b: a run whose stop failed or is still out gets no report, before any lock or write (the UI holds the
    # button on the same facts; this is the server's own refusal). Its own line, not "still running".
    if (held := _held(c, site, run_id, REPORT)) is not None:
        raise HTTPException(status_code=409, detail=held)
    if c.manager is not None and c.manager.active() == (site, run_id):
        raise HTTPException(status_code=409, detail=f"run {site}/{run_id} is still running")
    status = _status(c, site, run_id)
    if status["state"] == "running":
        raise HTTPException(status_code=409, detail=f"run {site}/{run_id} is still running")
    try:
        loaded = load_site(site, c.sites_root)
    except (SiteError, OSError):
        loaded = None                              # a run whose site folder is gone still reports
    try:                                           # the site lock first, as `scan report` does: purge-vs-print before print-vs-print
        lock = acquire(run_dir.parent, shared=True)         # the run's own site, the purge's territory
    except LockHeld:
        raise HTTPException(status_code=409,
                            detail=f"site {site} is busy: a purge holds {run_dir.parent}")
    try:                                           # whatever happens below gives the site lock back
        try:                                       # exclusive, non-blocking, per run folder, across processes (NEXT 104)
            printing = acquire_print(run_dir)
        except LockHeld as held:
            raise HTTPException(status_code=409, detail=str(held))
        try:
            report.generate(run_dir, loaded, datetime.now().astimezone())
        except report.PrintError as exc:
            raise HTTPException(status_code=503, detail=str(exc))
        except report.ReportError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        finally:
            printing.release()                     # freed whichever way the print went
    finally:
        lock.release()
    return Response(status_code=204)


@router.api_route("/runs/{site}/{run_id}/report", methods=["GET", "HEAD"])
def report_page(request: Request, site: str, run_id: str):
    c = console(request)
    if (held := _held(c, site, run_id, REPORT)) is not None:   # NEXT 165 b S1: a page written before the stop is not served
        raise HTTPException(status_code=409, detail=held)
    page = _run_dir(c, site, run_id) / "report.html"
    if not report.is_plain_file(page):               # a planted link is not served (NEXT 127 N4)
        raise HTTPException(status_code=404, detail="no report generated for this run")
    return FileResponse(page, media_type="text/html")


@router.api_route("/runs/{site}/{run_id}/report.pdf", methods=["GET", "HEAD"])
def report_pdf(request: Request, site: str, run_id: str):
    c = console(request)
    if (held := _held(c, site, run_id, REPORT)) is not None:   # NEXT 165 b S1: as report_page
        raise HTTPException(status_code=409, detail=held)
    pdf = _run_dir(c, site, run_id) / "report.pdf"
    if not report.is_plain_file(pdf):
        raise HTTPException(status_code=404, detail="no report PDF generated for this run")
    try:
        org = load_site(site, c.sites_root).report_org
    except (SiteError, OSError):
        org = site
    name = re.sub(r"[^A-Za-z0-9_-]+", "_", org).strip("_") or site
    return FileResponse(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": f'inline; filename="{name}_{run_id}.pdf"'})


# NEXT 168 step 4: the technical annex, the report's second file. Loopback only (pen, Q2): neither path is in
# app/security.py LAN_ROUTE_PATTERNS, so the LAN instance answers 404 before these run
# (tests/test_next168_annex_routes.py pins it). Otherwise exactly as report_page / report_pdf: a held run is a 409, a
# missing or planted file a 404.
@router.api_route("/runs/{site}/{run_id}/annex", methods=["GET", "HEAD"])
def annex_page(request: Request, site: str, run_id: str):
    c = console(request)
    if (held := _held(c, site, run_id, REPORT)) is not None:
        raise HTTPException(status_code=409, detail=held)
    page = _run_dir(c, site, run_id) / report.ANNEX_HTML
    if not report.is_plain_file(page):
        raise HTTPException(status_code=404, detail="no annex generated for this run")
    return FileResponse(page, media_type="text/html")


@router.api_route("/runs/{site}/{run_id}/annex.pdf", methods=["GET", "HEAD"])
def annex_pdf(request: Request, site: str, run_id: str):
    c = console(request)
    if (held := _held(c, site, run_id, REPORT)) is not None:
        raise HTTPException(status_code=409, detail=held)
    pdf = _run_dir(c, site, run_id) / report.ANNEX_PDF
    if not report.is_plain_file(pdf):
        raise HTTPException(status_code=404, detail="no annex PDF generated for this run")
    try:
        org = load_site(site, c.sites_root).report_org
    except (SiteError, OSError):
        org = site
    name = re.sub(r"[^A-Za-z0-9_-]+", "_", org).strip("_") or site
    return FileResponse(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": f'inline; filename="{name}_{run_id}_annex.pdf"'})


@router.get("/runs/{site}/{run_id}/cves.csv")
def run_cves_csv(request: Request, site: str, run_id: str):
    """Every CVE this run's lookup decided, with its verdict, as a download — the very rows
    `scan export-cves` writes, because `scanengine.cli.cves_csv` builds both, so the console and
    the command cannot give one run two answers. A run with no readable vulns.json has no such
    file, the way it has no PDF: the 404 names the missing file rather than serving a header over
    no rows (a lookup that decided nothing, when nothing was looked up)."""
    c = console(request)
    run_dir = _run_dir(c, site, run_id)
    if (held := _held(c, site, run_id, CSV)) is not None:   # NEXT 165 / 165 b: as make_report, before the rows are built
        raise HTTPException(status_code=409, detail=held)
    text, error = cli.cves_csv(run_dir)
    if text is None:
        raise HTTPException(status_code=404, detail=error)
    try:
        org = load_site(site, c.sites_root).report_org
    except (SiteError, OSError):
        org = site
    name = re.sub(r"[^A-Za-z0-9_-]+", "_", org).strip("_") or site
    return Response(content=text, media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}_{run_id}.csv"'})
