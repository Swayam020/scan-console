"""The one-click scan's routes (P3 "Scan this network", spec §5.2): `POST /ui/scan` and
`GET /api/scan/state`, over `ScanManager.start_quickstart` and the answer it holds. Loopback only:
neither path is on the LAN allow-list (`security.LAN_ROUTE_PATTERNS`), so the `--lan` instance's
`ReadOnlyLan` refuses the POST (403) and 404s the GET before any handler runs; a read-only console
that reached a handler anyway is a 404 here too.

`POST /ui/scan` takes the console token (`check_token`) and one click: `action` and the click's own
fields. The route decides nothing about a click: every check is the manager's, under its one lock —
the answer id the page rendered (`answer`, P3-ANSWER-BIND-25N), the screen token (`ack`), the chosen
network (`cidr`), the chosen cover site (`site`) — and nothing the form typed is ever sent to the
engine (I7). A click that does not match the held answer is a StaleAnswer: 409, nothing launched.
The route never retries or resends (QSPN-DRAFT-2): one POST is at most one launch.

`action=stop` (P2 §7.1) takes only `run`, the run id the page showed, and hands it to
`ScanManager.stop_own`, which stops this console's own live run of that id and nothing else: 202
`{stopped, status}` once the run is confirmed stopped (or done), else a 409 that names why; any other
click field with it is a 400, and an exception from the stop is a 409 `not_stopped` (fail closed).
When `stop_own` finds the engine already dead (a `stale` answer, NEXT 468), the route hands the same
run id to `ScanManager.stop_stale_run`, the tested dead-engine cleanup: 202 `{stopped, status:
"cleaned"|"nothing", cleanup}` only when its report says the run's tool record was read, named no junk
line and left no recorded group alive (allow-only, `_cleanup_answer`); a record that could not be read
(or a junk line) is a 409 `unchecked`, nothing killed and the start refusal kept (r1 m2); a group the kill
could not stop is a 409 `not_stopped` carrying the cleanup's counts; a stale answer with nothing to clean
keeps the plain 409 it always had. One POST is at most one stop; the route never sends a signal of its own.

`action=cancel` (Scan #34, SAFETY) takes only `answer`, the id of the proposal the page showed, and
hands it to `ScanManager.cancel_answer`, which drops that held `ask` or `choose` and nothing else: 200
`{cancelled}`; a stale one is the usual 409; any other click field is a 400 and nothing is called.
It launches, stops and signals nothing.

`GET /api/scan/state` is the page's one poll: the phase (`quickstart_phase`), the held answer as the
engine wrote it with its id while it is the phase's, the log tail of a call that left no answer, the
run (`manager.status`) once there is a run folder to read, and `stop_ready`: the `{site, run_id}` of
a dead engine's run whose recorded tool groups refused a start (`manager.stop_needed`, NEXT 468), so
/ui offers that run's Stop — the same `action=stop` POST — while it can still clear them. Every answer these handlers make,
their own errors included, is `Cache-Control: no-store` and strict JSON (a NaN anywhere becomes
null; an answer the body cannot be encoded with is not shown). The framework's own refusals before a
handler runs (a 405, a 422 for a malformed form, the host guard's 400/403) are not these handlers'
answers and carry no Cache-Control: none of them holds an answer or a run."""
import json
import logging

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import Response

from app.console import Console, console
from app.manager import RunInProgress, StaleAnswer, ToolLeftRunning, stop_fields
from app.scanprogress import progress_fields
from app.security import check_token
from app.web_scans import A_SCAN_STARTING, ANOTHER_CONSOLE
from app.web_ui import NO_STORE, _json, _no_constant, _status
from scanengine.site import SiteError, load_site

router = APIRouter()
LOG = logging.getLogger("scan-console.scan-ui")

NO_QUERY = "this route takes no query"
NO_MANAGER = "this console cannot start scans"
NOT_FOUND = "not found"
NOT_SHOWN = "the engine's answer could not be shown"
START_FAILED = "the scan could not be started: see the console's log"
STOP_FIELDS_SENT = "a stop takes only the run it stops"
CANCEL_FIELDS_SENT = "a cancel takes only the answer it cancels"
# one fixed sentence per refusal of a stop: plain words, never a path or an exception's text
STOP_REFUSED = {
    "stale": "that scan is not the one this console is running",
    "stopping": "this scan is already being stopped",
    "not_started": "the scan has not started yet: Stop appears once it has",
    "not_stopped": "the scan did not confirm it stopped: stop it by hand",
    # NEXT 468 r1 (m2), round 2 nit 2: name what could not be checked, every case: the tool record, engine.pid, or the
    # engine's identity (a live pid whose argv cannot be read, or a junk pid): nothing was killed, its refusal stays
    "unchecked": ("that scan's tool record, engine.pid, or the engine's identity cannot be checked, so nothing was stopped: "
                  "check by hand that none of its tools is still running"),
    # round 2 nit 3: another stop of this console is out, not this scan's: never "this scan is already being stopped"
    "stop_out": "another stop is still finishing: press Stop again in a moment",
}
STOPPED = ("stopped", "done")
UNFINISHED = ("queued", "running")          # a stage in either is not one of the finished steps
STATE_READS = 3                             # a phase and its held answer, read until they agree


def _answer(status_code: int, body: dict) -> Response:
    return Response(_json(body), status_code=status_code, media_type="application/json",
                    headers=NO_STORE)


def _strict(value):
    """`value` as strict JSON can carry it: NaN and Infinity (json.loads accepts them) become None."""
    return json.loads(json.dumps(value), parse_constant=_no_constant)


@router.post("/ui/scan")
def scan(request: Request, token: str = Form(default=""), action: str = Form(default=""),
         ack: str = Form(default=""), cidr: str = Form(default=""), site: str = Form(default=""),
         answer: str = Form(default=""), run: str = Form(default="")):
    """One click. 202 `{run_id}`; 409 `{error: running, site, run_id, detail}` while any scan runs; 409
    `{error: stale, detail}` when the click does not match the held answer; 403 without the token.
    `action=stop`: `_stop` (202 `{stopped, status}`, 400 `fields`, 409 with the reason).
    `action=cancel`: `_cancel` (200 `{cancelled}`, 400 `fields`, 409 stale)."""
    c = console(request)
    if c.readonly:                          # the middleware already refused it: belt and braces
        raise HTTPException(status_code=404, detail=NOT_FOUND, headers=NO_STORE)
    try:
        check_token(c, token)
    except HTTPException as exc:            # the same refusal, never cached
        raise HTTPException(status_code=exc.status_code, detail=exc.detail, headers=NO_STORE) from None
    if c.manager is None:
        raise HTTPException(status_code=503, detail=NO_MANAGER, headers=NO_STORE)
    if action == "stop":
        return _stop(c, run, ack=ack, cidr=cidr, site=site, answer=answer)
    if action == "cancel":
        return _cancel(c, answer, ack=ack, cidr=cidr, site=site, run=run)
    try:
        run_id = c.manager.start_quickstart(action, ack=ack or None, cidr=cidr or None,
                                            site=site or None, answer=answer or None)
    except StaleAnswer as exc:
        return _answer(409, {"error": "stale", "detail": str(exc)})
    except ToolLeftRunning as exc:          # a failed stop's tool still alive (O-1): the fixed sentence
        return _answer(409, {"error": "running", "site": exc.site, "run_id": exc.run_id, "detail": str(exc)})
    except RunInProgress as exc:
        # item 9: a plain line the page shows (it showed "out of date" for every refusal), worded as the
        # classic start route words it (web_scans.py): the manager's own sentence when both names are
        # known; else "a scan is starting" for this console's slot, "another console's" otherwise (a
        # SlotBusy), never "site None" (null here is "not known"). No fact beyond the names.
        known = exc.site is not None and exc.run_id is not None
        line = str(exc) if known else A_SCAN_STARTING if exc.here is True else ANOTHER_CONSOLE
        return _answer(409, {"error": "running", "site": exc.site, "run_id": exc.run_id, "detail": line})
    except OSError as exc:                  # the launch failed: never cached, the path not shown
        LOG.error("quickstart call could not be started: %s", exc)
        return _answer(500, {"error": "failed", "detail": START_FAILED})
    return _answer(202, {"run_id": run_id})


def _count(report: dict, key: str) -> int | None:
    """report[key] when it is a plain int of 0 or more (never a bool), else None."""
    value = report.get(key)
    return value if type(value) is int and value >= 0 else None


def _cleanup_answer(run: str, report) -> Response:
    """NEXT 468 r1 (m2): the answer to `stop_stale_run`'s report, allow-only. 202 `cleaned` / `nothing` only for a report
    that says, in its own words, that the tool record was read (`unchecked` False), named no junk line (`junk` 0) and left no
    group (`left` 0). A record that could not be read, or a junk line, is 409 `unchecked`; a group left is 409 `not_stopped`;
    a report of any other shape is `not_stopped` too (fail closed). The fixed words, never a path."""
    if not isinstance(report, dict):
        return _answer(409, {"error": "not_stopped", "detail": STOP_REFUSED["not_stopped"]})
    counts = {key: _count(report, key) for key in ("cleared", "already_gone", "left", "junk")}
    if report.get("unchecked") is not False or counts["junk"] != 0:
        return _answer(409, {"error": "unchecked", "detail": STOP_REFUSED["unchecked"], "cleanup": report})
    if None in counts.values() or counts["left"] != 0:   # a group the kill could not stop never reads as stopped
        return _answer(409, {"error": "not_stopped", "detail": STOP_REFUSED["not_stopped"], "cleanup": report})
    return _answer(202, {"stopped": run, "status": "cleaned" if counts["cleared"] else "nothing", "cleanup": report})


def _cancel(c: Console, answer: str, **others: str) -> Response:
    """The Cancel on a proposal (#34): `answer` handed to `cancel_answer` verbatim. Any other click
    field is a 400 and nothing is called; a stale one is the 409 every stale click gets."""
    if any(others.values()):
        return _answer(400, {"error": "fields", "detail": CANCEL_FIELDS_SENT})
    try:
        c.manager.cancel_answer(answer or None)
    except StaleAnswer as exc:
        return _answer(409, {"error": "stale", "detail": str(exc)})
    return _answer(200, {"cancelled": answer})


def _stop(c: Console, run: str, *, site: str = "", **others: str) -> Response:
    """The stop click: `run` handed to `stop_own` verbatim (an empty one is stale without a call).
    Any other click field is a 400 and nothing is called; `site` is the one a refused start's
    offered Stop carries (r1 n6), and the cleanup requires it to match the offer (round 2 nit 5: no
    site, no cleanup, never a guessed folder). Whatever `stop_own`
    raises is logged by its class and answered `not_stopped`: a stop that cannot say it stopped never
    reads as stopped. On its `stale` answer alone (NEXT 468), `stop_stale_run` cleans a dead engine's
    run and the answer says what it cleared; a cleanup that raises is answered `not_stopped` by class,
    never as cleaned. While any stop of this console is already out (`stop_out()` with no names, r1
    n2: a cleanup from another tab), a second Stop answers `stopping` (round 2 nit 3: its own words,
    another stop is still finishing), not `stale`, and runs none."""
    if any(others.values()):
        return _answer(400, {"error": "fields", "detail": STOP_FIELDS_SENT})
    if not run:
        return _answer(409, {"error": "stale", "detail": STOP_REFUSED["stale"]})
    try:
        result = c.manager.stop_own(run)
    except Exception as exc:                # noqa: BLE001 — fail closed, the text never shown (M-13); broad: fail closed: the operator must stop by hand; raw text in the log only
        # the operator must stop it by hand: the console's log keeps the whole trace (T2 xhigh M-1);
        # the answer keeps its one fixed sentence
        LOG.error("stop of run %r failed (%s)", run, type(exc).__name__, exc_info=True)
        result = "not_stopped"
    if result in STOPPED:
        return _answer(202, {"stopped": run, "status": result})
    if result == "stop_out":                # round 2 nit 3: another stop is out; the /ui's known code, its own words
        return _answer(409, {"error": "stopping", "detail": STOP_REFUSED["stop_out"]})
    if result == "stale":                   # NEXT 468: the engine is already dead; clear what it left
        if c.manager.stop_out():            # r1 n2: another tab's cleanup is out: it, not this click, clears the run
            return _answer(409, {"error": "stopping", "detail": STOP_REFUSED["stop_out"]})
        try:
            report = c.manager.stop_stale_run(run, site=site or None)
        except Exception as exc:            # noqa: BLE001 — fail closed, the text never shown; broad: fail closed: the cleanup's own text is never shown
            LOG.error("dead-engine cleanup of run %r failed (%s)", run, type(exc).__name__, exc_info=True)
            return _answer(409, {"error": "not_stopped", "detail": STOP_REFUSED["not_stopped"]})
        if report is not None:
            return _cleanup_answer(run, report)
        if c.manager.stop_out():            # r1 n2: a cleanup that started meanwhile is out: not today's stale answer
            return _answer(409, {"error": "stopping", "detail": STOP_REFUSED["stop_out"]})
    return _answer(409, {"error": result if result in STOP_REFUSED else "not_stopped",
                         "detail": STOP_REFUSED.get(result, STOP_REFUSED["not_stopped"])})


def _site_name(c: Console, site: str) -> str:
    """The site's display name, or its id when its site.yml does not give one."""
    try:
        return load_site(site, c.sites_root).display_name or site
    except (SiteError, OSError, ValueError, RecursionError):   # a site.yml nested past the limit too
        return site


def _run(c: Console, site: str | None, run_id: str | None) -> dict | None:
    """The run's card: its state as `manager.status` reports it, the step it is on of the stages
    run.json records, its start and elapsed time, the site's name, and the running step's name and
    estimate (`progress_fields`, P2 §7.4). None with no resolved site, no run folder, or a run.json
    status cannot read."""
    if site is None or run_id is None:
        return None
    status = _status(c, site, run_id)
    if not isinstance(status, dict):
        return None
    stages = status.get("stages")
    stages = stages if isinstance(stages, dict) else {}
    steps = len(stages)
    finished = sum(1 for s in stages.values()
                   if isinstance(s, dict) and s.get("state") not in UNFINISHED)
    return {"state": status.get("state"), "step": min(finished + 1, steps), "steps": steps,
            "started": status.get("started"), "elapsed_s": status.get("elapsed_s"),
            "site_name": _site_name(c, site),
            **progress_fields(status, c.runs_root / site / run_id)}


def _phase_and_held(manager) -> tuple[dict, dict | None]:
    """The phase and, while it is `answered`, the held answer it names. Two reads, so a click between
    them could start a new call; they are read again until the answer's id is the phase's. When they
    never agree, a new call is still being made: `starting` with no site (the page polls again in a
    second), never an `answered` with nothing in it, which the page would read as a call that stopped
    before answering, and stop polling on (T3 xhigh NIT-1)."""
    for _ in range(STATE_READS):
        phase = manager.quickstart_phase()
        if phase["phase"] != "answered":
            return phase, None
        held = manager.last_answer
        if isinstance(held, dict) and held.get("run_id") == phase["run_id"]:
            return phase, held
    phase = manager.quickstart_phase()
    if phase["phase"] == "answered":
        phase = {**phase, "phase": "starting", "site": None}
    return phase, None


def _failed_run(phase: dict) -> str | None:
    """NEXT 201 edge: 'site/run id' of the run whose stop did not confirm, while stop_failed is True, else None: the record's
    own key (idle or answered, or a marked run elsewhere), or this console's own running slot's run."""
    if phase.get("stop_failed") is not True:
        return None
    key = phase.get("stop_failed_run")
    if isinstance(key, str) and key:
        return key
    site, run_id = phase.get("site"), phase.get("run_id")
    return f"{site}/{run_id}" if phase.get("here") is True and isinstance(site, str) and site and isinstance(run_id, str) and run_id else None


@router.get("/api/scan/state")
def state(request: Request):
    """`{phase, site, run_id, here, answer, answer_id, log_tail, run}` (spec §5.2), plus this
    console's own slot's stop fields `kind, stoppable, stopping, stop_failed, stop_phase` (P2 §7.2;
    for anything else None/False/False/False/None, except `stopping` True and the stop's `kind` on an
    idle or answered phase while this console's stop is still answering, T08b r3), and `stop_note`: the sentence while a failed
    stop's tool lives on or cannot be checked (O-1), else null; `stop_failed_run`: 'site/run id' of that failed stop's run, else
    null (NEXT 201 edge); `stop_ready`: `{site, run_id}` of a dead engine's run whose recorded tool groups refused a start
    (NEXT 468, `manager.stop_needed`), else null — the page offers that run's Stop while it is set."""
    if request.url.query:
        raise HTTPException(status_code=400, detail=NO_QUERY, headers=NO_STORE)
    c = console(request)
    if c.readonly:
        raise HTTPException(status_code=404, detail=NOT_FOUND, headers=NO_STORE)
    if c.manager is None:
        raise HTTPException(status_code=503, detail=NO_MANAGER, headers=NO_STORE)
    phase, held = _phase_and_held(c.manager)
    obj, answer_id, log_tail = None, None, None
    if phase["phase"] == "answered" and held is not None:
        answer_id = held["run_id"]
        obj = held.get("object")
        log_tail = held.get("log_tail") if obj is None else None
        if obj is not None:
            try:
                obj = _strict(obj)
            except (ValueError, TypeError, RecursionError) as exc:
                LOG.warning("quickstart answer not shown (%s): run %s", type(exc).__name__, answer_id)
                obj, log_tail = None, NOT_SHOWN
    body = {"phase": phase["phase"], "site": phase.get("site"), "run_id": phase.get("run_id"),
            "here": phase.get("here") is True, "answer": obj, "answer_id": answer_id,
            "log_tail": log_tail, "run": _run(c, phase.get("site"), phase.get("run_id")),
            **stop_fields(phase), "stop_note": phase.get("stop_note"), "stop_failed_run": _failed_run(phase),
            "stop_ready": c.manager.stop_needed()}
    # the bytes really sent: _strict checks the answer at its own depth, with ASCII escapes, so a lone
    # surrogate (an engine's os.fsdecode'd path, json.dumps'd; a run.json's own string) or an answer
    # one level inside the nesting limit passes it and still fails here. Rather than a 500 with no
    # no-store on every poll (T3 xhigh MINOR-1), the fields go in stages, each time encoded again
    # (T3 high NIT-1, NIT-3): first the run card (run.json is read apart from the answer, so a held
    # answer is still shown); then the answer, NOT_SHOWN said in its place only while the phase is
    # `answered` (a log tail is only ever a held call's); then the site, which is the held answer's
    # or a run folder's name (`_run_dirs` does not check site names). The class only: never the text.
    stages = ({"run": None},
              {"answer": None, **({"log_tail": NOT_SHOWN} if body["phase"] == "answered" else {})},
              {"site": None})
    try:
        payload = _json(body)
    except (ValueError, TypeError, RecursionError) as exc:
        LOG.warning("quickstart state not encodable (%s): run %s", type(exc).__name__, answer_id)
        for i, drop in enumerate(stages):
            body.update(drop)
            try:
                payload = _json(body)
                break
            except (ValueError, TypeError, RecursionError):
                if i == len(stages) - 1:
                    raise
    return Response(payload, status_code=200, media_type="application/json", headers=NO_STORE)
