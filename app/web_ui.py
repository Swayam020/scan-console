"""The new console's shell and its JSON routes (P1, UI-MOVE): `GET /ui`, `GET /api/sites` and
`GET /api/runs/{site}/{run_id}/feed`. All GET, all read-only, every name checked by
`rundata.run_dir_for` before anything is read.

The shape of every answer is the instance's, never the request's: `console(request).readonly` (the
`--lan` instance) gets the client shape, the loopback instance the analyst shape. No query string,
header or cookie is read to choose it. So:

* `/ui` carries the per-process token in `<meta name="scan-token">` only on loopback; on LAN the
  token is not even handed to the template.
* the feed is `feedview.snapshot(...)` on loopback and `feedview.lan_view(snapshot(..., lan=True))`
  on LAN. `lan_view` is costly on a large run (0.46 s at 1002 devices), so a LAN instance keeps its
  LAN bodies in its own `LanBodies`, keyed by a digest of the snapshot they were made from: an
  unchanged run is answered from the memo, a changed one is made again. The loopback instance has
  no such memo, so a LAN body and an analyst body can never meet in one.

Run state is `manager.status` (I2); a folder holding a run.json that status cannot read is
`unreadable`, a snapshot, never a 404 (I3). Every answer, errors included, is `Cache-Control: no-store`.

The live poll (P2b, the UI session's contract P2B-SPLIT-26N): the loopback feed carries `cursor`, the
SHA-256 of the answer's own state (the snapshot, and `progress` while the run is live: an opaque hash
that names no path and no address). `?since=<cursor>` is answered with exactly `{"cursor": c,
"unchanged": true}` when the state hashes the same, else with the whole snapshot and its new cursor
(the page swaps the snapshot; there is no delta to get wrong, so a stale or unknown cursor is a reset,
never a partial stream). A `since` that is not one 64-digit lowercase hex cursor is a 400, checked
before anything is read. While the run is `starting` or `running` the snapshot also carries
`progress` (`scanprogress.progress_fields`, the run page's own step estimate).

LAN live (LAN-LIVE-26N): the same rules, through the LAN allow-list only. The LAN body is
`lan_view(snapshot(..., lan=True))` as before (no audit, no logs), `progress` in it only as plain words
(`feedview.LAN_PROGRESS`), and its cursor is the SHA-256 of that allow-listed body, never of the
analyst snapshot: the cursor moves only when what the client may see moves, so a change on the analyst
side alone (a guard line, a log tail, a raw stage reason) tells a LAN client nothing.
"""
import hashlib
import json
import logging
import re
import threading
from collections import OrderedDict

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from app import feedview
from app.console import Console, console
from app.manager import ScanManager
from app.rundata import run_dir_for
from app.scanprogress import progress_fields
from scanengine import onboarding
from scanengine.run import RUN_ID_RE
from scanengine.site import SiteError, load_site

router = APIRouter()
LOG = logging.getLogger("scan-console.ui")

NO_STORE = {"Cache-Control": "no-store"}
BAD_CURSOR = "since takes the cursor of an earlier answer"
CURSOR_RE = re.compile(r"[0-9a-f]{64}")
NO_SUCH_RUN = "no such run"
LAN_BODIES_MAX = 16                     # at ~1.7 MiB per 1000-device run: a bounded few tens of MiB


def _json(value, *, sort: bool = False) -> bytes:
    """The bytes a feed is sent as: strict JSON (a non-finite float raises, never `NaN`)."""
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
                      sort_keys=sort).encode("utf-8")


class LanBodies:
    """One LAN instance's feed answers, by the SHA-256 of the (lan=True) snapshot each was made from:
    `(body, cursor)`, the cursor the SHA-256 of the allow-listed body it is sent with, the body that
    body with the cursor in it. `lan_view` reads nothing but its argument, so an equal snapshot gives
    an equal answer: a hit is exact, never stale. Least recently used goes first past `max_entries`.
    In memory only."""

    def __init__(self, max_entries: int = LAN_BODIES_MAX):
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._bodies: OrderedDict[str, tuple[bytes, str]] = OrderedDict()

    def __len__(self) -> int:
        return len(self._bodies)

    def answer(self, snap: dict) -> tuple[bytes, str]:
        key = hashlib.sha256(_json(snap, sort=True)).hexdigest()
        with self._lock:
            hit = self._bodies.get(key)
            if hit is not None:
                self._bodies.move_to_end(key)
                return hit
        view = feedview.lan_view(snap)                # outside the lock: two misses may both make it
        assert "cursor" not in view                   # LAN_TOP names no cursor: the hash is of the view
        cursor = hashlib.sha256(_json(view, sort=True)).hexdigest()
        made = (_json({**view, "cursor": cursor}), cursor)
        with self._lock:
            self._bodies[key] = made
            self._bodies.move_to_end(key)
            while len(self._bodies) > self.max_entries:
                self._bodies.popitem(last=False)
        return made


# What ScanManager.status can raise on a run.json it was never meant to meet (I3: such a run is a
# snapshot, never a 500): `"stages": []` or `"stages": "x"` (AttributeError), deep nesting
# (RecursionError), a file that cannot be read (OSError). A start stamp that is not a string and an
# engine.pid no pid_t holds no longer raise (Task 4b: no elapsed time; a gone engine); TypeError,
# ValueError and OverflowError stay caught for whatever else run.json may hold.
STATUS_ERRORS = (AttributeError, TypeError, ValueError, RecursionError, OverflowError, OSError)


def _no_constant(_name):
    return None


def _status(c: Console, site: str, run_id: str) -> dict | None:
    """The run's state as `ScanManager.status` reports it (a dead engine's `running` reads
    `interrupted`), or None, which the feed and the site list read as `unreadable`, when status
    cannot read the run.json at all. NaN and Infinity (RunState.save writes them) become None, so
    every body is strict JSON. A console with no manager asks a fresh one: it has no child, launches
    nothing and writes nothing, so its answer is what run.json and the engine's pid file say."""
    manager = c.manager if c.manager is not None else ScanManager(c.runs_root)
    try:
        status = manager.status(site, run_id)
        return None if status is None else json.loads(json.dumps(status), parse_constant=_no_constant)
    except STATUS_ERRORS as exc:
        # the class and the names only: an exception's text can carry a path or run.json content
        LOG.warning("run status unreadable (%s): site %s run %s", type(exc).__name__, site, run_id)
        return None


def _stop_held(c: Console, site: str, run_id: str) -> bool:
    """NEXT 255 review ac9e0d6a S6 [SAFETY: the Stop path]: whether this console's manager reports a stop out (`stopping`)
    or failed (`stop_failed`) that may be this run's, so the feed holds what a Stop in versions kept until run.json and the
    marker settle. A stop the phase names for another run does not hold; one it names for no run (the slot already freed,
    a failed stop with no run record) holds. A phase that cannot be read holds (fails closed). No manager: nothing to read."""
    if c.manager is None:
        return False
    try:
        phase = c.manager.quickstart_phase()
    except Exception:                                   # noqa: BLE001  (any failure: hold)
        return True
    if not isinstance(phase, dict):
        return True
    if phase.get("stopping") is not True and phase.get("stop_failed") is not True:
        return False
    named = {f"{phase['site']}/{phase['run_id']}"} if phase.get("site") and phase.get("run_id") else set()
    if phase.get("stop_failed") is True and phase.get("stop_failed_run"):
        named.add(phase["stop_failed_run"])
    return not named or f"{site}/{run_id}" in named


def _no_such_run() -> HTTPException:
    return HTTPException(status_code=404, detail=NO_SUCH_RUN, headers=NO_STORE)


@router.get("/ui")
def shell(request: Request):
    """The shell page: the approved UI's frame, filled in by /static/ui/frame.js from the feed."""
    c = console(request)
    context = {"readonly": c.readonly, "shape": "lan" if c.readonly else "analyst"}
    if not c.readonly:
        context["token"] = c.token
    return c.templates.TemplateResponse(request, "ui.html", context, headers=NO_STORE)


@router.get("/api/sites")
def sites(request: Request):
    """Every site on this host (N9: on LAN too), each with every run folder that holds a run.json,
    newest first, its state from `manager.status` (`unreadable` when status cannot read it)."""
    c = console(request)
    out = []
    for name in c.site_names():                 # NAME_RE-checked folder names only
        # Swayam 29 Nov (real console): "Example Org: No finished scan of this network yet" read as a real network. The
        # committed template (sites/example, onboarding.TEMPLATE_SITE) is no network: a site of that name can never hold an
        # acknowledgement (authorisation.site_refusal), so it is never a scanned client network. Every list the UI draws from
        # this one (Home, picker, Settings, LAN view) skips it
        if onboarding.template_refusal(c.sites_root / name) is not None:
            continue
        try:
            display = load_site(name, c.sites_root).display_name or name
        except (SiteError, OSError, ValueError):
            display = name
        base = c.runs_root / name
        try:
            entries = list(base.iterdir()) if base.is_dir() else []
        except OSError as exc:                  # a runs/<site> folder that cannot be listed: no runs
            # the class and the site only, as _status logs: the exception's text carries the path
            LOG.warning("site runs unlistable (%s): site %s", type(exc).__name__, name)
            entries = []
        folders = []
        for f in entries:
            if not RUN_ID_RE.fullmatch(f.name):
                continue
            try:
                if f.is_dir() and (f / "run.json").is_file():
                    folders.append(f.name)
            except OSError:                     # one run folder we may not look into: that one only
                continue
        folders.sort(reverse=True)
        runs = []
        for run_id in folders:
            status = _status(c, name, run_id)
            state = status.get("state") if isinstance(status, dict) else None
            started = status.get("started") if isinstance(status, dict) else None
            runs.append({"id": run_id, "state": state if isinstance(state, str) else "unreadable",
                         "started": started if isinstance(started, str) else None})
        if c.readonly:                          # free text in client words, capped, as the LAN feed has it
            display = feedview._lan_text(display)
            for run in runs:
                run["state"] = feedview._lan_text(run["state"])
                run["started"] = feedview._lan_text(run["started"]) if run["started"] is not None else None
        out.append({"site": name, "display_name": display,
                    "latest_run": runs[0]["id"] if runs else None, "runs": runs})
    return Response(_json({"sites": out}), media_type="application/json", headers=NO_STORE)


@router.get("/api/runs/{site}/{run_id}/feed")
def feed(request: Request, site: str, run_id: str):
    """One run as the UI's recording: the analyst shape on loopback, the client shape on LAN, each
    with its `cursor`, and `?since=` answered as the module docstring says."""
    c = console(request)
    since = request.query_params.getlist("since")
    if since and (len(since) != 1 or not CURSOR_RE.fullmatch(since[0])):
        raise HTTPException(status_code=400, detail=BAD_CURSOR, headers=NO_STORE)
    run_dir = run_dir_for(c.runs_root, site, run_id)
    try:
        if run_dir is None or not run_dir.is_dir() or not (run_dir / "run.json").is_file():
            raise _no_such_run()
    except OSError:                             # any other filesystem refusal (the run id is already capped at RUN_ID_MAX, NEXT 73)
        raise _no_such_run() from None
    status = _status(c, site, run_id)
    snap = feedview.snapshot(c.runs_root, site, run_id, status, lan=c.readonly, sites_root=c.sites_root,
                             stop_held=not c.readonly and _stop_held(c, site, run_id))
    if snap is None:
        raise _no_such_run()
    if snap["run"]["state"] in feedview.LIVE:
        # run_dir_for's path is runs_root/site/run_id, the key the run page's /status and the state
        # route use, so a figure shown on one never goes back on another (scanprogress keeps the
        # highest shown per run folder and stage)
        snap["progress"] = progress_fields(status, run_dir)
    if c.readonly:                              # the allow-listed body, and the hash of exactly that
        body, cursor = request.app.state.lan_bodies.answer(snap)
    else:
        cursor = hashlib.sha256(_json(snap, sort=True)).hexdigest()
        body = None                                     # built only when it is the answer
    if since == [cursor]:
        body = _json({"cursor": cursor, "unchanged": True})
    elif body is None:
        body = _json({**snap, "cursor": cursor})
    return Response(body, media_type="application/json", headers=NO_STORE)
