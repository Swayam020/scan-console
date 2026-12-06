"""The FastAPI app factory. Start it with `scan-console` (app/server.py), never with a bare
uvicorn command: the port the host checks are built from has to be the port it listens on.

Task 2 is the shell: the dashboard and the localhost guards. The page routers — web_scans
(Task 4), web_runs (Task 5), web_hosts (M3 Task 2), web_findings (M3 Task 3), web_compare
(M3 Task 4), web_scope (M3 Task 5) — are included here and take their token from
app.state.console.

The dashboard's KPI strip is computed here rather than in app/console.py because it is the
dashboard's own view of the sites, not a fact about them: each site's newest run that finished
(older than that is history, newer than that is still growing), read through app/rundata.py so
every number is recounted from that run's files at request time and nothing is remembered from
the last request. The missing-tool line is page-level and says nothing about a site: a scanner
that is not installed is a stage every scan here will quietly skip, and which tools the inventory
could not find is named once, at the top, rather than repeated per site. Like the scope page,
the inventory is reached as `tools.inventory()` through the module, so one patch covers both.

The retention line is the third per-site fact (`retention_notice`): a purge is a command a person
runs, never a scan side effect, so raw ageing past a site's own keep is something the page says out
loud rather than cleans up quietly — counted by `scanengine.purge.retention_gap`, the same walk the
dry run plans from, and affordable on a page load because it only ever stats."""
import importlib.util
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import addrmap, rundata
from app.console import APP_DIR, Console, console, make_templates
from app.security import BasicPassword, LocalOnly, ReadOnlyLan
from app.web_analyst import router as analyst_router
from app.web_brand import router as brand_router
from app.web_compare import router as compare_router
from app.web_findings import router as findings_router
from app.web_hosts import router as hosts_router
from app.web_runs import router as runs_router
from app.web_scan_ui import router as scan_ui_router
from app.web_scans import router as scans_router
from app.web_scope import router as scope_router
from app.web_ui import LanBodies
from app.web_ui import router as ui_router
from app.web_unclassified import router as unclassified_router
from scanengine import purge, tools
from scanengine.site import SiteError, load_site

DEFAULT_PORT = 8765


def make_manager(runs_root: Path, launcher, clock: Callable[[], datetime], *,
                 sites_root: Path | None = None, quickstart_launcher=None):
    """The ScanManager (None only on a tree without app/manager.py, so the shell still runs).

    A launcher of None means "use the manager's default": passing None over a default argument
    would replace it, so it is only passed on when one was given. The same holds for the quickstart
    launcher (None: the real `app.quickstart_launch.launch`; a test that starts a quickstart call passes
    a fake, and tests/conftest.py refuses any real engine argv as the backstop). The sites root
    reaches both kinds of child as SCAN_SITES_DIR, so the engine writes the sites this console lists."""
    if importlib.util.find_spec("app.manager") is None:
        return None
    from app.manager import ScanManager       # imported late: the module lands in Task 3
    kwargs: dict = {"clock": clock}
    if launcher is not None:
        kwargs["launcher"] = launcher
    if sites_root is not None:
        kwargs["sites_root"] = sites_root
    if quickstart_launcher is not None:
        kwargs["quickstart_launcher"] = quickstart_launcher
    return ScanManager(runs_root, **kwargs)


FIX_NEXT = 4             # the dashboard's short list; the findings page has the rest


def site_board(c: Console, site: str) -> dict | None:
    """The site's headline numbers, address map and first findings, recounted from the files of
    its newest run that finished: a run still going has an inventory that grows while you watch,
    and a site with no finished run has nothing to show — None, which the template says as
    nothing, not as zeroes. A `partial` run counts as finished (audit item 1): its artefacts are all
    there, it simply says one stage failed, and the site row's own chip carries that word."""
    for run in c.runs(site):                        # newest first: a run id starts with its date
        if run.state in rundata.COMPLETE:
            rd = rundata.load_run(c.runs_root, site, run.id, sites_root=c.sites_root)
            if rd is None:
                return None
            found = [f for f in rd.findings if isinstance(f, dict)]   # worst first, as written
            return {"run_id": run.id, "kpis": rundata.kpis(rd), "map": addrmap.address_map(rd),
                    "fix_next": [dict(f, agent_rows=rundata.agent_rows(f)) for f in found[:FIX_NEXT]],
                    "more_findings": max(len(found) - FIX_NEXT, 0)}
    return None


def missing_tools() -> list[str]:
    """The tools some stage calls that this machine does not have, as the dashboard's one warning
    line names them. The credentialed tools are left out (Task 6): a site with no `cred:` block must
    not warn about a reader it can never use. Reached through the module, as everywhere the
    inventory is read."""
    return sorted(name for name, info in tools.inventory().items()
                  if not info.path and name in tools.STAGE_TOOLS
                  and name not in tools.CREDENTIALED_TOOLS)


def mib(n: int) -> str:
    """A byte count the way every size on this console is written: MiB, one decimal. Raw grows by
    megabytes, so a count of bytes is not a number a person reads; the site's own dry run prints the
    exact bytes, and this is the same size at the precision the page can carry."""
    return f"{n / (1024 * 1024):.1f} MiB"


def retention_notice(c: Console, site: str, now: Callable[[], datetime]) -> dict | None:
    """The dashboard's D9 line for one site, or None when there is nothing to say: raw tool output
    past this site's own `raw_days`, counted by the same function `scan purge` plans from, so the
    page and a dry run cannot disagree.

    Every part of it is a per-site fact read from that site's own files, so every part of it can fail
    the way that site has already failed: a site whose `site.yml` or scope file will not load has no
    policy to be overdue under, and a tree that cannot be walked has no count. Either is the absence
    of a notice, never an error page — the row's own `error` panel already says what is wrong."""
    try:
        loaded = load_site(site, c.sites_root)
        gap = purge.retention_gap(loaded, c.runs_root / site, policy=loaded.retention, now=now())
    except (SiteError, OSError):
        return None
    return None if gap is None else {**gap, "size": mib(gap["bytes"])}


class RevalidatedStatic(StaticFiles):
    """StaticFiles that always make the browser revalidate (Cache-Control: no-cache): the etag keeps the
    reply a cheap 304, and an upgraded console never runs the old UI code from a heuristic cache."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-cache"
        return response


def create_app(runs_root: Path, sites_root: Path, launcher=None,
               clock: Callable[[], datetime] = datetime.now,
               port: int = DEFAULT_PORT, *,
               lan_addr: str | None = None,
               lan_password: str | None = None,
               quickstart_launcher=None) -> FastAPI:
    # resolved once: both kinds of child run from REPO_ROOT, so a relative root would name another
    # folder to them than the one this console lists and validates (T3 xhigh MINOR-2)
    runs_root, sites_root = Path(runs_root).resolve(), Path(sites_root).resolve()
    manager = make_manager(runs_root, launcher, clock, sites_root=sites_root,
                           quickstart_launcher=quickstart_launcher)
    readonly = lan_addr is not None
    # no FastAPI docs or schema endpoints: the console is a UI, not a published API
    # (NEXT 466b). docs_url/redoc_url were already off; openapi_url is the route itself.
    app = FastAPI(title="Scan console", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.console = Console(runs_root, sites_root, manager, make_templates(),
                                readonly=readonly)
    app.state.manager = manager
    # the LAN feed bodies (app/web_ui.py): only the LAN instance has a memo, so no analyst body is
    # ever in one, and no LAN body is ever served from loopback
    app.state.lan_bodies = LanBodies() if readonly else None
    # Last added runs first: Host/Origin, then the shared password, then the write refusal.
    app.add_middleware(ReadOnlyLan, enabled=readonly)
    if readonly:
        app.add_middleware(BasicPassword, password=lan_password)
    app.add_middleware(LocalOnly, port=port, lan_addr=lan_addr)
    if not readonly:                               # the analyst bundle: never mounted on LAN
        app.mount("/static/ui/analyst", RevalidatedStatic(directory=APP_DIR / "static_analyst"),
                  name="static_analyst")
    app.mount("/static", RevalidatedStatic(directory=APP_DIR / "static"), name="static")
    app.include_router(scans_router)               # Task 4: GET /scans/new and POST /scans
    app.include_router(runs_router)                # Task 5: /runs, the run page, its status, Stop
    app.include_router(hosts_router)               # M3 Task 2: /hosts and one device's page
    app.include_router(findings_router)            # M3 Task 3: GET /findings, one card each
    app.include_router(compare_router)             # M3 Task 4: GET /sites/{site}/compare
    app.include_router(scope_router)               # M3 Task 5: GET /sites/{site}/scope
    app.include_router(analyst_router)             # M4b Task 4: the advisory analyst
    app.include_router(brand_router)               # site theme: GET /brand/logo, cached
    app.include_router(unclassified_router)        # M7 Task 18: one run's devices with no role
    app.include_router(ui_router)                  # P1 Task 4: /ui, /api/sites, the run feed
    app.include_router(scan_ui_router)             # P3 Task 3: POST /ui/scan, GET /api/scan/state

    @app.api_route("/", methods=["GET", "HEAD"])
    def home():
        """P2b (P2B-NOW-26N item 6): the new console is the one dashboard, so the loopback `/` opens it, as LAN `/`
        already does (ReadOnlyLan answers LAN `/` before any route). A relative Location, like LAN's."""
        return Response(status_code=303, headers={"Location": "/ui"})

    @app.get("/classic")
    def dashboard(request: Request):
        """The classic dashboard, kept reachable by its URL only (old links and tests); retiring it is Swayam's call."""
        c = console(request)
        overview = c.overview()
        for row in overview:                       # each site's own numbers, from its own files
            row["board"] = site_board(c, row["site"])
            row["kpis"] = row["board"]["kpis"] if row["board"] else None
            row["retention"] = retention_notice(c, row["site"], clock)
        return c.render(request, "dashboard.html",
                        {"overview": overview, "sites_root": c.sites_root,
                         "missing_tools": missing_tools()})

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        """Every browser asks this path, and this console's mark is the inline SVG in every page's
        own `<link rel="icon">`, so there is nothing to serve here — but a 404 for it is a line of
        noise in the log on every machine that opens the console. `no content` is the honest answer:
        there is an icon, and it is not at this path."""
        return Response(status_code=204)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        """A browser gets a page, a script gets the detail as JSON (both carry the status and any
        headers the exception names, e.g. the feed's `Cache-Control: no-store`)."""
        if "text/html" in request.headers.get("accept", ""):
            page = console(request).render(request, "error.html",
                                           {"status": exc.status_code, "detail": exc.detail},
                                           exc.status_code)
            page.headers.update(exc.headers or {})
            return page
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    return app
