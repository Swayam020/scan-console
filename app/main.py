"""The FastAPI app factory. Start it with `scan-console` (app/server.py), never with a bare
uvicorn command: the port the host checks are built from has to be the port it listens on.

The console is the new UI (/ui, app/web_ui.py + app/web_scan_ui.py) and the run deliverables it links (app/web_runs.py).
Three old pages stay until /ui carries what they do: the unknowns page (458b), the analyst page (458c) and the classic
new-scan form the /ui Advanced form reads (458d). The other old pages (the classic dashboard, the runs list, the run page,
devices, findings, compare, scope) were removed on 3 Dec (NEXT 458a, OLD-UI-DELETE-3D)."""
import importlib.util
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.console import APP_DIR, Console, console, make_templates
from app.security import BasicPassword, FrameRefusal, LocalOnly, ReadOnlyLan
from app.web_analyst import router as analyst_router
from app.web_brand import router as brand_router
from app.web_runs import router as runs_router
from app.web_scan_ui import router as scan_ui_router
from app.web_scans import router as scans_router
from app.web_scopelists import router as scopelists_router
from app.web_ui import LanBodies
from app.web_ui import router as ui_router
from app.web_unclassified import router as unclassified_router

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


class FrameRefusedApp(FastAPI):
    """FastAPI whose whole middleware stack sits inside `FrameRefusal` (csec-f1): outside every add_middleware layer, so
    LocalOnly's, BasicPassword's and ReadOnlyLan's own refusals carry it, and outside Starlette's ServerErrorMiddleware,
    so even a bare 500 does."""

    def build_middleware_stack(self):
        return FrameRefusal(super().build_middleware_stack())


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
    app = FrameRefusedApp(title="Scan console", docs_url=None, redoc_url=None, openapi_url=None)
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
    app.include_router(scans_router)               # GET /scans/new + POST /scans: the /ui Advanced form's server (458d)
    app.include_router(runs_router)                # the run deliverables: report, annex, cves.csv, files
    app.include_router(analyst_router)             # M4b Task 4: the advisory analyst (its page until 458c)
    app.include_router(brand_router)               # site theme: GET /brand/logo, cached
    app.include_router(unclassified_router)        # M7 Task 18: one run's devices with no role (until 458b)
    app.include_router(ui_router)                  # P1 Task 4: /ui, /api/sites, the run feed
    app.include_router(scan_ui_router)             # P3 Task 3: POST /ui/scan, GET /api/scan/state
    app.include_router(scopelists_router)          # P5 G3: POST /scans/scope-lists, add-only

    @app.api_route("/", methods=["GET", "HEAD"])
    def home():
        """P2b (P2B-NOW-26N item 6): the new console is the one dashboard, so the loopback `/` opens it, as LAN `/`
        already does (ReadOnlyLan answers LAN `/` before any route). A relative Location, like LAN's."""
        return Response(status_code=303, headers={"Location": "/ui"})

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
