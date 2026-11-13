"""The FastAPI app factory. Start it with `scan-console` (app/server.py), never with a bare
uvicorn command: the port the host checks are built from has to be the port it listens on.

Task 2 is the shell: the dashboard and the localhost guards. The page routers — web_scans
(Task 4), web_runs (Task 5), web_hosts (M3 Task 2), web_findings (M3 Task 3), web_compare
(M3 Task 4) — are included here and take their token from app.state.console."""
import importlib.util
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.console import APP_DIR, Console, console, make_templates
from app.security import LocalOnly
from app.web_compare import router as compare_router
from app.web_findings import router as findings_router
from app.web_hosts import router as hosts_router
from app.web_runs import router as runs_router
from app.web_scans import router as scans_router

DEFAULT_PORT = 8765


def make_manager(runs_root: Path, launcher, clock: Callable[[], datetime]):
    """The ScanManager, once Task 3 adds app/manager.py; None until then, so the shell runs.

    A launcher of None means "use the manager's default": passing None over a default argument
    would replace it, so it is only passed on when one was given."""
    if importlib.util.find_spec("app.manager") is None:
        return None
    from app.manager import ScanManager       # imported late: the module lands in Task 3
    kwargs: dict = {"clock": clock}
    if launcher is not None:
        kwargs["launcher"] = launcher
    return ScanManager(runs_root, **kwargs)


def create_app(runs_root: Path, sites_root: Path, launcher=None,
               clock: Callable[[], datetime] = datetime.now,
               port: int = DEFAULT_PORT) -> FastAPI:
    runs_root, sites_root = Path(runs_root), Path(sites_root)
    manager = make_manager(runs_root, launcher, clock)
    app = FastAPI(title="Scan console", docs_url=None, redoc_url=None)
    app.state.console = Console(runs_root, sites_root, manager, make_templates())
    app.state.manager = manager
    app.add_middleware(LocalOnly, port=port)
    app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")
    app.include_router(scans_router)               # Task 4: GET /scans/new and POST /scans
    app.include_router(runs_router)                # Task 5: /runs, the run page, its status, Stop
    app.include_router(hosts_router)               # M3 Task 2: /hosts and one device's page
    app.include_router(findings_router)            # M3 Task 3: GET /findings, one card each
    app.include_router(compare_router)             # M3 Task 4: GET /sites/{site}/compare

    @app.get("/")
    def dashboard(request: Request):
        c = console(request)
        return c.render(request, "dashboard.html",
                        {"overview": c.overview(), "sites_root": c.sites_root})

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        """A browser gets a page, a script gets the detail as JSON (both carry the status)."""
        if "text/html" in request.headers.get("accept", ""):
            return console(request).render(request, "error.html",
                                           {"status": exc.status_code, "detail": exc.detail},
                                           exc.status_code)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    return app
