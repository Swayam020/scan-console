"""The LAN instance is the client view (UI-MOVE-2 a, UI-MOVE-3): an allow-list of routes, GET and
HEAD only, no websockets, and `/` is a bare 303 to `/ui`. Everything else is the middleware's own
plain 404, before any handler runs.

This file keeps its own literal copy of the ruling and never imports the constants it checks.
Synthetic data only (RFC 5737 addresses); no real network, no listening socket.
"""
import asyncio
from pathlib import Path
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import security
from app.main import create_app
from helpers import plant_run
from ui_fixture import LONG_RUN

RULING = (r"^/ui$", r"^/api/sites$", r"^/api/runs/[^/]+/[^/]+/feed$", r"^/runs/[^/]+/[^/]+/report$",
          r"^/runs/[^/]+/[^/]+/report\.pdf$", r"^/brand/logo$", r"^/favicon\.ico$", r"^/static/(?!ui/analyst/).+$")
RUN = "/runs/lab/20261124_120000"
APP_DIR = Path(__file__).resolve().parents[1] / "app"
BASE = "http://192.0.2.50:8765"
CONCRETE = {"{site}": "lab", "{run_id}": "20261124_120000", "{device_id}": "192.0.2.10", "{name}": "run.json"}


def _concrete(path: str) -> str:
    for placeholder, value in CONCRETE.items():
        path = path.replace(placeholder, value)
    return path


def _routes(app):
    """Every route the app serves, flattened. FastAPI 0.16x keeps an included router as one
    `_IncludedRouter` entry in `app.routes` (no `.path`), so walk into it; none of ours has a
    prefix, which is asserted, so each route's own `.path` is the path it answers."""
    def walk(routes):
        for route in routes:
            inner = getattr(route, "original_router", None)
            if inner is not None:
                assert route.include_context.prefix == ""
                yield from walk(inner.routes)
            else:
                yield route
    return list(walk(app.routes))


def _get(client, path):
    """GET this exact path. httpx reads a relative `//ui` as a network-path reference and merges
    it with the base URL into `/` (the request never carries `//ui`), so a path that starts with
    `/` goes out as an absolute URL, which keeps every slash."""
    return client.get(f"{BASE}{path}" if path.startswith("/") else path)


def _mw_404(r):
    return r.status_code == 404 and r.text == "not found" and r.headers["content-type"].startswith("text/plain")


def _roots(tmp_path):
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    sites.mkdir()
    plant_run(runs / "lab", "20261124_120000",
              files={"report.html": "<!doctype html><title>Report</title><p>synthetic report</p>"})
    return runs, sites


@pytest.fixture
def lan_app(tmp_path):
    runs, sites = _roots(tmp_path)
    return create_app(runs, sites, lan_addr="192.0.2.50", lan_password="pw", port=8765)


@pytest.fixture
def lan_client(lan_app):
    c = TestClient(lan_app, base_url=BASE)
    c.auth = ("x", "pw")
    return c


@pytest.fixture
def client(tmp_path):
    runs, sites = _roots(tmp_path)
    return TestClient(create_app(runs, sites, port=8765), base_url="http://127.0.0.1:8765")


def test_the_lan_list_is_exactly_the_ruling(lan_app):
    assert security.LAN_ROUTE_PATTERNS == RULING
    allowed = {_concrete(r.path) for r in _routes(lan_app)
               if hasattr(r, "methods") and security.lan_allowed(_concrete(r.path))}
    assert allowed == {"/ui", "/api/sites", "/api/runs/lab/20261124_120000/feed", f"{RUN}/report",
                       f"{RUN}/report.pdf", "/brand/logo", "/favicon.ico"}


def test_allowed_routes_reach_their_handler_and_their_variants_do_not(lan_client):
    for p in ("/ui", "/api/sites", "/api/runs/lab/20261124_120000/feed", f"{RUN}/report", f"{RUN}/report.pdf",
              "/brand/logo", "/favicon.ico"):
        assert not _mw_404(lan_client.get(p)), p                 # the handler answers (a logo-less /brand/logo is its own 404)
        for v in (p + "/", p.replace("/", "//", 1)):
            assert _mw_404(_get(lan_client, v)), v


def test_the_report_itself_is_served_on_lan(lan_client):
    r = lan_client.get(f"{RUN}/report")
    assert r.status_code == 200 and "synthetic report" in r.text


def test_every_unlisted_route_gets_the_middleware_404(lan_client, lan_app):
    for route in _routes(lan_app):
        p = _concrete(route.path)
        if p == "/" or security.lan_allowed(p):
            continue
        for v in (p, p + "/", p.replace("/", "//", 1), p.replace("/", "%2F")):
            assert _mw_404(_get(lan_client, v)), v


def test_an_encoded_slash_cannot_reach_a_closed_route(lan_client):
    assert _mw_404(lan_client.get(f"{RUN}%2Ffiles/report"))


@pytest.mark.parametrize("path", [f"/runs/lab/{LONG_RUN}/report", f"/runs/lab/{LONG_RUN}/report.pdf",
                                  f"/api/runs/lab/{LONG_RUN}/feed"])
def test_a_segment_too_long_for_the_filesystem_gets_the_middleware_404(lan_client, path):
    assert _mw_404(lan_client.get(path)), path


def test_static_analyst_files_are_closed_on_lan(lan_client):
    assert _mw_404(lan_client.get("/static/ui/analyst/pipeline/main.js"))


def test_lan_root_is_a_bare_303_to_ui(lan_client):
    for method in ("GET", "HEAD"):
        r = lan_client.request(method, "/", follow_redirects=False)
        assert (r.status_code, r.headers["location"], r.content) == (303, "/ui", b"") and "set-cookie" not in r.headers


def test_every_other_method_on_lan_is_403_first(lan_client):
    for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"):
        for p in ("/", "/ui", "/nope", f"{RUN}/report"):
            r = lan_client.request(method, p)
            assert (r.status_code, r.text) == (403, "this console is read-only"), (method, p)


def test_a_lan_websocket_is_refused(lan_client):
    with pytest.raises(WebSocketDisconnect) as exc:
        with lan_client.websocket_connect("/ui"):
            pass
    assert exc.value.code == 1008


def test_loopback_is_unchanged(client):
    # NEXT 458a: / is the 303 to /ui (P2b), and the old runs list is gone on loopback as it always was on LAN
    root = client.get("/", follow_redirects=False)
    assert (root.status_code, root.headers["location"]) == (303, "/ui")
    assert client.get("/ui").status_code == 200 and client.get("/runs").status_code == 404


def test_only_lifespan_and_http_scopes_reach_the_app():
    """Lifespan passes through untouched; a websocket is closed with 1008 and an unknown scope type
    is dropped, neither reaching the app."""
    seen, sent = [], []

    async def inner(scope, receive, send):
        seen.append(scope["type"])

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        sent.append(message)

    mw = security.ReadOnlyLan(inner, enabled=True)
    for scope in ({"type": "lifespan"}, {"type": "websocket", "path": "/ui"}, {"type": "made-up"}):
        asyncio.run(mw(scope, receive, send))
    assert seen == ["lifespan"]
    assert [(m["type"], m.get("code")) for m in sent] == [("websocket.close", 1008)]


DOT_PATHS = ("/static/ui/./analyst/pipeline/main.js", "/static/ui//analyst/pipeline/main.js",
             "/static/./ui/analyst/pipeline/main.js", "/static/ui/%2E/analyst/pipeline/main.js",
             "/static/ui/x/../analyst/pipeline/main.js", "/static/../app.js", "/ui/.")


@pytest.fixture
def planted_static(lan_app, tmp_path):
    """Point the app's /static mount at a tree that holds an analyst file, so a path that slipped
    past the allow-list would really be served (no such file exists in app/static yet)."""
    root = tmp_path / "static"
    (root / "ui" / "analyst" / "pipeline").mkdir(parents=True)
    (root / "ui" / "analyst" / "pipeline" / "main.js").write_text("ANALYST-ONLY", encoding="utf-8")
    (root / "ui" / "client.js").write_text("CLIENT", encoding="utf-8")
    mount = next(r for r in _routes(lan_app) if getattr(r, "path", None) == "/static")
    static = mount._base_app
    static.directory, static.all_directories = str(root), [str(root)]
    return lan_app


def _raw_get(app, raw: str, root_path: str = ""):
    """One GET straight into the ASGI app, with no client in between: httpx would remove the dot
    segments itself (`/static/ui/./x` goes out as `/static/ui/x`), so the request the middleware
    sees would not be the one under test. `path` is the decoded form, as a server gives it."""
    out = []
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
             "scheme": "http", "path": unquote(raw), "raw_path": raw.encode(), "root_path": root_path,
             "query_string": b"", "server": ("192.0.2.50", 8765), "client": ("192.0.2.60", 50000),
             "headers": [(b"host", b"192.0.2.50:8765"), (b"authorization", b"Basic eDpwdw==")]}

    async def main():
        sent_body = asyncio.Event()
        received = []

        async def receive():               # the request once, then no disconnect until the end
            if not received:
                received.append(1)
                return {"type": "http.request", "body": b"", "more_body": False}
            await sent_body.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            out.append(message)
            if message["type"] == "http.response.body" and not message.get("more_body"):
                sent_body.set()

        await app(scope, receive, send)

    asyncio.run(main())
    start = next(m for m in out if m["type"] == "http.response.start")
    headers = {k.decode().lower(): v.decode() for k, v in start["headers"]}
    body = b"".join(m.get("body", b"") for m in out if m["type"] == "http.response.body")
    return start["status"], headers.get("content-type", ""), body


def test_the_planted_static_tree_is_really_served(planted_static):
    assert _raw_get(planted_static, "/static/ui/client.js")[::2] == (200, b"CLIENT")


@pytest.mark.parametrize("raw", DOT_PATHS)
def test_a_dot_or_empty_segment_gets_the_middleware_404(planted_static, raw):
    status, ctype, body = _raw_get(planted_static, raw)
    assert (status, body) == (404, b"not found") and ctype.startswith("text/plain"), (raw, status, body)


@pytest.mark.parametrize("path", ["/runs/lab/20261124_120000/files/run.json",
                                  "/static/runs/lab/20261124_120000/files/run.json"])
def test_a_non_empty_root_path_gets_the_middleware_404(lan_app, path):
    """With root_path="/static" the router strips it, so a path the /static pattern lets through
    would reach /runs/.../files/run.json. Any root_path at all is refused on LAN."""
    status, ctype, body = _raw_get(lan_app, path, root_path="/static")
    assert (status, body) == (404, b"not found") and ctype.startswith("text/plain"), (status, body)


REFUSED = ("/uix", "/ui/x", "/api/sitesx", "/api/runs/a/b/feed/x",
           "/runs/a/b/reportx", "/runs/a/b/report/x", "/runs/a/b/report.pdf.x",
           "/brand/logo2", "/favicon.ico.bak", "/ui\n", "/brand/logo\n",
           "/static/ui\\analyst/pipeline/main.js", "/static/ui/analyst\x00/pipeline/main.js",
           "/static/a;b.js", "/static/a b.js", "/static/\u00e9.js",
           "/static/.hidden", "/static/fonts/.x.woff2", "/.well-known", "/api/runs/.lab/20261124_120000/feed",
           "/runs/lab/.20261124_120000/report",
           "/static/" + "a" * 129, f"/api/runs/lab/{LONG_RUN}/feed",
           f"/runs/lab/{LONG_RUN}/report", f"/runs/lab/{LONG_RUN}/report.pdf")
ALLOWED = ("/ui", "/api/sites", "/api/runs/lab/20261124_120000/feed",
           "/runs/lab/20261124_120000-1/report", "/runs/lab/20261124_120000/report.pdf",
           "/brand/logo", "/favicon.ico", "/static/style.css", "/static/ui/pages/plan.js",
           "/static/" + "a" * 128)                                        # the longest segment the LAN takes


@pytest.mark.parametrize("path", REFUSED)
def test_lan_allowed_refuses(path):
    """A literal table: a prefix test or `re.match` instead of `fullmatch` lets these through."""
    assert security.lan_allowed(path) is False


@pytest.mark.parametrize("path", ALLOWED)
def test_lan_allowed_allows(path):
    assert security.lan_allowed(path) is True


def _static_dirs(app):
    for route in _routes(app):
        static = getattr(route, "_base_app", None)
        if hasattr(static, "all_directories"):
            yield from (Path(d).resolve() for d in [static.directory, *static.all_directories] if d)


def test_the_lan_app_never_mounts_the_analyst_bundle(lan_app):
    analyst = (APP_DIR / "static_analyst").resolve()
    dirs = list(_static_dirs(lan_app))
    assert dirs, "the /static mount should be found"
    assert not any(d == analyst or d in analyst.parents for d in dirs), dirs


def test_nothing_analyst_only_sits_under_the_lan_served_static():
    assert (APP_DIR / "static_analyst").is_dir()
    assert not (APP_DIR / "static" / "ui" / "analyst").exists()


def test_loopback_serves_the_analyst_bundle_from_its_own_mount(client):
    r = client.get("/static/ui/analyst/README")
    readme = (APP_DIR / "static_analyst" / "README").read_bytes()
    assert (r.status_code, r.content) == (200, readme)


@pytest.mark.parametrize("path", ["/static/ui/analyst/README", "/static/UI/analyst/README"])
def test_lan_never_serves_the_analyst_bundle(lan_app, path):
    status, _ctype, body = _raw_get(lan_app, path)
    readme = (APP_DIR / "static_analyst" / "README").read_bytes()
    assert status == 404 and readme not in body, (status, body)


def test_lan_segment_cap_is_the_run_id_cap():
    """NEXT 74: one 128 cap, defined once (scanengine.run.RUN_ID_MAX), so the two never drift apart."""
    from app import security
    from scanengine import run
    assert security.LAN_SEGMENT_MAX == run.RUN_ID_MAX
    assert "RUN_ID_MAX" in vars(security)                 # imported, not a second literal
