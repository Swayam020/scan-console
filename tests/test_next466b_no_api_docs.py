"""NEXT 466b: the console serves no built-in API docs.

FastAPI registers `/openapi.json` on every app it builds (and `/docs` + `/redoc` too, when
those are enabled). This console is one operator's loopback UI plus a read-only client view
on LAN; neither page nor script under app/ asks for the schema, so the three paths are closed
(C6 route table, NEXT 466b). On main 25bfd8f4 docs_url and redoc_url were already None; the
schema route was the last one left.

The table below is the complete route list that `create_app` served on main 25bfd8f4, walked
the same way this file walks the app (FastAPI 0.16x keeps an included router as one
`_IncludedRouter` entry, so walk into it). The test asserts the app now serves that exact
table minus the docs route: no other path, and no method on any other path, changed.
"""
import pytest
from fastapi.testclient import TestClient

from app.main import create_app

LOOP_BASE = "http://127.0.0.1:8765"
LAN_BASE = "http://192.0.2.50:8765"

DOCS_PATHS = ("/openapi.json", "/docs", "/redoc")

OPENAPI_ROUTE = ("/openapi.json", ("GET", "HEAD"))
ANALYST_MOUNT = ("/static/ui/analyst", ())

# main 25bfd8f4, flattened; a Mount (the /static tree) carries no methods.
BEFORE = {
    OPENAPI_ROUTE,
    ("/static", ()),
    ("/scans/new", ("GET",)),
    ("/scans", ("POST",)),
    ("/runs", ("GET",)),
    ("/runs/{site}/{run_id}", ("GET",)),
    ("/runs/{site}/{run_id}/status", ("GET",)),
    ("/runs/{site}/{run_id}/files/{name}", ("GET",)),
    ("/runs/{site}/{run_id}/stop", ("POST",)),
    ("/runs/{site}/{run_id}/report", ("POST",)),
    ("/runs/{site}/{run_id}/report", ("GET", "HEAD")),
    ("/runs/{site}/{run_id}/report.pdf", ("GET", "HEAD")),
    ("/runs/{site}/{run_id}/annex", ("GET", "HEAD")),
    ("/runs/{site}/{run_id}/annex.pdf", ("GET", "HEAD")),
    ("/runs/{site}/{run_id}/cves.csv", ("GET",)),
    ("/runs/{site}/{run_id}/hosts", ("GET",)),
    ("/runs/{site}/{run_id}/hosts/{device_id}", ("GET",)),
    ("/runs/{site}/{run_id}/findings", ("GET",)),
    ("/sites/{site}/compare", ("GET",)),
    ("/sites/{site}/scope", ("GET",)),
    ("/runs/{site}/{run_id}/analyst", ("POST",)),
    ("/runs/{site}/{run_id}/analyst/status", ("GET",)),
    ("/runs/{site}/{run_id}/analyst", ("GET",)),
    ("/brand/logo", ("GET",)),
    ("/runs/{site}/{run_id}/unclassified", ("GET",)),
    ("/ui", ("GET",)),
    ("/api/sites", ("GET",)),
    ("/api/runs/{site}/{run_id}/feed", ("GET",)),
    ("/ui/scan", ("POST",)),
    ("/api/scan/state", ("GET",)),
    ("/", ("GET", "HEAD")),
    ("/classic", ("GET",)),
    ("/favicon.ico", ("GET",)),
}


def _routes(app):
    """Every route the app serves, flattened. An included router is one `_IncludedRouter` entry
    in `app.routes` (no `.path`), so walk into it; none of ours has a prefix (asserted), so each
    route's own path is the path it answers."""
    def walk(routes):
        for route in routes:
            inner = getattr(route, "original_router", None)
            if inner is not None:
                assert route.include_context.prefix == ""
                yield from walk(inner.routes)
            else:
                yield route
    return list(walk(app.routes))


def _table(app):
    return sorted((route.path, tuple(sorted(getattr(route, "methods", None) or ())))
                  for route in _routes(app))


def _app(tmp_path, *, lan=False):
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    runs.mkdir()
    sites.mkdir()
    kw = {"lan_addr": "192.0.2.50", "lan_password": "pw"} if lan else {}
    return create_app(runs, sites, port=8765, **kw)


def _lan_client(app):
    client = TestClient(app, base_url=LAN_BASE)
    client.auth = ("x", "pw")
    return client


def test_the_loopback_app_loses_only_the_docs_route(tmp_path):
    app = _app(tmp_path)
    assert _table(app) == sorted((BEFORE - {OPENAPI_ROUTE}) | {ANALYST_MOUNT})


def test_the_lan_app_loses_only_the_docs_route(tmp_path):
    app = _app(tmp_path, lan=True)
    assert _table(app) == sorted(BEFORE - {OPENAPI_ROUTE})


@pytest.mark.parametrize("path", DOCS_PATHS)
def test_loopback_serves_no_api_docs(tmp_path, path):
    assert TestClient(_app(tmp_path), base_url=LOOP_BASE).get(path).status_code == 404


@pytest.mark.parametrize("path", DOCS_PATHS)
def test_lan_serves_no_api_docs(tmp_path, path):
    assert _lan_client(_app(tmp_path, lan=True)).get(path).status_code == 404
