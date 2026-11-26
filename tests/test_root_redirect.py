"""P2b item 7: one dashboard. The loopback `/` opens the new console (/ui); the classic dashboard stays reachable at
/classic by URL only; the classic sidebar's first entry is the new console. LAN `/` keeps its own 303 (ReadOnlyLan)."""
from fastapi.testclient import TestClient

from app.console import NAV
from app.main import create_app


def _client(tmp_path):
    (tmp_path / "runs").mkdir()
    (tmp_path / "sites").mkdir()
    app = create_app(runs_root=tmp_path / "runs", sites_root=tmp_path / "sites")
    return TestClient(app, base_url="http://127.0.0.1:8765")


def test_root_is_a_303_to_ui_with_no_other_content(tmp_path):
    client = _client(tmp_path)
    for method in ("GET", "HEAD"):
        resp = client.request(method, "/", follow_redirects=False)
        assert resp.status_code == 303 and resp.headers["location"] == "/ui" and resp.content == b"", method
    assert client.get("/").url.path == "/ui"


def test_the_classic_dashboard_is_kept_at_classic(tmp_path):
    resp = _client(tmp_path).get("/classic")
    assert resp.status_code == 200 and "text/html" in resp.headers["content-type"]


def test_the_classic_sidebar_opens_the_new_console_first():
    assert NAV[0] == ("/ui", "Console")
    assert ("/", "Dashboard") not in NAV and ("/classic", "Dashboard") in NAV
