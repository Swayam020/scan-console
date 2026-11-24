"""app/web_ui.py: the `/ui` shell, `/api/sites` and the run feed (P1 Task 4).

The shape of every answer is chosen only by the instance (`console(request).readonly`): no query
string, header or cookie picks the analyst shape on LAN. Every run here is planted under
`<tmp>/zz-planted-root`, so a runs-root path that reached a LAN body would be caught by `MUST_GO`,
which comes from the fixture, never from the product. Synthetic data only (RFC 5737 addresses).
"""
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import ui_fixture
from app import feedview, security
from app.main import create_app
from helpers import plant_run
from ui_fixture import MUST_GO

APP_DIR = Path(__file__).resolve().parents[1] / "app"
LAN_BASE = "http://192.0.2.50:8765"
EXEMPT = {"/runs/{site}/{run_id}/report", "/runs/{site}/{run_id}/report.pdf"}   # N1: the client deliverable, by route template


def _routes(app):
    """Every route, with included routers walked into (FastAPI keeps one entry per router)."""
    def walk(routes):
        for route in routes:
            inner = getattr(route, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes)
            else:
                yield route
    return list(walk(app.routes))


def _concrete(path: str, *, run: str) -> str:
    for placeholder, value in {"{site}": "lab", "{run_id}": run, "{device_id}": "192.0.2.10",
                               "{name}": "run.json"}.items():
        path = path.replace(placeholder, value)
    return path


def _lan_static_files() -> list[str]:
    """Every file under app/static, as its path under /static/ (the analyst bundle is in
    app/static_analyst/, never mounted on LAN)."""
    root = APP_DIR / "static"
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def _tree_bytes(root: Path) -> dict:
    """Every path under `root` with its bytes and mtime: a GET that wrote, touched or added a file
    changes this."""
    out = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        out[p.relative_to(root).as_posix()] = (p.read_bytes() if p.is_file() else None, st.st_mtime_ns)
    return out


@pytest.fixture
def base(tmp_path):
    return tmp_path / ui_fixture.PLANTED_ROOT


@pytest.fixture
def runs_root(base):
    return base / "runs"


@pytest.fixture
def app(base):
    return create_app(base / "runs", base / "sites", port=8765)


@pytest.fixture
def client(app):
    return TestClient(app, base_url="http://127.0.0.1:8765")


@pytest.fixture
def lan_app(base):
    return create_app(base / "runs", base / "sites", lan_addr="192.0.2.50", lan_password="pw", port=8765)


@pytest.fixture
def lan_client(lan_app):
    c = TestClient(lan_app, base_url=LAN_BASE)
    c.auth = ("x", "pw")
    return c


@pytest.fixture
def planted_full(base):
    return ui_fixture.plant(base, "full")[0].name


@pytest.fixture
def planted_unreadable(base):
    return ui_fixture.plant(base, "unreadable")[0].name


@pytest.fixture
def planted_full_with_plants(tmp_path, base):
    run_dir, _ = ui_fixture.plant(tmp_path, "full", plants=True)
    assert run_dir.parents[2] == base
    return run_dir.name


# -- the shell ----------------------------------------------------------------------------------------

def test_lan_shell_has_no_token(lan_client, lan_app):
    html = lan_client.get("/ui").text
    assert 'name="scan-token"' not in html and 'content="lan"' in html
    assert lan_app.state.console.token not in html


def test_loopback_shell_has_the_token_and_the_analyst_shape(client, app, planted_full):
    assert f'content="{app.state.console.token}"' in client.get("/ui").text
    snap = client.get(f"/api/runs/lab/{planted_full}/feed").json()
    assert snap["shape"] == "analyst" and "stages" in snap["meta"] and [e for e in snap["events"] if e["type"] == "audit"]


def test_the_shell_metas_exactly(client, app, lan_client):
    loop = client.get("/ui").text
    assert re.findall(r'<meta name="scan-[a-z]+" content="[^"]*">', loop) == [
        f'<meta name="scan-token" content="{app.state.console.token}">', '<meta name="scan-shape" content="analyst">']
    assert re.findall(r'<meta name="scan-[a-z]+" content="[^"]*">', lan_client.get("/ui").text) == [
        '<meta name="scan-shape" content="lan">']


def test_the_shell_is_standalone_with_no_mockup_parts(client, lan_client):
    for html in (client.get("/ui").text, lan_client.get("/ui").text):
        assert '<script type="module" src="/static/ui/frame.js"></script>' in html
        for gone in ("data-mock", "Mockup", "data-switch", "replay-toggle", "speed-seg", "data.js", "estate.js",
                     "importmap", "three", 'class="sidebar"'):
            assert gone not in html, gone


def test_the_scan_button_is_loopback_only(client, lan_client):
    assert 'id="scan-btn"' in client.get("/ui").text
    assert 'id="scan-btn"' not in lan_client.get("/ui").text


# -- the feed -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/runs/lab/..%2F..%2Fetc/feed", "/api/runs/lab/not-a-run/feed",
    "/api/runs/nosite/20261124_120000/feed", "/api/runs/lab/20261124_999999/feed", "/api/runs/a.b/20261124_120000/feed",
    "/api/runs/lab/20261124_120000%2F/feed", "/api/runs/lab-/20261124_120000/feed", "/api/runs/" + "a" * 41 + "/20261124_120000/feed",
    "/api/runs/LAB/20261124_120000/feed", "/api/runs/lab/20261124_120000-x/feed"])
def test_feed_path_404s(client, path):
    assert client.get(path).status_code == 404


@pytest.mark.parametrize("path", ["/api/runs/lab/..%2F..%2Fetc/feed", "/api/runs/lab/not-a-run/feed",
                                  "/api/runs/a.b/20261124_120000/feed", "/api/runs/lab/.x/feed"])
def test_feed_path_404s_on_lan(lan_client, path):
    assert lan_client.get(path).status_code == 404


def test_folder_without_run_json_is_404(client, runs_root):
    (runs_root / "lab" / "20261124_130000").mkdir(parents=True)
    assert client.get("/api/runs/lab/20261124_130000/feed").status_code == 404


def test_a_run_id_that_is_a_file_or_whose_run_json_is_a_folder_is_404(client, runs_root):
    (runs_root / "lab").mkdir(parents=True)
    (runs_root / "lab" / "20261124_140000").write_text("{}")
    (runs_root / "lab" / "20261124_150000" / "run.json").mkdir(parents=True)
    for run in ("20261124_140000", "20261124_150000"):
        assert client.get(f"/api/runs/lab/{run}/feed").status_code == 404


def test_unreadable_run_is_a_snapshot(client, planted_unreadable):
    r = client.get(f"/api/runs/lab/{planted_unreadable}/feed")
    assert r.status_code == 200 and r.json()["run"]["state"] == "unreadable"


def test_unreadable_run_is_a_snapshot_on_lan(lan_client, planted_unreadable):
    r = lan_client.get(f"/api/runs/lab/{planted_unreadable}/feed")
    assert r.status_code == 200 and r.json()["run"]["state"] == "unreadable" and r.json()["shape"] == "lan"


def test_since_is_400_in_p1(client, planted_full):
    assert client.get(f"/api/runs/lab/{planted_full}/feed?since=abc").status_code == 400


@pytest.mark.parametrize("query", ["?since=abc", "?since=", "?since", "?x=1&since=0"])
def test_since_is_400_with_its_detail_on_both_instances(client, lan_client, planted_full, query):
    for c in (client, lan_client):
        r = c.get(f"/api/runs/lab/{planted_full}/feed{query}")
        assert (r.status_code, r.json()) == (400, {"detail": "since is not supported yet"})


def test_the_feed_and_the_lists_are_no_store(client, lan_client, planted_full):
    for c in (client, lan_client):
        for p in ("/ui", "/api/sites", f"/api/runs/lab/{planted_full}/feed", "/api/runs/lab/20261124_999999/feed",
                  f"/api/runs/lab/{planted_full}/feed?since=1"):
            assert c.get(p).headers.get("cache-control") == "no-store", p


def test_the_feed_is_json(client, lan_client, planted_full):
    for c in (client, lan_client):
        r = c.get(f"/api/runs/lab/{planted_full}/feed")
        assert r.headers["content-type"].startswith("application/json")
        json.loads(r.text)


def test_lan_feed_is_the_lan_shape_whatever_the_request_says(lan_client, planted_full):
    for extra in ("", "?shape=analyst", "?analyst=1"):
        r = lan_client.get(f"/api/runs/lab/{planted_full}/feed{extra}", headers={"X-Shape": "analyst"})
        assert r.json()["shape"] == "lan"
    lan_client.cookies.set("shape", "analyst")
    assert lan_client.get(f"/api/runs/lab/{planted_full}/feed").json()["shape"] == "lan"


def test_loopback_feed_is_the_analyst_shape_whatever_the_request_says(client, planted_full):
    for extra in ("", "?shape=lan", "?lan=1"):
        assert client.get(f"/api/runs/lab/{planted_full}/feed{extra}", headers={"X-Shape": "lan"}).json()["shape"] == "analyst"


def test_the_lan_feed_is_lan_view_of_the_lan_snapshot(lan_app, lan_client, planted_full, monkeypatch):
    calls = []
    real = feedview.snapshot

    def spy(*args, **kwargs):
        calls.append(kwargs)
        return real(*args, **kwargs)
    monkeypatch.setattr(feedview, "snapshot", spy)
    body = lan_client.get(f"/api/runs/lab/{planted_full}/feed").json()
    c = lan_app.state.console
    assert [(k["lan"], k["sites_root"]) for k in calls] == [(True, c.sites_root)]
    status = c.manager.status("lab", planted_full)
    assert body == json.loads(json.dumps(feedview.lan_view(real(c.runs_root, "lab", planted_full, status, lan=True,
                                                                sites_root=c.sites_root))))


def test_the_loopback_feed_is_the_analyst_snapshot(app, client, planted_full, monkeypatch):
    calls = []
    real = feedview.snapshot

    def spy(*args, **kwargs):
        calls.append(kwargs)
        return real(*args, **kwargs)
    monkeypatch.setattr(feedview, "snapshot", spy)
    client.get(f"/api/runs/lab/{planted_full}/feed")
    assert [(k["lan"], k["sites_root"]) for k in calls] == [(False, app.state.console.sites_root)]


def test_run_state_comes_from_the_manager(app, client, planted_full, monkeypatch):
    real = app.state.console.manager.status
    monkeypatch.setattr(app.state.console.manager, "status",
                        lambda site, run_id: {**real(site, run_id), "state": "interrupted"})
    assert client.get(f"/api/runs/lab/{planted_full}/feed").json()["run"]["state"] == "interrupted"
    assert client.get("/api/sites").json()["sites"][0]["runs"][0]["state"] == "interrupted"


def test_a_dead_engines_running_run_reads_interrupted(client, base):
    run = ui_fixture.plant(base, "interrupted")[0].name
    assert client.get(f"/api/runs/lab/{run}/feed").json()["run"]["state"] == "interrupted"


# -- the LAN response memo ----------------------------------------------------------------------------

def _count_lan_view(monkeypatch):
    calls = []
    real = feedview.lan_view

    def counting(snap):
        calls.append(1)
        return real(snap)
    monkeypatch.setattr(feedview, "lan_view", counting)
    return calls


def test_a_second_lan_get_of_an_unchanged_run_does_not_call_lan_view(lan_client, planted_full, monkeypatch):
    calls = _count_lan_view(monkeypatch)
    first = lan_client.get(f"/api/runs/lab/{planted_full}/feed")
    second = lan_client.get(f"/api/runs/lab/{planted_full}/feed")
    assert len(calls) == 1 and first.content == second.content and first.json()["shape"] == "lan"


def test_a_changed_run_is_recomputed(lan_client, runs_root, planted_full, monkeypatch):
    calls = _count_lan_view(monkeypatch)
    before = lan_client.get(f"/api/runs/lab/{planted_full}/feed").json()
    path = runs_root / "lab" / planted_full / "findings.json"
    body = json.loads(path.read_text())
    body["findings"] = body["findings"][:1]
    path.write_text(json.dumps(body))
    after = lan_client.get(f"/api/runs/lab/{planted_full}/feed").json()
    assert len(calls) == 2 and after["totals"]["findings"] == 1 != before["totals"]["findings"]


def test_the_memo_is_never_shared_between_the_shapes(app, client, lan_app, lan_client, planted_full, monkeypatch):
    calls = _count_lan_view(monkeypatch)
    url = f"/api/runs/lab/{planted_full}/feed"
    for _ in range(2):
        assert lan_client.get(url).json()["shape"] == "lan"
        assert client.get(url).json()["shape"] == "analyst"
    assert len(calls) == 1                                  # the analyst instance never made a LAN body
    assert getattr(app.state, "lan_bodies", None) is None   # and has no LAN memo to share
    assert lan_app.state.lan_bodies is not None


def test_two_lan_instances_keep_their_own_memo(base, planted_full, monkeypatch):
    calls = _count_lan_view(monkeypatch)
    for _ in range(2):
        c = TestClient(create_app(base / "runs", base / "sites", lan_addr="192.0.2.50", lan_password="pw", port=8765),
                       base_url=LAN_BASE)
        c.auth = ("x", "pw")
        assert c.get(f"/api/runs/lab/{planted_full}/feed").json()["shape"] == "lan"
    assert len(calls) == 2


def test_the_lan_memo_is_bounded(lan_app):
    bodies = lan_app.state.lan_bodies
    for i in range(bodies.max_entries + 5):
        bodies.body({"id": i, "events": [], "run": {"state": "done"}})
    assert len(bodies) == bodies.max_entries


# -- /api/sites ---------------------------------------------------------------------------------------

def test_api_sites_lists_every_run_with_a_run_json_newest_first(client, base, runs_root):
    run_dir, _ = ui_fixture.plant(base, "full")
    plant_run(runs_root / "lab", ui_fixture.OTHER_RUN, state="done", started="2026-11-10T10:03:05+05:30")
    (runs_root / "lab" / "20261124_130000").mkdir()                       # no run.json: not a run
    (runs_root / "lab" / "20261124_140000").mkdir()
    (runs_root / "lab" / "20261124_140000" / "run.json").write_text('{"oops')   # unreadable, still listed
    (runs_root / "lab" / "junk").mkdir()
    (base / "sites" / "other").mkdir()                                     # N9: every site on the host
    body = client.get("/api/sites").json()
    assert [s["site"] for s in body["sites"]] == ["lab", "other"]
    lab, other = body["sites"]
    assert set(lab) == {"site", "display_name", "latest_run", "runs"}
    assert [r["id"] for r in lab["runs"]] == ["20261124_140000", ui_fixture.THIS_RUN, ui_fixture.OTHER_RUN]
    assert lab["latest_run"] == "20261124_140000"
    assert lab["runs"][0] == {"id": "20261124_140000", "state": "unreadable", "started": None}
    assert lab["runs"][1] == {"id": ui_fixture.THIS_RUN, "state": "done", "started": ui_fixture.STARTED}
    assert other == {"site": "other", "display_name": "other", "latest_run": None, "runs": []}


def test_api_sites_on_lan_lists_every_site(lan_client, base, planted_full):
    (base / "sites" / "other").mkdir()
    body = lan_client.get("/api/sites").json()
    assert [s["site"] for s in body["sites"]] == ["lab", "other"]
    assert body["sites"][0]["runs"][0]["id"] == planted_full


def test_api_sites_display_name_is_the_sites_own(client, planted_full, base):
    shown = client.get("/api/sites").json()["sites"][0]["display_name"]
    assert shown == ui_fixture.load_site("lab", base / "sites").display_name


# -- error pages on LAN -------------------------------------------------------------------------------

def _nav_links(html: str) -> list[str]:
    nav = re.search(r'<nav id="nav".*?</nav>', html, re.S).group(0)
    return re.findall(r'href="([^"]+)"', nav)


def test_a_lan_handler_404_page_points_only_at_ui(lan_client, lan_app, planted_full):
    for p in ("/api/runs/lab/not-a-run/feed", "/api/runs/nosite/20261124_120000/feed",
              f"/api/runs/lab/{planted_full}/feed?since=1"):
        r = lan_client.get(p, headers={"accept": "text/html"})
        assert r.status_code in (400, 404) and "<html" in r.text, p
        assert _nav_links(r.text) == ["/ui"]
        assert re.search(r'Go to the <a href="/ui">console</a>', r.text)
        assert 'href="/scans/new"' not in r.text and 'href="/runs"' not in r.text
        assert lan_app.state.console.token not in r.text and 'name="token"' not in r.text


def test_loopback_nav_offers_the_new_console(client):
    r = client.get("/api/runs/lab/not-a-run/feed", headers={"accept": "text/html"})
    assert _nav_links(r.text) == ["/", "/scans/new", "/runs", "/ui"]
    assert 'href="/scans/new"' in r.text


# -- what a LAN body may carry ------------------------------------------------------------------------

def test_planted_strings_in_no_lan_body(lan_client, lan_app, planted_full_with_plants):
    token = lan_app.state.console.token
    bodies = []
    for route in _routes(lan_app):
        if not hasattr(route, "path") or route.path in EXEMPT \
                or not security.lan_allowed(_concrete(route.path, run=planted_full_with_plants)):
            continue
        for accept in ("application/json", "text/html"):
            bodies.append(lan_client.get(_concrete(route.path, run=planted_full_with_plants), headers={"accept": accept}).text)
    assert any('"shape":"lan"' in b for b in bodies)        # the feed was really among them
    for p in ("/api/runs/lab/not-a-run/feed", "/api/runs/nosite/20261124_120000/feed", "/nope"):
        for accept in ("application/json", "text/html"):
            bodies.append(lan_client.get(p, headers={"accept": accept}).text)      # error.html renders `detail`
    static = _lan_static_files()
    assert static
    for rel in static:
        r = lan_client.get("/static/" + rel)
        assert r.status_code == 200, rel
        bodies.append(r.text)
    for s in [*MUST_GO, token]:
        assert all(s not in b for b in bodies), s


def test_a_lan_get_writes_nothing(lan_client, runs_root, planted_full):
    before = _tree_bytes(runs_root.parent)
    for p in ("/ui", "/api/sites", f"/api/runs/lab/{planted_full}/feed", f"/api/runs/lab/{planted_full}/feed"):
        lan_client.get(p)
    assert _tree_bytes(runs_root.parent) == before


def test_a_loopback_get_writes_nothing(client, runs_root, planted_full):
    before = _tree_bytes(runs_root.parent)
    for p in ("/ui", "/api/sites", f"/api/runs/lab/{planted_full}/feed"):
        client.get(p)
    assert _tree_bytes(runs_root.parent) == before
