"""app/web_ui.py: the `/ui` shell, `/api/sites` and the run feed (P1 Task 4).

The shape of every answer is chosen only by the instance (`console(request).readonly`): no query
string, header or cookie picks the analyst shape on LAN. Every run here is planted under
`<tmp>/zz-planted-root`, so a runs-root path that reached a LAN body would be caught by `MUST_GO`,
which comes from the fixture, never from the product. Synthetic data only (RFC 5737 addresses).
"""
import json
import logging
import re
from pathlib import Path

import yaml

import pytest
from fastapi.testclient import TestClient

import ui_fixture
from app import feedview, security
from app.main import create_app
from app.manager import ScanManager
from helpers import plant_run
from ui_fixture import LONG_RUN, MUST_GO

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


def test_next305_the_not_stopped_yet_band_is_loopback_only(client, lan_client):
    """NEXT 305 review d508a441 #1 (b): the band speaks of the loopback Stop's open confirm; the client's LAN view has no Stop, so
    the band is not in its page at all (frame.js paintUnsent skips a missing element)."""
    assert 'id="status-unsent"' in client.get("/ui").text
    assert 'id="status-unsent"' not in lan_client.get("/ui").text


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


@pytest.mark.parametrize("run", [LONG_RUN, "20261124_120000-" + "1" * 300])
def test_a_run_id_too_long_for_the_filesystem_is_404(client, base, run):
    ui_fixture.plant(base, "full")
    r = client.get(f"/api/runs/lab/{run}/feed")
    assert (r.status_code, r.json()) == (404, {"detail": "no such run"})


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


def test_a_malformed_since_is_400(client, planted_full):
    assert client.get(f"/api/runs/lab/{planted_full}/feed?since=abc").status_code == 400


# P2b: both instances take a cursor (tests/test_feed_live.py; LAN through its allow-list, LAN-LIVE-26N);
# a malformed one is a 400 with its own detail on both
@pytest.mark.parametrize("query", ["?since=abc", "?since=", "?since", "?x=1&since=0"])
def test_since_is_400_with_its_detail_on_both_instances(client, lan_client, planted_full, query):
    for c in (client, lan_client):
        r = c.get(f"/api/runs/lab/{planted_full}/feed{query}")
        assert (r.status_code, r.json()) == (400, {"detail": "since takes the cursor of an earlier answer"})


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
    view = json.loads(json.dumps(feedview.lan_view(real(c.runs_root, "lab", planted_full, status, lan=True,
                                                        sites_root=c.sites_root))))
    # LAN-LIVE-26N: and its cursor, the hash of exactly that allow-listed view
    assert {k: v for k, v in body.items() if k != "cursor"} == view and set(body) - set(view) == {"cursor"}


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
        bodies.answer({"id": i, "events": [], "run": {"state": "done"}})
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


def test_api_sites_skips_the_committed_template_and_lists_a_normal_site(client, lan_client, base, runs_root, planted_full):
    """Swayam 29 Nov (real console): "Example Org: No finished scan of this network yet" read as a real network. The committed
    template (onboarding.TEMPLATE_SITE, a name that can never hold an acknowledgement) is in no list, even with runs; a normal site
    beside it still is, on loopback and on LAN. Runs and routes are untouched."""
    from scanengine import onboarding
    (base / "sites" / onboarding.TEMPLATE_SITE).mkdir()
    (base / "sites" / onboarding.TEMPLATE_SITE / "site.yml").write_text("name: example\ndisplay_name: Example Org\n")
    plant_run(runs_root / onboarding.TEMPLATE_SITE, ui_fixture.OTHER_RUN, state="done", started="2026-11-10T10:03:05+05:30")
    (base / "sites" / "branch-office").mkdir()
    for c in (client, lan_client):
        names = [s["site"] for s in c.get("/api/sites").json()["sites"]]
        assert names == ["branch-office", "lab"], names
    assert client.get(f"/api/runs/{onboarding.TEMPLATE_SITE}/{ui_fixture.OTHER_RUN}/feed").status_code == 200   # the route still answers


def test_lan_vuln_row_gains_exactly_the_two_public_kb_facts(lan_client, planted_full, tmp_path, monkeypatch):
    """ui-plain (pen's condition 2): LAN_ROW gains exactly 'vector' and 'fixed' (public NVD facts by CVE id), on the real LAN feed;
    no other new key."""
    from scanengine.vulnkb.store import CpeMatch, CveRecord, VulnStore
    kb = tmp_path / "kb.sqlite"
    store = VulnStore(kb)
    try:
        store.initialize()
        store.upsert_cve(CveRecord("CVE-2026-2001", None, None, "Example flaw", 9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        store.replace_cpe_matches("CVE-2026-2001", [CpeMatch("CVE-2026-2001", 0, 0, "OR", False, None,
                                                             "cpe:2.3:a:example:httpd:*:*:*:*:*:*:*:*", True, version_end_excluding="2.4.55")])
    finally:
        store.close()
    monkeypatch.setenv("SCAN_VULNKB", str(kb))
    assert feedview.LAN_ROW == ("device", "port", "cve", "cvss", "kev", "epss", "confidence", "status", "source", "title", "vector", "fixed")
    rows = [e["row"] for e in lan_client.get(f"/api/runs/lab/{planted_full}/feed").json()["events"] if e["type"] == "vuln"]
    assert rows and all(set(r) <= set(feedview.LAN_ROW) for r in rows)
    got = next(r for r in rows if r["cve"] == "CVE-2026-2001")
    assert got["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" and got["fixed"] == "2.4.55"


def test_api_sites_display_name_is_the_sites_own(client, planted_full, base):
    shown = client.get("/api/sites").json()["sites"][0]["display_name"]
    assert shown == ui_fixture.load_site("lab", base / "sites").display_name


# -- odd run.json files: a snapshot or a row, never a 500 --------------------------------------------

NAN, INF = float("nan"), float("inf")
ODD_RUN = "20261124_100000"


def _odd_stages_counts(run_dir):
    _rewrite(run_dir, stages={"discover": {"state": "done", "counts": {"n": NAN}}})


def _rewrite(run_dir, **keys):
    raw = json.loads((run_dir / "run.json").read_text())
    raw.update(keys)
    (run_dir / "run.json").write_text(json.dumps(raw))          # allow_nan: as RunState.save writes NaN


def _deep(run_dir):
    (run_dir / "run.json").write_text("[" * 200000)


def _running_with_a_huge_pid(run_dir):
    _rewrite(run_dir, state="running")
    (run_dir / "engine.pid").write_text("1" * 30)


# ScanManager.status raises on each of these (AttributeError, RecursionError)
CRASHING = {"stages-list": lambda d: _rewrite(d, stages=[]), "stages-str": lambda d: _rewrite(d, stages="x"),
            "deep-nesting": _deep}
# ... and these it reads since Task 4b: a start stamp that is not a string has no elapsed time, and an
# engine.pid no pid_t holds is a gone engine. Each maps to the state the run then reads.
NOW_READ = {"started-int": (lambda d: _rewrite(d, started=5), "done"),
            "started-dict": (lambda d: _rewrite(d, started={"a": 1}), "done"),
            "huge-pid": (_running_with_a_huge_pid, "interrupted")}
# ... and on these the snapshot holds non-finite floats
NON_FINITE = {"privileged-nan": lambda d: _rewrite(d, privileged=NAN), "counts-nan": _odd_stages_counts,
              "profile-inf": lambda d: _rewrite(d, profile=INF)}


def _strict(text):
    def refuse(c):
        raise AssertionError(f"non-finite {c} in the body")
    return json.loads(text, parse_constant=refuse)


@pytest.fixture
def odd_run(base, runs_root):
    """A normal run (THIS_RUN) plus one odd run folder beside it, so a site list with one bad run in it
    is tested, not a list of one."""
    ui_fixture.plant(base, "full")
    run_dir = plant_run(runs_root / "lab", ODD_RUN, state="done", started="2026-11-24T10:00:00+05:30")
    return run_dir


@pytest.mark.parametrize("make", list(CRASHING.values()), ids=list(CRASHING))
def test_a_run_json_status_cannot_read_is_unreadable_not_500(client, lan_client, odd_run, make):
    make(odd_run)
    for c, shape in ((client, "analyst"), (lan_client, "lan")):
        r = c.get(f"/api/runs/lab/{ODD_RUN}/feed")
        body = _strict(r.text)
        assert (r.status_code, body["run"]["state"], body["shape"]) == (200, "unreadable", shape)
        sites = c.get("/api/sites")
        assert sites.status_code == 200
        runs = {run["id"]: run for run in _strict(sites.text)["sites"][0]["runs"]}
        assert runs[ODD_RUN] == {"id": ODD_RUN, "state": "unreadable", "started": None}
        assert runs[ui_fixture.THIS_RUN]["state"] == "done"              # one odd run takes nothing else down


@pytest.mark.parametrize("make, state", list(NOW_READ.values()), ids=list(NOW_READ))
def test_an_odd_start_stamp_or_a_huge_engine_pid_reads_its_state_not_500(client, lan_client, odd_run, make, state):
    make(odd_run)
    for c, shape in ((client, "analyst"), (lan_client, "lan")):
        r = c.get(f"/api/runs/lab/{ODD_RUN}/feed")
        body = _strict(r.text)
        assert (r.status_code, body["run"]["state"], body["shape"]) == (200, state, shape)
        sites = c.get("/api/sites")
        assert sites.status_code == 200
        runs = {run["id"]: run for run in _strict(sites.text)["sites"][0]["runs"]}
        assert runs[ODD_RUN]["state"] == state
        assert runs[ODD_RUN]["started"] is None or isinstance(runs[ODD_RUN]["started"], str)
        assert runs[ui_fixture.THIS_RUN]["state"] == "done"


@pytest.mark.parametrize("make", list(NON_FINITE.values()), ids=list(NON_FINITE))
def test_non_finite_numbers_in_run_json_read_as_none(client, lan_client, odd_run, make):
    make(odd_run)
    for c, shape in ((client, "analyst"), (lan_client, "lan")):
        r = c.get(f"/api/runs/lab/{ODD_RUN}/feed")
        assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
        body = _strict(r.text)
        assert body["shape"] == shape and body["run"]["state"] == "done"
        assert c.get("/api/sites").status_code == 200
    snap = _strict(client.get(f"/api/runs/lab/{ODD_RUN}/feed").text)
    lan = _strict(lan_client.get(f"/api/runs/lab/{ODD_RUN}/feed").text)
    if make is NON_FINITE["privileged-nan"]:
        assert snap["run"]["privileged"] is None
    elif make is NON_FINITE["profile-inf"]:
        assert snap["run"]["profile"] is None and lan["run"]["profile"] is None
    else:
        assert snap["stages"]["discover"]["counts"] == {"n": None}


def test_a_swallowed_status_error_is_logged_by_class_site_and_run(client, lan_client, odd_run, runs_root, caplog):
    _rewrite(odd_run, stages=[])                             # status raises AttributeError
    for c in (client, lan_client):
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="scan-console.ui"):
            assert c.get(f"/api/runs/lab/{ODD_RUN}/feed").status_code == 200
        lines = [r for r in caplog.records if r.name == "scan-console.ui"]
        assert len(lines) == 1
        text = lines[0].getMessage()
        assert "AttributeError" in text and "lab" in text and ODD_RUN in text
        assert lines[0].exc_info is None and lines[0].exc_text is None          # no traceback, no message text
        assert "has no attribute" not in text and "items" not in text and str(runs_root) not in text
        assert "/" not in text


NAIVE_EDGES = ("0001-01-01T00:00:00", "9999-12-31T23:59:59")


@pytest.mark.parametrize("stamp", NAIVE_EDGES)
@pytest.mark.parametrize("where", ["finished", "stage-started"])
def test_a_naive_stamp_at_the_edge_of_time_reads_as_no_time(client, lan_client, odd_run, stamp, where):
    if where == "finished":
        _rewrite(odd_run, finished=stamp)
    else:
        _rewrite(odd_run, stages={"discover": {"state": "done", "started": stamp, "finished": None}})
    for c, shape in ((client, "analyst"), (lan_client, "lan")):
        r = c.get(f"/api/runs/lab/{ODD_RUN}/feed")
        assert r.status_code == 200, (c, r.status_code)
        body = _strict(r.text)
        assert body["shape"] == shape and body["run"]["state"] == "done"


def _set_display_name(base, name):
    path = base / "sites" / "lab" / "site.yml"
    cfg = yaml.safe_load(path.read_text())
    cfg["display_name"] = name
    path.write_text(yaml.safe_dump(cfg))


def test_lan_sites_carry_client_words_and_loopback_the_raw_ones(client, lan_client, base, runs_root):
    ui_fixture.plant(base, "full")
    _set_display_name(base, "nmap lab")
    plant_run(runs_root / "lab", ODD_RUN, state="wazuh", started="nmap at 10:00")
    lan = lan_client.get("/api/sites").json()["sites"][0]
    loop = client.get("/api/sites").json()["sites"][0]
    assert (loop["display_name"], loop["runs"][0]["state"], loop["runs"][0]["started"]) == \
        ("nmap lab", "wazuh", "nmap at 10:00")
    assert (lan["display_name"], lan["runs"][0]["state"], lan["runs"][0]["started"]) == \
        ("the scan lab", "the SIEM", "the scan at 10:00")
    assert lan["site"] == "lab" and lan["runs"][0]["id"] == ODD_RUN                     # identifiers stay as named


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
    assert _nav_links(r.text) == ["/ui"]     # NEXT 458a: the old pages went; the console is the one way in (Advanced is inside it)
    assert re.search(r'Go to the <a href="/ui">console</a>', r.text) and 'href="/scans/new"' not in r.text


# -- what a LAN body may carry ------------------------------------------------------------------------

def _seen(r) -> str:
    """What a LAN client receives: the status line's headers and the body."""
    return "\n".join(f"{k}: {v}" for k, v in r.headers.multi_items()) + "\n\n" + r.text


def test_planted_strings_in_no_lan_body(lan_client, lan_app, runs_root, planted_full_with_plants):
    token = lan_app.state.console.token
    (runs_root / "lab" / "20261124_130000").mkdir()                       # a run-id folder with no run.json
    seen = []
    for route in _routes(lan_app):
        if not hasattr(route, "path") or route.path in EXEMPT \
                or not security.lan_allowed(_concrete(route.path, run=planted_full_with_plants)):
            continue
        for accept in ("application/json", "text/html"):
            seen.append(_seen(lan_client.get(_concrete(route.path, run=planted_full_with_plants), headers={"accept": accept})))
    assert any('"shape":"lan"' in b for b in seen)          # the feed was really among them
    errors = {"/api/runs/lab/not-a-run/feed": 404, "/api/runs/nosite/20261124_120000/feed": 404, "/nope": 404,
              "/api/runs/lab/20261124_130000/feed": 404, "/api/runs/lab/20261124_999999/feed": 404,
              "/api/runs/lab/..%2F..%2Fetc/feed": 404, "/static/nope.css": 404,
              f"/api/runs/lab/{planted_full_with_plants}/feed?since=1": 400}
    for p, code in errors.items():
        for accept in ("application/json", "text/html"):
            r = lan_client.get(p, headers={"accept": accept})              # error.html renders `detail`
            assert r.status_code == code, (p, accept, r.status_code)
            seen.append(_seen(r))
    static = _lan_static_files()
    assert static
    for rel in static:
        r = lan_client.get("/static/" + rel)
        assert r.status_code == 200, rel
        seen.append(_seen(r))
    for s in [*MUST_GO, token]:
        assert all(s not in b for b in seen), s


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


# -- Task 4b: no token in the LAN render context, an unlistable site folder ------------------------

def _spy_contexts(app, monkeypatch) -> list[dict]:
    """Every context this instance hands Jinja, as TemplateResponse received it."""
    templates = app.state.console.templates
    real = templates.TemplateResponse
    seen: list[dict] = []

    def spy(request, name, context=None, *args, **kwargs):
        seen.append(dict(context or {}))
        return real(request, name, context, *args, **kwargs)

    monkeypatch.setattr(templates, "TemplateResponse", spy)
    return seen


def test_the_lan_render_context_has_no_token_key(lan_app, lan_client, planted_full, monkeypatch):
    seen = _spy_contexts(lan_app, monkeypatch)
    pages = ("/ui", "/api/runs/lab/not-a-run/feed", f"/runs/lab/{planted_full}/report.pdf")
    for p in pages:
        r = lan_client.get(p, headers={"accept": "text/html"})
        assert "<html" in r.text.lower(), (p, r.status_code)
    assert len(seen) == len(pages)                          # /ui and each error page rendered once
    for context in seen:
        assert "token" not in context, context.keys()
    assert lan_app.state.console.token not in "".join(
        lan_client.get(p, headers={"accept": "text/html"}).text for p in pages)


def test_the_loopback_render_context_still_carries_the_token(app, client, monkeypatch):
    seen = _spy_contexts(app, monkeypatch)
    assert client.get("/ui").status_code == 200
    r = client.get("/api/runs/lab/not-a-run/feed", headers={"accept": "text/html"})
    assert r.status_code == 404
    assert len(seen) == 2
    assert all(context.get("token") == app.state.console.token for context in seen)


@pytest.fixture
def unlistable_site(base, runs_root, monkeypatch):
    """runs/lab exists but cannot be listed: iterdir on that one folder raises PermissionError, with
    the path in its text (which must not reach the log)."""
    ui_fixture.plant(base, "full")
    folder = runs_root / "lab"
    real = Path.iterdir

    def iterdir(self):
        if self == folder:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    return folder


def test_an_unlistable_site_folder_lists_the_site_with_no_runs(client, lan_client, unlistable_site,
                                                               runs_root, caplog):
    for c in (client, lan_client):
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="scan-console.ui"):
            r = c.get("/api/sites")
        assert r.status_code == 200, c
        sites = {s["site"]: s for s in r.json()["sites"]}
        assert sites["lab"]["runs"] == [] and sites["lab"]["latest_run"] is None
        lines = [rec for rec in caplog.records if rec.name == "scan-console.ui"]
        assert len(lines) == 1
        text = lines[0].getMessage()
        assert "PermissionError" in text and "lab" in text
        assert lines[0].exc_info is None and lines[0].exc_text is None
        assert "Permission denied" not in text and str(runs_root) not in text and "/" not in text


# -- Task 4b fix round 1: one run folder that cannot be looked into; LAN stamps are strings ---------

@pytest.mark.parametrize("check", ["is_dir", "is_file"])
def test_one_run_folder_that_cannot_be_checked_is_skipped_alone(client, lan_client, base, runs_root,
                                                                  monkeypatch, caplog, check):
    ui_fixture.plant(base, "full")
    odd = plant_run(runs_root / "lab", ODD_RUN, state="done", started="2026-11-24T10:00:00+05:30")
    target = odd if check == "is_dir" else odd / "run.json"
    real = getattr(Path, check)

    def refuse(self, *args, **kwargs):
        if self == target:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, check, refuse)
    for c in (client, lan_client):
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="scan-console.ui"):
            r = c.get("/api/sites")
        assert r.status_code == 200, c
        lab = {s["site"]: s for s in r.json()["sites"]}["lab"]
        ids = [run["id"] for run in lab["runs"]]
        assert ui_fixture.THIS_RUN in ids and ODD_RUN not in ids
        assert lab["latest_run"] == ids[0]
        assert not [rec for rec in caplog.records
                    if rec.name == "scan-console.ui" and "unlistable" in rec.getMessage()]


@pytest.mark.parametrize("key", ["started", "finished"])
@pytest.mark.parametrize("value", [5, 1.5, True])
def test_lan_run_stamps_are_strings_or_none(client, lan_client, odd_run, key, value):
    _rewrite(odd_run, **{key: value})
    lan = _strict(lan_client.get(f"/api/runs/lab/{ODD_RUN}/feed").text)
    assert lan["run"][key] is None
    assert lan["run"]["state"] == "done"
    loop = _strict(client.get(f"/api/runs/lab/{ODD_RUN}/feed").text)
    assert loop["run"][key] == value                         # the analyst shape keeps what run.json says


def test_lan_run_stamps_that_are_strings_still_go_through(lan_client, odd_run):
    _rewrite(odd_run, finished="2026-11-24T10:05:00+05:30")
    lan = _strict(lan_client.get(f"/api/runs/lab/{ODD_RUN}/feed").text)
    assert lan["run"]["started"] == "2026-11-24T10:00:00+05:30"
    assert lan["run"]["finished"] == "2026-11-24T10:05:00+05:30"


def test_the_lan_run_event_finished_is_a_string_or_none(client, lan_client, odd_run):
    _rewrite(odd_run, finished=5)
    lan = _strict(lan_client.get(f"/api/runs/lab/{ODD_RUN}/feed").text)
    run_events = [e for e in lan["events"] if e["type"] == "run"]
    assert run_events and all(e["finished"] is None for e in run_events)
    loop = _strict(client.get(f"/api/runs/lab/{ODD_RUN}/feed").text)
    assert [e["finished"] for e in loop["events"] if e["type"] == "run"] == [5]   # the analyst shape as written
    _rewrite(odd_run, finished="2026-11-24T10:05:00+05:30")
    lan = _strict(lan_client.get(f"/api/runs/lab/{ODD_RUN}/feed").text)
    assert [e["finished"] for e in lan["events"] if e["type"] == "run"] == ["2026-11-24T10:05:00+05:30"]


# -- Task 5d: the pen's XSS audit (F1, F2), through the real routes and the real feed builder ----------------
XSS = 'x"><img src=x onerror=alert(1)>'
RULE_SEVERITIES = ("critical", "high", "medium", "low", "info")          # scanengine/rules.py SEVERITIES, a literal copy


def _plant_severity(base, run, value):
    path = base / "runs" / "lab" / run / "findings.json"
    fin = json.loads(path.read_text())
    fin["findings"][0]["severity"] = value
    path.write_text(json.dumps(fin))
    return fin["findings"][0]["title"], len(fin["findings"])


@pytest.mark.parametrize("value", [XSS, "Critical", "urgent", 3, ["high"], {"x": 1}])
@pytest.mark.parametrize("shape", ["lan", "analyst"])
def test_5d_f1_a_finding_severity_outside_the_closed_set_reads_none(client, lan_client, base, planted_full, shape, value):
    title, n = _plant_severity(base, planted_full, value)
    c = lan_client if shape == "lan" else client
    r = c.get(f"/api/runs/lab/{planted_full}/feed")
    body = _strict(r.text)
    assert body["shape"] == shape and "onerror" not in r.text
    found = [e["finding"] for e in body["events"] if e["type"] == "finding"]
    assert len(found) == n
    planted = [f for f in found if f["title"] == title]
    assert len(planted) == 1 and planted[0]["severity"] is None
    assert all(f["severity"] in RULE_SEVERITIES for f in found if f["title"] != title)


@pytest.mark.parametrize("shape", ["lan", "analyst"])
def test_5d_f1_a_closed_set_severity_goes_through(client, lan_client, base, planted_full, shape):
    _plant_severity(base, planted_full, "info")
    c = lan_client if shape == "lan" else client
    found = [e["finding"] for e in c.get(f"/api/runs/lab/{planted_full}/feed").json()["events"] if e["type"] == "finding"]
    assert found[0]["severity"] == "info" and {f["severity"] for f in found} <= set(RULE_SEVERITIES)


def test_5d_f1_the_analyst_finding_is_a_copy(base, planted_full):
    """Closing the severity never changes the memo's own finding."""
    _plant_severity(base, planted_full, XSS)
    run_dir = base / "runs" / "lab" / planted_full
    memo = feedview.FileMemo()
    status = ScanManager(base / "runs").status("lab", planted_full)
    feedview.snapshot(base / "runs", "lab", planted_full, status, memo=memo, sites_root=base / "sites")
    assert memo.read_json(run_dir / "findings.json")["findings"][0]["severity"] == XSS


def _odd_totals(monkeypatch):
    """A future engine change that hands back non-int totals: the real vuln_totals, then odd values."""
    from scanengine import report_vulns
    real = report_vulns.vuln_totals

    def odd(*a, **k):
        t = real(*a, **k)
        return {**t, "possible": XSS, "kev": "3", "matches": 2.5, "ruled_out": True, "cves": [1],
                "by_severity": {**t["by_severity"], "critical": XSS, "high": 1.0, "low": True, "medium": 2}}
    monkeypatch.setattr(report_vulns, "vuln_totals", odd)


def test_5d_f2_lan_totals_are_ints_or_none(lan_client, planted_full, monkeypatch):
    _odd_totals(monkeypatch)
    r = lan_client.get(f"/api/runs/lab/{planted_full}/feed")
    T = _strict(r.text)["totals"]
    assert "onerror" not in r.text
    assert {k: T[k] for k in ("possible", "kev", "matches", "ruled_out", "cves")} == dict.fromkeys(
        ("possible", "kev", "matches", "ruled_out", "cves"))
    assert T["by_severity"] == {"critical": None, "high": None, "medium": 2, "low": None, "unknown": 0}
    assert all(v is None or type(v) is int for k, v in T.items() if k != "by_severity")
    assert T["devices_found"] == 6 and type(T["findings"]) is int     # the counts the feed makes itself go through
