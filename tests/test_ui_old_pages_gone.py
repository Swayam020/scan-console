"""NEXT 458a (OLD-UI-DELETE-3D + NO-STALE-3D, Swayam 3 Dec; pen rulings 3 Dec): the old console pages are gone.

The loopback console serves exactly the routes the new console (/ui), its reports and the two old pages kept until
458b/458c (unknowns, analyst) use, plus the Advanced form's server (/scans/new, POST /scans) until 458d. Every
deleted page answers 404 on loopback and the LAN list is unchanged. POST report answers 204 (no redirect to a deleted
page) and its print/report errors are JSON details; POST analyst answers 303 to the analyst page, which now carries the
Start form the run page had. Synthetic data only (RFC 5737 addresses); no network, no listening socket.
"""
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine import report
from test_analyst_run import console_with_analyst, wait_status
from test_lan_routes import BASE, _routes
from test_web_report import ANALYSED, fake_print, post
from test_web_runs import DONE_ID, SITE, build, plant_run

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"
RUN = f"/runs/{SITE}/{DONE_ID}"

# The whole loopback route table: (methods, path). Nothing new, no kept route lost.
# (`/openapi.json` is not here: main's NEXT 466b set openapi_url=None, so the schema route is gone by design; merged 6 Dec.)
KEEP = {
    (("GET", "HEAD"), "/"),
    (("GET",), "/ui"),
    (("GET",), "/api/sites"),
    (("GET",), "/api/runs/{site}/{run_id}/feed"),
    (("POST",), "/ui/scan"),
    (("GET",), "/api/scan/state"),
    (("GET",), "/brand/logo"),
    (("GET",), "/favicon.ico"),
    (("POST",), "/runs/{site}/{run_id}/report"),
    (("GET", "HEAD"), "/runs/{site}/{run_id}/report"),
    (("GET", "HEAD"), "/runs/{site}/{run_id}/report.pdf"),
    (("GET", "HEAD"), "/runs/{site}/{run_id}/annex"),
    (("GET", "HEAD"), "/runs/{site}/{run_id}/annex.pdf"),
    (("GET",), "/runs/{site}/{run_id}/cves.csv"),
    (("GET",), "/runs/{site}/{run_id}/files/{name}"),
    (("GET",), "/runs/{site}/{run_id}/unclassified"),            # until 458b
    (("POST",), "/runs/{site}/{run_id}/analyst"),                # until 458c
    (("GET",), "/runs/{site}/{run_id}/analyst/status"),          # until 458c
    (("GET",), "/runs/{site}/{run_id}/analyst"),                 # until 458c
    (("GET",), "/scans/new"),                                    # the /ui Advanced form's server, until 458d
    (("POST",), "/scans"),                                       # the same, until 458d
    (("GET",), "/scans/scope-lists"),                            # P5 G3: the add page (lists + add-only forms)
    (("POST",), "/scans/scope-lists"),                           # P5 G3: add-only scope.deny/scope.fragile entries
}
MOUNTS = {"/static", "/static/ui/analyst"}

DELETED = [("GET", "/classic"), ("GET", "/runs"), ("GET", RUN), ("GET", f"{RUN}/status"), ("POST", f"{RUN}/stop"),
           ("GET", f"{RUN}/hosts"), ("GET", f"{RUN}/hosts/192.0.2.10"), ("GET", f"{RUN}/findings"),
           ("GET", f"/sites/{SITE}/compare"), ("GET", f"/sites/{SITE}/scope")]

GONE_FILES = ["app/addrmap.py", "app/web_hosts.py", "app/web_findings.py", "app/web_compare.py", "app/web_scope.py",
              "app/templates/dashboard.html", "app/templates/_addrmap.html", "app/templates/runs.html",
              "app/templates/run.html", "app/templates/hosts.html", "app/templates/host.html",
              "app/templates/findings.html", "app/templates/compare.html", "app/templates/scope.html",
              "app/static_analyst/scan/runstop.js"]

# How a kept file would still name a deleted page: a run's own page, its status/stop/hosts/findings, the site pages,
# the runs list and the classic dashboard. Kept routes (report, annex, cves.csv, files, unclassified, analyst) never match.
OLD_LINK = re.compile(r"""(?x)
    ["'`]/classic\b | ["'`]/runs["'`?] | /runs/\{\{[^}]*\}\}/\{\{[^}]*\}\}["'] |
    \}/(?:hosts|findings|status|stop)\b | /sites/[^"'`\s]*/(?:compare|scope)\b |
    f["']/runs/\{[^}]+\}/\{[^}]+\}["'] |
    href=["']/runs/\$\{[^}]+\}/\$\{[^}]+\}["'] | href=["']\$\{(?:base|rb|runBase\(\))\}["']
""")


def _table(app):
    rows, mounts = set(), set()
    for r in _routes(app):
        if getattr(r, "methods", None) is None:
            mounts.add(r.path)
        else:
            rows.add((tuple(sorted(r.methods)), r.path))
    return rows, mounts


@pytest.fixture
def loop(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID)
    return app, client


def test_the_loopback_route_table_is_exactly_the_keep_list(loop):
    rows, mounts = _table(loop[0])
    assert rows == KEEP, {"new": rows - KEEP, "lost": KEEP - rows}
    assert mounts == MOUNTS


@pytest.mark.parametrize(("method", "path"), DELETED)
def test_every_deleted_page_is_404_on_loopback(loop, method, path):
    _app, client = loop
    data = {"token": loop[0].state.console.token} if method == "POST" else None
    r = client.request(method, path, data=data, follow_redirects=False)
    assert r.status_code == 404, (method, path, r.status_code)


@pytest.mark.parametrize(("method", "path"), DELETED)
def test_every_deleted_page_is_refused_on_lan(tmp_path, method, path):
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    sites.mkdir()
    plant_run(runs, DONE_ID)
    c = TestClient(create_app(runs, sites, lan_addr="192.0.2.50", lan_password="pw", port=8765), base_url=BASE)
    c.auth = ("x", "pw")
    r = c.request(method, f"{BASE}{path}", follow_redirects=False)
    assert r.status_code == (403 if method == "POST" else 404)


def test_the_deleted_files_are_gone():
    assert [f for f in GONE_FILES if (ROOT / f).exists()] == []


# Pen Q1 (3 Dec): the classic new-scan form is the /ui Advanced form's server until 458d, and its run links and its 303 to
# /runs/<site>/<run id> are that form's contract (advanced.js runOf/linkOf read the path and open Live), so they stay.
ADVANCED_CONTRACT = {"app/web_scans.py", "app/templates/new_scan.html"}


def test_no_kept_page_or_script_names_a_deleted_page():
    kept = [p for p in (*APP.glob("templates/*.html"), *APP.glob("static/**/*.js"), *APP.glob("static_analyst/**/*.js"),
                        *APP.glob("*.py")) if str(p.relative_to(ROOT)) not in ADVANCED_CONTRACT]
    hits = [f"{p.relative_to(ROOT)}:{n}: {line.strip()[:120]}" for p in kept
            for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if OLD_LINK.search(line)]
    assert hits == []


def test_the_classic_nav_is_only_the_console(loop):
    from app import console
    assert console.NAV == (("/ui", "Console"),) and console.NAV_READONLY == (("/ui", "Console"),)


def test_an_html_error_page_points_at_the_console_only(loop):
    r = loop[1].get("/runs", headers={"Accept": "text/html"})
    assert r.status_code == 404 and 'href="/ui"' in r.text
    assert "/scans/new" not in r.text and 'href="/runs' not in r.text and 'href="/classic' not in r.text


# --- POST report: what /ui's postForm reads (Q3) -------------------------------------------------------------------

def test_post_report_is_a_204_with_no_redirect(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    r = post(client, app)
    assert r.status_code == 204 and "location" not in r.headers and r.content == b""
    assert (tmp_path / "runs" / SITE / DONE_ID / "report.html").is_file()


def test_post_report_print_error_is_a_503_json_detail(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch, fail=report.NO_CHROME)
    r = post(client, app)
    assert r.status_code == 503 and r.json() == {"detail": report.NO_CHROME}


def test_post_report_report_error_is_a_409_json_detail(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)

    def refuse(*a, **kw):
        raise report.ReportError("this run has no inventory to report")
    monkeypatch.setattr(report, "generate", refuse)
    r = post(client, app)
    assert r.status_code == 409 and r.json() == {"detail": "this run has no inventory to report"}


# --- the analyst: Start moved onto the kept analyst page (Q2) ------------------------------------------------------

def test_the_analyst_page_carries_the_start_form_before_any_analysis(tmp_path, monkeypatch):
    app, client, _run = console_with_analyst(tmp_path, monkeypatch)
    page = client.get(f"{RUN}/analyst")
    assert page.status_code == 200
    assert f'action="{RUN}/analyst"' in page.text and f'value="{app.state.console.token}"' in page.text
    assert "Ask the analyst" in page.text


def test_post_analyst_returns_to_the_analyst_page_and_the_notes_show_there(tmp_path, monkeypatch):
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    r = client.post(f"{RUN}/analyst", data={"token": app.state.console.token}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{RUN}/analyst"
    assert wait_status(run_dir) == "done"
    page = client.get(f"{RUN}/analyst")
    assert page.status_code == 200 and "SMB signing is off on FILE01." in page.text and "Ask again" in page.text


def test_a_running_analysis_polls_its_status_on_the_analyst_page(tmp_path, monkeypatch):
    _app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    (run_dir / "analyst.status").write_text("running", encoding="utf-8")
    page = client.get(f"{RUN}/analyst")
    assert page.status_code == 200 and f'data-analyst-status-url="{RUN}/analyst/status"' in page.text
    assert "Ask the analyst" not in page.text and "Ask again" not in page.text


def test_a_site_without_an_analyst_says_so_and_offers_no_start(loop):
    page = loop[1].get(f"{RUN}/analyst")
    assert page.status_code == 200 and "No analyst is configured for this site" in page.text
    assert 'method="post"' not in page.text


def test_the_analyst_page_never_reaches_the_lan(tmp_path):
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    sites.mkdir()
    plant_run(runs, DONE_ID)
    c = TestClient(create_app(runs, sites, lan_addr="192.0.2.50", lan_password="pw", port=8765), base_url=BASE)
    c.auth = ("x", "pw")
    assert c.get(f"{BASE}{RUN}/analyst").status_code == 404
    assert c.get(f"{BASE}{RUN}/files/run.json").status_code == 404
