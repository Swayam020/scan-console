"""Task 5 of the one-click backend: the report, the run page and the pages' wording read the
authority a run recorded (run.json `authorisation`, schema 1.3).

A free run (no engagement) says on the report cover and on the run page, in one sentence, who
acknowledged the scan, when and on which host; it shows no "Engagement:" row. A range-only
acknowledgement (no gateway MAC) adds that the network was recognised by its address range only. An
engagement run is unchanged. Pages that say a scan is refused until `scan engagement new` also name
`scan quickstart` for a free/internal site. Fixtures only: 192.0.2.x, no office identifiers.
"""
import json
import re
import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app
from app.manager import ScanRequest
from scanengine import acktext
from scanengine.report import build_context, render_main
from scanengine.run import RunState
from scanengine.site import load_site
from test_manager import EID as MEID, RANGE as MRANGE, SITE as MSITE, flag, harness, runs_root  # noqa: F401
from test_report_context import EID, NOW, RUN_ID, SITE, make_site, plant
from test_web_scope import SCOPE_URL, build as scope_build, scope_body
from test_web_scans import build as scans_build
from test_web_runs import build as runs_build, plant_run

AT = "2026-11-24T14:05:00+05:30"
RECORD = {"id": "ack-0123456789ab", "checksum": "0" * 64, "cidr": "192.0.2.0/24",
          "gateway_mac": "aa:00:00:00:00:01", "no_gateway_reason": None,
          "by_user": "operator", "on_host": "scanbox", "at": AT}
RANGE_ONLY = {**RECORD, "gateway_mac": None, "no_gateway_reason": "no-default-route"}
SENTENCE = ("Authorised by a one-time acknowledgement on 2026-11-24 by operator on scanbox "
            "(free/internal use).")
RANGE_SENTENCE = " The network was recognised by its address range only (no-default-route)."
QUICKSTART = "scan quickstart"


def free_html(tmp_path, record):
    make_site(tmp_path)
    run_dir = plant(tmp_path, engagement=None)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["authorisation"] = record
    (run_dir / "run.json").write_text(json.dumps(raw))
    site = load_site(SITE, root=tmp_path)
    return render_main(build_context(run_dir, site, NOW))          # C4a: the page generate() prints


def cover(html):
    """The v2 cover page: its own <section>, opening tag to close (review afb3447c item 2)."""
    start = html.index('<section class="page cover" id="cover">')
    return html[start:html.index("</section>", start)]


# -- the report cover -----------------------------------------------------------------------------

def test_a_free_run_report_cover_says_who_acknowledged_the_scan(tmp_path):
    top = cover(free_html(tmp_path, RECORD))
    assert SENTENCE in top
    assert RANGE_SENTENCE not in top


def test_a_free_run_report_cover_has_no_engagement_row(tmp_path):
    top = cover(free_html(tmp_path, RECORD))
    assert "<small>Engagement</small>" not in top and "no engagement recorded" not in top


def test_a_range_only_acknowledgement_says_so_on_the_cover(tmp_path):
    assert SENTENCE + RANGE_SENTENCE in cover(free_html(tmp_path, RANGE_ONLY))


def test_an_engagement_run_cover_is_unchanged(tmp_path):
    make_site(tmp_path)
    site = load_site(SITE, root=tmp_path)
    html = render_main(build_context(plant(tmp_path), site, NOW))
    top = cover(html)
    assert f"<small>Engagement</small><b>{EID}</b></div>" in top
    assert "Authorised by" not in html and "address range only" not in html
    assert build_context(plant(tmp_path / "again"), site, NOW)["meta"]["authorised"] is None


# -- the run page -----------------------------------------------------------------------------------

def run_page(tmp_path, monkeypatch, record, engagement):
    app, _launcher, client = runs_build(tmp_path, monkeypatch)
    run_dir = plant_run(app.state.console.runs_root, "20261124_140500")
    raw = json.loads((run_dir / "run.json").read_text())
    raw["engagement"], raw["authorisation"] = engagement, record
    (run_dir / "run.json").write_text(json.dumps(raw))
    resp = client.get("/runs/lab/20261124_140500")
    assert resp.status_code == 200
    return resp.text


def test_a_free_run_page_carries_the_sentence_and_no_engagement(tmp_path, monkeypatch):
    body = run_page(tmp_path, monkeypatch, RECORD, None)
    assert SENTENCE in body and RANGE_SENTENCE not in body
    assert "<dt>Engagement</dt>" not in body and "engagement none" not in body.replace("\n", " ")


def test_a_range_only_run_page_says_so(tmp_path, monkeypatch):
    assert SENTENCE + RANGE_SENTENCE in run_page(tmp_path, monkeypatch, RANGE_ONLY, None)


def test_an_engagement_run_page_keeps_its_engagement_rows(tmp_path, monkeypatch):
    body = run_page(tmp_path, monkeypatch, None, MEID)
    assert "<dt>Engagement</dt>" in body and "Authorised by" not in body


# -- the manager ------------------------------------------------------------------------------------

def test_no_engagement_builds_an_argv_without_the_flag(harness, runs_root):
    h = harness(engine=False)
    h.manager.start(ScanRequest(site=MSITE, engagement=None, range=MRANGE, profile="quick",
                                stages=["discover", "ports"], baseline=True))
    assert "--engagement" not in h.argvs[0] and flag(h.argvs[0], "--site") == MSITE


def test_an_empty_engagement_is_still_passed_on_to_be_refused(harness, runs_root):
    h = harness(engine=False)
    h.manager.start(ScanRequest(site=MSITE, engagement="", range=MRANGE, profile="quick",
                                stages=["discover", "ports"], baseline=True))
    assert flag(h.argvs[0], "--engagement") == ""


# -- the wording of the refusals ----------------------------------------------------------------------

def test_the_scope_page_with_no_engagement_names_scan_quickstart(tmp_path):
    _runs, _sites, _cred, client = scope_build(tmp_path)
    body = scope_body(client)
    assert "scan engagement new" in body and QUICKSTART in body


def test_the_new_scan_page_with_no_engagement_names_scan_quickstart(tmp_path, monkeypatch):
    app, _launcher, client = scans_build(tmp_path, monkeypatch)
    for f in (app.state.console.sites_root / "lab" / "engagements").glob("*.yml"):
        f.unlink()
    body = client.get("/scans/new?site=lab").text
    (help_text,) = re.findall(r'<p class="help">This site has no engagements.*?</p>', body, re.S)
    assert "scan engagement new" in help_text and QUICKSTART in help_text


def test_the_dashboard_with_no_sites_names_scan_quickstart(tmp_path):
    runs_root, sites_root = tmp_path / "runs", tmp_path / "sites"
    runs_root.mkdir(), sites_root.mkdir()
    body = TestClient(create_app(runs_root, sites_root, launcher=None),
                      base_url="http://127.0.0.1:8765").get("/classic").text
    assert "No sites to show" in body and QUICKSTART in body


# -- review fixes (fix round) --------------------------------------------------------------------------

EVIL = {**RECORD, "by_user": "<script>alert(1)</script>", "on_host": "h<img src=x>"}


def test_the_date_is_the_records_own_offset():
    assert "on 2026-11-24 by" in acktext.sentence({**RECORD, "at": "2026-11-24T23:30:00-05:00"})


def test_host_derived_fields_are_escaped_on_the_cover(tmp_path):
    top = cover(free_html(tmp_path, EVIL))
    assert "<script>alert(1)</script>" not in top and "&lt;script&gt;" in top
    assert "<img src=x>" not in top


def test_host_derived_fields_are_escaped_on_the_run_page(tmp_path, monkeypatch):
    body = run_page(tmp_path, monkeypatch, EVIL, None)
    assert "<script>alert(1)</script>" not in body and "<img src=x>" not in body
    assert "&lt;script&gt;" in body


def test_a_record_without_user_or_host_never_reads_none():
    s = acktext.sentence({"at": AT, "gateway_mac": "aa:00:00:00:00:01"})
    assert "None" not in s and "by an unrecorded user on an unrecorded host" in s


def test_a_run_with_no_engagement_and_no_record_says_so(tmp_path):
    top = cover(free_html(tmp_path, None))
    assert "<small>Engagement</small><b>no engagement recorded</b></div>" in top


def test_the_scope_page_says_an_engagement_run_is_refused(tmp_path):
    _r, _s, _c, client = scope_build(tmp_path)
    assert "an engagement run of this site will be refused" in scope_body(client)


def test_the_example_site_is_never_told_to_quickstart(tmp_path):
    _r, _s, _c, client = scope_build(tmp_path, site="example")
    body = scope_body(client, "/sites/example/scope")
    assert "scan engagement new" in body and QUICKSTART not in body


def test_the_example_site_new_scan_page_has_no_quickstart_hint(tmp_path, monkeypatch):
    app, _launcher, client = scans_build(tmp_path, monkeypatch)
    sites = app.state.console.sites_root
    shutil.copytree(sites / "lab", sites / "example")
    (sites / "example" / "site.yml").write_text(
        (sites / "example" / "site.yml").read_text().replace("name: lab", "name: example"))
    for f in (sites / "example" / "engagements").glob("*.yml"):
        f.unlink()
    body = client.get("/scans/new?site=example").text
    (help_text,) = re.findall(r'<p class="help">This site has no engagements.*?</p>', body, re.S)
    assert "scan engagement new" in help_text and QUICKSTART not in help_text


def test_the_dashboard_names_scan_site_new():
    body = (Path(__file__).parents[1] / "app/templates/dashboard.html").read_text()
    assert "scan site new NAME" in body and "scan sites add" not in body
