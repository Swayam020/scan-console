"""NEXT 168 step 4: the technical annex routes. /runs/{site}/{run}/annex and /annex.pdf are loopback only (pen, Q2): neither is
in app/security.py LAN_ROUTE_PATTERNS, so the LAN instance answers its middleware 404. No feed carries an annex flag (S7 waits
for the safety-reviewer, pen 29 Nov): the console asks the loopback route itself.
On loopback they are exactly report_page / report_pdf: 404 until made, a planted link a 404, a held run (stop not confirmed) a
409 with the report's line. "Make report" makes all four files, under the one print lock."""
from fastapi.testclient import TestClient

from scanengine import report
from app import security
from app.main import create_app
from helpers import plant_run as plant_lan_run
from test_next165_report_refused_on_failed_stop import REPORT_LINE, _failed
from test_web_report import ANALYSED, fake_print, post
from test_web_runs import DONE_ID, SITE, build, plant_run

ANNEX = f"/runs/{SITE}/{DONE_ID}/annex"
LAN_RUN = "/runs/lab/20261124_120000"
LAN_BASE = "http://192.0.2.50:8765"


def test_make_report_writes_the_annex_and_both_annex_routes_serve_it(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    assert client.get(ANNEX).status_code == 404 and client.get(f"{ANNEX}.pdf").status_code == 404
    assert post(client, app).status_code == 303
    assert (run_dir / "annex.html").is_file() and (run_dir / "annex.pdf").is_file()
    page = client.get(ANNEX)
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html") and "Technical annex" in page.text
    assert client.head(ANNEX).status_code == 200
    pdf = client.get(f"{ANNEX}.pdf")
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert pdf.headers["content-disposition"] == f'inline; filename="Lab_Org_{DONE_ID}_annex.pdf"'
    feed = client.get(f"/api/runs/{SITE}/{DONE_ID}/feed").json()
    assert set(feed["run"]["report"]) == {"html", "pdf"}            # no annex flag in the feed (S7, after the demo)


def test_a_planted_annex_link_is_not_served(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret")
    (run_dir / "annex.html").symlink_to(secret)
    (run_dir / "annex.pdf").symlink_to(secret)
    for path in (ANNEX, f"{ANNEX}.pdf"):
        got = client.get(path)
        assert got.status_code == 404 and b"top secret" not in got.content, path


def test_a_held_run_s_annex_is_a_409_with_the_report_line(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    (run_dir / "annex.html").write_text("<p>written before the stop</p>")
    (run_dir / "annex.pdf").write_bytes(b"%PDF old")
    _failed(app, monkeypatch)
    for path in (ANNEX, f"{ANNEX}.pdf"):
        got = client.get(path)
        assert got.status_code == 409 and got.json() == {"detail": REPORT_LINE}, path


def test_the_annex_is_not_on_the_lan_list():
    for path in (f"{LAN_RUN}/annex", f"{LAN_RUN}/annex.pdf"):
        assert not security.lan_allowed(path), path


def test_lan_answers_the_middleware_404_for_the_annex_and_its_feed_has_no_flag(tmp_path):
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    sites.mkdir()
    plant_lan_run(runs / "lab", "20261124_120000", files={"report.html": "<p>r</p>", "annex.html": "<p>annex</p>",
                                                         "annex.pdf": "%PDF annex"})
    lan = TestClient(create_app(runs, sites, lan_addr="192.0.2.50", lan_password="pw", port=8765), base_url=LAN_BASE)
    lan.auth = ("x", "pw")
    for path in (f"{LAN_RUN}/annex", f"{LAN_RUN}/annex.pdf"):
        r = lan.get(f"{LAN_BASE}{path}")
        assert r.status_code == 404 and r.text == "not found" and b"annex" not in r.content, path
        assert lan.head(f"{LAN_BASE}{path}").status_code == 404
    assert lan.get(f"{LAN_BASE}{LAN_RUN}/report").status_code == 200       # the report itself still is
    feed = lan.get(f"{LAN_BASE}/api/runs/lab/20261124_120000/feed").json()
    assert set(feed["run"]["report"]) == {"html", "pdf"}
    loop = TestClient(create_app(runs, sites, port=8765), base_url="http://127.0.0.1:8765")
    assert loop.get(f"{LAN_RUN}/annex").text == "<p>annex</p>"


def test_a_failed_annex_print_is_a_503_and_frees_the_print_lock(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)

    def second_fails(html_path, pdf_path, chrome=None, **kw):
        if pdf_path.name == "annex.pdf":
            raise report.PrintError("the browser exited 1")
        pdf_path.write_bytes(b"%PDF-1.4 fake")
        return pdf_path
    monkeypatch.setattr(report, "render_pdf", second_fails)
    assert post(client, app).status_code == 503
    assert (run_dir / "annex.html").is_file() and not (run_dir / "annex.pdf").exists()
    fake_print(monkeypatch)
    assert post(client, app).status_code == 303          # not stuck on "a report is being made"
    assert (run_dir / "annex.pdf").is_file()


def test_the_console_offers_the_annex_on_loopback_only():
    """frame.js asks HEAD /annex only off the LAN and only once the report itself answered; Reports links it only off the LAN
    and only when that HEAD answered."""
    from pathlib import Path
    ui = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
    frame, reports = (ui / "frame.js").read_text(), (ui / "pages" / "reports.js").read_text()
    assert "report.annex = !LAN && report.html === true ? await headOk(`${runBase()}/annex`) : false;" in frame
    assert "flag.annex" not in frame
    assert ("const annex = !ctx.lan && have.annex ? `<a class=\"btn rp-btn\" href=\"${base}/annex\" target=\"_blank\" "
            "rel=\"noopener\">Annex</a>` : '';") in reports
    assert "Report</a>${pdf}${annex}`" in reports
