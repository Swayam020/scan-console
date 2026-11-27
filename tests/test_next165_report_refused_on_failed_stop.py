"""NEXT 165 (pen, 27 Nov), defence in depth behind the UI's held buttons: the server itself refuses to write a report or to
serve the CVE CSV for a run whose stop did not confirm it stopped. The fact is the one the UI reads (`web_runs._stop_failed`):
the manager's failed-stop record of that run whose tool lives on or cannot be checked (`failed_stop`, `last_stop_failed`
under the manager's lock), or this console's live slot of that run with `stop_failed` (`_own`). The refusal is a 409 with a
plain line, before any lock is taken and before anything is written. Any other run is unchanged; a LAN instance has neither
route (POST is not a LAN method and cves.csv is not on its list). Synthetic data only, no print, no scanner."""
from scanengine import cli, report
from test_web_report import ANALYSED, fake_print, post
from test_web_runs import DONE_ID, SITE, build, plant_run

from app import security, web_runs

OTHER_ID = "20261112_150000"
REPORT_LINE = "The scan did not confirm it stopped; the report waits until its tools are gone."
CSV_LINE = "The scan did not confirm it stopped; the CVE list waits until its tools are gone."
NOTE = "a stopped scan left a tool running"


def _failed(app, monkeypatch, run_id=DONE_ID, asked=None):
    def failed_stop(site, rid):
        if asked is not None:
            asked.append((site, rid))
        return NOTE if (site, rid) == (SITE, run_id) else None
    monkeypatch.setattr(app.state.manager, "failed_stop", failed_stop)


def _no_generate(monkeypatch):
    called = []
    monkeypatch.setattr(report, "generate", lambda *a, **k: called.append(a))
    return called


def _csv(monkeypatch):
    monkeypatch.setattr(cli, "cves_csv", lambda run_dir: ("ip,cve\r\n192.0.2.20,CVE-2026-0001\r\n", None))


def test_next165_a_report_of_a_run_whose_stop_failed_is_a_409_with_the_line_and_writes_nothing(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    fake_print(monkeypatch)
    asked = []
    _failed(app, monkeypatch, asked=asked)
    called = _no_generate(monkeypatch)
    resp = post(client, app)
    assert resp.status_code == 409 and resp.json() == {"detail": REPORT_LINE}
    assert (SITE, DONE_ID) in asked
    assert called == [] and not (run_dir / "report.html").exists() and not (run_dir / "report.pdf").exists()


def test_next165_the_csv_of_a_run_whose_stop_failed_is_a_409_with_the_line(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    _csv(monkeypatch)
    assert client.get(f"/runs/{SITE}/{DONE_ID}/cves.csv").status_code == 200        # before: served
    _failed(app, monkeypatch)
    resp = client.get(f"/runs/{SITE}/{DONE_ID}/cves.csv")
    assert resp.status_code == 409 and resp.json() == {"detail": CSV_LINE}
    assert "CVE-2026-0001" not in resp.text


def test_next165_another_run_still_reports_and_still_downloads(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    other = plant_run(tmp_path / "runs", OTHER_ID, files=ANALYSED)
    fake_print(monkeypatch)
    _csv(monkeypatch)
    _failed(app, monkeypatch)                                       # the failed stop is DONE_ID's, not OTHER_ID's
    resp = post(client, app, run_id=OTHER_ID)
    assert resp.status_code == 303 and resp.headers["location"] == f"/runs/{SITE}/{OTHER_ID}"
    assert (other / "report.html").is_file() and (other / "report.pdf").is_file()
    r = client.get(f"/runs/{SITE}/{OTHER_ID}/cves.csv")
    assert r.status_code == 200 and "CVE-2026-0001" in r.text


def test_next165_no_failed_stop_reports_as_before(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    fake_print(monkeypatch)
    _failed(app, monkeypatch, run_id="none")
    assert post(client, app).status_code == 303 and (run_dir / "report.html").is_file()


def test_next165_the_live_slot_s_stop_failed_is_refused_with_the_stop_line_not_still_running(tmp_path, monkeypatch):
    # `_own`: this console's live child runs exactly this run and its slot says stop_failed. The stop line comes first
    # (the run is not simply "still running": its stop failed), from the same five fields the state route sends.
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    fake_print(monkeypatch)
    _csv(monkeypatch)
    m = app.state.manager
    monkeypatch.setattr(m, "failed_stop", lambda site, rid: None)
    monkeypatch.setattr(m, "active", lambda: (SITE, DONE_ID))
    monkeypatch.setattr(m, "quickstart_phase", lambda: {"phase": "running", "site": SITE, "run_id": DONE_ID, "here": True,
                                                        "kind": "quickstart", "stoppable": False, "stopping": False,
                                                        "stop_failed": True, "stop_phase": None})
    resp = post(client, app)
    assert resp.status_code == 409 and resp.json() == {"detail": REPORT_LINE}
    assert not (run_dir / "report.html").exists()
    r = client.get(f"/runs/{SITE}/{DONE_ID}/cves.csv")
    assert r.status_code == 409 and r.json() == {"detail": CSV_LINE}


def test_next165_the_refusal_comes_before_the_site_lock_and_the_print_lock(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    _failed(app, monkeypatch)
    took = []
    monkeypatch.setattr(web_runs, "acquire", lambda *a, **k: took.append("site") or (_ for _ in ()).throw(AssertionError))
    monkeypatch.setattr(web_runs, "acquire_print", lambda *a, **k: took.append("print") or (_ for _ in ()).throw(AssertionError))
    assert post(client, app).status_code == 409 and took == []


def test_next165_lan_has_neither_route():
    # LAN unchanged: a report is never made there (POST is not a LAN method) and the CSV is not on its list
    assert "POST" not in security.LAN_METHODS
    run = f"/runs/{SITE}/{DONE_ID}"
    assert not security.lan_allowed(f"{run}/cves.csv")
    assert security.lan_allowed(f"{run}/report")                   # GET: the already written page, as before


def test_next165_the_routes_read_the_ui_s_fact():
    import inspect
    src = inspect.getsource(web_runs)
    mk = inspect.getsource(web_runs.make_report)
    csv_src = inspect.getsource(web_runs.run_cves_csv)
    assert f'STOP_FAILED_REPORT = "{REPORT_LINE}"' in src and f'STOP_FAILED_CSV = "{CSV_LINE}"' in src
    assert "if _stop_failed(c, site, run_id) is not None:\n        raise HTTPException(status_code=409, detail=STOP_FAILED_REPORT)" in mk
    assert ("if _stop_failed(c, site, run_id) is not None:   # NEXT 165: as make_report, before the rows are built\n"
            "        raise HTTPException(status_code=409, detail=STOP_FAILED_CSV)") in csv_src
    # first: before the running checks, the site lock, the print lock and the CSV build
    assert mk.index("_stop_failed(") < mk.index("c.manager.active()") < mk.index("acquire(")
    assert csv_src.index("_stop_failed(") < csv_src.index("cli.cves_csv(")
