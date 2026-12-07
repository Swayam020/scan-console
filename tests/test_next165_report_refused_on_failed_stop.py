"""NEXT 165 (pen, 27 Nov), defence in depth behind the UI's held buttons: the server itself refuses to write a report or to
serve the CVE CSV for a run whose stop did not confirm it stopped. The fact is the one the UI reads (`web_runs._stop_failed`):
the manager's failed-stop record of that run whose tool lives on or cannot be checked (`failed_stop`, `last_stop_failed`
under the manager's lock), or this console's live slot of that run with `stop_failed` (`_own`). 165 b (review M1, S1, S2): also
while this console's stop of that run is still out (`manager.stop_out`, `_stop_running`: the finishing gap, slot freed, no
verdict yet), and the loopback GET report / report.pdf and the analyst POST refuse too (`web_runs._held`, one helper). The refusal is a 409 with a
plain line, before any lock is taken and before anything is written. Any other run is unchanged; a LAN instance has neither
route (POST is not a LAN method and cves.csv is not on its list). Synthetic data only, no print, no scanner."""
import json

import pytest

from scanengine import cli, report
from test_web_report import ANALYSED, fake_print, post
from test_web_runs import DONE_ID, SITE, build, plant_run

from app import manager as manager_module, security, web_analyst, web_runs
from app.main import create_app
from fastapi.testclient import TestClient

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
    assert resp.status_code == 204 and "location" not in resp.headers           # NEXT 458a: 204, no run page
    assert (other / "report.html").is_file() and (other / "report.pdf").is_file()
    r = client.get(f"/runs/{SITE}/{OTHER_ID}/cves.csv")
    assert r.status_code == 200 and "CVE-2026-0001" in r.text


def test_next165_no_failed_stop_reports_as_before(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    fake_print(monkeypatch)
    _failed(app, monkeypatch, run_id="none")
    assert post(client, app).status_code == 204 and (run_dir / "report.html").is_file()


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
    assert 'REPORT, CSV, ANALYSIS = "the report", "the CVE list", "the analysis"' in src
    held = inspect.getsource(web_runs._held)
    assert held.index("_stop_failed(c, site, run_id) is not None") < held.index("c.manager.stop_out(site, run_id)")
    assert 'return f"The scan did not confirm it stopped; {what} waits until its tools are gone."' in held
    assert 'return f"The stop is still being confirmed; {what} waits until it is."' in held
    assert "if not c.readonly and c.manager is not None and c.manager.stop_out(site, run_id):" in held
    assert "outlives a restart of the loopback console" in held and "P2 I-8" in held      # N2, closed by 165 c's marker
    # 165 c: the marker, read on BOTH consoles (no readonly test before it), by the LAN feed's own reader, last
    assert "from app.feedview import stop_unconfirmed" in held and "if stop_unconfirmed(_run_dir(c, site, run_id)):" in held
    assert held.index("c.manager.stop_out(site, run_id)") < held.index("if stop_unconfirmed(") < held.rindex("return None")
    tail = held[held.index("if stop_unconfirmed("):]
    assert "readonly" not in tail and 'return f"The scan did not confirm it stopped; {what} waits until its tools are gone."' in tail
    gate = "if (held := _held(c, site, run_id, {})) is not None:"
    for fn, what, first in ((web_runs.make_report, "REPORT", "c.manager.active()"), (web_runs.run_cves_csv, "CSV", "cli.cves_csv("),
                            (web_runs.report_page, "REPORT", '/ "report.html"'), (web_runs.report_pdf, "REPORT", '/ "report.pdf"'),
                            (web_runs.annex_page, "REPORT", "/ report.ANNEX_HTML"),                        # NEXT 168 (plan step 4)
                            (web_runs.annex_pdf, "REPORT", "/ report.ANNEX_PDF"),
                            (web_analyst.start_analyst, "ANALYSIS", "_status(c, site, run_id)"),
                            (web_analyst.analyst_page, "ANALYSIS", "_analyst_info(")):                   # 165 d (458a: via _analyst_info)
        body = inspect.getsource(fn)
        assert gate.format(what) in body and "raise HTTPException(status_code=409, detail=held)" in body, fn.__name__
        assert body.index("_held(") < body.index(first), fn.__name__                       # before anything is read or written
    mk = inspect.getsource(web_runs.make_report)
    assert mk.index("_held(") < mk.index("c.manager.active()") < mk.index("acquire(")


def _stop_out(app, run_id=DONE_ID):
    # the finishing gap as the manager holds it: the Stop's sequence still out (_stop_running), no slot (the watcher freed it)
    m = app.state.manager
    assert m._active is None
    m._stop_running = {"site": SITE, "run_id": run_id, "kind": "quickstart"}
    return m


def test_next165b_while_the_stop_is_still_out_every_route_waits_and_nothing_is_written(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files={**ANALYSED, "report.html": "<p>old</p>",
                                                                           "report.pdf": "%PDF-1.4 old"})
    fake_print(monkeypatch)
    _csv(monkeypatch)
    called = _no_generate(monkeypatch)
    assert client.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 200              # before: served
    m = _stop_out(app)
    assert m.stop_out(SITE, DONE_ID) and not m.stop_out(SITE, OTHER_ID) and not m.stop_out("other", DONE_ID)
    out = lambda what: {"detail": f"The stop is still being confirmed; {what} waits until it is."}   # noqa: E731
    r = post(client, app)
    assert r.status_code == 409 and r.json() == out("the report") and called == []
    assert (run_dir / "report.html").read_text() == "<p>old</p>"
    for path in ("report", "report.pdf"):
        r = client.get(f"/runs/{SITE}/{DONE_ID}/{path}")
        assert r.status_code == 409 and r.json() == out("the report"), path
    r = client.get(f"/runs/{SITE}/{DONE_ID}/cves.csv")
    assert r.status_code == 409 and r.json() == out("the CVE list")
    r = client.post(f"/runs/{SITE}/{DONE_ID}/analyst", data={"token": app.state.console.token}, follow_redirects=False)
    assert r.status_code == 409 and r.json() == out("the analysis")
    assert not (run_dir / "analyst.status").exists()
    m._stop_running = None                                                                  # the verdict: stopped
    assert client.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 200
    assert client.get(f"/runs/{SITE}/{DONE_ID}/cves.csv").status_code == 200


def test_next165b_another_run_s_stop_out_holds_nothing_here(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    other = plant_run(tmp_path / "runs", OTHER_ID, files=ANALYSED)
    fake_print(monkeypatch)
    _stop_out(app, run_id=DONE_ID)
    assert post(client, app, run_id=OTHER_ID).status_code == 204 and (other / "report.html").is_file()
    assert client.get(f"/runs/{SITE}/{OTHER_ID}/report").status_code == 200


def test_next165b_a_failed_stop_holds_the_report_pages_and_the_analyst_too(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files={**ANALYSED, "report.html": "<p>old</p>",
                                                                           "report.pdf": "%PDF-1.4 old"})
    _failed(app, monkeypatch)
    for path in ("report", "report.pdf"):
        r = client.get(f"/runs/{SITE}/{DONE_ID}/{path}")
        assert r.status_code == 409 and r.json() == {"detail": REPORT_LINE}, path
    r = client.post(f"/runs/{SITE}/{DONE_ID}/analyst", data={"token": app.state.console.token}, follow_redirects=False)
    assert r.status_code == 409 and r.json() == {"detail": "The scan did not confirm it stopped; the analysis waits until its tools are gone."}
    assert not (run_dir / "analyst.status").exists()


def test_next165b_a_read_only_console_holds_nothing(tmp_path, monkeypatch):
    # the LAN instance has no in-memory stop state: with no marker (165 c) its GET report stays as it was
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, state="stopped", files={**ANALYSED, "report.html": "<p>old</p>"})
    _failed(app, monkeypatch)
    _stop_out(app)
    app.state.console.readonly = True
    try:
        assert web_runs._held(app.state.console, SITE, DONE_ID, web_runs.REPORT) is None
        assert client.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 200
    finally:
        app.state.console.readonly = False


def test_next165b_n1_the_real_last_stop_failed_path_holds_the_report_until_the_tools_are_known_gone(tmp_path, monkeypatch):
    # N1: no monkeypatch of failed_stop: the manager's own record (O-1) and its re-check of the run's tool-pgids (_tool_left_locked)
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files=ANALYSED)
    fake_print(monkeypatch)
    m = app.state.manager
    (run_dir / "tool-pgids").write_text("not-a-pid\n")                # a torn line: the tools cannot be checked (TOOLS_UNCHECKED)
    m.last_stop_failed = {"site": SITE, "run_id": DONE_ID, "kind": "quickstart", "launched": True}
    r = post(client, app)
    assert r.status_code == 409 and r.json() == {"detail": REPORT_LINE} and not (run_dir / "report.html").exists()
    assert m.last_stop_failed is not None                               # kept: never cleared on a guess
    (run_dir / "tool-pgids").write_text("")                            # checked: no group recorded, none alive
    m.last_stop_failed = {**m.last_stop_failed, "launched": False}
    assert post(client, app).status_code == 204 and (run_dir / "report.html").is_file()
    assert m.last_stop_failed is None                                   # the re-check dropped the record


FAILED = lambda what: {"detail": f"The scan did not confirm it stopped; {what} waits until its tools are gone."}   # noqa: E731


def _marked(run_dir):
    (run_dir / manager_module.STOP_MARKER).write_text("")
    assert manager_module.STOP_MARKER == "stop-not-confirmed"


def test_next165c_the_marker_holds_every_loopback_route_after_a_restart(tmp_path, monkeypatch):
    # a fresh console (a restart: no last_stop_failed, no stop out, no slot) over a run folder ui-1's NEXT 162 marked
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files={**ANALYSED, "report.html": "<p>old</p>",
                                                                           "report.pdf": "%PDF-1.4 old"})
    fake_print(monkeypatch)
    _csv(monkeypatch)
    called = _no_generate(monkeypatch)
    m = app.state.manager
    assert m.last_stop_failed is None and m._stop_running is None and m._active is None
    _marked(run_dir)
    r = post(client, app)
    assert r.status_code == 409 and r.json() == FAILED("the report") and called == []
    assert (run_dir / "report.html").read_text() == "<p>old</p>"
    for path in ("report", "report.pdf"):
        r = client.get(f"/runs/{SITE}/{DONE_ID}/{path}")
        assert r.status_code == 409 and r.json() == FAILED("the report"), path
    r = client.get(f"/runs/{SITE}/{DONE_ID}/cves.csv")
    assert r.status_code == 409 and r.json() == FAILED("the CVE list")
    r = client.post(f"/runs/{SITE}/{DONE_ID}/analyst", data={"token": app.state.console.token}, follow_redirects=False)
    assert r.status_code == 409 and r.json() == FAILED("the analysis") and not (run_dir / "analyst.status").exists()
    (run_dir / manager_module.STOP_MARKER).unlink()                     # the marker gone: served again
    assert client.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 200
    assert client.get(f"/runs/{SITE}/{DONE_ID}/cves.csv").status_code == 200


def test_next165d_the_marker_holds_the_analyst_notes_page_after_a_restart(tmp_path, monkeypatch):
    # 165 d (165 c review SHOULD-1): GET /analyst, the notes the analyst wrote, is held by the same _held as its POST
    app, _l, client = build(tmp_path, monkeypatch)
    notes = {"summary": [{"text": "synthetic notes", "cites": []}]}
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files={"analyst.json": json.dumps(notes)})
    m = app.state.manager
    assert m.last_stop_failed is None and m._stop_running is None and m._active is None   # a fresh console: a restart
    _marked(run_dir)
    r = client.get(f"/runs/{SITE}/{DONE_ID}/analyst")
    assert r.status_code == 409 and r.json() == FAILED("the analysis")
    assert "synthetic notes" not in r.text
    r = client.get(f"/runs/{SITE}/{DONE_ID}/analyst/status")                      # a state word, not the notes: open
    assert r.status_code == 200
    (run_dir / manager_module.STOP_MARKER).unlink()
    r = client.get(f"/runs/{SITE}/{DONE_ID}/analyst")
    assert r.status_code == 200 and "synthetic notes" in r.text


def test_next165d_a_stop_out_or_a_failed_stop_holds_the_analyst_notes_page(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, state="stopped", files={"analyst.json": json.dumps({"summary": [{"text": "s", "cites": []}]})})
    m = _stop_out(app)
    r = client.get(f"/runs/{SITE}/{DONE_ID}/analyst")
    assert r.status_code == 409 and r.json() == {"detail": "The stop is still being confirmed; the analysis waits until it is."}
    m._stop_running = None
    monkeypatch.setattr(web_runs, "_stop_failed", lambda c, site, run_id: {"run_id": run_id})
    r = client.get(f"/runs/{SITE}/{DONE_ID}/analyst")
    assert r.status_code == 409 and r.json() == FAILED("the analysis")


def test_next165c_the_lan_console_refuses_the_report_and_pdf_while_marked(tmp_path):
    # the real LAN instance (its own process, no stop state): the two report routes it serves refuse on the marker
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    sites.mkdir()
    run_dir = plant_run(runs, DONE_ID, state="stopped", files={"report.html": "<p>synthetic report</p>", "report.pdf": "%PDF-1.4 x"})
    lan = TestClient(create_app(runs, sites, lan_addr="192.0.2.50", lan_password="pw", port=8765), base_url="http://192.0.2.50:8765")
    lan.auth = ("x", "pw")
    assert lan.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 200
    _marked(run_dir)
    for path in ("report", "report.pdf"):
        r = lan.get(f"/runs/{SITE}/{DONE_ID}/{path}")
        assert r.status_code == 409 and r.json() == FAILED("the report"), path
        assert "synthetic report" not in r.text
    other = plant_run(runs, OTHER_ID, files={"report.html": "<p>other report</p>"})
    assert lan.get(f"/runs/{SITE}/{OTHER_ID}/report").status_code == 200 and other.is_dir()     # another run: unchanged


def test_next165c_a_link_or_a_folder_at_the_marker_is_no_marker(tmp_path, monkeypatch):
    # read exactly as the LAN feed reads it (feedview.stop_unconfirmed: lstat + S_ISREG): a link is no marker, and nothing is followed
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files={**ANALYSED, "report.html": "<p>old</p>"})
    target = tmp_path / "elsewhere"
    target.write_text("")
    (run_dir / manager_module.STOP_MARKER).symlink_to(target)
    assert client.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 200
    (run_dir / manager_module.STOP_MARKER).unlink()
    (run_dir / manager_module.STOP_MARKER).mkdir()
    assert client.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 200


def test_next165c_the_manager_s_own_marker_write_and_removal_hold_and_free_the_report(tmp_path, monkeypatch):
    # the manager's own helpers (NEXT 162: written beside last_stop_failed, removed where the record drops), not a planted file
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, state="stopped", files={**ANALYSED, "report.html": "<p>old</p>"})
    manager_module._mark_stop_unconfirmed(run_dir)
    r = client.get(f"/runs/{SITE}/{DONE_ID}/report")
    assert r.status_code == 409 and r.json() == FAILED("the report")
    manager_module._unmark_stop_unconfirmed(run_dir)
    assert client.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 200


def _until(pred, timeout=10.0):
    import time
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.02)
    return bool(pred())


@pytest.mark.parametrize("verdict", ["stopped", None], ids=["confirmed", "not-confirmed"])
def test_next165b2_a_real_stop_own_through_the_finishing_gap_holds_the_report_until_its_verdict(tmp_path, monkeypatch, verdict):
    """165 b2 (review S1 on 597da750): the real stop_own, not a planted _stop_running. Its kill sequence is held in the finishing
    gap: the engine has exited, its watcher has freed the slot, no verdict yet. There the report, its pages and the CSV wait
    (stop_out), with nothing written; at the verdict they follow it: a confirmed stop frees them, a failed one holds them by
    the failed-stop line (last_stop_failed + NEXT 162's marker)."""
    import threading
    from scanengine.run import RunState
    from test_web_runs import RUN_ID, start_active_run
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = start_active_run(app, tmp_path / "runs")
    for name, content in ANALYSED.items():
        (run_dir / name).write_text(content, encoding="utf-8")
    (run_dir / "analyst.json").write_text(json.dumps({"summary": [{"text": "gap notes", "cites": []}]}))   # 165 d NIT
    fake_print(monkeypatch)
    _csv(monkeypatch)
    m = app.state.manager
    gap, release = threading.Event(), threading.Event()

    def held_sequence(slot, proc, rd):
        proc.finish()                                               # the engine exits
        assert _until(lambda: m._active is None), "the watcher never freed the slot"
        state = RunState.load(rd)
        state.state = "stopped"                                     # the engine's own last write
        state.save(rd)
        if verdict is None:                                         # a tool group that cannot be checked: the record stays
            (rd / "tool-pgids").write_text("not-a-pid\n")            # (TOOLS_UNCHECKED; launched), as N1 plants it
        gap.set()
        assert release.wait(30), "the test never released the verdict"
        return verdict
    monkeypatch.setattr(m, "_stop_sequence", held_sequence)
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("r", m.stop_own(RUN_ID)), daemon=True)
    t.start()
    try:
        assert gap.wait(30), "the stop never reached the finishing gap"
        assert m._active is None and m.active() is None and m.last_stop_failed is None
        assert m.stop_out(SITE, RUN_ID)
        wait = lambda what: {"detail": f"The stop is still being confirmed; {what} waits until it is."}   # noqa: E731
        r = post(client, app, run_id=RUN_ID)
        assert r.status_code == 409 and r.json() == wait("the report")
        assert not (run_dir / "report.html").exists()
        r = client.get(f"/runs/{SITE}/{RUN_ID}/cves.csv")
        assert r.status_code == 409 and r.json() == wait("the CVE list")
        r = client.get(f"/runs/{SITE}/{RUN_ID}/report")
        assert r.status_code == 409 and r.json() == wait("the report")
        r = client.get(f"/runs/{SITE}/{RUN_ID}/analyst")                          # 165 d NIT: the notes page waits too
        assert r.status_code == 409 and r.json() == wait("the analysis") and "gap notes" not in r.text
    finally:
        release.set()
        t.join(30)
    assert not t.is_alive() and not m.stop_out(SITE, RUN_ID)
    if verdict == "stopped":
        assert out["r"] == "stopped" and m.last_stop_failed is None
        r = post(client, app, run_id=RUN_ID)
        assert r.status_code == 204 and (run_dir / "report.html").is_file()
        r = client.get(f"/runs/{SITE}/{RUN_ID}/analyst")
        assert r.status_code == 200 and "gap notes" in r.text
    else:
        assert out["r"] == "not_stopped" and m.last_stop_failed is not None
        assert (run_dir / manager_module.STOP_MARKER).is_file()     # NEXT 162's marker, written with the record
        r = post(client, app, run_id=RUN_ID)
        assert r.status_code == 409 and r.json() == FAILED("the report") and not (run_dir / "report.html").exists()
        r = client.get(f"/runs/{SITE}/{RUN_ID}/analyst")
        assert r.status_code == 409 and r.json() == FAILED("the analysis") and "gap notes" not in r.text
