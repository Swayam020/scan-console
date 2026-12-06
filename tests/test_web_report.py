"""M4 Task 4: the console's report buttons — generate, open, download. Planted runs, a fake
print (no Chrome), synthetic data only."""

import threading

from scanengine import report
from test_web_runs import DONE_ID, RUN_ID, SITE, build, plant_run, start_active_run

ANALYSED = {"inventory.json": "[]", "findings.json": '{"findings": []}'}


def fake_print(monkeypatch, fail=None):
    def fake(html_path, pdf_path, chrome=None, **kw):
        if fail:
            raise report.PrintError(fail)
        pdf_path.write_bytes(b"%PDF-1.4 fake")
        return pdf_path
    monkeypatch.setattr(report, "render_pdf", fake)


def post(client, app, run_id=DONE_ID, token=True, headers=None):
    return client.post(f"/runs/{SITE}/{run_id}/report", follow_redirects=False, headers=headers,
                       data={"token": app.state.console.token} if token else {})


def test_generate_without_the_token_is_refused(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    assert post(client, app, token=False).status_code == 403
    assert not (run_dir / "report.html").exists()


def test_generate_on_the_running_scan_is_409(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = start_active_run(app, tmp_path / "runs")
    fake_print(monkeypatch)
    assert post(client, app, run_id=RUN_ID).status_code == 409
    assert not (run_dir / "report.html").exists()


def test_generate_writes_both_files_and_answers_204(tmp_path, monkeypatch):
    """NEXT 458a (pen Q3): 204 and no redirect (the run page it went back to is gone); /ui Reports reads the
    feed's `run.report` to show the two links."""
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    resp = post(client, app)
    assert resp.status_code == 204 and "location" not in resp.headers
    assert (run_dir / "report.html").is_file() and (run_dir / "report.pdf").is_file()
    feed = client.get(f"/api/runs/{SITE}/{DONE_ID}/feed").json()
    assert feed["run"]["report"] == {"html": True, "pdf": True}


def test_the_report_and_pdf_are_404_until_generated_then_served(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    assert client.get(f"/runs/{SITE}/{DONE_ID}/report").status_code == 404
    assert client.get(f"/runs/{SITE}/{DONE_ID}/report.pdf").status_code == 404
    post(client, app)
    page = client.get(f"/runs/{SITE}/{DONE_ID}/report")
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html")
    pdf = client.get(f"/runs/{SITE}/{DONE_ID}/report.pdf")
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    # inline: opened in the browser's PDF viewer, which Chrome does not block over http on a LAN
    # address the way it blocks a download; saving keeps the filename
    assert pdf.headers["content-disposition"] == f'inline; filename="Lab_Org_{DONE_ID}.pdf"'
    assert pdf.content.startswith(b"%PDF")


def test_a_run_never_analysed_is_a_409_with_the_reason_as_its_detail(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID)
    fake_print(monkeypatch)
    resp = post(client, app)
    assert resp.status_code == 409 and "run analysis first" in resp.json()["detail"]


def test_no_chrome_is_a_503_detail_and_the_page_is_still_written(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch, fail=report.NO_CHROME)
    resp = post(client, app)
    assert resp.status_code == 503 and "no Chrome found" in resp.json()["detail"]
    assert (run_dir / "report.html").is_file() and not (run_dir / "report.pdf").exists()


def test_report_routes_refuse_names_that_could_climb(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    assert client.get(f"/runs/{SITE}/..%2F..%2Fetc/report").status_code == 404
    assert client.get(f"/runs/BAD!/{DONE_ID}/report.pdf").status_code == 404


def test_a_second_print_while_one_runs_is_a_409_and_does_not_touch_the_run_folder(tmp_path, monkeypatch):
    """NEXT 101 m1: an exclusive non-blocking per-run print lock; the second request is refused before it writes."""
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    seen = []
    generate = report.generate

    def counting_generate(*a, **kw):
        seen.append(1)
        return generate(*a, **kw)

    inner = {}

    def fake(html_path, pdf_path, chrome=None, **kw):
        if not inner:                                    # the first print is running: ask for a second one now
            inner["resp"] = None
            t = threading.Thread(target=lambda: inner.update(resp=post(client, app, headers={"Accept": "*/*"})))   # fetch's default: JSON, not error.html
            t.start()
            t.join(20)
        pdf_path.write_bytes(b"%PDF-1.4 fake")
        return pdf_path

    monkeypatch.setattr(report, "generate", counting_generate)
    monkeypatch.setattr(report, "render_pdf", fake)
    first = post(client, app)
    assert first.status_code == 204 and (run_dir / "report.pdf").is_file()
    second = inner["resp"]
    assert second.status_code == 409 and second.headers["content-type"].startswith("application/json")
    assert second.json()["detail"].startswith("a report is being made")      # the page's net.js matches this prefix
    assert seen == [1]                                   # the second never reached the print


def test_the_print_lock_is_released_whichever_way_the_print_went(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch, fail=report.NO_CHROME)
    assert post(client, app).status_code == 503
    fake_print(monkeypatch)
    assert post(client, app).status_code == 204          # not stuck on "a report is being made"
    assert post(client, app).status_code == 204


def test_a_purge_holding_the_site_is_409_and_the_next_print_after_it_releases_is_204(tmp_path, monkeypatch):
    """NEXT 101 M2: the refused print gives its per-run key back (it never ran), so it is not stuck on 'being made'."""
    from scanengine.sitelock import acquire
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    holder = acquire(tmp_path / "runs" / SITE, shared=False)         # a purge holds the site
    try:
        busy = post(client, app)
    finally:
        holder.release()
    assert busy.status_code == 409 and "purge" in busy.text and "being made" not in busy.text
    assert post(client, app).status_code == 204


def test_an_oserror_from_the_site_lock_does_not_strand_the_print_key(tmp_path, monkeypatch):
    """NEXT 101 M1: EMFILE/EACCES from the lock open is a 500 once, never a permanent 'a report is being made'."""
    from app import web_runs
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    real = web_runs.acquire

    def boom(*a, **kw):
        raise OSError(24, "Too many open files")
    monkeypatch.setattr(web_runs, "acquire", boom)
    try:
        client.post(f"/runs/{SITE}/{DONE_ID}/report", follow_redirects=False,
                    data={"token": app.state.console.token})
    except OSError:
        pass                                              # the test client re-raises the server error
    monkeypatch.setattr(web_runs, "acquire", real)
    resp = post(client, app)
    assert resp.status_code == 204, resp.text


def test_a_raising_lock_release_does_not_strand_the_print_key(tmp_path, monkeypatch):
    from app import web_runs
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    real = web_runs.acquire

    class Bad:
        def __init__(self, lock):
            self.lock = lock

        def release(self):
            self.lock.release()
            raise OSError(5, "I/O error")
    monkeypatch.setattr(web_runs, "acquire", lambda *a, **kw: Bad(real(*a, **kw)))
    try:
        post(client, app)
    except OSError:
        pass
    monkeypatch.setattr(web_runs, "acquire", real)
    assert post(client, app).status_code == 204


def test_a_purge_and_another_print_both_holding_gives_the_purges_409(tmp_path, monkeypatch):
    """NEXT 107: the console takes the site lock before the print lock, so with a purge on the site AND another
    process printing the run the answer is the purge's, never 'a report is being made'."""
    from scanengine.sitelock import acquire, acquire_print
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    printing = acquire_print(run_dir)                      # another process (any holder) prints this run
    purge = acquire(tmp_path / "runs" / SITE, shared=False)
    try:
        resp = post(client, app, headers={"Accept": "*/*"})
    finally:
        purge.release()
        printing.release()
    assert resp.status_code == 409 and "purge" in resp.json()["detail"] and "being made" not in resp.json()["detail"]


def test_the_download_routes_refuse_a_symlinked_report_instead_of_serving_its_target(tmp_path, monkeypatch):
    """NEXT 127 N4: a planted link must not make the console serve the file it points at."""
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret")
    (run_dir / "report.html").symlink_to(secret)
    (run_dir / "report.pdf").symlink_to(secret)
    for path in ("report", "report.pdf"):
        got = client.get(f"/runs/{SITE}/{DONE_ID}/{path}")
        assert got.status_code == 404 and b"top secret" not in got.content, path
