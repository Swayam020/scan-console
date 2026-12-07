"""M7b Task 5: the console's two writers of run data take the site lock, shared, so a `scan purge`
cannot delete under them (D6).

The CLI took its five writers in Task 4; these are the two that are not the CLI: the report POST,
which writes `report.html` and `report.pdf` in the request (`app/web_runs.py:298-321`,
`scanengine/report.py:617-625`), and the analyst's background thread, which writes `analyst.status`,
`analyst.json`, `analyst.md` and `analyst.raw.txt` after the request has already returned
(`app/web_analyst.py:41`, `:76`; `scanengine/analyst.py:162`, `:167-168`). Shared, for Task 4's
reason: a report and an analyst still overlap each other exactly as today, and the one overlap that
can lose a file — a purge moving bytes out from under a writer — is the one that is refused. Both
call `scanengine.sitelock.acquire` directly, with no new `app` module in between.

A held site is an answer the operator sees and can act on, never a stall and never a silent nothing:
the report POST is a 409 naming the site, as is the analyst POST — `analyst.status: running` is a
promise this process means to keep, so it is written under the same shared lock and refused before
anything is written — and an analyst whose site a purge took after the request was accepted is one
more `failed:` status line the analyst page already shows and can be asked again after. What a held site
costs a request that finds the site free is one `flock`: the cases in `tests/test_web_report.py` and
`tests/test_analyst_run.py` pin both writers unchanged, and are the "no lock held" half of this file.

Runs are planted and the print and the model call are faked, as in those two files. The analyst
thread runs through a seam that joins it, so nothing here waits on a wall clock.
"""
import threading as real_threading
from types import SimpleNamespace

import pytest

from app import web_analyst
from scanengine import analyst, report
from scanengine.sitelock import LOCK_FILE, LockHeld, SiteLock, acquire
from test_analyst_run import console_with_analyst
from test_web_report import ANALYSED, fake_print, post
from test_web_runs import DONE_ID, RUN_ID, SITE, build, plant_run, start_active_run

# A SHARED acquire can only be refused by a purge (an exclusive holder): a scan, which is itself a
# shared holder, is never the reason for this line, and neither of these two writers says otherwise.
BUSY = f"site {SITE} is busy: a purge holds "                 # the console's own refusal line
BUSY_ANALYST = f"failed: site {SITE} is busy (a purge holds the site)"
BUSY_POST = BUSY + "the site; try again after it"             # the analyst POST's own 409


def site_dir(tmp_path):
    """The site dir both writers lock: the console's runs root, under the site's own name."""
    return tmp_path / "runs" / SITE


def ask(client, app):
    return client.post(f"/runs/{SITE}/{DONE_ID}/analyst",
                       data={"token": app.state.console.token}, follow_redirects=False)


def refuse_is_about_this_site(resp, tmp_path):
    """A 409 whose line says the site is busy and names the site's own folder — the shape of the
    "site will not load" 409 at `app/web_analyst.py:70`, and the brief's wording, not the
    primitive's: the reader is told the site is busy, not handed an fd's biography."""
    assert resp.status_code == 409
    detail = resp.json()["detail"]
    assert detail.startswith(BUSY), detail
    assert detail[len(BUSY):] in (str(site_dir(tmp_path)),
                                 str(site_dir(tmp_path) / LOCK_FILE)), detail


class _AlreadyRun:
    """The seam's stand-in for a thread whose work is over: the caller's `start()`
    (`app/web_analyst.py:87`) has nothing left to do and `join` says so at once. Handing back the
    real, already started thread would make that `start()` raise `threads can only be started
    once`: the analyst's work would run, but the POST would answer 500."""

    def __init__(self, thread):
        self._thread = thread

    def start(self):
        pass

    def join(self, timeout=None):
        return self._thread.join(timeout)

    def is_alive(self):
        return self._thread.is_alive()


def joined_threads(monkeypatch):
    """`web_analyst`'s `threading` seam: the analyst still runs in a thread of its own, but the POST
    waits for it, so the status file it leaves is on disk when the response returns and this file
    waits on a thread rather than on a clock (`wait_status` in test_analyst_run polls; here there is
    nothing to poll). `Lock` and `Event` stay the real ones: the seam is only about where the work
    runs."""
    def Thread(target=None, args=(), daemon=None, **kw):
        inner = real_threading.Thread(target=target, args=args, daemon=True)
        inner.start()
        inner.join(10)
        return _AlreadyRun(inner)
    seam = SimpleNamespace(Thread=Thread, Lock=real_threading.Lock, Event=real_threading.Event)
    monkeypatch.setattr(web_analyst, "threading", seam)


# --- the report POST --------------------------------------------------------------------------------

def test_a_purge_holding_the_site_answers_the_report_post_with_409_and_writes_no_page(
        tmp_path, monkeypatch):
    """No page, no PDF, and a reason that says why: the print would have written `report.html` into
    a folder a purge is emptying out from under it, and the reader can try again after it."""
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    holder = acquire(site_dir(tmp_path), shared=False)        # a purge mid-plan holds the site
    try:
        resp = post(client, app)
    finally:
        holder.release()
    refuse_is_about_this_site(resp, tmp_path)
    assert not (run_dir / "report.html").exists()
    assert not (run_dir / "report.pdf").exists()


def test_a_run_that_is_still_going_is_the_running_409_even_while_a_purge_holds_the_site(
        tmp_path, monkeypatch):
    """The lock is taken after the checks this POST already makes, so the answer for a run this
    console is scanning stays today's answer: the run, not the site, is why there is no report."""
    app, launcher, client = build(tmp_path, monkeypatch)
    start_active_run(app, tmp_path / "runs")
    fake_print(monkeypatch)
    holder = acquire(site_dir(tmp_path), shared=False)
    try:
        resp = post(client, app, run_id=RUN_ID)
    finally:
        holder.release()
    assert resp.status_code == 409
    assert resp.json()["detail"] == f"run {SITE}/{RUN_ID} is still running"
    launcher.procs[0].finish()


def test_the_report_post_holds_the_site_while_it_writes_and_frees_it_afterwards(
        tmp_path, monkeypatch):
    """Probed from inside the print, with no other holder: while the POST writes the page and the
    PDF into the run folder a purge is refused, and the site is free again as soon as the POST has
    answered — a report printed an hour ago must not strand its site behind a lock nobody holds."""
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    seen = []

    def fake_pdf(html_path, pdf_path, chrome=None, **kw):
        with pytest.raises(LockHeld):                         # a purge cannot join this print
            acquire(site_dir(tmp_path), shared=False)
        seen.append(html_path.parent.name)
        pdf_path.write_bytes(b"%PDF-1.4 fake")
        return pdf_path

    monkeypatch.setattr(report, "render_pdf", fake_pdf)
    assert post(client, app).status_code == 204
    # NEXT 168: both prints (report.pdf, then annex.pdf) run under the site lock
    assert seen == [DONE_ID, DONE_ID] and (run_dir / "report.pdf").is_file() and (run_dir / "annex.pdf").is_file()
    assert isinstance(acquire(site_dir(tmp_path), shared=False), SiteLock)   # free again


def test_a_print_that_fails_hands_the_site_back_with_the_503(tmp_path, monkeypatch):
    """The other way out of `report.generate`: a machine with no Chrome leaves the reader a page and
    the site unlocked, so the next purge is refused by a live writer and not by a leaked fd."""
    app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch, fail=report.NO_CHROME)
    assert post(client, app).status_code == 503
    assert isinstance(acquire(site_dir(tmp_path), shared=False), SiteLock)


def test_a_scan_holding_the_site_shared_does_not_block_the_report_post(tmp_path, monkeypatch):
    """The point of the mode: this site is being scanned and its run folder is being written, and
    the console still prints this run's report right now — both files, and the redirect, intact."""
    app, _l, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    fake_print(monkeypatch)
    holder = acquire(site_dir(tmp_path), shared=True)         # a scan is inside this site
    try:
        resp = post(client, app)
    finally:
        holder.release()
    assert resp.status_code == 204
    assert (run_dir / "report.html").is_file() and (run_dir / "report.pdf").is_file()


# --- the analyst's background thread -----------------------------------------------------------------

def test_a_purge_holding_the_site_answers_the_analyst_post_with_409_and_writes_nothing(
        tmp_path, monkeypatch):
    """`running` is a promise this process means to keep, so it is written under the site's shared
    lock: a site a purge is emptying cannot be promised to, and the answer is the refusal the request
    can still give — one 409, the same shape as the report POST's, saying when to ask again. Nothing is
    written into the run folder, so no `running` is left for a thread that never started, and asking
    again once the purge has gone works."""
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    joined_threads(monkeypatch)
    holder = acquire(site_dir(tmp_path), shared=False)
    try:
        resp = ask(client, app)
        assert resp.status_code == 409, resp.json()
        assert resp.json()["detail"] == BUSY_POST
        assert not (run_dir / "analyst.status").exists()           # no promise a thread cannot keep
        for name in ("analyst.json", "analyst.md", "analyst.raw.txt"):
            assert not (run_dir / name).exists()                   # nothing was written into the site
    finally:
        holder.release()
    page = client.get(f"/runs/{SITE}/{DONE_ID}/analyst").text
    assert "Ask the analyst" in page                               # the button is still offered (the analyst page, NEXT 458a)
    assert ask(client, app).status_code == 303                     # the operator asks again …
    assert (run_dir / "analyst.status").read_text() == "done"      # … and this time it works
    assert isinstance(acquire(site_dir(tmp_path), shared=False), SiteLock)   # nothing was left held


def test_a_purge_that_walks_in_after_the_request_fails_the_analyst_the_operator_can_ask_again(
        tmp_path, monkeypatch):
    """The other half of taking the lock twice: the request found the site free and wrote `running`,
    and a purge took the site in the moment before the thread started. That is one more status line,
    the same channel as any other failure, so the analyst page shows a failed analyst and re-offers it
    rather than a spinner nothing will ever end — and the model is never asked about a folder that is
    being emptied. `web_analyst.acquire` is the seam: the first acquire (the request) is the real one,
    the second (the thread) is the site a purge has just taken."""
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    joined_threads(monkeypatch)
    real = web_analyst.acquire
    taken = []

    def once(dir_, **kw):
        taken.append(dir_)
        if len(taken) > 1:
            raise LockHeld(f"site {dir_.name} is busy: a purge holds {dir_ / LOCK_FILE}")
        return real(dir_, **kw)

    monkeypatch.setattr(web_analyst, "acquire", once)
    assert ask(client, app).status_code == 303
    assert (run_dir / "analyst.status").read_text() == BUSY_ANALYST
    for name in ("analyst.json", "analyst.md", "analyst.raw.txt"):
        assert not (run_dir / name).exists()                       # nothing was written into the site
    page = client.get(f"/runs/{SITE}/{DONE_ID}/analyst").text
    assert f"Analyst {BUSY_ANALYST}" in page                       # the failure, on the analyst page …
    assert "Ask the analyst" in page                               # … and asking again is offered
    assert client.get(f"/runs/{SITE}/{DONE_ID}/analyst/status").json() == {"status": BUSY_ANALYST}
    assert taken == [site_dir(tmp_path), site_dir(tmp_path)]       # the request, then the thread


def test_the_analyst_thread_holds_the_site_while_the_model_answers(tmp_path, monkeypatch):
    """Probed from inside the model call: the analyst is the console's slowest writer — minutes
    between reading a run and writing its notes — so the site stays locked across the call, and a
    purge that asks in that window is refused rather than left to delete half of the run."""
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    joined_threads(monkeypatch)
    seen = []
    asked = analyst.run_analyst                               # the helper's fake-model lambda

    def probe(work_dir, loaded_site, now, **kw):
        with pytest.raises(LockHeld):                         # a purge cannot join this analyst
            acquire(site_dir(tmp_path), shared=False)
        seen.append(work_dir.name)
        return asked(work_dir, loaded_site, now, **kw)

    monkeypatch.setattr(analyst, "run_analyst", probe)
    assert ask(client, app).status_code == 303
    assert seen == [DONE_ID] and (run_dir / "analyst.json").is_file()
    assert (run_dir / "analyst.status").read_text() == "done"
    assert isinstance(acquire(site_dir(tmp_path), shared=False), SiteLock)   # free when it finishes


def test_a_scan_holding_the_site_shared_does_not_block_the_analyst_thread(tmp_path, monkeypatch):
    """The other writer of a busy site is a scan, not a purge: the thread takes its shared lock
    beside it, works, and finishes as it does today."""
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    joined_threads(monkeypatch)
    holder = acquire(site_dir(tmp_path), shared=True)         # a scan is inside this site
    try:
        assert ask(client, app).status_code == 303
    finally:
        holder.release()
    assert (run_dir / "analyst.status").read_text() == "done"
    assert (run_dir / "analyst.json").is_file()


# --- what this change does not touch -----------------------------------------------------------------

def test_the_recovery_glob_walks_past_the_lock_file(tmp_path, monkeypatch):
    """`*/*/analyst.status` is two folders deep and `.purge.lock` sits one below a site, so the
    start-up recovery of a `running` no thread of this process owns is no part of this change: it
    fixes the run it always fixed, and reads the lock as neither a site nor a run."""
    _app, _l, _client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files={"analyst.status": "running"})
    holder = acquire(site_dir(tmp_path), shared=True)         # writes runs/<site>/.purge.lock
    try:
        assert web_analyst.recover_analyst(tmp_path / "runs") == [f"{SITE}/{DONE_ID}"]
    finally:
        holder.release()
    assert (run_dir / "analyst.status").read_text() == web_analyst.RESTARTED


def test_a_purge_holding_the_site_leaves_a_stale_running_status_for_the_next_pass(
        tmp_path, monkeypatch):
    """Recovery writes, so recovery asks for the shared lock too: a purge mid-plan is exactly the
    moment one site's folder must not be written into. Skipping is no loss — the line stays `running`,
    which is what it said before, and the next console start rewrites it — while rewriting it here
    would be a write under a purge's feet for a status no one is waiting on yet."""
    _app, _l, _client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files={"analyst.status": "running"})
    holder = acquire(site_dir(tmp_path), shared=False)
    try:
        assert web_analyst.recover_analyst(tmp_path / "runs") == []
    finally:
        holder.release()
    assert (run_dir / "analyst.status").read_text() == "running"     # untouched, and still stale
    assert web_analyst.recover_analyst(tmp_path / "runs") == [f"{SITE}/{DONE_ID}"]   # next pass fixes it
