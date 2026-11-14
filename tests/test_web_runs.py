"""The M2 run page (Task 5): GET /runs, the run page, its status JSON, file downloads and Stop.

Runs are planted — run.json, an engine log and a few JSON artefacts written straight into a run
folder under tmp_path — and the only "active" run is one the manager starts through a fake
launcher, so these tests cover what the page and its endpoints promise: the rows, links and
lights, the shape app.js polls, the file allow-list, and which stops are refused, all without a
child process or a network. Synthetic data only (RFC 5737 ranges).
"""
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from app.main import create_app
from app.manager import ScanRequest
from scanengine.run import RunState, StageState

SITE = "lab"
OTHER = "other"                             # a second site, for the run listing
EID = "2026-11-lab"
RANGE = "192.0.2.0/29"
IST = timezone(timedelta(hours=5, minutes=30))
CLOCK = datetime(2026, 11, 12, 14, 50, tzinfo=IST)   # the manager's frozen clock
RUN_ID = CLOCK.strftime("%Y%m%d_%H%M%S")             # the id that clock picks
STARTED = "2026-11-12T14:49:30+05:30"                # 30 s before CLOCK: elapsed_s is 30
FINISHED = "2026-11-12T14:52:00+05:30"
DONE_ID = "20261112_140000"                 # a planted finished run
RUNNING_ID = "20261112_143000"              # a planted run whose engine.pid is this process
SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
               "scope.fragile": "192.0.2.50/32\n"}
FILES = {"inventory.json": '{"devices": []}\n', "findings.json": '{"findings": []}\n',
         "diff.json": '{"new": []}\n', "wazuh.json": '{"alerts": 0}\n'}
RUNNING_STAGES = {"discover": StageState(state="running", started=STARTED),
                  "ports": StageState(state="queued")}
DONE_STAGES = {"discover": StageState(state="done", counts={"live": 3}),
               "analyse": StageState(state="done",
                                     counts={"devices": 3, "findings": 2, "rule_errors": 0})}


def make_site(sites_root: Path, name: str = SITE) -> Path:
    """A minimal loadable site (siem type none), as in the other console tests."""
    d = sites_root / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "Asia/Kolkata",
           "siem": {"type": "none"}, "nuclei_templates": str(Path.home() / "nuclei-templates"),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in SCOPE_FILES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def plant_run(runs_root: Path, run_id: str, *, site: str = SITE, state: str = "done",
              stages: dict | None = None, files: dict | None = None,
              engine_log: str | None = None, pid: int | None = None) -> Path:
    """Write runs_root/<site>/<run_id>/ the way the engine would: run.json plus whatever the
    test asks for. `files` are extra artefacts in the folder, `engine_log` sits beside it."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True)
    RunState(id=run_id, range=RANGE, profile="quick", started=STARTED, scanner_ip="192.0.2.6",
             privileged=False, stages=DONE_STAGES if stages is None else stages,
             state=state, finished=None if state == "running" else FINISHED,
             site=site, engagement=EID, scope_sha256=None).save(run_dir)
    for name, content in (files or {}).items():
        (run_dir / name).write_text(content, encoding="utf-8")
    if engine_log is not None:
        (runs_root / site / f".{run_id}.engine.log").write_text(engine_log, encoding="utf-8")
    if pid is not None:
        (run_dir / "engine.pid").write_text(f"{pid}\n", encoding="utf-8")
    return run_dir


class FakeProc:
    """A stand-in engine child that lives until the test finishes it.

    `wait` with a timeout is Stop's final reap after the forced kill: the fake agrees it is
    gone then, so the manager's 15 s grace (cut to 0 by the test) costs nothing real."""

    def __init__(self):
        self.pid = 424242                       # nothing lives behind it: every kill misses
        self._done = threading.Event()

    def poll(self):
        return 0 if self._done.is_set() else None

    def wait(self, timeout=None):
        if timeout is not None:
            self._done.set()                    # Stop's reap: it died to the kill, as told
            return 0
        self._done.wait(timeout)
        return 0 if self._done.is_set() else None

    def finish(self):
        self._done.set()


class FakeLauncher:
    """The manager's seam: records every argv, log path and env and starts nothing real."""

    def __init__(self):
        self.argvs: list[list[str]] = []
        self.envs: list[dict] = []                  # what the manager told each child
        self.procs: list[FakeProc] = []

    def __call__(self, argv, log_path, env):
        self.argvs.append(list(argv))
        self.envs.append(dict(env))
        proc = FakeProc()
        self.procs.append(proc)
        return proc


def build(tmp_path, monkeypatch):
    """An app over tmp roots with one valid site, no runs and the fake launcher's manager."""
    runs_root, sites_root = tmp_path / "runs", tmp_path / "sites"
    (runs_root / SITE).mkdir(parents=True)
    sites_root.mkdir()
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    make_site(sites_root)
    launcher = FakeLauncher()
    app = create_app(runs_root, sites_root, launcher=launcher, clock=lambda: CLOCK)
    return app, launcher, TestClient(app, base_url="http://127.0.0.1:8765")


def start_run(app) -> str:
    """A run this console has just launched, with nothing on disk yet: returns its id."""
    site, run_id = app.state.manager.start(ScanRequest(
        site=SITE, engagement=EID, range=RANGE, profile="quick",
        stages=["discover", "ports"], baseline=False))
    assert (site, run_id) == (SITE, RUN_ID)         # the manager's own id, from its frozen clock
    return run_id


def start_active_run(app, runs_root: Path) -> Path:
    """An active run this console really is running: a fake child plus its run folder, mid-run.

    The id is the manager's own, picked from its frozen clock, so the test can name it."""
    return plant_run(runs_root, start_run(app), state="running", stages=RUNNING_STAGES,
                     engine_log="engine: starting discover\n")


def section_tag(body: str) -> str:
    """The run page's container element, attribute order aside."""
    match = re.search(r'<section\b[^>]*\bid="run"[^>]*>', body)
    assert match, 'no <section id="run"> container on the page'
    return match.group(0)


def test_run_page_shows_a_planted_done_run_with_counts_and_download_links(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=FILES)
    resp = client.get(f"/runs/{SITE}/{DONE_ID}")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    body = resp.text
    tag = section_tag(body)
    assert f'data-site="{SITE}"' in tag
    assert f'data-run-id="{DONE_ID}"' in tag
    assert 'data-run-state="done"' in tag
    assert RANGE in body and "quick" in body              # the header facts, from run.json
    assert EID in body and "192.0.2.6" in body
    assert "light-ok" in body                             # the done state's light
    assert re.search(r"live\s+3", body)                   # stage counts as key/value pairs
    assert "stage-bar" in body                            # the per-stage progress bar
    assert "3 devices" in body and "2 findings" in body   # the summary line, from analyse
    for name in ("inventory.json", "findings.json"):      # downloads, when the run is finished
        assert re.search(rf'href=["\']/runs/{SITE}/{DONE_ID}/files/{name}["\']', body)
    assert "/stop" not in body                            # a finished run cannot be stopped


def test_an_active_run_page_offers_stop_and_carries_the_poller_hooks(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    start_active_run(app, tmp_path / "runs")
    resp = client.get(f"/runs/{SITE}/{RUN_ID}")
    assert resp.status_code == 200
    body = resp.text
    assert 'data-run-state="running"' in section_tag(body)  # app.js only polls while this runs
    assert re.search(r'<tr[^>]*\bdata-stage="discover"', body)   # the row app.js patches
    assert 'class="log-tail"' in body
    assert "engine: starting discover" in body              # the tail is on the page
    form = re.search(rf'<form\b[^>]*action=["\']/runs/{SITE}/{RUN_ID}/stop["\'][^>]*>', body)
    assert form, "no Stop form posting to this run"             # shown while the run is active
    assert 'method="post"' in form.group(0)
    assert f'value="{app.state.console.token}"' in body         # it carries the form token
    assert "Stop" in body
    launcher.procs[0].finish()


def test_a_run_whose_engine_has_not_written_its_folder_yet_reads_as_starting(tmp_path, monkeypatch):
    """The second or two between the launch and the engine's first write: the page the POST
    redirected to is already there and says the engine is starting, not 404."""
    app, launcher, client = build(tmp_path, monkeypatch)
    assert start_run(app) == RUN_ID
    assert app.state.manager.active() == (SITE, RUN_ID)        # this console is running it …
    assert not (tmp_path / "runs" / SITE / RUN_ID).exists()    # … and no folder exists yet
    (tmp_path / "runs" / SITE / f".{RUN_ID}.engine.log").write_text("engine: starting\n")
    resp = client.get(f"/runs/{SITE}/{RUN_ID}")
    assert resp.status_code == 200
    body = resp.text
    assert f"{SITE} · {RUN_ID}" in body                        # the header names the run
    assert "Starting the engine" in body
    tag = section_tag(body)
    assert 'data-run-state="running"' in tag                   # so app.js keeps polling
    assert 'data-run-rendered-state="starting"' in tag         # … and knows to reload once it can
    form = re.search(rf'<form\b[^>]*action=["\']/runs/{SITE}/{RUN_ID}/stop["\'][^>]*>', body)
    assert form and 'method="post"' in form.group(0)           # and it can already be stopped
    assert launcher.envs[0]["SCAN_RUNS_DIR"] == str(tmp_path / "runs")  # the engine was told where
    status = client.get(f"/runs/{SITE}/{RUN_ID}/status").json()
    assert status["state"] == "starting"                       # until run.json exists, that is all
    assert status["stages"] == {} and status["elapsed_s"] == 0     # there is nothing to report yet
    assert status["current_stage"] is None
    assert status["log_tail"] == "engine: starting\n"          # what the engine has said so far
    launcher.procs[0].finish()               # it died without ever writing a folder …
    assert client.get(f"/runs/{SITE}/{RUN_ID}").status_code == 404     # … so now it is no run


def test_a_run_that_never_ran_is_a_404_on_the_page_and_on_its_status(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)     # nothing started, nothing planted
    assert client.get(f"/runs/{SITE}/20261112_160000").status_code == 404
    assert client.get(f"/runs/{SITE}/20261112_160000/status").status_code == 404


def test_status_json_carries_state_stages_elapsed_and_the_log_tail(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", RUNNING_ID, state="running", stages=RUNNING_STAGES,
              engine_log="engine: starting discover\n", pid=os.getpid())   # pid: this process
    resp = client.get(f"/runs/{SITE}/{RUNNING_ID}/status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["state"] == "running"                  # run.json's state; engine.pid is alive
    assert body["stages"]["discover"]["state"] == "running"
    assert body["current_stage"] == "discover"         # the stage it has not left
    assert 29 <= body["elapsed_s"] <= 32               # the frozen clock minus STARTED: 30 s
    assert body["log_tail"] == "engine: starting discover\n"
    missing = client.get(f"/runs/{SITE}/20261112_160000/status")
    assert missing.status_code == 404                  # a valid id with no run folder


def test_files_serves_the_allow_list_as_json_and_refuses_the_rest(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=FILES)
    resp = client.get(f"/runs/{SITE}/{DONE_ID}/files/inventory.json")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    assert resp.text == FILES["inventory.json"]
    for name in ("run.json", "findings.json", "diff.json", "wazuh.json"):
        assert client.get(f"/runs/{SITE}/{DONE_ID}/files/{name}").status_code == 200
    # anything else is a 404, not a file read: an audit log, and a smuggled "../"
    assert client.get(f"/runs/{SITE}/{DONE_ID}/files/audit.jsonl").status_code == 404
    assert client.get(f"/runs/{SITE}/{DONE_ID}/files/%2e%2e/run.json").status_code == 404


def test_files_refuses_a_secret_that_sits_in_the_run_folder(tmp_path, monkeypatch):
    """The allow-list is the whole guard: a run folder also holds the audit log and anything else
    the engine or a tool dropped there, and none of it is served."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID,
              files={"audit.jsonl": '{"tool": "nmap", "secret": "hunter2"}\n',
                     "secret.txt": "hunter2\n"})
    assert client.get(f"/runs/{SITE}/{DONE_ID}/files/run.json").status_code == 200
    for name in ("audit.jsonl", "secret.txt"):
        refused = client.get(f"/runs/{SITE}/{DONE_ID}/files/{name}")
        assert refused.status_code == 404
        assert "hunter2" not in refused.text                   # a 404, not a file read
    assert "hunter2" not in client.get(f"/runs/{SITE}/{DONE_ID}/files/run.json").text


def test_stop_without_the_form_token_is_refused(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID)
    resp = client.post(f"/runs/{SITE}/{DONE_ID}/stop", follow_redirects=False)
    assert resp.status_code == 403
    assert resp.json()["detail"] == "missing or wrong form token"
    assert RunState.load(run_dir).state == "done"      # the refused post changed nothing


def test_stop_of_a_run_that_is_not_active_is_refused_with_409(tmp_path, monkeypatch):
    app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID)
    resp = client.post(f"/runs/{SITE}/{DONE_ID}/stop",
                       data={"token": app.state.console.token}, follow_redirects=False)
    assert resp.status_code == 409                     # finished: there is nothing to stop
    assert app.state.manager.active() is None          # and no slot was taken either


def test_stop_of_the_active_run_redirects_back_and_marks_the_run_stopped(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    run_dir = start_active_run(app, tmp_path / "runs")
    app.state.manager.stop_grace = 0                   # the fake never sees SIGINT: no 15 s wait
    resp = client.post(f"/runs/{SITE}/{RUN_ID}/stop",
                       data={"token": app.state.console.token}, follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == f"/runs/{SITE}/{RUN_ID}"
    status = client.get(f"/runs/{SITE}/{RUN_ID}/status").json()
    assert status["state"] == "stopped"                          # the forced kill wrote it...
    assert status["stages"]["discover"]["state"] == "stopped"    # ...stage and run alike
    assert status["stages"]["discover"]["reason"] == "killed by console"
    assert RunState.load(run_dir).state == "stopped"             # on disk, not just in the API


def test_runs_lists_planted_runs_newest_first_and_filters_by_site(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", "20261112_145000")
    plant_run(tmp_path / "runs", "20261112_150000")
    plant_run(tmp_path / "runs", "20261112_144500", site=OTHER)
    body = client.get("/runs").text
    assert "light-" in body                                # every row carries its state light
    positions = [body.index(rid) for rid in ("20261112_150000", "20261112_145000",
                                             "20261112_144500")]
    assert positions == sorted(positions)                   # a run id starts with its start time
    assert OTHER in body                                   # the other site's run is listed too
    filtered = client.get(f"/runs?site={OTHER}").text
    assert "20261112_144500" in filtered and "20261112_145000" not in filtered


def test_a_script_tag_in_a_stage_reason_is_escaped(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    stages = {"discover": StageState(state="failed", reason="<script>alert(1)</script>")}
    plant_run(tmp_path / "runs", "20261112_142000", state="stopped", stages=stages)
    body = client.get(f"/runs/{SITE}/20261112_142000").text
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body

def test_a_stage_skipped_for_a_missing_or_rejected_tool_shows_the_reason(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    stages = {"smb": StageState(state="skipped", reason="nxc is not installed"),
              "tls": StageState(state="skipped", reason="not testssl: identity check failed"),
              "ssh": StageState(state="done", counts={"targets": 1, "checked": 1})}
    plant_run(tmp_path / "runs", "20261112_143000", stages=stages)
    body = client.get(f"/runs/{SITE}/20261112_143000").text
    for text in ('data-stage="smb"', "nxc is not installed", 'data-stage="tls"',
                 "not testssl: identity check failed", 'data-stage="ssh"'):
        assert text in body, text


# --- item 17: a site that will not load is not a site with no analyst ------------------------
from app.web_runs import _analyst_info                              # noqa: E402

ANALYST = {"url": "http://127.0.0.1:9/v1", "model": "reader"}
BAD_THEME = {"name": "navy", "logo": "logo.txt"}        # refused: a .txt is no image


def resite(tmp_path, cfg_extra: dict):
    """Rewrite the site with extra keys, so `load_site` says what the loader says."""
    f = tmp_path / "sites" / SITE / "site.yml"
    cfg = yaml.safe_load(f.read_text(encoding="utf-8")) | cfg_extra
    f.write_text(yaml.safe_dump(cfg), encoding="utf-8")


def test_item17_analyst_info_keeps_the_site_error_as_its_own_answer(tmp_path, monkeypatch):
    app, _launcher, _client = build(tmp_path, monkeypatch)
    console, run_dir = app.state.console, plant_run(tmp_path / "runs", DONE_ID)
    # a site with no analyst: nothing configured, and nothing wrong with the site either
    assert _analyst_info(console, SITE, run_dir) == {"configured": False, "status": None,
                                                    "notes": False, "error": None}
    resite(tmp_path, {"analyst": ANALYST})
    assert _analyst_info(console, SITE, run_dir)["configured"] is True
    resite(tmp_path, {"analyst": ANALYST, "theme": BAD_THEME})       # the site.yml will not load
    info = _analyst_info(console, SITE, run_dir)
    assert info["configured"] is False                # unknown, and never guessed
    assert info["error"].startswith("site could not be loaded: ")
    assert "theme.logo" in info["error"]              # the loader's own reason, kept (console.py)


def test_item17_the_run_page_of_an_unloadable_site_says_why_it_cannot_say(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files={"analyst.json": '{"notes": []}\n'})
    resite(tmp_path, {"analyst": ANALYST, "theme": BAD_THEME})
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert 'id="analyst-site-error"' in body
    assert "site could not be loaded" in body and "theme.logo" in body
    assert "Analyst notes" in body                    # the panel is there, with its reason
    assert "Ask the analyst" not in body              # a POST would only fail the same way


def test_item17_a_loaded_site_with_no_analyst_still_shows_no_panel(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID)
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert "Analyst notes" not in body and 'id="analyst-site-error"' not in body


# --- U3: the report opens in its own tab ---------------------------------------------------------

def anchor(body: str, href: str) -> str:
    """One anchor's own tag, so an attribute can only be read off the link it belongs to."""
    match = re.search(rf'<a\b[^>]*href="{re.escape(href)}"[^>]*>', body)
    assert match, f'no link to {href} on the page'
    return match.group(0)


def test_the_report_and_the_pdf_open_in_a_new_tab(tmp_path, monkeypatch):
    """A report is a document the reader prints or forwards, not another page of the console, so
    neither link may throw the run page away — and `noopener` keeps the new tab from reaching back."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files={"report.html": "<p>report</p>",
                                                "report.pdf": "%PDF-1.7 a page"})
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    for href in (f"/runs/{SITE}/{DONE_ID}/report", f"/runs/{SITE}/{DONE_ID}/report.pdf"):
        link = anchor(body, href)
        assert 'target="_blank"' in link, href
        assert 'rel="noopener"' in link, href


# --- U5: a count and the noun printed beside it agree ---------------------------------------------

from app import views                                              # noqa: E402


def test_a_count_agrees_with_its_noun_in_the_helper_and_on_the_page(tmp_path, monkeypatch):
    """"1 devices" is the kind of line nobody notices until a one-host scan shows it: every count
    these pages print is agreed with its own number, in the helper and on the finished page."""
    assert views.plural(1, "finding") == "1 finding"
    assert views.plural(2, "finding") == "2 findings"
    assert views.plural(0, "finding") == "0 findings"          # zero is a plural, as in speech
    assert views.plural(2, "address", "addresses") == "2 addresses"
    assert views.counts_line({"devices": 1, "findings": 1, "rule_errors": 1}) \
        == "1 device · 1 finding · 1 rule error"
    assert views.counts_line({"devices": 3, "findings": 2}) == "3 devices · 2 findings"
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID,
              stages={"analyse": StageState(state="done", counts={"devices": 1, "findings": 1,
                                                                  "rule_errors": 1})})
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert "1 device · 1 finding · 1 rule error" in body       # the summary line, from analyse
    for wrong in ("1 devices", "1 findings", "1 rule errors"):
        assert wrong not in body, wrong
    listed = client.get(f"/runs?site={SITE}").text             # the same line on the run listing
    assert "1 device · 1 finding · 1 rule error" in listed


# --- U4: a stage that was skipped on purpose still finished ---------------------------------------

SEVEN = ("discover", "ports", "vuln_scan", "web", "smb", "tls", "analyse")


def stages_where(states: dict) -> dict:
    """A run.json `stages` block from {name: state}: the same seven stages, in run order."""
    return {name: StageState(state=states[name]) for name in SEVEN}


def stages_kpi(body: str) -> tuple:
    """The Stages KPI's own numbers: how many of how many the page calls finished."""
    m = re.search(r'<span class="stages-done">(\d+)</span><small>of (\d+) finished</small>', body)
    assert m, "no Stages KPI of the form 'N of M finished'"
    return int(m.group(1)), int(m.group(2))


def stages_note(body: str) -> str:
    """The Stages KPI's sub-line, the one that says what the finished count does not."""
    m = re.search(r'<span class="s stages-note">(.*)</span>', body)
    assert m, "no Stages sub-line on the page"
    return m.group(1).strip()


def test_a_run_with_a_skipped_stage_reads_as_fully_finished(tmp_path, monkeypatch):
    """nxc was never installed, so the smb stage was skipped on purpose: that stage reached its
    end, the run did all seven of its stages, and the KPI may not call that six of seven."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID,
              stages=stages_where({**dict.fromkeys(SEVEN, "done"), "smb": "skipped"}))
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert stages_kpi(body) == (7, 7)
    assert stages_note(body) == "1 stage skipped"


def test_a_finished_count_leaves_the_failed_and_running_stages_out(tmp_path, monkeypatch):
    """A failed stage is not a finished one and a skipped one is: seven stages, six finished, and
    the sub-line names the two of those six that are not the plain kind of finished."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, state="partial",
              stages=stages_where({**dict.fromkeys(SEVEN, "done"), "smb": "skipped",
                                   "tls": "failed"}))
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert stages_kpi(body) == (6, 7)                            # six of seven: tls never finished
    assert stages_note(body) == "1 stage skipped · 1 stage failed"


def test_a_run_whose_stages_all_ran_says_so_under_the_finished_count(tmp_path, monkeypatch):
    """Nothing skipped, nothing failed: the sub-line is still on the page — app.js writes it as the
    run goes, so it exists before there is anything to say — and it says so plainly."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID)                        # the two-stage done fixture
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert stages_kpi(body) == (2, 2)
    assert stages_note(body) == "none skipped or failed"


# --- U7: a stage row's counts as words, without the zeros that say nothing ------------------------

def test_a_stages_counts_are_words_and_a_quiet_zero_is_no_words_at_all():
    assert views.counts_text(None) == ""
    assert views.counts_text({"live": 3, "ports": 2}) == "live 3 · ports 2"
    assert views.counts_text({"rule_errors": 0, "nuclei_unparsed": 0}) == ""
    assert views.counts_text({"live": 3, "rule_errors": 0, "targets_unparsed": 0,
                              "httpx_dropped": 0, "smb_dropped": 2}) == "live 3 · smb dropped 2"
    assert views.counts_text({"rule_errors": 2, "arp_scan": "not privileged"}) \
        == "rule errors 2 · arp scan not privileged"          # a string count is a count too


def test_the_run_page_prints_a_stage_row_with_those_counts(tmp_path, monkeypatch):
    """The row a reader sees, not the helper: a stage that parsed everything it read and lost
    nothing says what it found and keeps "rule_errors 0" and "unparsed 0" off the page."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, stages={
        "discover": StageState(state="done", counts={"live": 3, "rule_errors": 0}),
        "web": StageState(state="done", counts={"targets": 2, "nuclei_unparsed": 0,
                                                "httpx_dropped": 1})})
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    row = re.search(r'<tr data-stage="discover".*?</tr>', body, re.S).group(0)
    assert "live 3" in row and "rule_errors" not in row
    row = re.search(r'<tr data-stage="web".*?</tr>', body, re.S).group(0)
    assert "targets 2" in row and "httpx dropped 1" in row        # a count that is not zero stands
    for noise in ("rule_errors", "unparsed"):
        assert noise not in row, noise
