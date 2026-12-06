"""The M2 run page (Task 5): GET /runs, the run page, its status JSON, file downloads and Stop.

Runs are planted — run.json, an engine log and a few JSON artefacts written straight into a run
folder under tmp_path — and the only "active" run is one the manager starts through a fake
launcher, so these tests cover what the page and its endpoints promise: the rows, links and
lights, the shape app.js polls, the file allow-list, and which stops are refused, all without a
child process or a network. Synthetic data only (RFC 5737 ranges).

The page also repeats what the pre-run doctor found on this host (M7 Task 10): one item per gap run
.json carries, its own panel, and a word for each of the three answers — gaps, none, and a run
written before anyone checked — so the panel is never an empty box.
"""
import json
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import yaml
from fastapi.testclient import TestClient

from app import scanprogress
from app.main import create_app
from app.manager import ScanRequest
from scanengine.run import RunState, StageState
from test_manager_quickstart import plants  # noqa: F401  (a live outside engine, T2 xhigh I-1)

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
# What Task 16 adds to the allow-list: the run's own per-rule statistics, counts and nothing else,
# and the temp its atomic write renames — on disk, off the list.
RULE_STATS = ('{"version": 1, "rules": [{"rule": "printer-on-lan", "fired": 1, '
              '"accepted": 0, "false_positive": 0, "expired": 0}]}\n')
TORN = "{"
RUNNING_STAGES = {"discover": StageState(state="running", started=STARTED),
                  "ports": StageState(state="queued")}
DONE_STAGES = {"discover": StageState(state="done", counts={"live": 3}),
               "analyse": StageState(state="done",
                                     counts={"devices": 3, "findings": 2, "rule_errors": 0})}
# What the doctor leaves in run.json's `pre_run_gaps` (M7 Task 9), the check the run was started
# past first; the page's three answers about them, one per case, none of them an empty box.
GAPS = ["started despite: environment descriptor is 40 h old",
        "no templates at ~/nuclei-templates: no web finding from a template",
        "no raw sockets: SYN and UDP fall back"]
GAPS_CLEAN = "Nothing was missing from this host."
GAPS_UNRECORDED = "No pre-run host check was recorded for this run."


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
              engine_log: str | None = None, pid: int | None = None,
              gaps: list | None = None, rng: str = RANGE, targets: list | None = None,
              targets_refused: list | None = None) -> Path:
    """Write runs_root/<site>/<run_id>/ the way the engine would: run.json plus whatever the
    test asks for. `files` are extra artefacts in the folder, `engine_log` sits beside it, `gaps`
    are what the pre-run doctor left in run.json (None: a host it found nothing to say about),
    `rng` replaces the target LABEL, and `targets`/`targets_refused` plant a name run's two keys."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True)
    RunState(id=run_id, range=rng, profile="quick", started=STARTED, scanner_ip="192.0.2.6",
             privileged=False, stages=DONE_STAGES if stages is None else stages,
             state=state, finished=None if state == "running" else FINISHED,
             site=site, engagement=EID, scope_sha256=None,
             pre_run_gaps=list(gaps or []), targets=targets,
             targets_refused=targets_refused).save(run_dir)
    for name, content in (files or {}).items():
        (run_dir / name).write_text(content, encoding="utf-8")
    if engine_log is not None:
        (runs_root / site / f".{run_id}.engine.log").write_text(engine_log, encoding="utf-8")
    if pid is not None:
        (run_dir / "engine.pid").write_text(f"{pid}\n", encoding="utf-8")
    return run_dir


def unrecord_gaps(run_dir: Path) -> Path:
    """run.json as a run written before M7 left it: the `pre_run_gaps` key was never in it.
    `RunState.load` defaults an absent key, so only the file says nobody checked this host."""
    raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    raw.pop("pre_run_gaps")
    (run_dir / "run.json").write_text(json.dumps(raw), encoding="utf-8")
    return run_dir


def gaps_panel(body: str) -> str:
    """The run page's pre-run gaps panel, from its id to its own closing tag: an assertion about the
    panel is about the panel, not about the rest of the page."""
    assert 'id="run-gaps"' in body, "the run page has no pre-run gaps panel"
    start = body.index('id="run-gaps"')
    return body[start:body.index("</section>", start)]


class FakeProc:
    """A stand-in engine child that lives until the test finishes it.

    `wait` with a timeout is Stop's final reap after the forced kill: the fake agrees it is
    gone then, so the manager's 15 s grace (cut to 0 by the test) costs nothing real."""

    def __init__(self):
        self.pid = 424242                       # nothing lives behind it: every kill misses
        self._done = threading.Event()
        self.signals: list[int] = []

    def poll(self):
        return 0 if self._done.is_set() else None

    def send_signal(self, sig):
        """Popen's seam for Stop's SIGINT: recorded, never delivered (no process is behind the pid)."""
        if self.poll() is None:
            self.signals.append(sig)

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


def test_the_run_page_lists_the_pre_run_gaps_the_run_recorded(tmp_path, monkeypatch):
    """Names only, one item each, in its own panel after the run's facts: what the doctor said
    before the run started is what the page says after it finished (M7 Task 10)."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, gaps=GAPS, files=FILES)
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert 'id="run-gaps"' in body
    assert body.index(">Run</h2>") < body.index('id="run-gaps"')      # after the Run panel
    panel = gaps_panel(body)
    for gap in GAPS:
        assert gap in panel, f"a gap this run carried is not named: {gap}"
    assert len(re.findall(r"<li\b", panel)) == len(GAPS)              # one item per gap
    assert GAPS_CLEAN not in panel                                    # never both answers


def test_a_clean_host_gets_a_sentence_and_not_an_empty_panel(tmp_path, monkeypatch):
    """A host the doctor found nothing missing about gets a sentence, not a blank: an empty box
    reads as a panel that forgot to fill in."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=FILES)                # the key, nothing in it
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert 'id="run-gaps"' in body
    assert GAPS_CLEAN in body
    assert GAPS_UNRECORDED not in body        # this run was checked; it simply had nothing missing


def test_a_run_written_before_the_check_says_it_was_never_checked(tmp_path, monkeypatch):
    """The third answer, and why an absent key may not print as a clean host: a run written before
    the pre-run check existed cannot claim a pass it never had, so the two differ by what run.json
    holds, not by what the loader defaults."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=FILES)
    assert GAPS_CLEAN in client.get(f"/runs/{SITE}/{DONE_ID}").text
    unrecord_gaps(run_dir)
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert 'id="run-gaps"' in body                     # the panel stays, with its own words
    assert GAPS_UNRECORDED in body
    assert GAPS_CLEAN not in body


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
    # P2 §7.3: no form posting to the classic …/stop route; one stop block that runstop.js (loopback) fills
    assert not re.search(rf'action=["\']/runs/{SITE}/{RUN_ID}/stop["\']', body)
    assert body.count("data-stop ") == 1 and "data-stop-open" in body and "Stop scan" in body
    assert f'value="{app.state.console.token}"' in body         # the stop block carries the form token
    assert '<script type="module" src="/static/ui/analyst/scan/runstop.js"></script>' in body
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
    assert body.count("data-stop ") == 1                       # and its stop block is there (runstop.js fills it)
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


def test_the_run_page_offers_its_rule_statistics_and_files_serves_them(tmp_path, monkeypatch):
    """`rule-stats.json` is the one run artefact meant to leave the run folder (E9, spec §8d
    `:483-485`: counts only, never hostnames), so it is on the allow-list: the page offers it when
    the run wrote one, and the route serves its bytes as JSON. Nothing else about it joined the
    list — the temp the atomic write renames over is still the run's own."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID,
              files=FILES | {"rule-stats.json": RULE_STATS, "rule-stats.json.tmp": TORN})
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert re.search(rf'href=["\']/runs/{SITE}/{DONE_ID}/files/rule-stats\.json["\']', body)
    resp = client.get(f"/runs/{SITE}/{DONE_ID}/files/rule-stats.json")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    assert resp.text == RULE_STATS
    assert client.get(f"/runs/{SITE}/{DONE_ID}/files/rule-stats.json.tmp").status_code == 404


def test_a_run_that_wrote_no_rule_statistics_offers_no_button_and_404s_the_route(tmp_path,
                                                                                 monkeypatch):
    """A run scanned before the artefact existed has no such file: no button on its page, and the
    route answers the way an allow-listed name it does not have always has — which file is missing,
    and no empty object pretending the run found nothing."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=FILES)
    assert "files/rule-stats.json" not in client.get(f"/runs/{SITE}/{DONE_ID}").text
    refused = client.get(f"/runs/{SITE}/{DONE_ID}/files/rule-stats.json")
    assert refused.status_code == 404
    assert refused.json()["detail"] == "this run has no rule-stats.json"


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


def test_winreg_counts_are_words_and_never_a_dict():
    """M6b-win Task 8 (review F9): the winreg stage's counts are scalars, and each one is printed in
    the words the page uses — "access denied 1", never "failed_access_denied 1" nor a Python dict.
    r2 nit 10: the noun agrees with the count ("approved hosts 4", "approved host 1")."""
    text = views.counts_text({"approved": 4, "attempted": 3, "ok": 2, "not_windows": 1,
                              "remote_registry_unknown": 1, "failed_access_denied": 1},
                             stage="winreg")
    assert "{" not in text and "}" not in text
    assert text == ("approved hosts 4 · hosts tried 3 · hosts read 2 · "
                    "non-Windows host skipped 1 · remote registry state unknown 1 · "
                    "access denied 1")
    assert views.counts_text({"approved": 1, "ok": 1, "remote_registry_started": 1},
                             stage="winreg") \
        == "approved host 1 · host read 1 · remote registry started 1"


def test_the_winreg_words_never_relabel_another_stages_row():
    """nit 10: COUNT_WORDS is the winreg stage's own vocabulary. An smb or versions row that
    happens to carry `ok`, `hosts` or `fragile_skipped` keeps the engine's own keys, whether or
    not the row names its stage."""
    counts = {"hosts": 3, "fingerprinted": 3, "fragile_skipped": 2, "ok": 2}
    assert views.counts_text(counts, stage="smb") \
        == "hosts 3 · fingerprinted 3 · fragile skipped 2 · ok 2"
    assert views.counts_text(counts) == "hosts 3 · fingerprinted 3 · fragile skipped 2 · ok 2"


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


# --- Task 11: the targets block — what a name run pointed at, and what it refused ----------------

# run.json:targets as scanengine.resolve writes it, and the label a name run's run.json:range
# carries (run_target_label): the page's own range line still prints it, so a test can only read a
# target's addresses, its time and its refusals out of the block this task adds.
NAME_LABEL = "hosts:app.example.com"          # run.json:range for a run aimed at one name
RESOLVED_AT = "2026-11-16T09:00:00+05:30"      # the run's own resolution time, at run start
TARGET = {"name": "app.example.com", "addresses": ["192.0.2.3", "198.51.100.77"],
          "resolved_at": RESOLVED_AT,
          "refused": [{"address": "192.0.2.250", "reason": "scope.deny"},
                      {"address": "2001:db8::1", "reason": "IPv6 not scanned"}],
          "matched": "*.example.com"}
REFUSED_NAME = {"name": "gone.example.com", "reason": "no IPv4 A record"}


def near(body: str, first: str, second: str, within: int = 240) -> bool:
    """Whether `second` prints within `within` characters of some occurrence of `first`. A target's
    address, its time and the reason it was refused have to read together beside the name they
    belong to, and a test that only asked for each string somewhere on the page would pass however
    far apart they sat — or, for `first`, in whichever order the page puts the pair."""
    assert first in body, f"{first} is not on the page at all"
    start = 0
    while (at := body.find(first, start)) >= 0:
        if second in body[max(0, at - within): at + len(first) + within]:
            return True
        start = at + 1
    return False


def a_name_run(tmp_path, monkeypatch, *, targets: list, refused: list | None = None) -> str:
    """The page of a finished run aimed at one name, planted with those targets."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, rng=NAME_LABEL, targets=targets,
              targets_refused=refused)
    return client.get(f"/runs/{SITE}/{DONE_ID}").text


def test_the_run_page_lists_a_target_with_its_addresses(tmp_path, monkeypatch):
    """What a name run was really aimed at: one line per target — the name, the addresses it
    resolved to in the order this run scans them, and when they were resolved."""
    body = a_name_run(tmp_path, monkeypatch, targets=[TARGET])
    assert "Targets" in body                                      # the block, after the range line
    assert NAME_LABEL in body                                     # the label line, as it was
    assert "app.example.com" in body                              # the name it was pointed at
    assert "192.0.2.3" in body and "198.51.100.77" in body         # both of its addresses,
    assert body.index("192.0.2.3") < body.index("198.51.100.77")  # in this run's scan order
    assert near(body, "app.example.com", "192.0.2.3")              # as its own target's line
    assert "09:00" in body                    # the resolved time, however the page words the stamp


def test_the_run_page_shows_a_refused_address_and_why(tmp_path, monkeypatch):
    """A resolved address the run would not probe is said, with the reason the resolver recorded —
    a denied one is out before the run starts, and IPv6 is never probed at all."""
    body = a_name_run(tmp_path, monkeypatch, targets=[TARGET])
    assert near(body, "192.0.2.250", "scope.deny")                 # beside that address, not just
    assert near(body, "2001:db8::1", "IPv6 not scanned")           # somewhere on the page


def test_the_run_page_shows_a_refused_name(tmp_path, monkeypatch):
    """The run went ahead on the name that did resolve, so it is `done` — and a name that got no
    scan at all is a gap in coverage the page says so, in its alert list, like a skipped stage."""
    body = a_name_run(tmp_path, monkeypatch, targets=[TARGET], refused=[REFUSED_NAME])
    assert "gone.example.com" in body                              # the name, and whose it is
    assert near(body, "gone.example.com", "no IPv4 A record")      # with the reason beside it
    assert "1 target name got no scan" in body                     # the alert-list entry
    assert "Partial run" not in body                               # not a failed stage: the run
    assert 'data-run-state="done"' in section_tag(body)            # finished as it always did


def test_a_wildcard_match_is_shown(tmp_path, monkeypatch):
    """`*.example.com` is the entry that admitted this name, so a subdomain nobody typed is
    explained rather than merely listed: the page prints the entry the target matched."""
    body = a_name_run(tmp_path, monkeypatch, targets=[TARGET])
    assert "app.example.com" in body
    assert near(body, "*.example.com", "matched", within=120)      # "matched `*.example.com`"


def test_an_older_run_page_is_unchanged(tmp_path, monkeypatch):
    """No `targets` key — every run written before names, and every range-only run: the page is
    today's page, in exactly the parts the other run-page tests read, with no Targets block holding
    nothing to say."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=FILES)
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    tag = section_tag(body)
    for text in (f'data-site="{SITE}"', f'data-run-id="{DONE_ID}"', 'data-run-state="done"',
                 RANGE, "quick", EID, "192.0.2.6", "light-ok", "stage-bar",
                 "3 devices", "2 findings",
                 f'href="/runs/{SITE}/{DONE_ID}/files/inventory.json"',
                 f'href="/runs/{SITE}/{DONE_ID}/files/findings.json"'):
        assert text in body, text
    assert re.search(r"live\s+3", body)                            # stage counts as key/value pairs
    assert "/stop" not in body                                     # a finished run cannot be stopped
    assert "<dt>Range</dt>" in body                                # the label line, as today
    assert "Targets" not in body                                   # and no block to fill in


def test_a_finished_run_with_a_partial_versions_stage_matches_the_live_poller(tmp_path, monkeypatch):
    """Versions missed some hosts, so that stage ended `partial`: it reached its end, so it counts
    as finished (meter at 100%), and the sub-line names it, the same words app.js writes while the
    run is live. The finished page must never say 'none skipped or failed' over a partial stage."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    names = ("discover", "ports", "versions", "web", "analyse")
    stages = {n: StageState(state="done") for n in names}
    stages["versions"] = StageState(state="partial")
    plant_run(tmp_path / "runs", DONE_ID, state="partial", stages=stages)
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert stages_kpi(body) == (5, 5)
    assert stages_note(body) == "1 stage partial"
    assert 'class="stages-meter" style="width: 100%"' in body


# --- P2 Task 2: `own` on the run page's status (S7, P2-AFTER-START-26N) ---------------------------

OWN_KEYS = {"kind", "stoppable", "stopping", "stop_failed", "stop_phase"}


def _wait(predicate, timeout: float = 10.0) -> bool:
    deadline = datetime.now().timestamp() + timeout
    while datetime.now().timestamp() < deadline:
        if predicate():
            return True
        threading.Event().wait(0.05)
    return bool(predicate())


def test_run_status_own_only_for_this_consoles_live_run(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    runs = tmp_path / "runs"
    start_active_run(app, runs)                    # this console's own run (first: a live run refuses it)
    plant_run(runs, DONE_ID)                                            # a finished run, same site
    (runs / OTHER).mkdir()
    plant_run(runs, RUNNING_ID, site=OTHER, state="running", stages=RUNNING_STAGES,
              pid=os.getpid())               # a run not this console's (this pid reads as no engine)

    own = client.get(f"/runs/{SITE}/{RUN_ID}/status").json()["own"]
    assert own == {"kind": "classic", "stoppable": True, "stopping": False, "stop_failed": False,
                   "stop_phase": None}
    assert set(own) == OWN_KEYS                                         # no pid, no path
    assert all(v is None or isinstance(v, (bool, str)) for v in own.values())
    for site, run_id in ((SITE, DONE_ID), (OTHER, RUNNING_ID)):         # finished; not this console's
        body = client.get(f"/runs/{site}/{run_id}/status").json()
        assert body["own"] is None, (site, run_id)

    launcher.procs[0].finish()                                          # this run is over now
    assert _wait(lambda: app.state.manager._active is None)
    assert client.get(f"/runs/{SITE}/{RUN_ID}/status").json()["own"] is None
    body = client.get(f"/runs/{OTHER}/{RUNNING_ID}/status").json()      # the CLI run, nothing of ours
    assert body["state"] == "running" and body["own"] is None


def test_run_status_own_is_the_slot_of_the_same_run_id_only(tmp_path, monkeypatch):
    """A run id this console's slot does not name is null, even on the slot's own site."""
    app, launcher, client = build(tmp_path, monkeypatch)
    runs = tmp_path / "runs"
    start_active_run(app, runs)
    plant_run(runs, RUNNING_ID, state="running", stages=RUNNING_STAGES, pid=os.getpid())
    assert client.get(f"/runs/{SITE}/{RUNNING_ID}/status").json()["own"] is None
    assert client.get(f"/runs/{SITE}/{RUN_ID}/status").json()["own"]["kind"] == "classic"
    launcher.procs[0].finish()


def test_a_readonly_console_status_carries_no_own_key(tmp_path, monkeypatch):
    """Belt and braces behind LAN_ROUTE_PATTERNS (the LAN app never routes /status): a read-only
    console's status has no `own` key at all, not even null (pen condition, 26 Nov)."""
    app, launcher, client = build(tmp_path, monkeypatch)
    start_active_run(app, tmp_path / "runs")
    assert "own" in client.get(f"/runs/{SITE}/{RUN_ID}/status").json()
    app.state.console.readonly = True
    try:
        assert "own" not in client.get(f"/runs/{SITE}/{RUN_ID}/status").json()
    finally:
        app.state.console.readonly = False
        launcher.procs[0].finish()


def test_status_carries_progress_for_a_running_run(tmp_path, monkeypatch):
    """P2 Task 3: the running step's plain name and its own estimate; the done run's are null."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    # the clock the route reads, 40 s into a 100 s estimate (T3 M-4: never the real clock)
    monkeypatch.setattr(scanprogress, "time",
                        SimpleNamespace(time=lambda: datetime.fromisoformat(STARTED).timestamp() + 40))
    stages = {"discover": StageState(state="running", started=STARTED, counts={"estimate_s": 100})}
    plant_run(tmp_path / "runs", RUNNING_ID, state="running", stages=stages, pid=os.getpid())
    progress = client.get(f"/runs/{SITE}/{RUNNING_ID}/status").json()["progress"]
    assert progress == {"step_name": "Finding devices on the network", "step_pct": 40, "step_over": False}
    plant_run(tmp_path / "runs", DONE_ID)
    assert client.get(f"/runs/{SITE}/{DONE_ID}/status").json()["progress"] == {
        "step_name": None, "step_pct": None, "step_over": False}


def test_run_status_own_is_null_for_a_live_outside_run_a_held_answer_and_an_exited_child(tmp_path, monkeypatch,
                                                                                        plants):
    """T2 xhigh I-1, N-1: the cases that reach `_own`'s guards: a run whose engine is a live process this
    console did not start; a held answer naming a finished run of this site (phase `answered`, here true);
    this console's slot whose child has exited but is not reaped yet."""
    app, launcher, client = build(tmp_path, monkeypatch)
    runs, m = tmp_path / "runs", app.state.manager
    engine = plants.module_form()                                       # a live outside engine
    (runs / OTHER).mkdir()
    plant_run(runs, RUNNING_ID, site=OTHER, state="running", stages=RUNNING_STAGES, pid=engine.pid)
    assert m.quickstart_phase()["here"] is False                       # it is the phase's run
    body = client.get(f"/runs/{OTHER}/{RUNNING_ID}/status").json()
    assert body["state"] == "running" and body["own"] is None
    engine.kill()
    engine.wait(timeout=30)

    plant_run(runs, DONE_ID)                                            # a held answer for a done run
    m.last_answer = {"run_id": DONE_ID, "site": SITE, "object": {"status": "ran"}, "rc": 0,
                     "finished_at": FINISHED, "remove": (), "new_site": False, "use_site": None,
                     "token": None, "log_tail": None}
    phase = m.quickstart_phase()
    assert (phase["phase"], phase["here"], phase["site"], phase["run_id"]) == ("answered", True, SITE, DONE_ID)
    assert client.get(f"/runs/{SITE}/{DONE_ID}/status").json()["own"] is None
    m.last_answer = None

    class Exited:                                                       # exited, its watcher not run yet
        pid = 424243

        def poll(self):
            return 0
    plant_run(runs, RUN_ID, state="running", stages=RUNNING_STAGES)
    m._active = {"site": SITE, "run_id": RUN_ID, "proc": Exited()}
    assert m.quickstart_phase()["here"] is True and m.quickstart_phase()["kind"] == "classic"
    assert client.get(f"/runs/{SITE}/{RUN_ID}/status").json()["own"] is None
    m._active = None


def test_lan_never_gets_the_token_or_own(tmp_path, monkeypatch):
    """P2 S7, pen condition 26 Nov: with this console's own run live, a LAN app over the same roots answers its run page
    and /status with no console token, no `own` and no stop block, whatever status it answers."""
    app, launcher, client = build(tmp_path, monkeypatch)
    start_active_run(app, tmp_path / "runs")
    token = app.state.console.token
    assert client.get(f"/runs/{SITE}/{RUN_ID}/status").json()["own"] is not None     # loopback: its own run
    lan_app = create_app(tmp_path / "runs", tmp_path / "sites", port=8765, lan_addr="192.0.2.83", lan_password="pw")
    lan = TestClient(lan_app, base_url="http://192.0.2.83:8765")
    try:
        for path in (f"/runs/{SITE}/{RUN_ID}", f"/runs/{SITE}/{RUN_ID}/status"):
            for auth in (None, ("analyst", "pw")):
                r = lan.get(path, auth=auth)
                assert all(t not in r.text for t in (token, lan_app.state.console.token) if t), (path, r.status_code)
                assert "data-stop" not in r.text and '"own"' not in r.text, (path, r.status_code)
                assert "runstop.js" not in r.text, (path, r.status_code)
    finally:
        launcher.procs[0].finish()


def test_a_failed_stop_is_said_above_the_end_view_escaped(tmp_path, monkeypatch):
    """P2 final I-1, P2-FINAL-RULINGS-26N: a run whose stop did not confirm it stopped (`failed_stop` names it) reads, on
    its end view too, the fail-closed line first, above the head that says "Stopped"; the note is escaped; nothing on a
    read-only console, and nothing for a run with no failed stop."""
    app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, state="stopped")
    assert 'id="stop-failed"' not in client.get(f"/runs/{SITE}/{DONE_ID}").text           # no failed stop: no line
    asked = []

    def failed_stop(site, run_id):
        asked.append((site, run_id))
        return "<b>a stopped scan left a tool running</b>" if (site, run_id) == (SITE, DONE_ID) else None
    monkeypatch.setattr(app.state.manager, "failed_stop", failed_stop)
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert (SITE, DONE_ID) in asked
    assert body.index('id="stop-failed"') < body.index('class="page-head"') < body.index("Stopped")
    line = body[body.index('id="stop-failed"'):body.index("</p>", body.index('id="stop-failed"'))]
    assert "The scan did not confirm it stopped. Stop it by hand:" in line
    assert f"<code>runs/{SITE}/{DONE_ID}/engine.pid</code>" in line
    assert "&lt;b&gt;a stopped scan left a tool running&lt;/b&gt;" in line and "<b>" not in line   # escaped
    app.state.console.readonly = True
    try:
        assert 'id="stop-failed"' not in client.get(f"/runs/{SITE}/{DONE_ID}").text
    finally:
        app.state.console.readonly = False


def test_a_read_only_console_renders_no_stop_block(tmp_path, monkeypatch):
    """P2 final N-1: behind LAN_ROUTE_PATTERNS, a read-only console's live run page has no stop block, no manual line
    and no Stop script (the analyst bundle is not mounted there)."""
    app, launcher, client = build(tmp_path, monkeypatch)
    start_active_run(app, tmp_path / "runs")
    assert "data-stop " in client.get(f"/runs/{SITE}/{RUN_ID}").text
    app.state.console.readonly = True
    try:
        body = client.get(f"/runs/{SITE}/{RUN_ID}").text
        assert "data-stop" not in body and "runstop.js" not in body and 'id="stop-failed"' not in body
    finally:
        app.state.console.readonly = False
        launcher.procs[0].finish()
