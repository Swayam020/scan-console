"""The run deliverables' shared fixtures (`build`, `plant_run`, …, imported across the console tests), the run-file
allow-list (GET files/<name>, linked from /ui Reports on loopback), the analyst's site answers (item 17, on the analyst
page since the run page went, NEXT 458a) and the `own` gate behind `_stop_failed` (P2 S7).

Runs are planted — run.json, an engine log and a few JSON artefacts written straight into a run folder under tmp_path —
and the only "active" run is one the manager starts through a fake launcher, so nothing here starts a child process or
touches a network. Synthetic data only (RFC 5737 ranges).
"""
import json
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


def test_files_serves_the_rule_statistics(tmp_path, monkeypatch):
    """`rule-stats.json` is the one run artefact meant to leave the run folder (E9, spec §8d
    `:483-485`: counts only, never hostnames), so it is on the allow-list (and in the feed's `files`, which /ui Reports
    links on loopback): the route serves its bytes as JSON. Nothing else about it joined the
    list — the temp the atomic write renames over is still the run's own."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID,
              files=FILES | {"rule-stats.json": RULE_STATS, "rule-stats.json.tmp": TORN})
    resp = client.get(f"/runs/{SITE}/{DONE_ID}/files/rule-stats.json")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    assert resp.text == RULE_STATS
    assert client.get(f"/runs/{SITE}/{DONE_ID}/files/rule-stats.json.tmp").status_code == 404


def test_a_run_that_wrote_no_rule_statistics_404s_the_route(tmp_path,
                                                                                 monkeypatch):
    """A run scanned before the artefact existed has no such file, and the route answers the way an allow-listed name it does not have always has — which file is missing,
    and no empty object pretending the run found nothing."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files=FILES)
    refused = client.get(f"/runs/{SITE}/{DONE_ID}/files/rule-stats.json")
    assert refused.status_code == 404
    assert refused.json()["detail"] == "this run has no rule-stats.json"


# --- item 17: a site that will not load is not a site with no analyst ------------------------
from app.web_analyst import _analyst_info                           # noqa: E402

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
                                                    "notes": False, "data": None, "error": None}
    resite(tmp_path, {"analyst": ANALYST})
    assert _analyst_info(console, SITE, run_dir)["configured"] is True
    resite(tmp_path, {"analyst": ANALYST, "theme": BAD_THEME})       # the site.yml will not load
    info = _analyst_info(console, SITE, run_dir)
    assert info["configured"] is False                # unknown, and never guessed
    assert info["error"].startswith("site could not be loaded: ")
    assert "theme.logo" in info["error"]              # the loader's own reason, kept (console.py)


def test_item17_the_analyst_page_of_an_unloadable_site_says_why_it_cannot_say(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, files={"analyst.json": '{"notes": []}\n'})
    resite(tmp_path, {"analyst": ANALYST, "theme": BAD_THEME})
    body = client.get(f"/runs/{SITE}/{DONE_ID}/analyst").text
    assert 'id="analyst-site-error"' in body
    assert "site could not be loaded" in body and "theme.logo" in body
    assert "Analyst notes" in body                    # the panel is there, with its reason
    assert "Ask the analyst" not in body              # a POST would only fail the same way


def test_item17_a_loaded_site_with_no_analyst_says_so_and_offers_no_start(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID)
    body = client.get(f"/runs/{SITE}/{DONE_ID}/analyst").text
    assert 'id="analyst-none"' in body and 'id="analyst-site-error"' not in body and "Ask the analyst" not in body


# --- P2 Task 2: `own`, the gate `_stop_failed` reads (S7, P2-AFTER-START-26N) ---------------------------

OWN_KEYS = {"kind", "stoppable", "stopping", "stop_failed", "stop_phase"}


def own_of(app, site: str, run_id: str):
    """The gate itself (the /status route that carried it went with the run page, NEXT 458a): `_stop_failed` reads it."""
    from app.web_runs import _own
    return _own(app.state.console, site, run_id)


def _wait(predicate, timeout: float = 10.0) -> bool:
    deadline = datetime.now().timestamp() + timeout
    while datetime.now().timestamp() < deadline:
        if predicate():
            return True
        threading.Event().wait(0.05)
    return bool(predicate())


def test_own_only_for_this_consoles_live_run(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    runs = tmp_path / "runs"
    start_active_run(app, runs)                    # this console's own run (first: a live run refuses it)
    plant_run(runs, DONE_ID)                                            # a finished run, same site
    (runs / OTHER).mkdir()
    plant_run(runs, RUNNING_ID, site=OTHER, state="running", stages=RUNNING_STAGES,
              pid=os.getpid())               # a run not this console's (this pid reads as no engine)

    own = own_of(app, SITE, RUN_ID)
    assert own == {"kind": "classic", "stoppable": True, "stopping": False, "stop_failed": False,
                   "stop_phase": None}
    assert set(own) == OWN_KEYS                                         # no pid, no path
    assert all(v is None or isinstance(v, (bool, str)) for v in own.values())
    for site, run_id in ((SITE, DONE_ID), (OTHER, RUNNING_ID)):         # finished; not this console's
        assert own_of(app, site, run_id) is None, (site, run_id)

    launcher.procs[0].finish()                                          # this run is over now
    assert _wait(lambda: app.state.manager._active is None)
    assert own_of(app, SITE, RUN_ID) is None
    assert own_of(app, OTHER, RUNNING_ID) is None                       # the CLI run, nothing of ours


def test_own_is_the_slot_of_the_same_run_id_only(tmp_path, monkeypatch):
    """A run id this console's slot does not name is null, even on the slot's own site."""
    app, launcher, client = build(tmp_path, monkeypatch)
    runs = tmp_path / "runs"
    start_active_run(app, runs)
    plant_run(runs, RUNNING_ID, state="running", stages=RUNNING_STAGES, pid=os.getpid())
    assert own_of(app, SITE, RUNNING_ID) is None
    assert own_of(app, SITE, RUN_ID)["kind"] == "classic"
    launcher.procs[0].finish()


def test_own_is_null_for_a_live_outside_run_a_held_answer_and_an_exited_child(tmp_path, monkeypatch,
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
    assert own_of(app, OTHER, RUNNING_ID) is None
    engine.kill()
    engine.wait(timeout=30)

    plant_run(runs, DONE_ID)                                            # a held answer for a done run
    m.last_answer = {"run_id": DONE_ID, "site": SITE, "object": {"status": "ran"}, "rc": 0,
                     "finished_at": FINISHED, "remove": (), "new_site": False, "use_site": None,
                     "token": None, "log_tail": None}
    phase = m.quickstart_phase()
    assert (phase["phase"], phase["here"], phase["site"], phase["run_id"]) == ("answered", True, SITE, DONE_ID)
    assert own_of(app, SITE, DONE_ID) is None
    m.last_answer = None

    class Exited:                                                       # exited, its watcher not run yet
        pid = 424243

        def poll(self):
            return 0
    plant_run(runs, RUN_ID, state="running", stages=RUNNING_STAGES)
    m._active = {"site": SITE, "run_id": RUN_ID, "proc": Exited()}
    assert m.quickstart_phase()["here"] is True and m.quickstart_phase()["kind"] == "classic"
    assert own_of(app, SITE, RUN_ID) is None
    m._active = None
