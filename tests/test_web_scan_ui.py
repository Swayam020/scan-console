"""app/web_scan_ui.py: the one-click scan routes, `POST /ui/scan` and `GET /api/scan/state` (P3 Task 3,
spec §5.2). Loopback only: the LAN app refuses the POST (ReadOnlyLan, 403) and 404s the state (not on
the allow-list). Every click is checked by the manager against the answer it holds, by its answer id
(P3-ANSWER-BIND-25N) and its screen token; a click that does not match is a 409 and nothing starts.

Every child is a fake (P3-C2-25N): tests/fake_quickstart.py through tests/test_manager_quickstart.py's
QsLauncher, or its Recorder (a child that exits at once, the answer written by the test). The classic
launcher is one that refuses to be called. Synthetic data only (RFC 5737 ranges)."""
import json
import os
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app import manager as manager_module
from app import scanprogress
from app import web_scan_ui
from app.main import create_app
from app.manager import CHOOSE_A_LISTED_SITE, STALE_SCREEN
from app.security import LAN_ROUTE_PATTERNS
from app.web_scan_ui import NOT_SHOWN
from scanengine import pipeline
from scanengine.run import RunState, StageState
from test_manager import (RUN_TOOLS, SITE, STARTED, fake_proc, plant_pgids, plant_run,  # noqa: F401
                          wait_until)
from test_manager_quickstart import (ACME_ACK, BETA_ACK, HELD_ID, NET, OLD_ID, OTHER, STALE, THIRD,  # noqa: F401
                                     TOKEN, Plants, QsLauncher, Recorder, ask_obj, choose_obj, cover_obj,
                                     SYNTH_SITE, held, plants, removes)

LOOPBACK = "http://127.0.0.1:8765"
LAN_ADDR = "192.0.2.50"
LAN_PW = "pw"
# the stages a real run plans, in the engine's order (the same derivation test_manager_quickstart
# uses): the fake engine's step count is held to it, never to a hand-written number
# NEXT 343 T8 MF-2: while the fragile tiers are off (the default) the engine plans no `fragile` row (cli drops it),
# so the stages a run really plans are STAGE_ORDER without it
REAL_STAGES = (*(s for s in pipeline.STAGE_ORDER if s != "fragile"), "vulns", "analyse", *pipeline.POST_STAGES)
ACTIONS = ("start", "confirm", "choose", "use_site", "new_site", "stop", "cancel")
WAIT = 60.0
NO_STORE = "no-store"


def no_classic(argv, log_path, env) -> subprocess.Popen:
    raise AssertionError(f"a classic scan was launched: {argv}")


class LogRecorder(Recorder):
    """The Recorder, plus the call's log file as `quickstart_launch.launch` opens it (the child's
    stderr): a held call's files keep its run id taken, so the next call's answer id is another."""

    def __call__(self, argv, out_path, log_path, env) -> subprocess.Popen:
        proc = super().__call__(argv, out_path, log_path, env)
        Path(log_path).touch()
        return proc


class Rig:
    def __init__(self, app, launcher):
        self.app, self.launcher = app, launcher
        self.client = TestClient(app, base_url=LOOPBACK)

    @property
    def manager(self):
        return self.app.state.manager

    @property
    def token(self) -> str:
        return self.app.state.console.token

    def post(self, action: str, **fields):
        data = {"token": self.token, "action": action, **fields}
        return self.client.post("/ui/scan", data={k: v for k, v in data.items() if v is not None})

    def state(self) -> dict:
        r = self.client.get("/api/scan/state")
        assert r.status_code == 200, r.text
        return r.json()

    def wait_phase(self, phase: str, timeout: float = WAIT) -> dict:
        seen = {}

        def reached():
            seen["s"] = self.state()
            return seen["s"]["phase"] == phase
        assert wait_until(reached, timeout), seen.get("s")
        return seen["s"]

    def wait_running(self, timeout: float = WAIT) -> dict:
        """NEXT 530: the state once the run card is there too, not only the phase. `quickstart_phase`
        reads `running` from the run FOLDER (manager.py:1259), while `run` is read from run.json
        (web_scan_ui._run), which the engine writes just after the folder: under load a poll can
        land between them. Wait for the state this test asserts, never for a longer timeout."""
        seen = {}

        def reached():
            seen["s"] = self.state()
            return seen["s"]["phase"] == "running" and seen["s"]["run"] is not None
        assert wait_until(reached, timeout), seen.get("s")
        return seen["s"]

    def stop_without_a_deadline(self, site: str, run_id: str, timeout: float = WAIT) -> bool:
        """NEXT 490a: `manager.stop` with the manager's clock frozen, so a loaded box cannot
        expire `stop_grace` before the fake child has handled SIGINT and printed its answer.
        The child runs on the real clock; only the manager's deadline is held. A watchdog fails
        the test rather than hanging the suite if the stop never returns. The original
        `answered` assertions then still mean what they say: the fake's own answer is held."""
        real_time = manager_module.time

        class FrozenClock:
            def __getattr__(self, name):
                return getattr(real_time, name)

            def monotonic(self):
                return 0.0

            def sleep(self, seconds):
                real_time.sleep(min(seconds, 0.01))

        out = []

        def stop():
            try:
                out.append(self.manager.stop(site, run_id))
            except Exception as exc:                      # shown by the assert below, never hidden
                out.append(exc)

        with patch.object(manager_module, "time", FrozenClock()):
            thread = threading.Thread(target=stop, daemon=True)
            thread.start()
            thread.join(timeout)
        assert not thread.is_alive(), "the stop did not finish"
        assert out == [True], out
        return True


@pytest.fixture
def roots(tmp_path):
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    runs.mkdir()
    sites.mkdir()
    return runs, sites


@pytest.fixture
def qs_rig(tmp_path, roots):
    """The app over the fake quickstart engine."""
    net = tmp_path / "net.json"
    net.write_text(json.dumps(NET))
    launcher = QsLauncher(net)
    rig = Rig(create_app(*roots, launcher=no_classic, quickstart_launcher=launcher, port=8765), launcher)
    yield rig
    launcher.close()


@pytest.fixture
def rec_rig(roots):
    """The app over a quickstart launcher that only records (the binding checks)."""
    launcher = LogRecorder()
    rig = Rig(create_app(*roots, launcher=no_classic, quickstart_launcher=launcher, port=8765), launcher)
    yield rig
    launcher.close()


@pytest.fixture
def lan_client(roots):
    app = create_app(*roots, launcher=no_classic, quickstart_launcher=LogRecorder(), port=8765,
                     lan_addr=LAN_ADDR, lan_password=LAN_PW)
    c = TestClient(app, base_url=f"http://{LAN_ADDR}:8765")
    c.auth = ("x", LAN_PW)
    return c


def hold(rig: Rig, obj, **kwargs) -> None:
    """Hold `obj` as the manager's answer (any earlier recorded call read first)."""
    m = rig.manager
    assert wait_until(lambda: m.running_run() is None, WAIT)
    m.last_answer = held(obj, **kwargs)


def answered_rec(rig: Rig, obj: dict) -> str:
    """A start on the recorder that answers `obj`; its answer id once held."""
    rig.launcher.answer = json.dumps(obj).encode()
    r = rig.post("start")
    assert r.status_code == 202, r.text
    run_id = r.json()["run_id"]
    s = rig.wait_phase("answered")
    assert s["answer_id"] == run_id
    return run_id


# --- the token, the LAN, the start (pinned 4) ----------------------------------------------------

def test_post_needs_the_console_token(rec_rig):
    for token in (None, "", "not-the-token"):
        r = rec_rig.client.post("/ui/scan", data={k: v for k, v in
                                                  {"token": token, "action": "start"}.items() if v is not None})
        assert r.status_code == 403, (token, r.text)
        assert r.headers["cache-control"] == NO_STORE
    assert rec_rig.launcher.calls == []


def test_lan_refuses_every_action(lan_client):
    for action in ACTIONS:
        r = lan_client.post("/ui/scan", data={"action": action, "ack": TOKEN, "answer": HELD_ID})
        assert r.status_code == 403, (action, r.text)
    r = lan_client.get("/api/scan/state")
    assert r.status_code == 404
    assert not any(p for p in LAN_ROUTE_PATTERNS if "scan" in p)


def test_start_is_202_on_loopback(qs_rig, tmp_path):
    gate = tmp_path / "go"
    qs_rig.launcher.env["FAKE_QS_HOLD"] = str(gate)
    r = qs_rig.post("start")
    assert r.status_code == 202, r.text
    run_id = r.json()["run_id"]
    assert r.json() == {"run_id": run_id}
    assert len(qs_rig.launcher.calls) == 1
    assert qs_rig.launcher.calls[0][1:4] == ["-m", "scanengine.cli", "quickstart"]
    again = qs_rig.post("start")                       # one scan at a time: the slot's run, no site yet
    assert again.status_code == 409
    assert again.json() == {"error": "running", "site": None, "run_id": run_id,
                            "detail": "a scan is starting: one scan at a time"}         # item 9: this console's slot, no site yet
    assert len(qs_rig.launcher.calls) == 1
    gate.touch()
    assert qs_rig.wait_phase("answered")["answer"]["status"] == "ask"


def test_readonly_console_and_no_manager(rec_rig):
    """Belt and braces behind the middleware: a read-only console 404s, a console with no manager 503s."""
    c = rec_rig.app.state.console
    c.readonly = True
    r = rec_rig.post("start")
    assert r.status_code == 404 and r.headers["cache-control"] == NO_STORE
    r = rec_rig.client.get("/api/scan/state")          # the state route has its own guard (T3 xhigh MINOR-3)
    assert r.status_code == 404 and r.headers["cache-control"] == NO_STORE
    c.readonly = False
    manager, c.manager = c.manager, None
    r = rec_rig.post("start")
    assert r.status_code == 503 and r.headers["cache-control"] == NO_STORE
    r = rec_rig.client.get("/api/scan/state")
    assert r.status_code == 503 and r.headers["cache-control"] == NO_STORE
    c.manager = manager
    assert rec_rig.launcher.calls == []


# --- confirm binds to the held ask (pinned 5, P3-ANSWER-BIND-25N) --------------------------------

def test_confirm_with_a_stale_token_is_409_no_launch(rec_rig):
    hold(rec_rig, ask_obj(TOKEN))
    for fields in ({"ack": STALE, "answer": HELD_ID}, {"answer": HELD_ID}, {"ack": "", "answer": HELD_ID}):
        r = rec_rig.post("confirm", **fields)
        assert r.status_code == 409, fields
        assert r.json() == {"error": "stale", "detail": STALE_SCREEN}
    hold(rec_rig, choose_obj([]))                       # a token after a non-ask answer
    r = rec_rig.post("confirm", ack=TOKEN, answer=HELD_ID)
    assert r.status_code == 409 and r.json()["error"] == "stale"
    rec_rig.manager.last_answer = None                  # no held answer at all
    r = rec_rig.post("confirm", ack=TOKEN, answer=HELD_ID)
    assert r.status_code == 409 and r.json()["error"] == "stale"
    assert rec_rig.launcher.calls == []
    hold(rec_rig, ask_obj(TOKEN))                       # the held token and answer id: it launches
    r = rec_rig.post("confirm", ack=TOKEN, answer=HELD_ID)
    assert r.status_code == 202, r.text
    argv = rec_rig.launcher.calls[0]
    assert argv[argv.index("--i-am-authorised") + 1] == TOKEN


def test_confirm_with_a_missing_answer_id_is_409(rec_rig):
    hold(rec_rig, ask_obj(TOKEN))
    for answer in (None, ""):
        r = rec_rig.post("confirm", ack=TOKEN, answer=answer)
        assert r.status_code == 409 and r.json() == {"error": "stale", "detail": STALE_SCREEN}
    for action, fields in (("use_site", {"site": "acme", "ack": ACME_ACK}), ("new_site", {}),
                           ("choose", {"cidr": OTHER})):
        r = rec_rig.post(action, **fields)
        assert r.status_code == 409 and r.json()["error"] == "stale", action
    assert rec_rig.launcher.calls == []


def test_confirm_with_a_stale_answer_id_is_409(rec_rig):
    hold(rec_rig, ask_obj(TOKEN))
    r = rec_rig.post("confirm", ack=TOKEN, answer=OLD_ID)
    assert r.status_code == 409 and r.json() == {"error": "stale", "detail": STALE_SCREEN}
    assert rec_rig.launcher.calls == []


def test_a_replayed_form_after_a_new_ask_is_409(rec_rig):
    """Two asks with the same screen token: the first ask's form binds to nothing once the second is held."""
    first = answered_rec(rec_rig, ask_obj(TOKEN))
    second = answered_rec(rec_rig, ask_obj(TOKEN))
    assert first != second
    r = rec_rig.post("confirm", ack=TOKEN, answer=first)
    assert r.status_code == 409 and r.json() == {"error": "stale", "detail": STALE_SCREEN}
    assert len(rec_rig.launcher.calls) == 2
    r = rec_rig.post("confirm", ack=TOKEN, answer=second)
    assert r.status_code == 202, r.text
    assert len(rec_rig.launcher.calls) == 3


def test_confirm_after_restart_is_stale(roots):
    """A new console on the same roots holds no answer: the old page's confirm is a 409."""
    first_launcher = LogRecorder()
    first = Rig(create_app(*roots, launcher=no_classic, quickstart_launcher=first_launcher, port=8765),
                first_launcher)
    try:
        answer = answered_rec(first, ask_obj(TOKEN))
        second_launcher = LogRecorder()
        second = Rig(create_app(*roots, launcher=no_classic, quickstart_launcher=second_launcher,
                                port=8765), second_launcher)
        try:
            r = second.post("confirm", ack=TOKEN, answer=answer)
            assert r.status_code == 409 and r.json()["error"] == "stale"
            assert second_launcher.calls == []
        finally:
            second_launcher.close()
    finally:
        first_launcher.close()


# --- choose and the form's other fields (pinned 6) -----------------------------------------------

CHOICES = [{"cidr": NET["cidr"], "remove": [OTHER]}, {"cidr": OTHER, "remove": [NET["cidr"]]}]


def test_choose_unknown_cidr_is_409(rec_rig):
    hold(rec_rig, choose_obj(CHOICES))
    for cidr in (THIRD, "", None):
        r = rec_rig.post("choose", cidr=cidr, answer=HELD_ID)
        assert r.status_code == 409 and r.json()["error"] == "stale", cidr
    assert rec_rig.launcher.calls == []
    r = rec_rig.post("choose", cidr=OTHER, answer=HELD_ID)
    assert r.status_code == 202
    assert removes(rec_rig.launcher.calls[0]) == [NET["cidr"]]


def test_no_form_field_adds_a_cidr(rec_rig):
    hold(rec_rig, choose_obj(CHOICES))
    r = rec_rig.post("choose", cidr=OTHER, answer=HELD_ID, remove=THIRD, range=THIRD, site="acme")
    assert r.status_code == 202
    argv = rec_rig.launcher.calls[-1]
    assert removes(argv) == [NET["cidr"]] and THIRD not in argv
    assert "--use-site" not in argv and "acme" not in argv
    assert wait_until(lambda: rec_rig.manager.running_run() is None, WAIT)
    r = rec_rig.post("start", site="acme", cidr=THIRD, ack=TOKEN, remove=THIRD)   # start sends nothing
    assert r.status_code == 202
    argv = rec_rig.launcher.calls[-1]
    assert removes(argv) == [] and THIRD not in argv and "acme" not in argv
    assert "--use-site" not in argv and "--i-am-authorised" not in argv
    hold(rec_rig, ask_obj(TOKEN), remove=(OTHER,))     # confirm: the held --remove, never a typed one
    r = rec_rig.post("confirm", ack=TOKEN, answer=HELD_ID, site="acme", remove=THIRD, cidr=THIRD)
    assert r.status_code == 202
    argv = rec_rig.launcher.calls[-1]
    assert removes(argv) == [OTHER] and THIRD not in argv and "--use-site" not in argv


# --- the cover ask (pinned 14 at the route) ------------------------------------------------------

def test_use_site_with_an_unlisted_name_is_409(rec_rig):
    hold(rec_rig, cover_obj())
    for fields in ({"site": "nope", "ack": ACME_ACK}, {"site": "old", "ack": ACME_ACK},
                   {"site": "acme", "ack": BETA_ACK}, {"site": "", "ack": ACME_ACK}):
        r = rec_rig.post("use_site", answer=HELD_ID, **fields)
        assert r.status_code == 409 and r.json() == {"error": "stale", "detail": STALE_SCREEN}, fields
    r = rec_rig.post("confirm", ack=ACME_ACK, answer=HELD_ID)
    assert r.status_code == 409 and r.json() == {"error": "stale", "detail": CHOOSE_A_LISTED_SITE}
    hold(rec_rig, cover_obj(cover_new=False))
    r = rec_rig.post("new_site", answer=HELD_ID)
    assert r.status_code == 409 and r.json()["error"] == "stale"
    assert rec_rig.launcher.calls == []
    hold(rec_rig, cover_obj())
    r = rec_rig.post("use_site", answer=HELD_ID, site="acme", ack=ACME_ACK)
    assert r.status_code == 202
    argv = rec_rig.launcher.calls[0]
    assert argv[argv.index("--use-site") + 1] == "acme"
    assert argv[argv.index("--i-am-authorised") + 1] == ACME_ACK


# --- GET /api/scan/state (pinned 7, 2b) ----------------------------------------------------------

STOP_KEYS = {"kind", "stoppable", "stopping", "stop_failed", "stop_phase"}       # P2 Task 2
STATE_KEYS = {"phase", "site", "run_id", "here", "answer", "answer_id", "log_tail", "run", *STOP_KEYS,
              "stop_note", "stop_failed_run", "stop_ready"}
RUN_KEYS = {"state", "step", "steps", "started", "elapsed_s", "site_name", "step_name", "step_pct", "step_over"}


def test_state_phases_on_the_fake_engine(qs_rig, roots, tmp_path, lan_client):
    runs, _sites = roots
    idle = qs_rig.state()
    assert set(idle) == STATE_KEYS
    assert idle == {"phase": "idle", "site": None, "run_id": None, "here": False, "answer": None,
                    "answer_id": None, "log_tail": None, "run": None,
                    "kind": None, "stoppable": False, "stopping": False, "stop_failed": False,
                    "stop_phase": None, "stop_note": None, "stop_failed_run": None, "stop_ready": None}

    gate = tmp_path / "go"
    qs_rig.launcher.env["FAKE_QS_HOLD"] = str(gate)
    ask_id = qs_rig.post("start").json()["run_id"]
    starting = qs_rig.state()
    assert (starting["phase"], starting["run_id"], starting["here"]) == ("starting", ask_id, True)
    assert starting["answer"] is None and starting["answer_id"] is None and starting["run"] is None
    gate.touch()
    ask = qs_rig.wait_phase("answered")
    del qs_rig.launcher.env["FAKE_QS_HOLD"]
    site = ask["answer"]["site"]
    assert ask["answer"]["status"] == "ask" and site.startswith("net-")      # the fake's hashed site
    assert (ask["answer_id"], ask["run_id"], ask["site"], ask["log_tail"]) == (ask_id, ask_id, site, None)
    assert ask["run"] is None                          # an ask has no run folder

    # NEXT 530: hold the fake after its run folder + engine.pid exist but before run.json is written.
    # The state route then says phase "running" with `run` None, deterministically (the window a
    # loaded suite used to hit by luck): the folder alone is the manager's phase, the run card is
    # run.json read apart from it (web_scan_ui._run). The page renders that as "This scan's folder
    # is not there yet", so it is a real, handled state, not a product bug to fix here.
    run_gate = tmp_path / "run-go"
    qs_rig.launcher.env["FAKE_QS_RUN_HOLD"] = str(run_gate)
    try:
        r = qs_rig.post("confirm", ack=ask["answer"]["screen"]["token"], answer=ask["answer_id"])
        assert r.status_code == 202, r.text
        run_id = r.json()["run_id"]
        running = qs_rig.wait_phase("running")
        assert (running["site"], running["run_id"], running["here"]) == (site, run_id, True)
        assert running["answer"] is None and running["answer_id"] is None
        assert running["run"] is None                    # phase running, run.json not there yet
        # The new wait must not return while run.json is missing: run it in a thread, prove it is
        # still waiting, then open the gate (deterministic, no timing margin).
        waited = []
        waiter = threading.Thread(target=lambda: waited.append(qs_rig.wait_running()), daemon=True)
        waiter.start()
        waiter.join(1.0)
        assert waiter.is_alive() and waited == []         # still waiting: the run card is not there
        run_gate.touch()
        waiter.join(WAIT)
        assert not waiter.is_alive() and len(waited) == 1
        running = waited[0]
    finally:
        run_gate.touch()
        qs_rig.launcher.env.pop("FAKE_QS_RUN_HOLD", None)
    assert (running["site"], running["run_id"], running["here"]) == (site, run_id, True)
    assert running["answer"] is None and running["answer_id"] is None
    assert set(running["run"]) == RUN_KEYS
    assert running["run"]["state"] == "running"
    assert running["run"]["site_name"] == f"Network {NET['cidr']}"     # the fake's site.yml display name
    assert (running["run"]["step"] == 1
            and running["run"]["steps"] == len(REAL_STAGES))   # stage 1 runs, the rest are queued
    assert lan_client.get("/api/scan/state").status_code == 404
    assert qs_rig.stop_without_a_deadline(site, run_id)
    stopped = qs_rig.wait_phase("answered")
    assert stopped["answer"]["status"] == "ran" and stopped["run"]["state"] == "stopped"

    qs_rig.launcher.env["FAKE_FINISH"] = "1"            # the same network again: an ask, then a finished run
    again = qs_rig.post("start").json()["run_id"]
    ask = qs_rig.wait_phase("answered")
    assert ask["answer_id"] == again and ask["answer"]["status"] == "ask"
    r = qs_rig.post("confirm", ack=ask["answer"]["screen"]["token"], answer=again)
    done_id = r.json()["run_id"]
    assert wait_until(lambda: qs_rig.state()["answer_id"] == done_id, WAIT)
    ran = qs_rig.state()
    assert ran["phase"] == "answered" and ran["answer"]["status"] == "ran"
    assert (ran["run"]["state"] == "done"
            and ran["run"]["step"] == ran["run"]["steps"] == len(REAL_STAGES))
    assert (runs / site / done_id / "run.json").is_file()


def test_state_answer_with_no_object_shows_the_log_tail(rec_rig):
    rec_rig.launcher.answer = b""
    run_id = rec_rig.post("start").json()["run_id"]
    s = rec_rig.wait_phase("answered")
    assert (s["answer"], s["answer_id"], s["run_id"]) == (None, run_id, run_id)
    assert isinstance(s["log_tail"], str) and s["log_tail"]


def test_state_shows_a_run_started_elsewhere(roots, plants, monkeypatch):
    runs, _sites = roots
    launcher = LogRecorder()
    rig = Rig(create_app(*roots, launcher=no_classic, quickstart_launcher=launcher, port=8765), launcher)
    try:
        engine = plants.module_form()
        # its step's own estimate, 40 s into 100 s by the clock the route reads (T3 M-5: the values)
        monkeypatch.setattr(scanprogress, "time",
                            SimpleNamespace(time=lambda: datetime.fromisoformat(STARTED).timestamp() + 40))
        plant_run(runs, OLD_ID, state="running", pid=engine.pid,
                  stages={"discover": StageState(state="running", started=STARTED, counts={"estimate_s": 100})})
        s = rig.state()
        assert (s["phase"], s["site"], s["run_id"], s["here"]) == ("running", SITE, OLD_ID, False)
        assert s["run"]["state"] == "running" and s["run"]["site_name"] == SITE   # no site.yml: the id
        assert s["run"]["steps"] == 1 and s["run"]["step"] == 1
        assert (s["run"]["step_name"], s["run"]["step_pct"], s["run"]["step_over"]) == (
            "Finding devices on the network", 40, False)
        r = rig.post("start")
        assert r.status_code == 409 and r.json() == {"error": "running", "site": SITE, "run_id": OLD_ID,
                                                     "detail": f"site {SITE} is already running run {OLD_ID}: one scan at a time"}
        assert launcher.calls == []
    finally:
        launcher.close()


def test_state_refuses_a_query_string(rec_rig):
    for q in ("?since=1", "?x", "?shape=lan"):
        r = rec_rig.client.get("/api/scan/state" + q)
        assert r.status_code == 400 and r.headers["cache-control"] == NO_STORE, q


def test_scan_routes_are_no_store(rec_rig):
    answers = [rec_rig.client.get("/api/scan/state"), rec_rig.client.get("/api/scan/state?x=1"),
               rec_rig.client.post("/ui/scan", data={"action": "start"}),
               rec_rig.post("confirm", ack=TOKEN, answer=HELD_ID)]
    rec_rig.launcher.answer = json.dumps(ask_obj(TOKEN)).encode()
    answers.append(rec_rig.post("start"))
    answers.append(rec_rig.post("start"))               # 409 running, or accepted once the first is read
    answers.append(rec_rig.client.get("/api/scan/state"))
    for r in answers:
        assert r.headers["cache-control"] == NO_STORE, (r.status_code, r.text)
    assert {r.status_code for r in answers} >= {200, 400, 403, 409, 202}


def test_an_os_error_on_start_is_a_500_never_cached(rec_rig, monkeypatch):
    """Pen xhigh R3 item 3: start_quickstart raising an OS error is a 500 with no-store, and the
    error's own text (a path) is not in it."""
    def broken(*args, **kwargs):
        raise OSError(28, "No space left on device (test)", "/runs/.quickstart/x.pid")

    monkeypatch.setattr(rec_rig.manager, "start_quickstart", broken)
    r = rec_rig.post("start")
    assert r.status_code == 500 and r.headers["cache-control"] == NO_STORE
    assert r.json()["error"] == "failed" and "quickstart" not in r.text
    assert rec_rig.launcher.calls == []


def test_a_busy_marker_that_cannot_be_written_is_a_500_and_no_child(qs_rig, tmp_path, monkeypatch):
    """3310e85 concern 2 through the route: the real start_quickstart fails closed, the page gets a
    500 with no-store and no path, the child is gone and the slot is free."""
    def no_marker(path, pid):
        raise OSError(28, "No space left on device (test)", str(path))

    qs_rig.launcher.env["FAKE_QS_HOLD"] = str(tmp_path / "never")
    monkeypatch.setattr(qs_rig.manager, "_write_marker", no_marker)
    r = qs_rig.post("start")
    assert r.status_code == 500 and r.headers["cache-control"] == NO_STORE
    assert r.json()["error"] == "failed" and "quickstart" not in r.text
    assert len(qs_rig.launcher.procs) == 1 and qs_rig.launcher.procs[0].poll() is not None
    assert qs_rig.manager.running_run() is None and qs_rig.manager.last_answer is None


# --- the state route's answer as it is sent (T3 xhigh MINOR-1, MINOR-3, NIT-1, NIT-3) ------------

def _refuse_constant(name):
    raise ValueError(f"not strict JSON: {name}")


def strict(r) -> dict:
    return json.loads(r.text, parse_constant=_refuse_constant)


def raw_client(rig: Rig) -> TestClient:
    """A client that gets the 500 a handler's exception becomes, as the page would, not the exception."""
    return TestClient(rig.app, base_url=LOOPBACK, raise_server_exceptions=False)


def nested(depth: int) -> list:
    deep: list = []
    for _ in range(depth - 1):
        deep = [deep]
    return deep


def test_state_nan_in_an_answer_is_a_strict_null(rec_rig):
    hold(rec_rig, dict(ask_obj(TOKEN), proposal={"x": float("nan"), "y": float("inf"), "z": 1}))
    r = rec_rig.client.get("/api/scan/state")
    assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE
    s = strict(r)
    assert s["answer"]["proposal"] == {"x": None, "y": None, "z": 1} and s["log_tail"] is None
    assert s["answer_id"] == HELD_ID


def test_state_an_answer_strict_json_refuses_is_not_shown(rec_rig):
    hold(rec_rig, dict(ask_obj(TOKEN), proposal={1, 2}))      # a value json cannot carry at all
    r = rec_rig.client.get("/api/scan/state")
    assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE
    s = strict(r)
    assert (s["phase"], s["answer"], s["log_tail"], s["answer_id"]) == ("answered", None, NOT_SHOWN, HELD_ID)


def test_state_answer_with_a_lone_surrogate_is_not_shown(rec_rig):
    """What the engine's json.dumps prints for an os.fsdecode'd non-UTF-8 path: strict JSON passes it, the
    UTF-8 encode of the body does not. A 200 with no-store and NOT_SHOWN, never a 500."""
    hold(rec_rig, dict(ask_obj(TOKEN), refusals=["scan: [Errno 2] No such file or directory: '/x/\udcff'"]))
    r = raw_client(rec_rig).get("/api/scan/state")
    assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE, (r.status_code, r.text[:80])
    s = strict(r)
    assert (s["answer"], s["log_tail"], s["run"], s["answer_id"]) == (None, NOT_SHOWN, None, HELD_ID)
    hold(rec_rig, dict(ask_obj(TOKEN), site="net-\udcff"))       # the site the answer names: held as said
    r = raw_client(rec_rig).get("/api/scan/state")
    assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE, (r.status_code, r.text[:80])
    s = strict(r)
    assert (s["phase"], s["site"], s["answer"], s["log_tail"], s["answer_id"]) == ("answered", None, None, NOT_SHOWN, HELD_ID)


def test_state_a_run_borne_surrogate_drops_the_run_and_keeps_the_answer(rec_rig, roots):
    """T3 high NIT-1: a run.json whose `started` holds a lone surrogate (json.loads makes one from a \\udcff
    escape) fails the body's encode; the run is dropped first, so the held answer is still shown: a 200 with
    no-store, the answer, its id, no NOT_SHOWN, run null. Never the "stopped before answering" screen."""
    runs, _ = roots
    plant_run(runs, HELD_ID, state="done", started="2026-11-25T10:00:00\udcff")
    hold(rec_rig, dict(ask_obj(TOKEN), status="ran", site=SITE))
    r = raw_client(rec_rig).get("/api/scan/state")
    assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE, (r.status_code, r.text[:80])
    s = strict(r)
    assert (s["phase"], s["site"], s["answer_id"], s["run"], s["log_tail"]) == ("answered", SITE, HELD_ID, None, None)
    assert s["answer"]["status"] == "ran" and s["answer"]["site"] == SITE


class PhaseOnly:
    """A manager stand-in with one phase and no held answer; status reads no run."""

    def __init__(self, phase):
        self.phase, self.last_answer = phase, None

    def quickstart_phase(self) -> dict:
        return dict(self.phase)

    def status(self, site, run_id):
        return None

    def stop_needed(self):                               # NEXT 468: no dead run's Stop offered
        return None


def test_state_not_shown_is_only_said_of_an_answered_phase(rec_rig):
    """T3 high NIT-3: a `running` phase whose site cannot be encoded (a run folder's name: _run_dirs does not
    check site names) loses its site, never gains a log tail: NOT_SHOWN is said only of a held answer."""
    c = rec_rig.app.state.console
    real, c.manager = c.manager, PhaseOnly({"phase": "running", "site": "net-\udcff", "run_id": OLD_ID, "here": False})
    try:
        r = raw_client(rec_rig).get("/api/scan/state")
    finally:
        c.manager = real
    assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE, (r.status_code, r.text[:80])
    s = strict(r)
    assert (s["phase"], s["site"], s["run_id"], s["answer"], s["log_tail"], s["run"]) == ("running", None, OLD_ID, None, None, None)


def test_state_answer_one_level_inside_the_nesting_limit_is_not_shown(rec_rig):
    """The body nests the answer one level deeper than the strict check does: at the depth where the check
    passes and the body's encode fails (the reviewer's 9993), a 200 with NOT_SHOWN, never a 500. The depth is
    found here, then every depth around it is held, so the one-level window is crossed whatever the thread.
    It needs a json nesting limit that is a fixed depth, the same in every thread (3.13's C recursion counter);
    a Python whose limit is the C stack (3.14) or past the search's top is skipped, never failed (T3 high NIT-4)."""
    if sys.version_info >= (3, 14):
        pytest.skip("json's nesting limit is the thread's C stack on 3.14+, not one depth: the one-level window moves")
    lo, hi = 10, max(200_000, 20 * sys.getrecursionlimit())  # json.dumps(nested(lo)) works, nested(hi) must not
    try:
        json.dumps(nested(hi))
        pytest.skip(f"json nests {hi} deep on this Python: no nesting limit below the search's top")
    except RecursionError:
        pass
    while hi - lo > 1:
        mid = (lo + hi) // 2
        try:
            json.dumps(nested(mid))
            lo = mid
        except RecursionError:
            hi = mid
    c = raw_client(rec_rig)
    kinds = []
    for depth in range(lo - 60, lo + 60):
        rec_rig.manager.last_answer = held({"status": "ask", "rc": 2, "deep": nested(depth)})
        r = c.get("/api/scan/state")
        assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE, (depth, r.status_code, r.text[:80])
        if '"answer":{"status":"ask"' in r.text:
            kinds.append("shown")
        else:
            assert '"answer":null' in r.text and f'"log_tail":"{NOT_SHOWN}"' in r.text, depth
            kinds.append("not-shown")
    assert kinds[0] == "shown" and kinds[-1] == "not-shown"
    assert kinds == sorted(kinds, key=lambda k: k == "not-shown")        # shown, then not shown: one edge


def test_state_a_site_yml_nested_too_deep_shows_the_site_id(rec_rig, roots):
    """NIT-3: a site.yml whose YAML nests past the recursion limit is the site's id, not a 500."""
    runs, sites = roots
    plant_run(runs, HELD_ID, state="done")
    (sites / SITE).mkdir()
    (sites / SITE / "site.yml").write_text("[" * 3000 + "]" * 3000)
    hold(rec_rig, dict(ask_obj(TOKEN), status="ran", site=SITE))
    r = raw_client(rec_rig).get("/api/scan/state")
    assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE, (r.status_code, r.text[:80])
    assert strict(r)["run"]["site_name"] == SITE


def test_relative_roots_reach_both_kinds_of_child_absolute(tmp_path, monkeypatch):
    """MINOR-2: both children run from REPO_ROOT, so a relative root would be another folder to them; the
    console resolves its roots once, and every child is given the folders this console lists."""
    work = tmp_path / "elsewhere"
    (work / "rel-runs").mkdir(parents=True)
    (work / "rel-sites").mkdir()
    monkeypatch.chdir(work)
    launcher = LogRecorder()
    try:
        app = create_app(Path("rel-runs"), Path("rel-sites"), launcher=no_classic, quickstart_launcher=launcher,
                         port=8765)
        runs, sites = (work / "rel-runs").resolve(), (work / "rel-sites").resolve()
        c, m = app.state.console, app.state.manager
        assert (c.runs_root, c.sites_root, m.runs_root, m.sites_root) == (runs, sites, runs, sites)
        env = m._child_env()                             # what both kinds of child are given
        assert (env["SCAN_RUNS_DIR"], env["SCAN_SITES_DIR"]) == (str(runs), str(sites))
        m.start_quickstart("start")
        assert (launcher.envs[0]["SCAN_RUNS_DIR"], launcher.envs[0]["SCAN_SITES_DIR"]) == (str(runs), str(sites))
        assert wait_until(lambda: m.running_run() is None and m.last_answer is not None, WAIT)
    finally:
        launcher.close()


class FlipManager:
    """A manager stand-in that interleaves its two reads exactly as a click between them would (the
    reviewer's probe): `quickstart_phase` and `last_answer` hand out the next value of their own list."""

    def __init__(self, phases, helds):
        self.phases, self.helds = list(phases), list(helds)

    def quickstart_phase(self) -> dict:
        return self.phases.pop(0)

    @property
    def last_answer(self):
        return self.helds.pop(0)

    def status(self, site, run_id):
        return None

    def stop_needed(self):                               # NEXT 468: no dead run's Stop offered
        return None


def answered_phase(run_id: str) -> dict:
    return {"phase": "answered", "site": "net-a", "run_id": run_id, "here": True}


def test_phase_and_held_reads_again_until_they_agree():
    """MINOR-3: a phase naming A with B held is read again, and B is never shown under A."""
    a, b = answered_phase("A"), answered_phase("B")
    m = FlipManager([a, b], [{"run_id": "B"}, {"run_id": "B"}])
    assert web_scan_ui._phase_and_held(m) == (b, {"run_id": "B"})
    idle = {"phase": "idle", "site": None, "run_id": None, "here": False}
    m = FlipManager([a, idle], [None])                      # A answered, then nothing held: the new phase
    assert web_scan_ui._phase_and_held(m) == (idle, None)
    assert m.phases == [] and m.helds == []


def test_phase_and_held_run_out_is_not_answered_so_the_page_polls_again(rec_rig):
    """NIT-1: three calls between three read pairs: no empty "answered" (the page would stop polling on
    "stopped before answering"); a phase the page polls again on, with nothing in it."""
    phases = [answered_phase(x) for x in "ABCD"]
    m = FlipManager(phases, [{"run_id": x} for x in "BCD"])
    phase, got = web_scan_ui._phase_and_held(m)
    assert phase["phase"] == "starting" and got is None and phase["run_id"] == "D" and phase["site"] is None
    c = rec_rig.app.state.console
    real, c.manager = c.manager, FlipManager([answered_phase(x) for x in "ABCD"], [{"run_id": x} for x in "BCD"])
    try:
        r = rec_rig.client.get("/api/scan/state")
    finally:
        c.manager = real
    assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE
    s = strict(r)
    assert s["phase"] == "starting" and (s["answer"], s["answer_id"], s["log_tail"], s["run"]) == (None,) * 4
    assert s["site"] is None                                 # T3 high NIT-2: no site the page could name


# --- P2 Task 2: action=stop (spec §7.1, pins S5, S12, G1, G2) ---------------------------------------

STOP_RESULTS = ("stopped", "done", "stale", "stopping", "not_started", "not_stopped")
# r1 m2: the fixed words a stop on an unreadable tool record answers (the refusal's own way out: by hand, then a restart)
STOP_REFUSED_UNCHECKED = web_scan_ui.STOP_REFUSED.get("unchecked")


class StopSpy:
    """`stop_own` and `stop_stale_run` as the route sees them: every run id each is handed, and the
    answer (or the raise) each gives. `dead` is what the stale cleanup reports: None (nothing done),
    a report dict, or a BaseException."""

    def __init__(self, answer="stopped", dead=None):
        self.answer, self.dead, self.calls, self.cleanups = answer, dead, [], []

    def __call__(self, run_id):
        self.calls.append(run_id)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer

    def stop_stale_run(self, run_id, site=None):
        self.cleanups.append((run_id, site))
        if isinstance(self.dead, BaseException):
            raise self.dead
        return self.dead


@pytest.fixture
def stop_spy(rec_rig, monkeypatch):
    spy = StopSpy()
    monkeypatch.setattr(rec_rig.manager, "stop_own", spy)
    monkeypatch.setattr(rec_rig.manager, "stop_stale_run", spy.stop_stale_run)
    return spy


def test_stop_answers_202_only_when_stopped(rec_rig, stop_spy):
    for result in STOP_RESULTS:
        stop_spy.answer = result
        r = rec_rig.post("stop", run=HELD_ID)
        assert r.headers["cache-control"] == NO_STORE, result
        body = strict(r)
        if result in ("stopped", "done"):
            assert r.status_code == 202 and body == {"stopped": HELD_ID, "status": result}, result
        else:
            assert r.status_code == 409, result
            assert body["error"] == result and isinstance(body["detail"], str) and body["detail"], body
            assert "/" not in body["detail"]                       # plain words, never a path
    assert stop_spy.calls == [HELD_ID] * len(STOP_RESULTS)
    assert stop_spy.cleanups == [(HELD_ID, None)]         # NEXT 468: the stale answer alone cleans up
    assert rec_rig.launcher.calls == []
    stop_spy.answer = "something-new"                    # an answer the route does not know (T2 xhigh N-2)
    r = rec_rig.post("stop", run=HELD_ID)
    assert r.status_code == 409 and strict(r)["error"] == "not_stopped"
    assert stop_spy.cleanups == [(HELD_ID, None)]         # an unknown answer never cleans up


# NEXT 468 (STOP-CLEANUP-3D): when stop_own finds the engine already dead, the tested dead-engine
# cleanup runs and the answer says what it cleared; the live stop path never calls it.

CLEANED = {"cleared": 2, "already_gone": 1, "left": 0, "junk": 0, "unchecked": False}


def test_stop_stale_runs_the_dead_engine_cleanup_and_says_what_it_cleared(rec_rig, stop_spy):
    stop_spy.answer, stop_spy.dead = "stale", dict(CLEANED)
    r = rec_rig.post("stop", run=HELD_ID)
    assert r.status_code == 202 and r.headers["cache-control"] == NO_STORE
    assert strict(r) == {"stopped": HELD_ID, "status": "cleaned", "cleanup": CLEANED}
    assert stop_spy.calls == [HELD_ID] and stop_spy.cleanups == [(HELD_ID, None)]
    assert rec_rig.launcher.calls == []


def test_a_second_stop_while_the_cleanup_is_out_answers_stopping(rec_rig, stop_spy, monkeypatch):
    """r1 n2 (round 2, nit 3): while a stale cleanup still waits, another Stop is 'stopping' (the code the /ui
    knows), its own accurate words (another stop is still finishing, not "this scan is already being stopped"),
    and runs no second cleanup (r1 n1: it can never overwrite the cleanup's own `_stop_running`)."""
    stop_spy.answer = "stale"
    monkeypatch.setattr(rec_rig.manager, "stop_out", lambda: True)
    r = rec_rig.post("stop", run=HELD_ID)
    assert r.status_code == 409 and r.headers["cache-control"] == NO_STORE
    assert strict(r) == {"error": "stopping", "detail": web_scan_ui.STOP_REFUSED["stop_out"]}
    assert stop_spy.calls == [HELD_ID] and stop_spy.cleanups == []
    assert web_scan_ui.STOP_REFUSED["stop_out"] != web_scan_ui.STOP_REFUSED["stopping"]


def test_a_stop_own_that_answers_stop_out_has_its_own_words(rec_rig, stop_spy):
    """Round 2, nit 3: stop_own's answer for "another stop of this console is still out" is `stop_out`. The /ui
    keeps its known `stopping` code and gets the accurate words; no cleanup is run and nothing is signalled."""
    stop_spy.answer = "stop_out"
    r = rec_rig.post("stop", run=HELD_ID)
    assert r.status_code == 409 and r.headers["cache-control"] == NO_STORE
    assert strict(r) == {"error": "stopping", "detail": web_scan_ui.STOP_REFUSED["stop_out"]}
    assert stop_spy.cleanups == []


def test_round2_c3_a_stop_without_the_offers_site_never_cleans(rec_rig, roots, fake_proc):
    """Pen ruling 5 (nit 5, probe C3) end to end: a POST made by hand without `site` cleans nothing and answers
    409 stale, even over a dead run whose group lives; the same POST with the offer's site cleans it."""
    runs, _sites = roots
    run_dir = plant_run(runs, OLD_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    plant_pgids(run_dir, 7201)
    seen = fake_proc(leaders={7201}, exes={7201: "/usr/bin/nmap"})
    rec_rig.manager._stop_needed = {"site": SITE, "run_id": OLD_ID}
    r = rec_rig.post("stop", run=OLD_ID)                      # no site: a page cached before n6, or a hand POST
    assert r.status_code == 409 and strict(r)["error"] == "stale"
    assert seen.killed == [] and RunState.load(run_dir).state == "running"
    rec_rig.manager._stop_needed = {"site": SITE, "run_id": OLD_ID}
    r = rec_rig.post("stop", run=OLD_ID, site=SITE)
    assert r.status_code == 202 and strict(r)["status"] == "cleaned"
    assert seen.killed == [7201] and RunState.load(run_dir).state == "stopped"


def test_round2_p4_a_hand_stop_on_an_unidentifiable_engine_answers_unchecked_with_its_words(rec_rig, roots, fake_proc,
                                                                                          monkeypatch):
    """Pen ruling 2 (nit 2, probe P4) end to end: a run whose engine.pid names a live pid it cannot identify, no
    group left, gets 409 `unchecked` with words naming the engine's identity (not only the tool record); nothing
    is killed or rewritten."""
    runs, _sites = roots
    pid = 9998                                           # a live pid of the box, not init, not this console's or its parent's
    real_alive = manager_module._pid_alive
    monkeypatch.setattr(manager_module, "_pid_alive", lambda p: p == pid or real_alive(p))
    run_dir = plant_run(runs, OLD_ID, state="running", tools=RUN_TOOLS, pid=pid,
                        stages={"discover": StageState(state="running", started=STARTED)})
    plant_pgids(run_dir, 7202)                                # recorded, no process leads it now
    seen = fake_proc(leaders=set(), exes={}, argvs={})        # the live engine pid's argv: unreadable
    rec_rig.manager._stop_needed = {"site": SITE, "run_id": OLD_ID}
    r = rec_rig.post("stop", run=OLD_ID, site=SITE)
    body = strict(r)
    assert r.status_code == 409 and body["error"] == "unchecked"
    assert body["detail"] == web_scan_ui.STOP_REFUSED["unchecked"]
    assert "identity" in body["detail"] and "engine.pid" in body["detail"] and "tool record" in body["detail"]
    assert seen.killed == [] and RunState.load(run_dir).state == "running"


def test_stop_passes_the_offers_own_site_to_the_cleanup(rec_rig, stop_spy):
    """r1 n6: the offered Stop carries the site it names, and the cleanup is told it: a run id armed
    for another site between two draws is never the one this click acts on."""
    stop_spy.answer, stop_spy.dead = "stale", dict(CLEANED)
    r = rec_rig.post("stop", run=HELD_ID, site=SITE)
    assert r.status_code == 202 and strict(r)["status"] == "cleaned"
    assert stop_spy.calls == [HELD_ID] and stop_spy.cleanups == [(HELD_ID, SITE)]


def test_stop_stale_with_nothing_left_answers_nothing_was_running(rec_rig, stop_spy):
    stop_spy.answer = "stale"
    stop_spy.dead = {"cleared": 0, "already_gone": 2, "left": 0, "junk": 0, "unchecked": False}
    r = rec_rig.post("stop", run=HELD_ID)
    assert r.status_code == 202 and r.headers["cache-control"] == NO_STORE
    assert strict(r) == {"stopped": HELD_ID, "status": "nothing",
                         "cleanup": {"cleared": 0, "already_gone": 2, "left": 0, "junk": 0, "unchecked": False}}


def test_stop_stale_with_a_group_left_fails_closed(rec_rig, stop_spy):
    """A group the cleanup could not stop never reads as stopped: 409 not_stopped, the same fixed
    sentence a failed stop gives, and the report says what is left."""
    stop_spy.answer = "stale"
    stop_spy.dead = {"cleared": 1, "already_gone": 0, "left": 1, "junk": 0, "unchecked": False}
    r = rec_rig.post("stop", run=HELD_ID)
    body = strict(r)
    assert r.status_code == 409 and r.headers["cache-control"] == NO_STORE
    assert body["error"] == "not_stopped" and "/" not in body["detail"]
    assert body["cleanup"] == {"cleared": 1, "already_gone": 0, "left": 1, "junk": 0, "unchecked": False}


# r1 m2 (pen ruling): a cleanup that could not read the run's tool record is never "nothing" or "cleaned": 409 `unchecked`
# with fixed words, and anything the route cannot read as a whole, checked report is refused too (allow-only)
@pytest.mark.parametrize("dead", [
    {"cleared": 0, "already_gone": 0, "left": 0, "junk": 0, "unchecked": True},
    {"cleared": 1, "already_gone": 0, "left": 0, "junk": 1, "unchecked": False},      # a line that names no group
    {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0},                          # no word on the record: unchecked
    {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0, "unchecked": "no"},
    {"cleared": 1, "already_gone": 0, "left": 0, "junk": "0", "unchecked": False},
    {"cleared": 1, "already_gone": 0, "junk": 0, "unchecked": False},                 # no `left`
    {"cleared": 1, "already_gone": 0, "left": True, "junk": 0, "unchecked": False},
], ids=["unchecked", "junk", "no-word", "word-not-bool", "junk-not-int", "no-left", "left-bool"])
def test_stop_stale_on_a_record_that_cannot_be_read_is_never_202(dead, rec_rig, stop_spy):
    stop_spy.answer, stop_spy.dead = "stale", dead
    r = rec_rig.post("stop", run=HELD_ID)
    body = strict(r)
    assert r.status_code == 409 and r.headers["cache-control"] == NO_STORE, body
    assert body["error"] in ("unchecked", "not_stopped") and "/" not in body["detail"], body
    if dead.get("unchecked") is True or dead.get("junk") == 1:
        assert body["error"] == "unchecked" and body["detail"] == STOP_REFUSED_UNCHECKED, body
    assert rec_rig.launcher.calls == []


@pytest.mark.parametrize("result", ["stopped", "done", "stopping", "not_started", "not_stopped",
                                    "something-new"])
def test_a_live_stop_answer_never_runs_the_dead_engine_cleanup(result, rec_rig, stop_spy):
    """No change to the live-engine Stop path: the cleanup is reached on the "stale" answer only."""
    stop_spy.answer, stop_spy.dead = result, dict(CLEANED)
    rec_rig.post("stop", run=HELD_ID)
    assert stop_spy.cleanups == []


def test_a_stop_own_that_raises_never_runs_the_dead_engine_cleanup(rec_rig, stop_spy):
    stop_spy.answer, stop_spy.dead = RuntimeError("boom"), dict(CLEANED)
    rec_rig.post("stop", run=HELD_ID)
    assert stop_spy.cleanups == []


def test_a_cleanup_that_raises_fails_closed(rec_rig, stop_spy):
    stop_spy.answer, stop_spy.dead = "stale", OSError("/data/private/run")
    r = rec_rig.post("stop", run=HELD_ID)
    body = strict(r)
    assert r.status_code == 409 and r.headers["cache-control"] == NO_STORE
    assert body["error"] == "not_stopped" and "/data" not in body["detail"]


def test_next468_a_refused_start_offers_the_stop_for_that_run_and_it_clears_it(rec_rig, roots, fake_proc):
    """468-BLOCK-3D end to end (pen 3 Dec): a dead engine's recorded group refuses a start; the refusal names
    the earlier scan; the state route offers its Stop (stop_ready); that Stop (the same POST) kills the group
    and marks the run stopped; then a start is accepted."""
    runs, _sites = roots
    run_dir = plant_run(runs, OLD_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    plant_pgids(run_dir, 7001)
    seen = fake_proc(leaders={7001}, exes={7001: "/usr/bin/nmap"})
    r = rec_rig.post("start")
    body = strict(r)
    assert r.status_code == 409 and body["error"] == "running"
    assert (body["site"], body["run_id"]) == (SITE, OLD_ID)
    assert body["detail"] == manager_module.DEAD_RUN_LEFT_RUNNING
    s = rec_rig.state()
    assert s["phase"] == "idle"                          # no live run: the Stop is offered for the dead one
    assert s["stop_ready"] == {"site": SITE, "run_id": OLD_ID}
    assert rec_rig.launcher.calls == []
    r = rec_rig.post("stop", run=OLD_ID, site=SITE)      # the same Stop POST, carrying the offer's site (round 2 nit 5)
    assert r.status_code == 202 and r.headers["cache-control"] == NO_STORE
    assert strict(r) == {"stopped": OLD_ID, "status": "cleaned",
                         "cleanup": {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0, "unchecked": False}}
    assert seen.killed == [7001]
    assert rec_rig.state()["stop_ready"] is None         # the run is stopped: no Stop offered
    r = rec_rig.post("start")                            # and a start is accepted now
    assert r.status_code == 202 and "run_id" in strict(r)


@pytest.mark.parametrize("breaking", ["no-mapping", "pgids-junk"])
def test_next468_r1_a_stop_on_an_unreadable_record_refuses_and_keeps_the_block(breaking, rec_rig, roots, fake_proc):
    """r1 m2 (reviewer probe r2) end to end: a dead run whose tool record cannot be read refuses the start with the
    cannot-be-checked words and offers no Stop; a by-hand POST stop for it has no offer to name, so it answers 409
    `stale` (round 2 nit 5: never a guessed folder), kills nothing, and the next start is still refused (never 202
    "nothing", never lifted on a claim nobody checked)."""
    runs, _sites = roots
    run_dir = plant_run(runs, OLD_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    plant_pgids(run_dir, 7101)
    if breaking == "no-mapping":
        doc = json.loads((run_dir / "run.json").read_text())
        doc["tools"] = ["x"]
        (run_dir / "run.json").write_text(json.dumps(doc))
    else:
        with open(run_dir / "tool-pgids", "a") as pgids:
            pgids.write("71027103x\n")
    seen = fake_proc(leaders={7101}, exes={7101: "/usr/bin/nmap"})
    r = rec_rig.post("start")
    body = strict(r)
    assert r.status_code == 409 and body["detail"] == manager_module.DEAD_RUN_UNCHECKED
    assert (body["site"], body["run_id"]) == (SITE, OLD_ID)
    assert rec_rig.state()["stop_ready"] is None
    r = rec_rig.post("stop", run=OLD_ID, site=SITE)      # the shipped client sends the site; no offer names this run
    body = strict(r)
    assert r.status_code == 409 and body["error"] == "stale", body
    assert body["detail"] == web_scan_ui.STOP_REFUSED["stale"]
    assert seen.killed == []
    r = rec_rig.post("start")
    assert r.status_code == 409 and strict(r)["detail"] == manager_module.DEAD_RUN_UNCHECKED
    assert rec_rig.launcher.calls == []


def test_stop_without_a_manager_is_503(rec_rig):
    c = rec_rig.app.state.console
    manager, c.manager = c.manager, None
    try:
        r = rec_rig.post("stop", run=HELD_ID)
    finally:
        c.manager = manager
    assert r.status_code == 503 and r.headers["cache-control"] == NO_STORE
    assert isinstance(strict(r), dict)


def test_stop_fails_closed_on_an_exception(rec_rig, stop_spy):
    for exc in (PermissionError("x"), OSError("/data/secret/path"), RuntimeError("boom")):
        stop_spy.answer = exc
        r = rec_rig.post("stop", run=HELD_ID)
        assert r.status_code == 409 and r.headers["cache-control"] == NO_STORE, type(exc)
        body = strict(r)
        assert body["error"] == "not_stopped" and "/data" not in body["detail"], body


def test_stop_without_token_is_403_and_never_calls_stop_own(rec_rig, stop_spy):
    for token in (None, "", "not-the-token"):
        data = {"token": token, "action": "stop", "run": HELD_ID}
        r = rec_rig.client.post("/ui/scan", data={k: v for k, v in data.items() if v is not None})
        assert r.status_code == 403 and r.headers["cache-control"] == NO_STORE, token
    assert stop_spy.calls == [] and stop_spy.cleanups == []


def test_stop_with_any_other_field_is_refused(rec_rig, stop_spy):
    # `site` is the offered Stop's own field since r1 n6 (pinned above); every other click field is refused
    for field in ("ack", "cidr", "answer"):
        r = rec_rig.post("stop", run=HELD_ID, **{field: "x"})
        assert r.status_code == 400 and r.headers["cache-control"] == NO_STORE, field
        body = strict(r)
        assert body["error"] == "fields" and isinstance(body["detail"], str), body
    assert stop_spy.calls == [] and stop_spy.cleanups == []


def test_stop_needs_a_run_field(rec_rig, stop_spy):
    for run in (None, ""):
        r = rec_rig.post("stop", run=run)
        assert r.status_code == 409 and strict(r)["error"] == "stale", run
        assert r.headers["cache-control"] == NO_STORE
    assert stop_spy.calls == [] and stop_spy.cleanups == []
    odd = " 20261112_150000-2 "                                    # passed through verbatim
    stop_spy.answer = "stale"                                      # NEXT 468: the stale answer's cleanup gets it too
    rec_rig.post("stop", run=odd)
    assert stop_spy.calls == [odd] and stop_spy.cleanups == [(odd, None)]


def test_stop_on_the_lan_app(lan_client, rec_rig, stop_spy, monkeypatch):
    lan_spy = StopSpy()                                  # the LAN app's own manager (T2 xhigh N-3)
    monkeypatch.setattr(lan_client.app.state.manager, "stop_own", lan_spy)
    r = lan_client.post("/ui/scan", data={"action": "stop", "run": HELD_ID})
    assert r.status_code == 403
    assert lan_spy.calls == []
    assert not any(p for p in LAN_ROUTE_PATTERNS if "scan" in p)
    c = rec_rig.app.state.console
    c.readonly = True                                    # the handler's own guard, by a direct call
    try:
        r = rec_rig.post("stop", run=HELD_ID)
    finally:
        c.readonly = False
    assert r.status_code == 404 and r.headers["cache-control"] == NO_STORE
    assert stop_spy.calls == []


def test_state_carries_kind_stoppable_stopping_stop_failed_stop_phase(rec_rig):
    c = rec_rig.app.state.console
    real = c.manager
    phases = [
        {"phase": "running", "site": None, "run_id": OLD_ID, "here": True, "kind": "quickstart",
         "stoppable": True, "stopping": False, "stop_failed": False, "stop_phase": None},
        {"phase": "running", "site": None, "run_id": OLD_ID, "here": True, "kind": "classic",
         "stoppable": True, "stopping": True, "stop_failed": False, "stop_phase": "finishing_report"},
        {"phase": "running", "site": None, "run_id": OLD_ID, "here": True, "kind": "quickstart",
         "stoppable": False, "stopping": True, "stop_failed": True, "stop_phase": "signalled"},
        {"phase": "running", "site": None, "run_id": OLD_ID, "here": False, "kind": None,
         "stoppable": False, "stopping": False, "stop_failed": False, "stop_phase": None},
    ]
    try:
        for phase in phases:
            c.manager = PhaseOnly(phase)
            s = rec_rig.state()
            assert set(s) == STATE_KEYS
            assert {k: s[k] for k in STOP_KEYS} == {k: phase[k] for k in STOP_KEYS}, phase
        c.manager = PhaseOnly({"phase": "idle", "site": None, "run_id": None, "here": False})
        s = rec_rig.state()                                 # a phase without the fields: the safe values
        assert {k: s[k] for k in STOP_KEYS} == {"kind": None, "stoppable": False, "stopping": False,
                                                "stop_failed": False, "stop_phase": None}
        assert s["stop_note"] is None
        # a failed stop's tool that cannot be checked (O-1): the sentence is carried as it is (N-5)
        c.manager = PhaseOnly({"phase": "idle", "site": None, "run_id": None, "here": False, "kind": "classic",
                               "stoppable": False, "stopping": False, "stop_failed": True, "stop_phase": None,
                               "stop_note": manager_module.TOOLS_UNCHECKED})
        s = rec_rig.state()
        assert (s["stop_failed"], s["stop_note"]) == (True, manager_module.TOOLS_UNCHECKED)
    finally:
        c.manager = real


def test_next201_edge_the_state_names_a_failed_stops_run_only_while_stop_failed(rec_rig):
    """NEXT 201 edge (review c2692660 SHOULD-1): stop_failed_run is the record's key while stop_failed is True; for this console's
    own running slot whose stop failed it is that slot's site/run id; else (here not True, no failed stop, no site) null."""
    c = rec_rig.app.state.console
    real = c.manager
    run = {"phase": "running", "site": SITE, "run_id": OLD_ID, "kind": "quickstart", "stoppable": False, "stopping": True,
           "stop_phase": "signalled"}
    cases = [
        ({**run, "here": True, "stop_failed": True}, f"{SITE}/{OLD_ID}"),                 # this console's slot, its stop failed
        ({**run, "here": False, "stop_failed": True}, None),                              # an outside run, no record key
        ({**run, "here": True, "stop_failed": False}, None),                              # no failed stop
        ({**run, "here": True, "stop_failed": True, "site": None}, None),                 # no site
        ({**run, "here": True, "stop_failed": False, "stop_failed_run": "x/y"}, None),    # a key without a failed stop
        ({"phase": "idle", "site": None, "run_id": None, "here": False, "kind": "classic", "stoppable": False, "stopping": False,
          "stop_failed": True, "stop_phase": None, "stop_note": manager_module.TOOL_LEFT_RUNNING, "stop_failed_run": f"{SITE}/{OLD_ID}"},
         f"{SITE}/{OLD_ID}"),                                                             # the record's own key
    ]
    try:
        for phase, want in cases:
            c.manager = PhaseOnly(phase)
            s = rec_rig.state()
            assert set(s) == STATE_KEYS and s["stop_failed_run"] == want, phase
            assert s["stop_failed"] is (phase["stop_failed"] is True)                     # the flag never depends on the key
    finally:
        c.manager = real


def test_a_start_while_a_stop_finishes_says_so(qs_rig, monkeypatch):
    """N-1 (P2-FIX2-RULINGS-26N): in the ~2.5 s a stop still finishes after its engine has exited, a
    start is a 409 that names the run and says a stop is finishing, never the generic refusal."""
    def finishing(*a, **kw):
        raise manager_module.StopFinishing(SITE, OLD_ID)
    monkeypatch.setattr(qs_rig.manager, "start_quickstart", finishing)
    r = qs_rig.post("start")
    assert r.status_code == 409
    assert r.json() == {"error": "running", "site": SITE, "run_id": OLD_ID,
                        "detail": manager_module.STOP_FINISHING}
    assert qs_rig.launcher.calls == []


# ---------- item 9 (pen 28 Nov): a busy start says a plain line the page shows, worded as the classic route words it ----------
@pytest.mark.parametrize("exc, line", [
    (manager_module.SlotBusy(), "another console's scan is starting: one scan at a time"),
    (manager_module.RunInProgress(None, None, False), "another console's scan is starting: one scan at a time"),
    (manager_module.RunInProgress(None, "20261128_010000", True), "a scan is starting: one scan at a time"),
    (manager_module.RunInProgress(SITE, None, True), "a scan is starting: one scan at a time"),
    (manager_module.RunInProgress(SITE, OLD_ID, False), f"site {SITE} is already running run {OLD_ID}: one scan at a time"),
], ids=["slot-busy", "no-names-elsewhere", "no-site-here", "no-run-here", "named"])
def test_item9_a_busy_start_carries_one_plain_line(qs_rig, monkeypatch, exc, line):
    def busy(*a, **kw):
        raise exc
    monkeypatch.setattr(qs_rig.manager, "start_quickstart", busy)
    r = qs_rig.post("start")
    assert r.status_code == 409
    assert r.json() == {"error": "running", "site": exc.site, "run_id": exc.run_id, "detail": line}
    assert "None" not in r.json()["detail"]                    # never "site None is already running"
    assert qs_rig.launcher.calls == []


def test_item9_the_busy_line_is_the_classic_route_s_wording():
    import inspect
    from app import web_scans
    src = inspect.getsource(web_scan_ui.scan)
    assert "known = exc.site is not None and exc.run_id is not None" in src
    assert "line = str(exc) if known else A_SCAN_STARTING if exc.here is True else ANOTHER_CONSOLE" in src
    assert '"detail": line})' in src
    assert web_scan_ui.A_SCAN_STARTING is web_scans.A_SCAN_STARTING and web_scan_ui.ANOTHER_CONSOLE is web_scans.ANOTHER_CONSOLE
    classic = inspect.getsource(web_scans.create_scan)
    assert "errors.append(A_SCAN_STARTING if exc.here is True else ANOTHER_CONSOLE)" in classic   # the same rule, both routes


# --- Cancel on a proposal (Scan #34, SAFETY) --------------------------------------------------------

def test_cancel_drops_the_held_ask_or_choose_it_names_and_launches_nothing(rec_rig):
    """Cancel used to be a link only: the ask stayed held and Scan reopened on Confirm. It now drops the held proposal, by the
    answer id the page showed, so the state reads idle (the start screen); nothing is launched or signalled."""
    for obj in (ask_obj(TOKEN), choose_obj([]), ask_obj(cover=[{"site": "acme"}])):
        hold(rec_rig, obj)
        assert rec_rig.state()["phase"] == "answered"
        r = rec_rig.post("cancel", answer=HELD_ID)
        assert r.status_code == 200 and r.headers["cache-control"] == NO_STORE, r.text
        assert strict(r) == {"cancelled": HELD_ID}
        s = rec_rig.state()
        assert s["phase"] == "idle" and s["answer"] is None and rec_rig.manager.last_answer is None
    assert rec_rig.launcher.calls == []


def test_cancel_of_anything_else_is_stale_and_changes_nothing(rec_rig):
    ran = {"status": "ran", "rc": 0, "site": SYNTH_SITE, "run_id": "20261112_140500", "run_dir": "x", "report": None}
    refused = {"status": "refused", "rc": 2, "site": None, "refusals": ["no"]}
    cases = [(ask_obj(TOKEN), OLD_ID), (ask_obj(TOKEN), None), (ask_obj(TOKEN), ""), (ran, HELD_ID), (refused, HELD_ID),
             (None, HELD_ID)]                                       # another id, none, a result, a refusal, no object
    for obj, answer in cases:
        hold(rec_rig, obj)
        before = rec_rig.manager.last_answer
        r = rec_rig.post("cancel", answer=answer)
        assert r.status_code == 409 and strict(r) == {"error": "stale", "detail": STALE_SCREEN}, (obj, answer)
        assert rec_rig.manager.last_answer is before
    rec_rig.manager.last_answer = None                              # nothing held at all
    r = rec_rig.post("cancel", answer=HELD_ID)
    assert r.status_code == 409 and strict(r)["error"] == "stale"
    assert rec_rig.launcher.calls == []


def test_cancel_takes_only_the_answer_field_and_the_token(rec_rig):
    hold(rec_rig, ask_obj(TOKEN))
    for field in ("ack", "cidr", "site", "run"):
        r = rec_rig.post("cancel", answer=HELD_ID, **{field: "x"})
        assert r.status_code == 400 and strict(r)["error"] == "fields", field
    for token in (None, "", "not-the-token"):
        data = {"token": token, "action": "cancel", "answer": HELD_ID}
        r = rec_rig.client.post("/ui/scan", data={k: v for k, v in data.items() if v is not None})
        assert r.status_code == 403, token
    assert rec_rig.manager.last_answer is not None and rec_rig.state()["phase"] == "answered"
    assert rec_rig.launcher.calls == []


def test_cancel_while_a_call_is_under_way_is_stale(rec_rig):
    """A held ask with a call under way (a click raced the Cancel): the call's answer replaces it anyway, so Cancel touches nothing."""
    hold(rec_rig, ask_obj(TOKEN))
    m = rec_rig.manager
    m._active = {"kind": "quickstart", "run_id": "20261112_141000"}
    try:
        r = rec_rig.post("cancel", answer=HELD_ID)
    finally:
        m._active = None
    assert r.status_code == 409 and m.last_answer is not None

