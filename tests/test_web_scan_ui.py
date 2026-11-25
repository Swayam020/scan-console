"""app/web_scan_ui.py: the one-click scan routes, `POST /ui/scan` and `GET /api/scan/state` (P3 Task 3,
spec §5.2). Loopback only: the LAN app refuses the POST (ReadOnlyLan, 403) and 404s the state (not on
the allow-list). Every click is checked by the manager against the answer it holds, by its answer id
(P3-ANSWER-BIND-25N) and its screen token; a click that does not match is a 409 and nothing starts.

Every child is a fake (P3-C2-25N): tests/fake_quickstart.py through tests/test_manager_quickstart.py's
QsLauncher, or its Recorder (a child that exits at once, the answer written by the test). The classic
launcher is one that refuses to be called. Synthetic data only (RFC 5737 ranges)."""
import json
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.manager import CHOOSE_A_LISTED_SITE, STALE_SCREEN
from app.security import LAN_ROUTE_PATTERNS
from test_manager import SITE, plant_run, wait_until
from test_manager_quickstart import (ACME_ACK, BETA_ACK, HELD_ID, NET, OLD_ID, OTHER, STALE, THIRD,  # noqa: F401
                                     TOKEN, Plants, QsLauncher, Recorder, ask_obj, choose_obj, cover_obj,
                                     held, plants, removes)

LOOPBACK = "http://127.0.0.1:8765"
LAN_ADDR = "192.0.2.50"
LAN_PW = "pw"
ACTIONS = ("start", "confirm", "choose", "use_site", "new_site")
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
    assert again.json() == {"error": "running", "site": None, "run_id": run_id}
    assert len(qs_rig.launcher.calls) == 1
    gate.touch()
    assert qs_rig.wait_phase("answered")["answer"]["status"] == "ask"


def test_readonly_console_and_no_manager(rec_rig):
    """Belt and braces behind the middleware: a read-only console 404s, a console with no manager 503s."""
    c = rec_rig.app.state.console
    c.readonly = True
    r = rec_rig.post("start")
    assert r.status_code == 404 and r.headers["cache-control"] == NO_STORE
    c.readonly = False
    manager, c.manager = c.manager, None
    r = rec_rig.post("start")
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

STATE_KEYS = {"phase", "site", "run_id", "here", "answer", "answer_id", "log_tail", "run"}
RUN_KEYS = {"state", "step", "steps", "started", "elapsed_s", "site_name"}


def test_state_phases_on_the_fake_engine(qs_rig, roots, tmp_path, lan_client):
    runs, _sites = roots
    idle = qs_rig.state()
    assert set(idle) == STATE_KEYS
    assert idle == {"phase": "idle", "site": None, "run_id": None, "here": False, "answer": None,
                    "answer_id": None, "log_tail": None, "run": None}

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

    r = qs_rig.post("confirm", ack=ask["answer"]["screen"]["token"], answer=ask["answer_id"])
    assert r.status_code == 202, r.text
    run_id = r.json()["run_id"]
    running = qs_rig.wait_phase("running")
    assert (running["site"], running["run_id"], running["here"]) == (site, run_id, True)
    assert running["answer"] is None and running["answer_id"] is None
    assert set(running["run"]) == RUN_KEYS
    assert running["run"]["state"] == "running" and running["run"]["site_name"]
    assert 1 <= running["run"]["step"] <= running["run"]["steps"] == 2
    assert lan_client.get("/api/scan/state").status_code == 404
    assert qs_rig.manager.stop(site, run_id)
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
    assert ran["run"]["state"] == "done" and ran["run"]["step"] == ran["run"]["steps"] == 2
    assert (runs / site / done_id / "run.json").is_file()


def test_state_answer_with_no_object_shows_the_log_tail(rec_rig):
    rec_rig.launcher.answer = b""
    run_id = rec_rig.post("start").json()["run_id"]
    s = rec_rig.wait_phase("answered")
    assert (s["answer"], s["answer_id"], s["run_id"]) == (None, run_id, run_id)
    assert isinstance(s["log_tail"], str) and s["log_tail"]


def test_state_shows_a_run_started_elsewhere(roots, plants):
    runs, _sites = roots
    launcher = LogRecorder()
    rig = Rig(create_app(*roots, launcher=no_classic, quickstart_launcher=launcher, port=8765), launcher)
    try:
        engine = plants.module_form()
        plant_run(runs, OLD_ID, state="running", pid=engine.pid)
        s = rig.state()
        assert (s["phase"], s["site"], s["run_id"], s["here"]) == ("running", SITE, OLD_ID, False)
        assert s["run"]["state"] == "running" and s["run"]["site_name"] == SITE   # no site.yml: the id
        assert s["run"]["steps"] == 1 and s["run"]["step"] == 1
        r = rig.post("start")
        assert r.status_code == 409 and r.json() == {"error": "running", "site": SITE, "run_id": OLD_ID}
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
