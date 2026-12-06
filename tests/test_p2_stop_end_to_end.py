"""P2 Task 2: Stop end to end (spec §8 E2E, M-9): the app as `create_app` builds it, `POST /ui/scan
action=stop` with the run id the state route gave, over the fake engines of both kinds (a classic run
through tests/fake_engine.py, a quickstart call through tests/fake_quickstart.py). Signals are counted
at the sender, one layer (the `sent` fixture of tests/test_manager_stop_own.py). Synthetic data only
(RFC 5737), no network, no real scan."""
import json
import threading
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from test_manager import Harness, request, runs_root, wait_until  # noqa: F401
from test_manager_quickstart import NET, QsLauncher
from test_manager_stop_own import in_thread, sent, sigints, tool_recorded  # noqa: F401

KINDS = pytest.mark.parametrize("kind", ["classic", "quickstart"])
LOOPBACK = "http://127.0.0.1:8765"
WAIT = 30.0


class Rig:
    """One app over one runs root: a classic launcher (the fake engine) and a quickstart launcher."""

    def __init__(self, tmp_path, runs_root, kind: str):
        sites = tmp_path / "sites"
        sites.mkdir()
        net = tmp_path / "net.json"
        net.write_text(json.dumps(NET))
        self.kind, self.runs = kind, runs_root
        self.classic = Harness(runs_root)
        self.qs = QsLauncher(net)
        self.app = create_app(runs_root, sites, launcher=self.classic, quickstart_launcher=self.qs, port=8765)
        self.manager.stop_grace = 1.0
        self.client = self.new_client()

    def new_client(self) -> TestClient:
        return TestClient(self.app, base_url=LOOPBACK)

    @property
    def manager(self):
        return self.app.state.manager

    @property
    def token(self) -> str:
        return self.app.state.console.token

    def post(self, client=None, **data):
        return (client or self.client).post("/ui/scan", data={"token": self.token, **data})

    def state(self) -> dict:
        r = self.client.get("/api/scan/state")
        assert r.status_code == 200, r.text
        return r.json()

    def start(self, env: dict | None = None) -> SimpleNamespace:
        """This console's own run of `kind` with these fake knobs, waited on until the state says
        it can be stopped and the engine has recorded its tool in tool-pgids (NEXT 580)."""
        assert wait_until(lambda: self.manager._active is None, WAIT), "the slot is still held"
        if self.kind == "classic":
            self.classic.env = {"FAKE_RUNS": str(self.runs), **(env or {})}
            site, run_id = self.manager.start(request())
        else:
            for key in [k for k in self.qs.env if k not in ("FAKE_QS_NET", "FAKE_QS_TAG")]:
                del self.qs.env[key]
            r = self.post(action="start")
            assert r.status_code == 202, r.text
            assert wait_until(lambda: self.state()["phase"] == "answered", WAIT)
            ask = self.state()
            self.qs.env.update(env or {})
            r = self.post(action="confirm", ack=ask["answer"]["screen"]["token"], answer=ask["answer_id"])
            assert r.status_code == 202, r.text
            site, run_id = ask["answer"]["site"], r.json()["run_id"]
        assert wait_until(lambda: self.state().get("stoppable") is True, WAIT), self.state()
        # NEXT 580: same window as Own.start — stoppable says a stage started, not that the engine
        # wrote its tool down; a stop in that window could not check anything and said "stopped".
        assert wait_until(lambda: tool_recorded(self.runs / site / run_id), WAIT), \
            "the engine never recorded its tool in tool-pgids"
        s = self.state()
        assert (s["site"], s["run_id"], s["here"], s["kind"]) == (site, run_id, True, self.kind)
        return SimpleNamespace(site=site, run_id=run_id, run_dir=self.runs / site / run_id)

    def close(self):
        self.qs.close()
        self.classic.kill_all()


@pytest.fixture
def rig_of(tmp_path, runs_root):
    rigs = []

    def make(kind: str) -> Rig:
        rig = Rig(tmp_path, runs_root, kind)
        rigs.append(rig)
        return rig

    yield make
    for rig in rigs:
        rig.close()


def run_state(run_dir) -> str:
    return json.loads((run_dir / "run.json").read_text())["state"]


def stop_click(rig, run_id):
    """POST the run page's Stop in a thread joined on WAIT, and answer the reply: a stop that never
    returns fails closed here with the state it was in, never hangs the suite to its timeout
    (NEXT 576; the M6 stop loop that never times out hangs a synchronous POST)."""
    t, out = in_thread(lambda: rig.post(action="stop", run=run_id))
    t.join(WAIT)
    assert not t.is_alive(), f"the stop never came back: state {rig.state()}"
    assert out, f"the stop raised, no reply: {out.error!r}; state {rig.state()}"
    return out[0]


@KINDS
def test_stop_from_the_route(kind, rig_of, sent):
    rig = rig_of(kind)
    run = rig.start()
    r = stop_click(rig, rig.state()["run_id"])
    assert r.status_code == 202, r.text
    assert r.json() == {"stopped": run.run_id, "status": "stopped"}
    assert r.headers["cache-control"] == "no-store"
    assert run_state(run.run_dir) == "stopped"
    assert len(sigints(sent)) == 1
    again = rig.start()                                   # the console takes the next scan
    assert again.run_id != run.run_id
    assert stop_click(rig, again.run_id).status_code == 202


@KINDS
def test_a_stale_stop_signals_nothing(kind, rig_of, sent):
    rig = rig_of(kind)
    old = rig.start()
    assert stop_click(rig, old.run_id).status_code == 202
    new = rig.start()
    sent.clear()
    r = stop_click(rig, old.run_id)                      # the old card's id, after a new run started
    assert r.status_code == 409 and r.json()["error"] == "stale", r.text
    assert sent == []
    assert run_state(new.run_dir) == "running" and rig.state()["run_id"] == new.run_id
    assert rig.manager.active() == (new.site, new.run_id)
    assert stop_click(rig, new.run_id).status_code == 202


@KINDS
def test_a_double_stop_is_one_sigint(kind, rig_of, sent):
    rig = rig_of(kind)
    run = rig.start({"FAKE_IGNORE_SIGINT": "1"})          # only the forced kill stops it
    gate = threading.Barrier(2)
    answers: list = []

    def click():
        client = rig.new_client()
        gate.wait(10)
        answers.append(rig.post(client, action="stop", run=run.run_id))

    threads = [threading.Thread(target=click, daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not any(t.is_alive() for t in threads), \
        f"a stop click never came back: answers {[r.status_code for r in answers]}"
    codes = sorted(r.status_code for r in answers)
    assert codes == [202, 409], [r.text for r in answers]
    refused = next(r for r in answers if r.status_code == 409)
    assert refused.json()["error"] == "stopping"
    assert sigints(sent) == [sigints(sent)[0]] and len(sigints(sent)) == 1
    assert run_state(run.run_dir) == "stopped"


def test_the_route_refuses_a_start_while_a_failed_stops_tool_lives(rig_of, sent, monkeypatch):
    """O-1 on the route: 409 `running` with the run and the fixed sentence; the state shows stop_failed."""
    from app.manager import TOOL_LEFT_RUNNING
    rig = rig_of("quickstart")
    run = rig.start({"FAKE_LEAVE_TOOL": "1"})
    monkeypatch.setattr(rig.manager, "_kill_tool_groups", lambda run_dir, **kw: "")
    r = stop_click(rig, run.run_id)
    assert r.status_code == 409 and r.json()["error"] == "not_stopped", r.text
    assert wait_until(lambda: rig.manager._active is None, WAIT)
    assert rig.state()["stop_failed"] is True
    r = rig.post(action="start")
    assert r.status_code == 409
    assert r.json() == {"error": "running", "site": run.site, "run_id": run.run_id, "detail": TOOL_LEFT_RUNNING}
    assert r.headers["cache-control"] == "no-store"
