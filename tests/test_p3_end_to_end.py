"""P3 "Scan this network" end to end (P3 Task 5): the routes (`POST /ui/scan`, `GET /api/scan/state`) over
the manager over tests/fake_quickstart.py, driven the way the page drives them: every click's fields
are read from the state route's answer, never typed (I7), and the POSTs are counted.

Every child is a fake (P3-C2-25N): the quickstart launcher is tests/test_manager_quickstart.py's
QsLauncher (the fake put in as argv[1], so tests/conftest.py's guard passes it), the classic launcher
one that refuses to be called. The fake's knobs (FAKE_QS_*, FAKE_FINISH) are its docstring's. The last two
tests read tests/render_kit.py, the console the rendered checks run on. Synthetic data only (RFC 5737
ranges)."""
import ast
import json
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.manager import STALE_SCREEN
from fake_quickstart import ONE_STOP, TOKEN_MISMATCH, site_key
from test_manager import wait_until
from test_manager_quickstart import NET, OTHER, QsLauncher, removes
from test_web_scan_ui import WAIT, Rig, no_classic, roots  # noqa: F401  (roots: a fixture)

REPO = Path(__file__).resolve().parents[1]
KIT = REPO / "tests" / "render_kit.py"
KEY = site_key(NET["cidr"], NET["mac"])            # the fresh network's own site, as the engine names it
CLICK_FIELDS = {"ack", "answer", "cidr", "site"}   # what a click may carry besides token and action
NEW_NET = {"cidr": OTHER, "gateway": "198.51.100.1", "mac": "02:00:5e:00:00:09"}
WRONG = "0badf00d"                                 # a well-formed token no screen showed


class Clicks(Rig):
    """The Rig, counting every POST to /ui/scan with the fields it carried."""

    def __init__(self, app, launcher, net_file: Path):
        super().__init__(app, launcher)
        self.net_file = net_file
        self.posts: list[tuple[str, dict]] = []

    def post(self, action: str, **fields):
        """One click: one POST, and at most one launch (exactly one when it is accepted, none when not)."""
        assert set(fields) <= CLICK_FIELDS, fields
        self.posts.append((action, dict(fields)))
        before = len(self.launcher.calls)
        r = super().post(action, **fields)
        assert len(self.launcher.calls) == before + (r.status_code == 202), (action, r.status_code, r.text)
        return r

    def click(self, action: str, **fields) -> str:
        """One accepted click: its run id."""
        r = self.post(action, **fields)
        assert r.status_code == 202, r.text
        return r.json()["run_id"]

    def answer_of(self, run_id: str) -> dict:
        """The state once the call `run_id` is the held answer (the phase `answered`)."""
        seen = {}

        def held():
            seen["s"] = self.state()
            return seen["s"]["phase"] == "answered" and seen["s"]["answer_id"] == run_id
        assert wait_until(held, WAIT), seen.get("s")
        return seen["s"]

    def press(self) -> dict:
        """The button: one start, its answer."""
        return self.answer_of(self.click("start"))

    def confirm(self, s: dict) -> str:
        """"I am authorised" on the screen the state route shows: its token and its answer id."""
        return self.click("confirm", ack=s["answer"]["screen"]["token"], answer=s["answer_id"])


@pytest.fixture
def e2e(tmp_path, roots):  # noqa: F811
    net = tmp_path / "net.json"
    net.write_text(json.dumps(NET))
    launcher = QsLauncher(net)
    rig = Clicks(create_app(*roots, launcher=no_classic, quickstart_launcher=launcher, port=8765),
                 launcher, net)
    yield rig
    launcher.close()


def run_folders(runs: Path) -> set[tuple[str, str]]:
    """(site, run id) of every run folder under the runs root."""
    return {(p.parent.parent.name, p.parent.name) for p in runs.glob("*/*/run.json")}


def covered(*extra: dict) -> str:
    """FAKE_QS_COVERED: two usable sites (exactly this network) and one that cannot be used."""
    return json.dumps([{"site": "acme", "allow": NET["cidr"], "display_name": "Acme HQ"},
                       {"site": "beta", "allow": NET["cidr"], "display_name": "Beta floor"},
                       {"site": "old", "allow": "192.0.2.0/25", "display_name": "Old lab"}, *extra])


# --- the fresh network and the same network again (pinned 8) ------------------------------------

def test_fresh_network_to_ran_in_three_clicks(e2e, roots):
    runs, sites = roots
    e2e.launcher.env["FAKE_FINISH"] = "1"
    ask = e2e.press()
    assert ask["answer"]["status"] == "ask" and ask["answer"]["cover"] is None
    assert ask["answer"]["site"] == ask["site"] == KEY
    assert ask["answer"]["screen"]["token"] and ask["run"] is None
    assert run_folders(runs) == set()                  # an ask scans nothing

    run_id = e2e.confirm(ask)
    phases = []

    def ran():
        s = e2e.state()
        phases.append(s["phase"])
        return s["phase"] == "answered" and s["answer_id"] == run_id
    assert wait_until(ran, WAIT), phases
    assert set(phases) <= {"starting", "running", "answered"}
    assert phases[-1] == "answered"
    done = e2e.state()
    assert done["answer"]["status"] == "ran" and done["answer"]["site"] == done["site"] == KEY
    assert done["run"]["state"] == "done" and done["run"]["step"] == done["run"]["steps"]
    assert (runs / KEY / run_id / "run.json").is_file()
    assert run_folders(runs) == {(KEY, run_id)}
    assert (sites / KEY / "site.yml").is_file()
    # the button and "I am authorised": 2 POSTs, every field read from the state route, none typed
    assert e2e.posts == [("start", {}),
                         ("confirm", {"ack": ask["answer"]["screen"]["token"], "answer": ask["answer_id"]})]
    argv = e2e.launcher.calls[-1]
    assert argv[argv.index("--i-am-authorised") + 1] == ask["answer"]["screen"]["token"]
    assert "--use-site" not in argv and "--new-site" not in argv and removes(argv) == []


def test_the_same_network_asks_every_time(e2e, roots):
    """P3-CONFIRM-25N: an acknowledged network still shows its screen on every press; nothing scans
    until "I am authorised"."""
    runs, _sites = roots
    e2e.launcher.env["FAKE_FINISH"] = "1"
    first = e2e.confirm(e2e.press())
    assert e2e.answer_of(first)["answer"]["status"] == "ran"
    assert run_folders(runs) == {(KEY, first)}

    again = e2e.press()
    assert again["answer"]["status"] == "ask" and again["answer"]["site"] == KEY
    assert again["answer"]["asked_again"] == []        # same network, same acknowledgement
    assert again["answer"]["screen"]["token"]
    assert run_folders(runs) == {(KEY, first)}         # the press alone made no run folder
    second = e2e.confirm(again)
    assert e2e.answer_of(second)["answer"]["status"] == "ran"
    assert run_folders(runs) == {(KEY, first), (KEY, second)}
    assert [a for a, _ in e2e.posts] == ["start", "confirm", "start", "confirm"]


def test_asked_again_reaches_the_state_route(e2e, roots):
    """The acknowledgement no longer matches the site's scope: the engine's reasons reach the page."""
    runs, sites = roots
    e2e.launcher.env["FAKE_FINISH"] = "1"
    first = e2e.confirm(e2e.press())
    assert e2e.answer_of(first)["answer"]["status"] == "ran"
    ack_file = sites / KEY / ".ack"
    ack = json.loads(ack_file.read_text())
    (entry,) = ack["networks"]
    entry["deny"], entry["fragile"] = ["192.0.2.128/25"], ["192.0.2.200/32"]
    ack_file.write_text(json.dumps(ack))

    s = e2e.press()
    reasons = s["answer"]["asked_again"]
    assert s["answer"]["status"] == "ask" and s["answer"]["site"] == KEY
    assert len(reasons) == 2
    assert reasons[0].startswith("192.0.2.128/25 was in scope.deny when 192.0.2.0/24 was acknowledged")
    assert reasons[1].startswith("192.0.2.200/32 was in scope.fragile when 192.0.2.0/24 was acknowledged")
    assert run_folders(runs) == {(KEY, first)}


# --- the cover ask (QSPN-LIST-25N) ----------------------------------------------------------------

def test_cover_use_scans_the_chosen_site(e2e, roots):
    runs, sites = roots
    e2e.launcher.env.update(FAKE_QS_COVERED=covered(), FAKE_FINISH="1")
    s = e2e.press()
    obj = s["answer"]
    assert obj["status"] == "ask" and obj["site"] is None and obj["screen"]["token"] is None
    assert [i["site"] for i in obj["cover"]] == ["acme", "beta", "old"]
    assert [i["use"] is None for i in obj["cover"]] == [False, False, True]
    assert obj["cover"][2]["why"] and obj["cover_new"] is not None
    assert not (sites / KEY).exists() and run_folders(runs) == set()   # nothing written, nothing scanned

    second = obj["cover"][1]
    run_id = e2e.click("use_site", site=second["site"], ack=second["use"]["token"], answer=s["answer_id"])
    done = e2e.answer_of(run_id)
    assert done["answer"]["status"] == "ran" and done["answer"]["site"] == done["site"] == "beta"
    assert run_folders(runs) == {("beta", run_id)}
    assert not (sites / KEY).exists()
    argv = e2e.launcher.calls[-1]
    assert argv[argv.index("--use-site") + 1] == "beta"
    assert argv[argv.index("--i-am-authorised") + 1] == second["use"]["token"]
    assert len(e2e.posts) == 2


def test_cover_new_site_takes_its_own_screen(e2e, roots):
    runs, sites = roots
    e2e.launcher.env.update(FAKE_QS_COVERED=covered(), FAKE_FINISH="1")
    cover = e2e.press()
    assert len(cover["answer"]["cover"]) == 3

    ask = e2e.answer_of(e2e.click("new_site", answer=cover["answer_id"]))
    obj = ask["answer"]
    assert obj["status"] == "ask" and obj["cover"] is None and obj["site"] == ask["site"] == KEY
    assert obj["site_created"] is True and obj["screen"]["token"]
    assert "--new-site" in e2e.launcher.calls[-1] and "--i-am-authorised" not in e2e.launcher.calls[-1]
    assert run_folders(runs) == set()                  # nothing scanned before the confirm

    run_id = e2e.confirm(ask)
    done = e2e.answer_of(run_id)
    assert done["answer"]["status"] == "ran" and done["answer"]["site"] == KEY
    assert run_folders(runs) == {(KEY, run_id)}
    argv = e2e.launcher.calls[-1]
    assert "--new-site" in argv and argv[argv.index("--i-am-authorised") + 1] == obj["screen"]["token"]
    assert not any((sites / name / ".ack").exists() for name in ("acme", "beta", "old"))
    assert [a for a, _ in e2e.posts] == ["start", "new_site", "confirm"]


def test_at_the_cap_there_is_no_new_site(e2e, roots):
    runs, _sites = roots
    e2e.launcher.env.update(FAKE_QS_COVERED=covered(), FAKE_QS_CAP="1")
    s = e2e.press()
    assert s["answer"]["status"] == "ask" and len(s["answer"]["cover"]) == 3
    assert s["answer"]["cover_new"] is None
    r = e2e.post("new_site", answer=s["answer_id"])
    assert r.status_code == 409 and r.json()["error"] == "stale"
    assert len(e2e.launcher.calls) == 1 and run_folders(runs) == set()
    assert e2e.state()["answer_id"] == s["answer_id"]  # the cover ask is still the one held


# --- the engine judges the token (pinned 8, Review Focus 5) --------------------------------------

def test_wrong_token_is_refused_by_the_engine_no_run_folder(e2e, roots):
    """The console's binding passed (a patched held answer), so only the engine stands between the
    token and a scan: it refuses the token and scans nothing."""
    runs, sites = roots
    ask = e2e.press()
    m = e2e.manager
    held = m.last_answer
    m.last_answer = {**held, "object": {**held["object"],
                                        "screen": {**held["object"]["screen"], "token": WRONG}}}
    run_id = e2e.click("confirm", ack=WRONG, answer=ask["answer_id"])
    assert e2e.launcher.calls[-1][-2:] == ["--i-am-authorised", WRONG]
    s = e2e.answer_of(run_id)
    obj = s["answer"]
    assert obj["status"] != "ran" and obj["rc"] == 2 and obj["run_id"] is None
    assert any(TOKEN_MISMATCH in line for line in obj["refusals"]), obj["refusals"]
    assert obj["acknowledged"] is None and not (sites / KEY / ".ack").exists()
    assert obj["screen"]["token"] == ask["answer"]["screen"]["token"]   # the real screen, shown again
    assert run_folders(runs) == set()


def test_stale_screen_after_network_change(e2e, roots):
    """Review Focus 5: the screen is held, the network changes under it, and "I am authorised" on the
    old screen scans nothing: the engine asks again with the new network's screen, and the state
    route shows that one."""
    runs, _sites = roots
    e2e.launcher.env["FAKE_FINISH"] = "1"
    ask = e2e.press()
    old_token = ask["answer"]["screen"]["token"]
    e2e.net_file.write_text(json.dumps(NEW_NET))

    run_id = e2e.confirm(ask)                          # the console's binding holds: the engine decides
    s = e2e.answer_of(run_id)
    obj = s["answer"]
    new_key = site_key(NEW_NET["cidr"], NEW_NET["mac"])
    assert obj["status"] == "ask" and obj["site"] == s["site"] == new_key != KEY
    assert obj["screen"]["token"] and obj["screen"]["token"] != old_token
    assert obj["screen"]["binds"]["cidr"] == OTHER
    assert run_folders(runs) == set()

    r = e2e.post("confirm", ack=old_token, answer=run_id)   # the old screen's token, on the new answer
    assert r.status_code == 409 and r.json() == {"error": "stale", "detail": STALE_SCREEN}
    done = e2e.answer_of(e2e.confirm(s))
    assert done["answer"]["status"] == "ran" and done["answer"]["site"] == new_key
    assert run_folders(runs) == {(new_key, done["answer_id"])}


# --- one screen for a widening, two networks, the ONE-STOP ---------------------------------------

def test_a_widening_is_one_confirm_screen(e2e, roots):
    """QSPN-WIDEN-2: a widening is a line on the one confirm screen, never a status of its own."""
    runs, _sites = roots
    e2e.launcher.env.update(FAKE_QS_WIDENED="192.0.2.0/25", FAKE_FINISH="1")
    ask = e2e.press()
    obj = ask["answer"]
    assert obj["status"] == "ask" and obj["widened"] == {"was": ["192.0.2.0/25"], "now": NET["cidr"]}
    assert any(line.startswith("  widened:") for line in obj["screen"]["lines"])
    assert obj["screen"]["token"]
    run_id = e2e.confirm(ask)
    done = e2e.answer_of(run_id)
    assert done["answer"]["status"] == "ran" and run_folders(runs) == {(KEY, run_id)}
    assert len(e2e.posts) == 2


def test_more_than_one_network_takes_four_clicks(e2e, roots):
    """m8: two networks: the button, the choice, then the chosen network's screen and its confirm."""
    runs, _sites = roots
    e2e.launcher.env.update(FAKE_QS="choose", FAKE_FINISH="1")
    choose = e2e.press()
    obj = choose["answer"]
    assert obj["status"] == "choose" and obj["screen"] is None
    assert [c["cidr"] for c in obj["choices"]] == [NET["cidr"], OTHER]
    assert run_folders(runs) == set()

    pick = obj["choices"][0]
    ask = e2e.answer_of(e2e.click("choose", cidr=pick["cidr"], answer=choose["answer_id"]))
    assert removes(e2e.launcher.calls[-1]) == pick["remove"] == [OTHER]
    assert ask["answer"]["status"] == "ask" and ask["answer"]["site"] == KEY
    assert run_folders(runs) == set()

    run_id = e2e.confirm(ask)
    done = e2e.answer_of(run_id)
    assert done["answer"]["status"] == "ran" and run_folders(runs) == {(KEY, run_id)}
    assert removes(e2e.launcher.calls[-1]) == [OTHER]   # the held choice, repeated by the confirm
    assert [a for a, _ in e2e.posts] == ["start", "choose", "confirm"]


def test_one_stop_reask_needs_a_new_click(e2e, roots):
    """QSPN-DRAFT-2: a confirm whose call changed scope bytes is asked again, with the same token and
    one sentence saying why; only the analyst's next click scans, the route never resends."""
    runs, _sites = roots
    e2e.launcher.env.update(FAKE_QS_ONESTOP="1", FAKE_FINISH="1")
    ask = e2e.press()
    token = ask["answer"]["screen"]["token"]
    first = e2e.confirm(ask)
    again = e2e.answer_of(first)
    assert again["answer"]["status"] == "ask" and again["answer"]["site"] == KEY
    assert again["answer"]["screen"]["token"] == token
    assert again["answer"]["asked_again"] == [ONE_STOP]
    assert run_folders(runs) == set()
    calls = len(e2e.launcher.calls)
    assert calls == 2
    assert not wait_until(lambda: len(e2e.launcher.calls) > calls, 0.5)   # nothing resent by itself
    s = e2e.state()
    assert (s["phase"], s["answer_id"]) == ("answered", first) and s["answer"]["asked_again"] == [ONE_STOP]

    second = e2e.confirm(again)                        # the analyst's own second click
    done = e2e.answer_of(second)
    assert done["answer"]["status"] == "ran" and run_folders(runs) == {(KEY, second)}
    assert [a for a, _ in e2e.posts] == ["start", "confirm", "confirm"]
    assert len(e2e.launcher.calls) == 3


# --- the click is bound to its answer, and a scan holds the slot (Task 5 reader minors) ---------

def test_a_confirm_with_an_older_answer_id_is_stale(e2e, roots):
    """P3-ANSWER-BIND-25N end to end: the newer screen's own token, sent with the older call's answer id
    (a form left open in a second tab), is a 409 and launches nothing, though the token matches."""
    runs, _sites = roots
    e2e.launcher.env["FAKE_FINISH"] = "1"
    older = e2e.press()
    newer = e2e.press()
    assert older["answer_id"] != newer["answer_id"]
    assert newer["answer"]["screen"]["token"] == older["answer"]["screen"]["token"]   # same network, same screen
    r = e2e.post("confirm", ack=newer["answer"]["screen"]["token"], answer=older["answer_id"])
    assert r.status_code == 409 and r.json()["error"] == "stale"
    assert len(e2e.launcher.calls) == 2 and run_folders(runs) == set()
    s = e2e.state()
    assert (s["phase"], s["answer_id"]) == ("answered", newer["answer_id"])        # the newer screen is still held
    assert [a for a, _ in e2e.posts] == ["start", "start", "confirm"]


def test_a_start_while_a_scan_runs_is_busy(e2e, roots):
    """The button while a confirmed scan is held running (no FAKE_FINISH): a 409 naming that run, no
    second launch; then the held child is stopped, and nothing of it is left."""
    runs, _sites = roots
    run_id = e2e.confirm(e2e.press())
    # NEXT 530: the same folder-before-run.json window as test_state_phases_on_the_fake_engine:
    # `run_folders(runs)` below reads run.json, so wait for the run card, not only the phase.
    running = e2e.wait_running()
    assert (running["site"], running["run_id"], running["here"]) == (KEY, run_id, True)
    r = e2e.post("start")
    assert r.status_code == 409 and r.json() == {"error": "running", "site": KEY, "run_id": run_id,
                                                 "detail": f"site {KEY} is already running run {run_id}: one scan at a time"}
    assert len(e2e.launcher.calls) == 2 and run_folders(runs) == {(KEY, run_id)}
    child = e2e.launcher.procs[-1]
    assert child.poll() is None
    assert e2e.stop_without_a_deadline(KEY, run_id)
    assert wait_until(lambda: child.poll() is not None, WAIT)
    assert wait_until(lambda: json.loads((runs / KEY / run_id / "run.json").read_text())["state"] == "stopped", WAIT)
    assert e2e.wait_phase("answered")["answer_id"] == run_id


# --- the render kit (pinned 13, C2) -------------------------------------------------------------

def _names(tree: ast.AST) -> set[str]:
    """Every name, attribute chain and imported name the module uses."""
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            out.add(node.id)
        elif isinstance(node, ast.Attribute):
            out.add(ast.unparse(node))
        elif isinstance(node, ast.ImportFrom):
            out.update(f"{node.module}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
    return out


def test_the_render_kit_uses_only_fakes(tmp_path, monkeypatch):
    text = KIT.read_text()
    tree = ast.parse(text)
    names = _names(tree)
    strings = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    # both fakes, named; never the real launchers
    assert any("fake_quickstart.py" in s for s in strings) and any("fake_engine.py" in s for s in strings)
    for real in ("default_launcher", "app.quickstart_launch.launch", "app.manager.default_launcher"):
        assert not any(real == n or n.endswith(f".{real}") for n in names), real
    assert "default_launcher" not in text and "quickstart_launch.launch" not in text
    # the roots: tempfile.mkdtemp only, never the repo's own runs/ or sites/
    assert "tempfile.mkdtemp" in names
    assert "REPO_ROOT" not in text
    assert not any(s.rstrip("/") in ("runs", "sites") and s.endswith("/") for s in strings)
    assert not any(s.startswith(("runs/", "sites/", "./runs", "./sites")) for s in strings)
    # loopback only
    assert "127.0.0.1" in strings
    assert not ({"0.0.0.0", "localhost", "::"} & strings)

    import render_kit
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    root, runs, sites = render_kit.make_roots()
    assert root.parent == tmp_path and runs == root / "runs" and sites == root / "sites"
    assert REPO not in root.parents
    kit = render_kit.build(root, runs, sites, port=8774, lan_port=8775)
    try:
        assert len(kit.apps) == 2                                 # the loopback console and the LAN shape
        for app in kit.apps:
            render_kit.check_fakes(app, kit.classic, kit.quickstart)   # the kit's own boot check passes
        m = kit.apps[0].state.manager
        assert m.runs_root == runs and m.sites_root == sites
        for attr in ("launcher", "quickstart_launcher"):
            fake = getattr(m, attr)
            setattr(m, attr, lambda *a, **k: None)               # anything but the kit's own fake: exit 2
            with pytest.raises(SystemExit) as stopped:
                render_kit.check_fakes(kit.apps[0], kit.classic, kit.quickstart)
            assert stopped.value.code == 2
            setattr(m, attr, fake)
        client = TestClient(kit.apps[0], base_url="http://127.0.0.1:8774")
        assert client.get("/api/scan/state").json()["phase"] == "idle"
        # G2: the kit's fake writes its net-… site into the kit's own root, never the checkout's
        r = client.post("/ui/scan", data={"token": kit.apps[0].state.console.token, "action": "start"})
        assert r.status_code == 202, r.text
        run_id = r.json()["run_id"]
        assert wait_until(lambda: client.get("/api/scan/state").json()["answer_id"] == run_id, WAIT)
        kit_key = site_key(render_kit.DEFAULT_NET["cidr"], render_kit.DEFAULT_NET["mac"])
        assert client.get("/api/scan/state").json()["answer"]["status"] == "ask"
        assert client.get("/api/scan/state").json()["answer"]["site"] == kit_key
        assert (sites / kit_key / "site.yml").is_file() and not (REPO / "sites" / kit_key).exists()
        assert kit.quickstart.procs and not (REPO / "runs" / ".quickstart" / f"{run_id}.json").exists()
    finally:
        kit.close()


def test_the_render_kit_kills_only_its_own_tool_groups(tmp_path, monkeypatch):
    """X NIT-1: Kit.close() kills a recorded tool group only while its leader carries the kit's tag (both fakes get
    it in their env, and their tools inherit it): a pid recycled to a group leader that is not the kit's, here an
    untagged child of this test, is left alone. No root, no foreign process: two `sleep`s of this test's own."""
    import os
    import signal
    import subprocess
    import render_kit
    from helpers import carries_env
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    root, runs, sites = render_kit.make_roots()
    kit = render_kit.build(root, runs, sites, port=8774, fixture=None)
    assert kit.tag and kit.classic.tag == kit.tag and kit.quickstart.tag == kit.tag
    envs = []

    class NoChild:
        pid = 0

        def __init__(self, argv, **kwargs):
            envs.append(kwargs["env"])

    with monkeypatch.context() as m:                  # what each fake is given, nothing started
        m.setattr(render_kit.subprocess, "Popen", NoChild)
        kit.quickstart([render_kit.sys.executable, *render_kit.QUICKSTART_ARGV, "--json"], root / "qs" / "a.json",
                       root / "qs" / "a.log", {})
        kit.classic([render_kit.sys.executable, *render_kit.CLASSIC_ARGV], root / "c" / "c.log", {})
        kit.quickstart.procs.clear()
        kit.classic.procs.clear()
    assert [e.get(render_kit.KIT_TAG_VAR) for e in envs] == [kit.tag, kit.tag]

    sleep = ["sleep", "120"]
    tagged = subprocess.Popen(sleep, start_new_session=True, env={**os.environ, render_kit.KIT_TAG_VAR: kit.tag})
    other = subprocess.Popen(sleep, start_new_session=True)
    try:
        # NEXT 322: Popen returns once the child's close-on-exec pipe closes, early in execve, before the kernel has laid
        # out the new argv and environ: /proc/<pid>/environ can read empty for a moment (main 6c003670's first suite).
        # Wait, bounded, until both are `sleep 120` with an environ, so neither assert below reads that moment.
        def execed(pid):
            try:
                return (Path(f"/proc/{pid}/cmdline").read_bytes() == b"sleep\0" + b"120\0"
                        and Path(f"/proc/{pid}/environ").read_bytes() != b"")
            except OSError:
                return False
        assert wait_until(lambda: execed(tagged.pid) and execed(other.pid), WAIT)
        assert carries_env(tagged.pid, render_kit.KIT_TAG_VAR, kit.tag)
        assert not carries_env(other.pid, render_kit.KIT_TAG_VAR, kit.tag)
        run_dir = runs / "net-x" / "20261125_100000"
        run_dir.mkdir(parents=True)
        (run_dir / "tool-pgids").write_text(f"{other.pid}\n{tagged.pid}\nnot-a-pid\n")   # other first: most time to die if killed
        kit.close()
        assert tagged.wait(timeout=WAIT) == -signal.SIGKILL
        with pytest.raises(subprocess.TimeoutExpired):  # not the kit's: never killed (a wait, not a poll that
            other.wait(timeout=0.5)                     # could run before a SIGKILL lands)
    finally:
        for proc in (tagged, other):
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=WAIT)
