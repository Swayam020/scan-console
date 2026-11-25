"""app/quickstart_launch.py (P3 Task 1): the argv the console builds for `scan quickstart
--site-per-network`, the launch (stdout to the answer file, stderr to the log), the engine-identity
check, the fakes-only guard of tests/conftest.py (P3-C2-25N), and tests/fake_quickstart.py held to
the quickstart JSON contract (docs/superpowers/specs/2026-11-24-quickstart-json.md, R's 65ec382
§4.3, §4.4, §6.3). No test here starts the real engine: every launch is the fake."""
import ast
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest

from app.manager import REPO_ROOT
from app.quickstart_launch import (QUICKSTART_DIR, CallPaths, build_argv, call_paths, is_engine_argv,
                                   is_test_fake_argv, launch)
from scanengine.site import load_site

FAKE = "tests/fake_quickstart.py"
RUN_ID = "20261125_150000"
NET = {"cidr": "192.0.2.0/24", "gateway": "192.0.2.1", "mac": "02:00:5e:00:00:01"}
OTHER = "198.51.100.0/24"           # the fake's second network under FAKE_QS=choose
STALE = "deadbeef"                  # a well-formed token no screen ever showed
GUARD_MSG = "tests never launch the real engine (P3-C2-25N)"
CONTRACT_KEYS = {"status", "rc", "site", "profile", "site_created", "proposal", "choices", "asked_again",
                 "screen", "again", "acknowledged", "widened", "run_id", "run_dir", "report", "refusals",
                 "cover", "cover_new"}
SCREEN_KEYS = {"lines", "binds", "preset", "token"}
COVER_KEYS = {"site", "display_name", "created", "created_kind", "last_scan", "why", "scope", "use"}
TOKEN_RE = re.compile(r"^[0-9a-f]{8}$")
SITE_RE = re.compile(r"^net-[0-9a-f]{10}$")


# --- build_argv ------------------------------------------------------------------------------

def test_build_argv_start():
    assert build_argv("/py", "20261125_150000") == ["/py", "-m", "scanengine.cli", "quickstart", "--json",
        "--site-per-network", "--run-id", "20261125_150000"]


def test_build_argv_confirm_and_choose():
    assert build_argv("/py", "20261125_150000", remove=("192.0.2.0/24",), token="ab12")[-4:] == [
        "--remove", "192.0.2.0/24", "--i-am-authorised", "ab12"]


def test_build_argv_cover_actions():
    assert build_argv("/py", "20261125_150000", use_site="acme", token="ab12")[-4:] == [
        "--use-site", "acme", "--i-am-authorised", "ab12"]
    assert build_argv("/py", "20261125_150000", new_site=True)[-1] == "--new-site"
    assert build_argv("/py", "20261125_150000", new_site=True, token="cd34")[-3:] == ["--new-site", "--i-am-authorised", "cd34"]


def test_build_argv_keeps_the_remove_order_and_never_a_profile():
    argv = build_argv("/py", RUN_ID, remove=("198.51.100.0/24", "192.0.2.0/24"), new_site=True)
    assert argv[8:] == ["--remove", "198.51.100.0/24", "--remove", "192.0.2.0/24", "--new-site"]
    assert "--profile" not in argv and "--site" not in argv


@pytest.mark.parametrize("bad", [{"run_id": "../x"}, {"remove": ("198.51.100.1/24",)}, {"remove": ("192.0.2.0/24 --x",)},
                                 {"token": ""}, {"token": "a b"}, {"use_site": "Acme Ltd", "token": "ab12"},
                                 {"use_site": "acme"}, {"use_site": "acme", "new_site": True, "token": "ab12"}])
def test_build_argv_refuses(bad, monkeypatch):
    launched = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: launched.append(a))
    kwargs = dict(bad)
    run_id = kwargs.pop("run_id", RUN_ID)
    with pytest.raises(ValueError):
        build_argv("/py", run_id, **kwargs)
    assert launched == []


@pytest.mark.parametrize("bad", [{"remove": "192.0.2.0/24"}, {"remove": (3221225984,)}, {"token": 1234},
                                 {"use_site": 7, "token": "ab12"}, {"new_site": "yes"}])
def test_build_argv_refuses_wrong_types(bad):
    with pytest.raises(ValueError):
        build_argv("/py", RUN_ID, **bad)


# --- call_paths and launch --------------------------------------------------------------------

def test_call_paths(tmp_path):
    paths = call_paths(tmp_path, RUN_ID)
    assert paths == CallPaths(answer=tmp_path / ".quickstart" / f"{RUN_ID}.json",
                              log=tmp_path / ".quickstart" / f"{RUN_ID}.engine.log",
                              pid=tmp_path / ".quickstart" / f"{RUN_ID}.pid")
    assert QUICKSTART_DIR == ".quickstart"
    with pytest.raises(AttributeError):
        paths.answer = tmp_path                                   # frozen
    with pytest.raises(ValueError):
        call_paths(tmp_path, "../x")


def test_launch_files_not_pipes(tmp_path, monkeypatch):
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kwargs):
            seen["argv"], seen["kwargs"] = argv, kwargs

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    paths = call_paths(tmp_path / "runs", RUN_ID)
    argv = build_argv(sys.executable, RUN_ID)
    env = {"SCAN_RUNS_DIR": str(tmp_path / "runs")}
    proc = launch(argv, paths.answer, paths.log, env)
    assert isinstance(proc, FakePopen)
    kw = seen["kwargs"]
    assert seen["argv"] is argv
    assert kw["stdout"].name == str(paths.answer) and kw["stdout"].mode == "wb"
    assert kw["stderr"].name == str(paths.log) and kw["stderr"].mode == "ab"
    assert kw["stdin"] is subprocess.DEVNULL
    assert kw["start_new_session"] is True
    assert "shell" not in kw
    assert kw["cwd"] == REPO_ROOT
    assert kw["env"] is env
    assert stat.S_IMODE(paths.answer.parent.stat().st_mode) == 0o700


# --- the engine-identity check and the guard (pinned 13) --------------------------------------

def test_is_engine_argv():
    py = sys.executable
    assert is_engine_argv([py, "-m", "scanengine.cli", "quickstart"])
    assert is_engine_argv([py, "-I", "-m", "scanengine.cli", "run"])
    assert is_engine_argv([py, "-m", "scanengine.cli", "doctor"])          # any subcommand
    assert is_engine_argv([py, FAKE, "-m", "scanengine.cli", "quickstart"])  # Task 2's identity check sees it
    assert is_engine_argv(["/venv/bin/scan", "run", "--site", "lab"])
    assert is_engine_argv([py, "/venv/bin/scan", "quickstart"])
    assert is_engine_argv([py, "-Im", "scanengine.cli", "run"])             # combined short flags
    assert is_engine_argv([py, "-mscanengine.cli", "run"])
    assert not is_engine_argv([py, "-m", "scanengine.report"])
    assert not is_engine_argv(["/venv/bin/scan", "doctor"])
    assert not is_engine_argv(["/venv/bin/scan-console"])
    assert not is_engine_argv([py, "-c", "pass"])
    assert not is_engine_argv([])


def test_is_test_fake_argv(tmp_path):
    py = sys.executable
    assert is_test_fake_argv([py, FAKE, "-m", "scanengine.cli", "quickstart"], cwd=REPO_ROOT)
    assert is_test_fake_argv([py, str(REPO_ROOT / "tests" / "fake_engine.py"), "run"])
    assert not is_test_fake_argv([py, "-m", "scanengine.cli", "quickstart"], cwd=REPO_ROOT)
    assert not is_test_fake_argv([py, FAKE, "-m", "scanengine.cli"], cwd=tmp_path)   # not this repo's file
    other = tmp_path / "tests" / "fake_quickstart.py"
    other.parent.mkdir()
    other.write_text("")
    assert not is_test_fake_argv([py, str(other), "-m", "scanengine.cli"])
    assert not is_test_fake_argv([py])


def test_the_guard_refuses_a_real_engine_launch(tmp_path):
    py = sys.executable
    for argv in ([py, "-m", "scanengine.cli", "quickstart", "--json", "--site-per-network", "--run-id", RUN_ID],
                 [py, "-m", "scanengine.cli", "run", "--site", "lab"],
                 [py, "-I", "-m", "scanengine.cli", "run"],
                 [py, str(Path(sys.prefix) / "bin" / "scan"), "quickstart"]):
        with pytest.raises(RuntimeError, match=re.escape(GUARD_MSG)):
            subprocess.Popen(argv, cwd=REPO_ROOT, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with pytest.raises(RuntimeError, match=re.escape(GUARD_MSG)):         # run() is Popen too
        subprocess.run([py, "-m", "scanengine.cli", "quickstart"], cwd=REPO_ROOT)
    with pytest.raises(RuntimeError, match=re.escape(GUARD_MSG)):         # a shell gets no fake pass
        subprocess.Popen(f"{py} {FAKE} -m scanengine.cli; {py} -m scanengine.cli run",
                         shell=True, cwd=REPO_ROOT)
    with pytest.raises(RuntimeError, match=re.escape(GUARD_MSG)):         # a shell list is one command too
        subprocess.Popen([f"{py} -m scanengine.cli run"], shell=True, cwd=REPO_ROOT)
    with pytest.raises(RuntimeError, match=re.escape(GUARD_MSG)):         # an iterator argv is checked too
        subprocess.Popen(iter([py, "-m", "scanengine.cli", "run"]), cwd=REPO_ROOT)
    # the fake form is allowed: it starts, and (no --run-id, no dirs) the fake refuses with exit 2
    proc = subprocess.run([py, FAKE, "-m", "scanengine.cli", "quickstart"], cwd=REPO_ROOT,
                          env={"PATH": os.environ.get("PATH", "")}, capture_output=True, timeout=60)
    assert proc.returncode == 2 and proc.stdout == b""
    assert isinstance(subprocess.Popen, type)                             # Popen stays a class


# --- tests/fake_quickstart.py -----------------------------------------------------------------

def test_the_fake_imports_no_engine_cli():
    tree = ast.parse((REPO_ROOT / FAKE).read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    banned = ("scanengine.cli", "scanengine.scopeprop", "socket", "urllib", "http", "requests", "ssl")
    hits = sorted(n for n in names if any(n == b or n.startswith(b + ".") for b in banned))
    assert hits == []
    assert "__import__" not in (REPO_ROOT / FAKE).read_text()


class Fake:
    """Runs tests/fake_quickstart.py through `launch`, the way Task 2's launcher seam will: the argv
    build_argv makes, with the fake script put in as argv[1] (so the guard passes it)."""

    def __init__(self, tmp_path: Path):
        self.runs, self.sites = tmp_path / "runs", tmp_path / "sites"
        self.runs.mkdir()
        self.sites.mkdir()
        self.net_file = tmp_path / "net.json"
        self.set_net(**NET)
        self.env = {}
        self.count = 0
        self.procs = []

    def set_net(self, **net):
        self.net = net
        self.net_file.write_text(json.dumps(net))

    def start(self, *, env=None, **kwargs) -> tuple[subprocess.Popen, str]:
        self.count += 1
        run_id = f"20261125_1500{self.count:02d}"
        argv = build_argv(sys.executable, run_id, **kwargs)
        argv = [argv[0], FAKE, *argv[1:]]
        paths = call_paths(self.runs, run_id)
        full_env = {"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(self.runs),
                    "SCAN_SITES_DIR": str(self.sites), "FAKE_QS_NET": str(self.net_file),
                    **self.env, **(env or {})}
        proc = launch(argv, paths.answer, paths.log, full_env)
        self.procs.append(proc)
        return proc, run_id

    def answer(self, proc, run_id, timeout=60) -> dict:
        proc.wait(timeout=timeout)
        text = call_paths(self.runs, run_id).answer.read_text()
        obj = json.loads(text)
        assert text.count("\n") <= 1                                      # exactly one object
        assert set(obj) == CONTRACT_KEYS, set(obj) ^ CONTRACT_KEYS
        assert obj["rc"] == proc.returncode
        assert obj["status"] != "widened"                                 # never under the flag
        if obj["screen"] is not None:
            assert set(obj["screen"]) == SCREEN_KEYS
            assert "site" in obj["screen"]["binds"]
            assert any(line.startswith("site") for line in obj["screen"]["lines"])
        if obj["cover"] is None:
            assert obj["cover_new"] is None
        return obj

    def call(self, *, env=None, **kwargs) -> tuple[dict, str]:
        proc, run_id = self.start(env=env, **kwargs)
        return self.answer(proc, run_id), run_id

    def run_folders(self, run_id) -> list[Path]:
        return sorted(self.runs.glob(f"*/{run_id}"))

    def close(self):
        for proc in self.procs:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()


@pytest.fixture
def fake(tmp_path):
    f = Fake(tmp_path)
    yield f
    f.close()


def _check_plain_ask(obj, site):
    assert obj["status"] == "ask" and obj["rc"] == 2
    assert obj["site"] == site and SITE_RE.fullmatch(site)
    screen = obj["screen"]
    assert TOKEN_RE.fullmatch(screen["token"])
    assert screen["lines"][-1] == f"token: {screen['token']}"
    assert f"site: {site}" in screen["lines"]
    assert screen["binds"]["site"] == site and screen["binds"]["cidr"] == NET["cidr"]
    assert screen["binds"]["fragile"] == []
    assert screen["preset"] == "standard"
    assert obj["cover"] is None and obj["cover_new"] is None
    assert obj["again"].startswith("scan quickstart --site-per-network")
    return screen["token"]


def test_fake_quickstart_honours_the_contract(fake):
    first, run_a = fake.call()
    site = first["site"]
    token = _check_plain_ask(first, site)
    assert first["asked_again"] is None and first["site_created"] is True
    assert first["proposal"]["site"] is None and first["proposal"]["networks"][0]["cidr"] == NET["cidr"]
    loaded = load_site(site, root=fake.sites)                            # a site load_site accepts
    assert loaded.display_name == f"Network {NET['cidr']}"
    assert fake.run_folders(run_a) == []                                  # ask: site folder, no run folder

    again, run_b = fake.call()                                            # nothing changed: same token
    assert _check_plain_ask(again, site) == token and again["site_created"] is False
    assert fake.run_folders(run_b) == []

    wrong, run_c = fake.call(token=STALE)                            # a stale token never scans
    assert _check_plain_ask(wrong, site) == token and wrong["acknowledged"] is None
    assert fake.run_folders(run_c) == []

    ran, run_d = fake.call(token=token, env={"FAKE_FINISH": "1"})
    assert ran["status"] == "ran" and ran["rc"] == 0 and ran["site"] == site
    assert ran["run_id"] == run_d and ran["run_dir"] == str(fake.runs / site / run_d)
    assert ran["acknowledged"] is not None
    state = json.loads((fake.runs / site / run_d / "run.json").read_text())
    assert state["state"] == "done" and state["site"] == site and len(state["stages"]) == 2
    assert int((fake.runs / site / run_d / "engine.pid").read_text()) == fake.procs[-1].pid

    repeat, run_e = fake.call()                                           # a second ask, unchanged
    assert _check_plain_ask(repeat, site) == token
    assert repeat["asked_again"] == []
    assert fake.run_folders(run_e) == []

    fake.set_net(**{**NET, "gateway": "192.0.2.254"})                     # a changed network: new token
    changed, _ = fake.call()
    assert _check_plain_ask(changed, site) != token
    assert changed["asked_again"] == ["gateway"]


def test_fake_cover_ask_honours_the_contract(fake):
    fake.env["FAKE_QS_COVERED"] = json.dumps([
        {"site": "acme", "allow": "192.0.2.0/24", "last_scan": "2026-11-20T10:00:00+05:30"},
        {"site": "old", "allow": "192.0.2.0/25", "created": None}])
    ask, run_a = fake.call()
    assert ask["status"] == "ask" and ask["rc"] == 2 and ask["site"] is None
    assert ask["screen"]["token"] is None and ask["again"] is None
    assert "--new-site" in ask["cover_new"]["again"]
    assert [item["site"] for item in ask["cover"]] == ["acme", "old"]
    for item in ask["cover"]:
        assert set(item) == COVER_KEYS
        assert isinstance(item["scope"]["allow"], list)
        assert item["scope"]["deny_lines"] == 0 and item["scope"]["fragile_lines"] == 0
        assert item["created_kind"] in {"created", "modified"}
        assert datetime.fromisoformat(item["created"]).tzinfo is not None
        assert (item["why"] is None) == (item["use"] is not None)
        assert any(line.startswith(f"site {item['site']} (") for line in ask["screen"]["lines"])
    acme, old = ask["cover"]
    assert acme["created_kind"] == "created" and old["created_kind"] == "modified"
    assert datetime.fromisoformat(acme["last_scan"]).utcoffset() is not None
    assert old["last_scan"] is None
    assert acme["scope"]["allow"] == ["192.0.2.0/24"] and old["scope"]["allow"] == ["192.0.2.0/25"]
    assert TOKEN_RE.fullmatch(acme["use"]["token"]) and acme["use"]["binds"]["site"] == "acme"
    assert f"--use-site acme --i-am-authorised {acme['use']['token']}" in acme["use"]["again"]
    assert old["why"] == ("scope.allow 192.0.2.0/25 is not exactly 192.0.2.0/24: "
                          "this site cannot be used for this network")
    assert old["why"] in ask["screen"]["lines"]
    assert fake.run_folders(run_a) == []
    key_sites = [p.name for p in fake.sites.iterdir() if p.name.startswith("net-")]
    assert key_sites == []                                                # a cover ask writes no site

    plain, run_b = fake.call(token=acme["use"]["token"])                  # F8: a plain confirm, cover again
    assert plain["cover"] == ask["cover"] and fake.run_folders(run_b) == []
    unusable, run_c = fake.call(use_site="old", token=STALE)
    assert unusable["cover"] is not None and fake.run_folders(run_c) == []
    stale, run_d = fake.call(use_site="acme", token=STALE)
    assert stale["cover"] is not None and fake.run_folders(run_d) == []

    used, run_e = fake.call(use_site="acme", token=acme["use"]["token"], env={"FAKE_FINISH": "1"})
    assert used["status"] == "ran" and used["site"] == "acme"
    assert used["run_dir"] == str(fake.runs / "acme" / run_e)

    capped, _ = fake.call(env={"FAKE_QS_CAP": "1"})
    assert capped["cover"] is not None and capped["cover_new"] is None


def test_fake_new_site_holds_the_remove_and_scans_only_on_its_own_token(fake):
    fake.env["FAKE_QS"] = "choose"                                        # two networks; OTHER is removed
    fake.env["FAKE_QS_COVERED"] = json.dumps([{"site": "acme", "allow": "192.0.2.0/24"}])
    held = (OTHER,)
    new, run_a = fake.call(remove=held, new_site=True)
    site = new["site"]
    token = _check_plain_ask(new, site)
    assert "--new-site" in new["again"] and f"--remove {OTHER}" in new["again"]
    assert (fake.sites / site / "site.yml").is_file() and fake.run_folders(run_a) == []

    plain, run_b = fake.call(remove=held, token=token)                    # T2 without --new-site: cover ask
    assert plain["cover"] is not None and fake.run_folders(run_b) == []

    ran, run_c = fake.call(remove=held, new_site=True, token=token, env={"FAKE_FINISH": "1"})
    assert ran["status"] == "ran" and ran["site"] == site
    assert ran["run_dir"] == str(fake.runs / site / run_c)

    exact, _ = fake.call(remove=held)                                     # now an exact key match
    assert _check_plain_ask(exact, site) == token
    assert any(line.startswith("also covers this network, not used: acme") for line in exact["screen"]["lines"])


def test_fake_widening_is_the_one_ask(fake):
    ask, _ = fake.call(env={"FAKE_QS_WIDENED": "192.0.2.0/25"})
    _check_plain_ask(ask, ask["site"])
    assert ask["widened"] == {"was": ["192.0.2.0/25"], "now": NET["cidr"]}
    assert "widened: was 192.0.2.0/25 now 192.0.2.0/24" in ask["screen"]["lines"]


def test_fake_choose_and_refused_write_nothing(fake):
    choose, run_a = fake.call(env={"FAKE_QS": "choose"})
    assert choose["status"] == "choose" and choose["rc"] == 2 and choose["site"] is None
    assert choose["screen"] is None and choose["proposal"]["site"] is None
    assert choose["choices"] == [{"cidr": NET["cidr"], "remove": [OTHER]},
                                 {"cidr": OTHER, "remove": [NET["cidr"]]}]
    refused, run_b = fake.call(env={"FAKE_QS": "refused"})
    assert refused["status"] == "refused" and refused["rc"] == 2 and refused["site"] is None
    assert refused["refusals"]
    unknown, _ = fake.call(remove=("203.0.113.0/24",))                    # not a proposed network
    assert unknown["status"] == "refused" and unknown["site"] is None
    assert list(fake.sites.iterdir()) == [] and fake.run_folders(run_a) == fake.run_folders(run_b) == []


@pytest.mark.parametrize("mode", ["none", "garbled", "crash"])
def test_fake_modes_with_no_object(fake, mode):
    proc, run_id = fake.start(env={"FAKE_QS": mode})
    proc.wait(timeout=60)
    text = call_paths(fake.runs, run_id).answer.read_text()
    with pytest.raises(ValueError):
        json.loads(text)


def test_fake_needs_its_dirs_and_known_flags(fake, tmp_path):
    for drop in ("SCAN_RUNS_DIR", "SCAN_SITES_DIR"):
        env = {"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(fake.runs),
               "SCAN_SITES_DIR": str(fake.sites)}
        del env[drop]
        proc = subprocess.run([sys.executable, FAKE, *build_argv(sys.executable, RUN_ID)[1:]],
                              cwd=REPO_ROOT, env=env, capture_output=True, timeout=60)
        assert proc.returncode == 2 and proc.stdout == b""
    proc = subprocess.run([sys.executable, FAKE, *build_argv(sys.executable, RUN_ID)[1:], "--profile", "quick"],
                          cwd=REPO_ROOT, env={**os.environ, "SCAN_RUNS_DIR": str(fake.runs),
                                              "SCAN_SITES_DIR": str(fake.sites)},
                          capture_output=True, timeout=60)
    assert proc.returncode == 2 and proc.stdout == b""
    assert list(fake.sites.iterdir()) == []


def test_fake_holds_until_told_and_stops_on_sigint(fake, tmp_path):
    hold = tmp_path / "go"
    proc, run_id = fake.start(env={"FAKE_QS_HOLD": str(hold)})
    time.sleep(0.5)
    assert proc.poll() is None                                            # held: no answer yet
    hold.touch()
    token = fake.answer(proc, run_id)["screen"]["token"]

    proc, run_id = fake.start(token=token)
    run_json = None
    for _ in range(300):
        found = fake.run_folders(run_id)
        if found and (found[0] / "run.json").is_file():
            run_json = found[0] / "run.json"
            break
        time.sleep(0.05)
    assert run_json is not None and json.loads(run_json.read_text())["state"] == "running"
    assert proc.poll() is None
    os.kill(proc.pid, signal.SIGINT)
    obj = fake.answer(proc, run_id)
    assert obj["status"] == "ran" and obj["rc"] != 0
    assert json.loads(run_json.read_text())["state"] == "stopped"
