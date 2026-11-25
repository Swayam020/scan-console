"""ScanManager's quickstart start kind (P3 Task 2): one scan slot for both kinds of start, the busy rule
they share (spec §5.5: this process's slot, a live quickstart child named by `.quickstart/<id>.pid`,
a run reading `running` over a live engine), the held answer each click is checked against (§5.2),
and where a call's files go (§5.1: the log into its site once the run folder appears, the rest
pruned).

Every child is a fake (P3-C2-25N): tests/fake_quickstart.py through Task 1's `launch`, the classic
tests/fake_engine.py through tests/test_manager.py's Harness, or a child that exits at once. The
"live engine" a test plants is a fake too, because tests/conftest.py refuses any other engine argv
(the brief's `python -c 'sleep' -m scanengine.cli run` is one of those): the `-m scanengine.cli`
form is tests/fake_quickstart.py held by FAKE_QS_HOLD on a file that never appears, and the
console-script form (`python …/bin/scan run …`) is tests/fake_engine.py started through a symlink
named `scan`, which the guard resolves to the fake. Synthetic data only (RFC 5737 ranges)."""
import ast
import json
import os
import signal
import stat
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import manager as manager_module
from app import quickstart_launch
from app.manager import RunInProgress, ScanManager, StaleAnswer
from app.quickstart_launch import build_argv, call_paths, launch
from scanengine import purge
from scanengine.run import private_mkdir
from test_manager import (CLOCK, OTHER_SITE, RANGE, REPO_ROOT, RUN_ID, SITE, alive, dead_pid,  # noqa: F401
                          harness, plant_run, request, runs_root, wait_until)

FAKE = "tests/fake_quickstart.py"
FAKE_ENGINE = REPO_ROOT / "tests" / "fake_engine.py"
NET = {"cidr": "192.0.2.0/24", "gateway": "192.0.2.1", "mac": "02:00:5e:00:00:01"}
OTHER = "198.51.100.0/24"                   # the fake's second network under FAKE_QS=choose
THIRD = "203.0.113.0/24"                    # a network no answer offers
TOKEN = "tok-one"                           # a screen token, as a held answer carries it
T2 = "tok-two"
STALE = "tok-stale"                         # a well-formed token no held screen showed
ACME_ACK = "tok-acme"
BETA_ACK = "tok-beta"
SYNTH_SITE = "net-synthetic"
FIRST_SITE = "aaa-plant"                    # a site name every listing meets before net-…
OLD_ID = "20261101_080000"                  # a run started before this console
QDIR = ".quickstart"
ANSWER_WAIT = 60.0


# --- launchers --------------------------------------------------------------------------------

class QsLauncher:
    """The quickstart seam on tests/fake_quickstart.py: the argv the manager built (checked to be the
    engine's own), with the fake put in as argv[1] so the guard passes it, started through Task 1's
    `launch` (stdout to the answer file, stderr to the log, own session, the env the manager gave
    plus this test's FAKE_* switches)."""

    def __init__(self, net_file: Path):
        self.env = {"FAKE_QS_NET": str(net_file)}
        self.calls: list[list[str]] = []
        self.envs: list[dict] = []
        self.procs: list[subprocess.Popen] = []

    def __call__(self, argv, out_path, log_path, env) -> subprocess.Popen:
        assert argv[:4] == [sys.executable, "-m", "scanengine.cli", "quickstart"], argv
        self.calls.append(list(argv))
        self.envs.append(dict(env))
        proc = launch([argv[0], FAKE, *argv[1:]], out_path, log_path, {**env, **self.env})
        self.procs.append(proc)
        return proc

    def close(self) -> None:
        for proc in self.procs:
            _kill(proc)


class Recorder:
    """A quickstart launcher that starts nothing at all that scans: it records the argv, writes
    `answer` (bytes) as the child's stdout would, and hands back a child that exits at once."""

    def __init__(self):
        self.answer = b""
        self.calls: list[list[str]] = []
        self.envs: list[dict] = []
        self.procs: list[subprocess.Popen] = []

    def __call__(self, argv, out_path, log_path, env) -> subprocess.Popen:
        self.calls.append(list(argv))
        self.envs.append(dict(env))
        private_mkdir(Path(out_path).parent, exist_ok=True)
        Path(out_path).write_bytes(self.answer)
        proc = subprocess.Popen([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(proc)
        return proc

    def close(self) -> None:
        for proc in self.procs:
            _kill(proc)


def _kill(proc: subprocess.Popen) -> None:
    """No child outlives its test: its whole group when it leads one, else the process."""
    if proc.poll() is None:
        try:
            if os.getpgid(proc.pid) == proc.pid:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except (ProcessLookupError, PermissionError):
            pass
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()


class Plants:
    """Live processes a test plants as "a run this console did not start", every one a fake."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.procs: list[subprocess.Popen] = []
        self.run_dirs: list[Path] = []

    def module_form(self) -> subprocess.Popen:
        """A live `python tests/fake_quickstart.py -m scanengine.cli quickstart …`: an engine to the
        identity check, held for good on a file that never appears, writing nothing anywhere."""
        scratch = self.tmp / f"plant-{len(self.procs)}"
        (scratch / "runs").mkdir(parents=True)
        (scratch / "sites").mkdir()
        argv = [sys.executable, FAKE, *build_argv(sys.executable, OLD_ID)[1:]]
        proc = subprocess.Popen(argv, cwd=REPO_ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True,
                                env={"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(scratch / "runs"),
                                     "SCAN_SITES_DIR": str(scratch / "sites"),
                                     "FAKE_QS_HOLD": str(scratch / "never")})
        self.procs.append(proc)
        return proc

    def script_form(self, runs_root: Path, site: str, run_id: str) -> subprocess.Popen:
        """A live `python …/bin/scan run …` (the console script's shape): tests/fake_engine.py
        through a symlink named `scan`, writing its own running run into runs_root/<site>/<run_id>/."""
        link = self.tmp / "bin" / "scan"
        if not link.exists():
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(FAKE_ENGINE)
        argv = [sys.executable, str(link), "run", "--site", site, "--range", RANGE, "--profile", "quick",
                "--stages", "discover", "--run-id", run_id]
        proc = subprocess.Popen(argv, cwd=REPO_ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True,
                                env={"PATH": os.environ.get("PATH", ""), "FAKE_RUNS": str(runs_root)})
        self.procs.append(proc)
        run_dir = runs_root / site / run_id
        self.run_dirs.append(run_dir)
        assert wait_until(lambda: (run_dir / "tool-pgids").is_file(), 30)
        return proc

    def sleeper(self) -> subprocess.Popen:
        """A live pid that is not an engine: a recycled engine.pid."""
        proc = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        self.procs.append(proc)
        return proc

    def close(self) -> None:
        for run_dir in self.run_dirs:                 # the fake engine's own sleep tool
            try:
                lines = (run_dir / "tool-pgids").read_text().split()
            except OSError:
                lines = []
            for line in lines:
                try:
                    os.killpg(int(line), signal.SIGKILL)
                except (ValueError, ProcessLookupError, PermissionError):
                    pass
        for proc in self.procs:
            _kill(proc)


@pytest.fixture
def plants(tmp_path):
    p = Plants(tmp_path)
    yield p
    p.close()


@pytest.fixture
def qs(tmp_path, harness, runs_root):
    """Managers over one runs root and one sites root, each with the fake quickstart launcher."""
    sites = tmp_path / "sites"
    sites.mkdir()
    net = tmp_path / "net.json"
    net.write_text(json.dumps(NET))
    launcher = QsLauncher(net)

    def build(**kwargs):
        return harness(sites_root=sites, quickstart_launcher=launcher, **kwargs)

    yield SimpleNamespace(launcher=launcher, sites=sites, runs=runs_root, build=build)
    launcher.close()


@pytest.fixture
def recorder():
    r = Recorder()
    yield r
    r.close()


@pytest.fixture
def rec_manager(harness, recorder, tmp_path):
    """A manager whose quickstart launcher only records (the binding checks)."""
    (tmp_path / "sites").mkdir(exist_ok=True)
    return harness(sites_root=tmp_path / "sites", quickstart_launcher=recorder).manager


# --- helpers ----------------------------------------------------------------------------------

def answered(m: ScanManager, timeout: float = ANSWER_WAIT) -> dict:
    """The held answer once the watcher has read it (an attribute read: no poll of the slot)."""
    assert wait_until(lambda: m.last_answer is not None, timeout), "no answer"
    return m.last_answer


def call(m: ScanManager, action: str = "start", **kwargs) -> dict:
    run_id = m.start_quickstart(action, **kwargs)
    ans = answered(m)
    assert ans["run_id"] == run_id
    return ans


def wait_run(run_dir: Path) -> None:
    assert wait_until(lambda: (run_dir / "run.json").is_file() and (run_dir / "tool-pgids").is_file(), 30)


def call_ids(runs_root: Path) -> set[str]:
    """The run ids that have any file in .quickstart/."""
    ids = set()
    for f in (runs_root / QDIR).iterdir() if (runs_root / QDIR).is_dir() else ():
        for suffix in (".engine.log", ".json", ".pid"):
            if f.name.endswith(suffix):
                ids.add(f.name[:-len(suffix)])
                break
    return ids


def removes(argv: list[str]) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv) if a == "--remove"]


def ask_obj(token=TOKEN, *, cover=None, cover_new=None, site=SYNTH_SITE) -> dict:
    # the engine's shapes (pen ruling 1a): choices and asked_again are lists; a cover ask's screen
    # has no binds, preset or token of its own
    screen = ({"lines": [f"  token: {token}"], "binds": {"site": site}, "preset": "scale", "token": token}
              if cover is None else {"lines": [], "binds": None, "preset": None, "token": None})
    return {"status": "ask", "rc": 2, "site": site, "proposal": None, "choices": [], "asked_again": [],
            "screen": screen, "cover": cover, "cover_new": cover_new, "refusals": []}


def cover_obj(*, cover_new=True) -> dict:
    items = [{"site": "acme", "use": {"token": ACME_ACK, "again": "…", "binds": {}}},
             {"site": "old", "use": None, "why": "not exactly"},
             {"site": "beta", "use": {"token": BETA_ACK, "again": "…", "binds": {}}}]
    return ask_obj(None, cover=items, cover_new={"again": "… --new-site"} if cover_new else None, site=None)


def choose_obj(choices) -> dict:
    return {"status": "choose", "rc": 2, "site": None, "screen": None, "choices": choices, "cover": None,
            "cover_new": None}


def held(obj, *, remove=(), new_site=False, use_site=None, token=None, run_id="20261112_140000") -> dict:
    return {"run_id": run_id, "site": (obj or {}).get("site"), "object": obj, "rc": 2,
            "finished_at": "2026-11-12T14:00:00+05:30", "remove": tuple(remove), "new_site": new_site,
            "use_site": use_site, "token": token, "log_tail": None}


def relaunch(m: ScanManager, obj: dict, **kwargs) -> None:
    """Wait until the previous recorded call is read, then hold `obj` again."""
    answered(m)
    m.last_answer = held(obj, **kwargs)


# --- the busy rule (pinned 2, 2b, 2c) ---------------------------------------------------------

def test_start_quickstart_refuses_while_a_run_is_active(qs, runs_root, tmp_path):
    h = qs.build()
    m = h.manager
    site, run_id = m.start(request())
    assert wait_until(lambda: (runs_root / SITE / run_id / "run.json").is_file())
    with pytest.raises(RunInProgress) as refused:
        m.start_quickstart("start")
    assert (refused.value.site, refused.value.run_id) == (SITE, run_id)
    assert qs.launcher.calls == []
    assert m.stop(site, run_id)

    hold = tmp_path / "go"
    qs.launcher.env["FAKE_QS_HOLD"] = str(hold)            # the reverse: a quickstart child is running
    qs_id = m.start_quickstart("start")
    with pytest.raises(RunInProgress) as refused:
        m.start(request())
    assert refused.value.run_id == qs_id
    with pytest.raises(RunInProgress):
        m.start_quickstart("start")
    assert len(h.argvs) == 1 and len(qs.launcher.calls) == 1
    hold.touch()
    assert answered(m)["object"]["status"] == "ask"


def test_both_refuse_a_run_this_process_did_not_start(qs, plants, runs_root):
    h = qs.build()
    m = h.manager
    engine = plants.module_form()                          # -m scanengine.cli
    old = plant_run(runs_root, OLD_ID, state="running", pid=engine.pid)
    for start in (lambda: m.start(request()), lambda: m.start_quickstart("start")):
        with pytest.raises(RunInProgress) as refused:
            start()
        assert (refused.value.site, refused.value.run_id) == (SITE, OLD_ID)
    assert m.running_run() == {"site": SITE, "run_id": OLD_ID, "here": False}

    (old / "engine.pid").write_text(f"{dead_pid()}\n")
    script_id = "20261101_090000"
    plants.script_form(runs_root, OTHER_SITE, script_id)   # python …/bin/scan run
    for start in (lambda: m.start(request()), lambda: m.start_quickstart("start")):
        with pytest.raises(RunInProgress) as refused:
            start()
        assert (refused.value.site, refused.value.run_id) == (OTHER_SITE, script_id)
    assert h.argvs == [] and qs.launcher.calls == []

    (runs_root / OTHER_SITE / script_id / "engine.pid").write_text(f"{dead_pid()}\n")   # dead pids
    assert m.running_run() is None
    assert call(m)["object"]["status"] == "ask"
    assert m.start(request())[1] == RUN_ID
    assert engine.poll() is None                           # detection only: nothing was killed


def test_the_identity_check_is_is_engine_argv(qs, plants, runs_root, monkeypatch):
    m = qs.build().manager
    sleeper = plants.sleeper()
    run_dir = plant_run(runs_root, OLD_ID, state="running", pid=sleeper.pid)
    seen = []

    def says_engine(argv):
        seen.append(argv)
        return True

    monkeypatch.setattr(quickstart_launch, "is_engine_argv", says_engine)
    with pytest.raises(RunInProgress):
        m.start_quickstart("start")
    with pytest.raises(RunInProgress):
        m.start(request())
    assert seen and all(argv == manager_module._proc_argv(sleeper.pid) for argv in seen)

    engine = plants.module_form()                          # an engine's argv, but the one check says no
    (run_dir / "engine.pid").write_text(f"{engine.pid}\n")
    monkeypatch.setattr(quickstart_launch, "is_engine_argv", lambda argv: False)
    assert m.running_run() is None

    monkeypatch.setattr(quickstart_launch, "is_engine_argv", says_engine)
    monkeypatch.setattr(manager_module, "_proc_argv", lambda pid: None)    # an unreadable argv
    seen.clear()
    assert m.running_run() is None and seen == []

    # no second copy of the rule in the manager: its one "scanengine.cli" is start()'s own argv
    tree = ast.parse(Path(manager_module.__file__).read_text())
    literals = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)]
    assert literals.count("scanengine.cli") == 1
    assert not hasattr(manager_module, "is_engine_argv")


def test_a_recycled_pid_does_not_block(qs, plants, runs_root):
    h = qs.build()
    m = h.manager
    sleeper = plants.sleeper()                             # no scanengine.cli in its argv
    plant_run(runs_root, OLD_ID, state="running", pid=sleeper.pid)
    marker = runs_root / QDIR / "20261101_070000.pid"
    private_mkdir(marker.parent, exist_ok=True)
    marker.write_text(f"{sleeper.pid}\n")                  # a marker naming it, too
    assert m.running_run() is None
    assert call(m)["object"]["status"] == "ask"
    assert m.start(request())[1] == RUN_ID
    assert sleeper.poll() is None and alive(sleeper.pid)   # nothing was killed


def test_a_restarted_console_sees_a_live_quickstart_child(qs, runs_root, tmp_path):
    m1 = qs.build().manager
    hold = tmp_path / "go"
    qs.launcher.env["FAKE_QS_HOLD"] = str(hold)            # between launch and answer
    run_id = m1.start_quickstart("start")
    child = qs.launcher.procs[-1]
    marker = call_paths(runs_root, run_id).pid
    assert marker.read_text().strip() == str(child.pid)
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    assert m1.quickstart_phase() == {"phase": "starting", "site": None, "run_id": run_id, "here": True}

    h2 = qs.build()
    m2 = h2.manager                                        # the restarted console
    for start in (lambda: m2.start(request()), lambda: m2.start_quickstart("start")):
        with pytest.raises(RunInProgress) as refused:
            start()
        assert refused.value.run_id == run_id
    assert m2.quickstart_phase() == {"phase": "starting", "site": None, "run_id": run_id, "here": False}
    assert h2.argvs == [] and len(qs.launcher.calls) == 1

    hold.touch()
    assert answered(m1)["object"]["status"] == "ask"
    assert not marker.exists()
    assert m2.quickstart_phase()["phase"] == "idle"


# --- the slot's site and Stop (pinned 2d, C1) -------------------------------------------------

def test_classic_stop_reaches_a_quickstart_child(qs, runs_root):
    m = qs.build().manager
    ask = call(m)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    run_id = m.start_quickstart("confirm", ack=token)
    run_dir = runs_root / site / run_id
    wait_run(run_dir)
    assert m.active() == (site, run_id)
    assert m.stop(site, run_id) is True
    ran = answered(m)
    assert ran["object"]["status"] == "ran" and ran["rc"] == 1 and ran["site"] == site
    assert json.loads((run_dir / "run.json").read_text())["state"] == "stopped"
    assert qs.launcher.procs[-1].poll() is not None


def test_same_second_run_id_elsewhere_does_not_confuse_the_slot(qs, plants, runs_root):
    m = qs.build().manager
    ask = call(m)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    run_id = m.start_quickstart("confirm", ack=token)
    child = qs.launcher.procs[-1]
    wait_run(runs_root / site / run_id)                    # no poll yet: the slot is unresolved
    engine = plants.module_form()
    plant = plant_run(runs_root, run_id, site=FIRST_SITE, state="running", pid=engine.pid)
    assert FIRST_SITE < site                               # the plant's folder is met first
    assert m.active() == (site, run_id)
    assert m.running_run() == {"site": site, "run_id": run_id, "here": True}
    assert m.stop(FIRST_SITE, run_id) is False             # the plant: an engine still lives, refused
    assert child.poll() is None and engine.poll() is None
    assert m.stop(site, run_id) is True
    assert answered(m)["object"]["status"] == "ran"
    assert json.loads((runs_root / site / run_id / "run.json").read_text())["state"] == "stopped"
    assert json.loads((plant / "run.json").read_text())["state"] == "running"
    assert engine.poll() is None


def test_run_id_is_unique_across_sites(qs, runs_root):
    m = qs.build().manager
    (runs_root / "x" / RUN_ID).mkdir(parents=True)         # the clock's id, taken in another site
    first = call(m)
    assert first["run_id"] == f"{RUN_ID}-2"
    assert f"{RUN_ID}-2" in call_ids(runs_root)            # the held ask's log is in .quickstart
    second = call(m)
    assert second["run_id"] == f"{RUN_ID}-3"


def test_the_child_gets_the_consoles_folders(qs, runs_root, harness, recorder, tmp_path, monkeypatch):
    h = qs.build()
    ask = call(h.manager)
    env = qs.launcher.envs[-1]
    assert env["SCAN_RUNS_DIR"] == str(runs_root) and env["SCAN_SITES_DIR"] == str(qs.sites)
    assert (qs.sites / ask["site"] / "site.yml").is_file()     # the fake's site lands under the sites root
    h.manager.start(request())
    assert h.envs[-1]["SCAN_SITES_DIR"] == str(qs.sites)       # the classic child too

    monkeypatch.setenv("SCAN_SITES_DIR", "/elsewhere")        # no sites root: the env as it is
    old = harness(quickstart_launcher=recorder)
    old.manager.start_quickstart("start")
    assert recorder.envs[-1]["SCAN_SITES_DIR"] == "/elsewhere"
    answered(old.manager)
    monkeypatch.delenv("SCAN_SITES_DIR")
    old.manager.start_quickstart("start")
    assert "SCAN_SITES_DIR" not in recorder.envs[-1]


# --- the log and .quickstart/ (pinned 12, M1, M2) ---------------------------------------------

def test_the_log_moves_into_the_site_and_quickstart_is_pruned(qs, runs_root):
    m = qs.build().manager
    ask = call(m)
    site, token, first = ask["site"], ask["object"]["screen"]["token"], ask["run_id"]
    assert call_ids(runs_root) == {first}                  # the held ask's log only
    run_id = m.start_quickstart("confirm", ack=token)
    paths = call_paths(runs_root, run_id)
    site_log = runs_root / site / f".{run_id}.engine.log"
    wait_run(runs_root / site / run_id)
    assert paths.log.is_file() and not site_log.exists()   # nothing has looked at the slot yet
    assert m.active() == (site, run_id)                    # the first match moves the log
    assert site_log.is_file() and not paths.log.exists()
    assert paths.answer.exists()                           # the child's stdout is still open on it
    with open(site_log, "a") as log:
        log.write("engine: a line in the moved log\n")
    assert "a line in the moved log" in m.log_tail(site, run_id)
    assert purge.classify(site_log.name) == "raw"
    assert purge._belongs_to(site_log.name) == (run_id, True)
    assert m.stop(site, run_id)
    assert answered(m)["object"]["status"] == "ran"
    assert "a line in the moved log" in site_log.read_text()
    assert call_ids(runs_root) == {first}                  # the ran call left nothing in .quickstart

    third = call(m)["run_id"]                              # the next call prunes the old ask's log
    assert call_ids(runs_root) == {third}
    stray = call_paths(runs_root, "20261101_060000")       # a dead call with no run folder
    stray.answer.write_text("{}")
    stray.log.write_text("scan: old\n")
    m.recover()
    assert call_ids(runs_root) == {third}
    assert site_log.is_file()


def test_the_log_moves_with_no_poll_before_the_child_exits(qs, runs_root):
    m = qs.build().manager
    ask = call(m)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    qs.launcher.env["FAKE_FINISH"] = "1"
    run_id = m.start_quickstart("confirm", ack=token)
    ran = answered(m)                                      # attribute reads only: no slot poll
    assert ran["object"]["status"] == "ran" and ran["rc"] == 0
    paths = call_paths(runs_root, run_id)
    assert (runs_root / site / f".{run_id}.engine.log").is_file()
    assert not paths.log.exists() and not paths.answer.exists() and not paths.pid.exists()


def test_a_child_that_outlives_a_console_restart_keeps_its_log(qs, runs_root):
    m1 = qs.build().manager
    ask = call(m1)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    run_id = "20261112_150000"                             # launched by a console that is gone now
    paths = call_paths(runs_root, run_id)
    argv = build_argv(sys.executable, run_id, token=token)
    child = launch([argv[0], FAKE, *argv[1:]], paths.answer, paths.log,
                   {**os.environ, "SCAN_RUNS_DIR": str(runs_root), "SCAN_SITES_DIR": str(qs.sites),
                    **qs.launcher.env})
    qs.launcher.procs.append(child)                        # killed at teardown
    paths.pid.write_text(f"{child.pid}\n")
    run_dir = runs_root / site / run_id
    wait_run(run_dir)
    site_log = runs_root / site / f".{run_id}.engine.log"

    m2 = qs.build().manager
    assert m2.recover() == []                              # its engine lives: left alone
    assert site_log.is_file() and not paths.log.exists()   # the log moved, never deleted
    assert paths.answer.exists() and paths.pid.exists()    # M1: the live child's files stay
    with pytest.raises(RunInProgress):
        m2.start_quickstart("start")

    os.kill(child.pid, signal.SIGINT)
    child.wait(timeout=30)
    assert m2.recover() == []                              # the fake wrote its own stop
    assert site_log.is_file()
    assert not paths.answer.exists() and not paths.pid.exists()
    assert json.loads((run_dir / "run.json").read_text())["state"] == "stopped"


def test_a_poll_while_running_keeps_the_answer_file(qs, runs_root):
    m = qs.build().manager
    ask = call(m)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    run_id = m.start_quickstart("confirm", ack=token)
    child = qs.launcher.procs[-1]
    paths = call_paths(runs_root, run_id)
    wait_run(runs_root / site / run_id)                    # the fake waits here until SIGINT
    assert m.quickstart_phase() == {"phase": "running", "site": site, "run_id": run_id, "here": True}
    assert paths.answer.exists() and not paths.log.exists()
    os.kill(child.pid, signal.SIGINT)                      # release it
    ran = answered(m)
    assert m.quickstart_phase() == {"phase": "answered", "site": site, "run_id": run_id, "here": True}
    assert ran["object"]["status"] == "ran"                # written into the file the watcher read
    assert (runs_root / site / f".{run_id}.engine.log").is_file()
    assert not paths.answer.exists()


# --- the watcher (pinned 3, QSPN-WIDEN-2) -----------------------------------------------------

@pytest.mark.parametrize("mode,status", [("ask", "ask"), ("choose", "choose"), ("refused", "refused")])
def test_watch_keeps_the_answer_object(qs, runs_root, mode, status):
    m = qs.build().manager
    qs.launcher.env["FAKE_QS"] = mode
    ans = call(m)
    obj = ans["object"]
    assert isinstance(obj, dict) and obj["status"] == status
    assert ans["rc"] == obj["rc"] == 2
    assert ans["site"] == (obj["site"] or None)
    assert ans["log_tail"] is None
    assert (ans["remove"], ans["new_site"], ans["use_site"], ans["token"]) == ((), False, None, None)
    assert isinstance(ans["finished_at"], str) and ans["finished_at"]
    assert m.last_error is None                            # an answer is not an error
    paths = call_paths(runs_root, ans["run_id"])
    assert not paths.answer.exists() and not paths.pid.exists()
    assert m.quickstart_phase()["phase"] == "answered"


@pytest.mark.parametrize("mode", ["none", "garbled", "crash"])
def test_no_or_garbled_stdout_is_none_with_log_tail(qs, mode):
    m = qs.build().manager
    qs.launcher.env["FAKE_QS"] = mode
    ans = call(m)
    assert ans["object"] is None
    assert isinstance(ans["log_tail"], str) and ans["log_tail"].strip()
    assert m.last_error is None


@pytest.mark.parametrize("text", [
    json.dumps([{"status": "ask", "rc": 2}]),
    json.dumps({"status": "maybe", "rc": 2}),
    json.dumps({"status": "ask", "rc": "2"}),
    json.dumps({"status": "ask", "rc": True}),
    json.dumps({"status": "ask", "rc": 2, "pad": "a" * (5 * 1024 * 1024)}),
    "{}\n{}",
])
def test_answer_that_is_not_a_contract_object_is_none(rec_manager, recorder, text):
    recorder.answer = text.encode()
    ans = call(rec_manager)
    assert ans["object"] is None
    assert ans["log_tail"].strip()


def test_an_answer_just_under_the_cap_counts(rec_manager, recorder):
    obj = {"status": "refused", "rc": 2, "pad": ""}
    obj["pad"] = "a" * (manager_module.ANSWER_MAX - len(json.dumps(obj)))
    recorder.answer = json.dumps(obj).encode()
    assert len(recorder.answer) == manager_module.ANSWER_MAX == 4 * 1024 * 1024
    assert call(rec_manager)["object"]["status"] == "refused"


def test_a_widened_status_is_not_a_contract_answer(rec_manager, recorder):
    recorder.answer = json.dumps({**ask_obj(), "status": "widened"}).encode()
    ans = call(rec_manager)
    assert ans["object"] is None and ans["log_tail"].strip()


# --- the binding checks (pinned 5, 6, 14; F2, F8) ---------------------------------------------

def test_confirm_binds_to_the_held_ask(rec_manager, recorder):
    m = rec_manager
    with pytest.raises(StaleAnswer):                       # no held answer
        m.start_quickstart("confirm", ack=TOKEN)
    m.last_answer = held(ask_obj(), remove=(OTHER,))
    for ack in (STALE, "tök-one", "\udcff", None, "", TOKEN + " ", 7):
        with pytest.raises(StaleAnswer):
            m.start_quickstart("confirm", ack=ack)
    for obj in (choose_obj([{"cidr": NET["cidr"], "remove": [OTHER]}]),
                {**ask_obj(), "status": "refused"}, ask_obj(None), ask_obj(""), None):
        m.last_answer = held(obj)
        with pytest.raises(StaleAnswer):
            m.start_quickstart("confirm", ack=TOKEN)
    m.last_answer = held(ask_obj())
    with pytest.raises(StaleAnswer):
        m.start_quickstart("continue", ack=TOKEN)          # no such action
    assert recorder.calls == []

    m.last_answer = held(ask_obj(), remove=(OTHER,))
    run_id = m.start_quickstart("confirm", ack=TOKEN)
    assert recorder.calls[-1] == build_argv(sys.executable, run_id, remove=(OTHER,), token=TOKEN)
    assert recorder.calls[-1][-4:] == ["--remove", OTHER, "--i-am-authorised", TOKEN]


def test_two_confirms_launch_once(rec_manager, recorder):
    m = rec_manager
    m.last_answer = held(ask_obj())
    barrier = threading.Barrier(2)
    results = []

    def click():
        barrier.wait()
        try:
            results.append(m.start_quickstart("confirm", ack=TOKEN))
        except (RunInProgress, StaleAnswer) as exc:
            results.append(type(exc))

    threads = [threading.Thread(target=click) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert len(recorder.calls) == 1
    assert len(results) == 2                                           # both answered
    assert sum(isinstance(r, str) for r in results) == 1
    assert [r for r in results if not isinstance(r, str)][0] in (RunInProgress, StaleAnswer)


def test_choose_sends_that_choices_remove_only(rec_manager, recorder):
    m = rec_manager
    choices = [{"cidr": NET["cidr"], "remove": [OTHER, THIRD]}, {"cidr": OTHER, "remove": [NET["cidr"]]}]
    m.last_answer = held(choose_obj(choices), remove=(THIRD,))
    run_id = m.start_quickstart("choose", cidr=NET["cidr"], ack=TOKEN, site="acme")
    argv = recorder.calls[-1]
    assert argv == build_argv(sys.executable, run_id, remove=(OTHER, THIRD))
    assert removes(argv) == [OTHER, THIRD] and "--i-am-authorised" not in argv
    calls = len(recorder.calls)
    for cidr in (THIRD, None, "", NET["cidr"] + " ", ["192.0.2.0/24"]):
        relaunch(m, choose_obj(choices))
        with pytest.raises(StaleAnswer):
            m.start_quickstart("choose", cidr=cidr)
    for bad in ([{"cidr": NET["cidr"], "remove": ["192.0.2.0/24 --new-site"]}],
                [{"cidr": NET["cidr"], "remove": ["not-a-cidr"]}],
                [{"cidr": NET["cidr"], "remove": OTHER}], "nope", None):
        m.last_answer = held(choose_obj(bad))
        with pytest.raises(StaleAnswer):
            m.start_quickstart("choose", cidr=NET["cidr"])
    m.last_answer = held(ask_obj())
    with pytest.raises(StaleAnswer):                       # choose against an ask
        m.start_quickstart("choose", cidr=NET["cidr"])
    assert len(recorder.calls) == calls


def test_use_site_binds_to_the_held_cover_list(rec_manager, recorder):
    m = rec_manager
    m.last_answer = held(cover_obj(), remove=(OTHER,))
    form_site = "".join(["ac", "me"])                      # equal to the held name, not the same str
    run_id = m.start_quickstart("use_site", site=form_site, ack=ACME_ACK)
    argv = recorder.calls[-1]
    assert argv == build_argv(sys.executable, run_id, remove=(OTHER,), use_site="acme", token=ACME_ACK)
    assert argv[-6:] == ["--remove", OTHER, "--use-site", "acme", "--i-am-authorised", ACME_ACK]
    calls = len(recorder.calls)
    for site, ack in (("nobody", ACME_ACK), ("old", ACME_ACK), ("old", None), ("acme", BETA_ACK),
                      ("acme", "tök-acme"), ("acme", None), ("acme", STALE), (None, ACME_ACK)):
        relaunch(m, cover_obj(), remove=(OTHER,))
        with pytest.raises(StaleAnswer):
            m.start_quickstart("use_site", site=site, ack=ack)
    m.last_answer = held(ask_obj())                        # a plain ask has no list to use
    with pytest.raises(StaleAnswer):
        m.start_quickstart("use_site", site="acme", ack=TOKEN)
    assert len(recorder.calls) == calls


def test_new_site_then_confirm_repeats_new_site(qs, runs_root):
    m = qs.build().manager
    qs.launcher.env["FAKE_QS"] = "choose"
    qs.launcher.env["FAKE_QS_COVERED"] = json.dumps([{"site": "acme", "allow": NET["cidr"]}])
    assert call(m)["object"]["status"] == "choose"
    cover = call(m, "choose", cidr=NET["cidr"])
    assert cover["object"]["cover"] and cover["remove"] == (OTHER,)
    new = call(m, "new_site")
    assert qs.launcher.calls[-1][8:] == ["--remove", OTHER, "--new-site"]
    assert new["new_site"] is True and new["remove"] == (OTHER,)
    t2 = new["object"]["screen"]["token"]
    assert new["object"]["status"] == "ask" and new["object"]["cover"] is None and t2
    qs.launcher.env["FAKE_FINISH"] = "1"
    ran = call(m, "confirm", ack=t2)
    assert qs.launcher.calls[-1][8:] == ["--remove", OTHER, "--new-site", "--i-am-authorised", t2]
    assert ran["object"]["status"] == "ran" and ran["site"] == new["site"]
    assert ran["new_site"] is True and ran["token"] == t2


def test_cover_actions_refused_where_the_contract_offers_none(rec_manager, recorder):
    m = rec_manager
    m.last_answer = held(cover_obj(cover_new=False))
    with pytest.raises(StaleAnswer):                       # the site cap: no new site offered
        m.start_quickstart("new_site")
    m.last_answer = held(cover_obj())
    with pytest.raises(StaleAnswer, match="Choose one of the listed sites"):    # F8
        m.start_quickstart("confirm", ack=ACME_ACK)
    m.last_answer = held(ask_obj())
    with pytest.raises(StaleAnswer):                       # a plain ask offers no new site
        m.start_quickstart("new_site")
    assert recorder.calls == []
    m.last_answer = held(cover_obj(), remove=(OTHER,))
    run_id = m.start_quickstart("new_site", ack=ACME_ACK)
    assert recorder.calls[-1] == build_argv(sys.executable, run_id, remove=(OTHER,), new_site=True)


# --- restart and the last thing that happened (pinned 10) -------------------------------------

def test_restart_treats_a_quickstart_run_like_a_classic_one(qs, runs_root):
    m1 = qs.build().manager
    ask = call(m1)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    run_id = m1.start_quickstart("confirm", ack=token)
    child = qs.launcher.procs[-1]
    run_dir = runs_root / site / run_id
    wait_run(run_dir)
    tool = int((run_dir / "tool-pgids").read_text().split()[0])

    m2 = qs.build().manager                                # the restarted console
    assert m2.running_run() == {"site": site, "run_id": run_id, "here": False}
    assert m2.quickstart_phase() == {"phase": "running", "site": site, "run_id": run_id, "here": False}
    assert m2.recover() == []                              # its engine lives
    assert json.loads((run_dir / "run.json").read_text())["state"] == "running"
    assert child.poll() is None

    os.killpg(child.pid, signal.SIGKILL)                   # the engine dies without a word
    assert answered(m1)["object"] is None
    assert alive(tool)
    assert m2.running_run() is None
    assert m2.recover() == [run_id]
    assert json.loads((run_dir / "run.json").read_text())["state"] == "interrupted"
    assert wait_until(lambda: not alive(tool))


def test_start_and_start_quickstart_clear_each_others_last_thing(qs, runs_root):
    m = qs.build(engine=False).manager                     # a classic child that exits at once
    m.last_error = "the last run's refusal"
    call(m)
    assert m.last_error is None and m.last_answer is not None
    m.start(request())
    assert m.last_answer is None
    assert wait_until(lambda: m.last_error is not None)    # no run folder: the classic refusal
    m.start_quickstart("start")
    assert m.last_error is None
    assert answered(m)["object"]["status"] == "ask"
