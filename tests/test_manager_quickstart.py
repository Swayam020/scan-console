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
named `scan`, which the guard resolves to the fake. Synthetic data only (RFC 5737 ranges).
NEXT 554: that console-script plant runs in a network namespace of its own on root (tests/netns.py), so
coord/scan-procs.py (the "a real scan runs?" check of coord/suite.sh and kb-refresh) skips it, as it skips any
engine shape that sits in another namespace with lo alone (NEXT 471)."""
import ast
import contextlib
import fcntl
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import netns
from app import manager as manager_module
from app import quickstart_launch
from app.manager import RunInProgress, ScanManager, SlotBusy, StaleAnswer, ToolLeftRunning
from app.quickstart_launch import build_argv, call_paths, launch
from helpers import carries_env, env_carriers
from scanengine import purge
from scanengine.run import RunState, private_mkdir
from test_manager import (CLOCK, OTHER_SITE, RANGE, REPO_ROOT, RUN_ID, SITE, alive,  # noqa: F401
                          assert_marker_readable, assert_no_tool_left, dead_pid, harness, plant_run,
                          request, runs_root, tool_recorded, wait_until)

FAKE = "tests/fake_quickstart.py"
FAKE_ENGINE = REPO_ROOT / "tests" / "fake_engine.py"
NET = {"cidr": "192.0.2.0/24", "gateway": "192.0.2.1", "mac": "02:00:5e:00:00:01"}
OTHER = "198.51.100.0/24"                   # the fake's second network under FAKE_QS=choose
THIRD = "203.0.113.0/24"                    # a network no answer offers
TOKEN = "".join(["a1b2", "c3d4"])                           # a screen token, as a held answer carries it
T2 = "".join(["a1b2", "c3d5"])
STALE = "".join(["a1b2", "c3d6"])                         # a well-formed token no held screen showed
ACME_ACK = "".join(["a1b2", "c3d7"])
BETA_ACK = "".join(["a1b2", "c3d8"])
SYNTH_SITE = "net-synthetic"
FIRST_SITE = "aaa-plant"                    # a site name every listing meets before net-…
OLD_ID = "20261101_080000"                  # a run started before this console
WINDOW_ID = "20261205_210000"               # NEXT 246b: a call whose child is caught inside execve
QDIR = ".quickstart"
ANSWER_WAIT = 60.0
CLOSE_GRACE = 10.0                  # s: SIGINT to a child, its own stop, then SIGKILL (NEXT 631)


# --- launchers --------------------------------------------------------------------------------

class QsLauncher:
    """The quickstart seam on tests/fake_quickstart.py: the argv the manager built (checked to be the
    engine's own), with the fake put in as argv[1] so the guard passes it, started through Task 1's
    `launch` (stdout to the answer file, stderr to the log, own session, the env the manager gave
    plus this test's FAKE_* switches).

    close() kills each child's group, then the group of every tool a call's run folder recorded
    (tool-pgids): the fake's `sleep 300` leads its own session, as a real tool does, so the child's
    group does not reach it, and a held test that fails before its stop would leave it running. A
    recorded group is killed only while its leader carries this launcher's FAKE_QS_TAG (a recycled
    pid is someone else's)."""

    def __init__(self, net_file: Path):
        self.tag = secrets.token_hex(8)
        self.net_dir = Path(net_file).parent
        self.env = {"FAKE_QS_NET": str(net_file), "FAKE_QS_TAG": self.tag}
        self.calls: list[list[str]] = []
        self.envs: list[dict] = []
        self.procs: list[subprocess.Popen] = []

    def __call__(self, argv, out_path, log_path, env) -> subprocess.Popen:
        assert argv[:4] == [sys.executable, "-m", "scanengine.cli", "quickstart"], argv
        self.calls.append(list(argv))
        self.envs.append(dict(env))
        ready = self.net_dir / f"ready-{self.tag}-{len(self.calls)}"
        proc = launch([argv[0], FAKE, *argv[1:]], out_path, log_path,
                      {**env, **self.env, "FAKE_WATCH_READY": str(ready)})
        self.procs.append(proc)
        # Popen returns inside execve, before the kernel lays out the new argv (the window NEXT 324
        # documents): a busy check asked now would read an empty /proc/<pid>/cmdline and not see an
        # engine, though the manager has already written this call's marker. The fake's own main
        # touches the file in user space, which only runs once its argv is the engine's.
        assert wait_until(lambda: ready.is_file(), 30), (
            f"quickstart call {len(self.calls)}: its child (pid {proc.pid}, exit {proc.poll()}) never "
            "ran its main, so the argv a busy check reads is not laid out yet")
        return proc

    def close(self) -> None:
        """NEXT 631 follow-up: nothing of these calls outlives the test, and nothing that is not ours
        is killed. SIGINT first, as a real stop is, and a bounded wait, so the child's own stop
        handler kills the tool it started (the tool leads a session of its own; a SIGKILLed child
        never gets to). Then a recorded group is killed only while its leader still carries this
        launcher's FAKE_QS_TAG, and a bounded loop sweeps and kills until a deadline (a tool exec'd
        by an engine in its last moments needs more than one pass); every pid is read again right
        before its signal. Own children are reaped first; an engine that needs to reap its tool does
        so in CLOSE_GRACE. When environ is unreadable both marker proofs see nothing, so nothing can
        be proven this launcher's; the own-child assert still cannot fire, because _kill SIGKILLs
        and reaps every own child before it (NEXT 631 r3 nit 6). The sweep loop runs on its own 5 s
        deadline, because the SIGINT wait above may already have spent CLOSE_GRACE (NEXT 631 r4 M1)."""
        for proc in self.procs:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
        deadline = time.monotonic() + CLOSE_GRACE
        for proc in self.procs:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
        # Reap own children first, so a tool in the exec window started by a surviving child is
        # caught by the scan below (NEXT 631 r3 nit 3, like kill_all's sweep ordering).
        for proc in self.procs:
            _kill(proc)
        for pgid in self._tool_groups():
            if _carries_tag(pgid, self.tag):
                _kill_group(pgid)
        # Bounded loop on its OWN deadline (NEXT 631 r4 M1): the SIGINT wait above may already have
        # spent CLOSE_GRACE on a child that ignores or is slow on SIGINT, and reusing that deadline
        # would run zero sweeps and leave an unrecorded tool alive. Exit early once 3 consecutive
        # sweeps find no carrier (nothing to clean), else spin until the deadline.
        sweep_deadline = time.monotonic() + 5.0
        empty_sweeps = 0
        while time.monotonic() < sweep_deadline:
            carriers = env_carriers("FAKE_QS_TAG", self.tag)
            if not carriers:
                empty_sweeps += 1
                if empty_sweeps >= 3:
                    break
            else:
                empty_sweeps = 0
                for pid in carriers:
                    if _carries_tag(pid, self.tag):
                        _kill_group(pid)
            time.sleep(0.1)
        # Closing proof: every own child is reaped, and no tag carrier survives.
        assert wait_until(lambda: all(proc.poll() is not None for proc in self.procs), 2), \
            f"the close left its own child(ren) alive: {[p.pid for p in self.procs if p.poll() is None]}"
        assert wait_until(lambda: not env_carriers("FAKE_QS_TAG", self.tag), 5), \
            f"a process of this call outlived the close: {env_carriers('FAKE_QS_TAG', self.tag)}"

    def _tool_groups(self) -> set[int]:
        """Every group a run folder under the runs roots these calls were given recorded."""
        groups: set[int] = set()
        for root in {env.get("SCAN_RUNS_DIR") for env in self.envs} - {None}:
            for f in Path(root).glob("*/*/tool-pgids"):
                with contextlib.suppress(OSError):
                    groups.update(int(x) for x in f.read_text().split() if x.isdigit())
        return groups - {os.getpgrp()}


def _carries_tag(pid: int, tag: str) -> bool:
    """Is `pid` a live process whose environment holds FAKE_QS_TAG=`tag`? (helpers.carries_env: /proc
    only; with no /proc it is False.)"""
    return carries_env(pid, "FAKE_QS_TAG", tag)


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


def _kill_group(pid: int) -> None:
    """SIGKILL the pid's own group when it leads one, else pid itself (NEXT 631: callers read the
    pid's marker right before; a pid that is not a leader must never take its group down with it)."""
    try:
        if os.getpgid(pid) == pid:
            os.killpg(pid, signal.SIGKILL)
        else:
            os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


class Plants:
    """Live processes a test plants as "a run this console did not start", every one a fake."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.procs: list[subprocess.Popen] = []
        self.run_dirs: list[Path] = []

    def module_form(self) -> subprocess.Popen:
        """A live `python tests/fake_quickstart.py -m scanengine.cli quickstart …`: an engine to the
        identity check, held for good on a file that never appears, writing nothing anywhere. Returns
        only once the fake runs its main: until then its argv is not laid out, and a busy check (which
        reads /proc/<pid>/cmdline) would not see the engine it is (NEXT 246: Popen returns inside
        execve, NEXT 324's window)."""
        scratch = self.tmp / f"plant-{len(self.procs)}"
        (scratch / "runs").mkdir(parents=True)
        (scratch / "sites").mkdir()
        argv = [sys.executable, FAKE, *build_argv(sys.executable, OLD_ID)[1:]]
        ready = scratch / "ready"
        proc = subprocess.Popen(argv, cwd=REPO_ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True,
                                env={"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(scratch / "runs"),
                                     "SCAN_SITES_DIR": str(scratch / "sites"),
                                     "FAKE_QS_HOLD": str(scratch / "never"),
                                     "FAKE_WATCH_READY": str(ready)})
        self.procs.append(proc)
        assert wait_until(lambda: ready.is_file(), 30), (
            f"the -m scanengine.cli plant (pid {proc.pid}, exit {proc.poll()}) never ran its main: "
            "the argv the busy rule reads is not laid out yet")
        return proc

    def script_form(self, runs_root: Path, site: str, run_id: str) -> subprocess.Popen:
        """A live `python …/bin/scan run …` (the console script's shape): tests/fake_engine.py
        through a symlink named `scan`, writing its own running run into runs_root/<site>/<run_id>/. On root it runs in
        a network namespace of its own, lo alone (NEXT 554, tests/netns.py): coord/scan-procs.py then does not count it."""
        link = self.tmp / "bin" / "scan"
        if not link.exists():
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(FAKE_ENGINE)
        argv = [sys.executable, str(link), "run", "--site", site, "--range", RANGE, "--profile", "quick",
                "--stages", "discover", "--run-id", run_id]
        proc = subprocess.Popen(argv, cwd=REPO_ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True, preexec_fn=netns.no_net_child(),
                                env={"PATH": os.environ.get("PATH", ""), "FAKE_RUNS": str(runs_root)})
        self.procs.append(proc)
        run_dir = runs_root / site / run_id
        self.run_dirs.append(run_dir)
        assert wait_until(lambda: tool_recorded(run_dir), 30), (
            f"the console-script plant (pid {proc.pid}, exit {proc.poll()}) never recorded its tool in "
            f"{run_dir / 'tool-pgids'}: its running run.json/engine.pid are not there for the busy rule")
        return proc

    def sleeper(self) -> subprocess.Popen:
        """A live pid that is not an engine: a recycled engine.pid."""
        proc = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        self.procs.append(proc)
        return proc

    def close(self) -> None:
        """NEXT 631 follow-up: nothing of a plant outlives the test. SIGINT first, as a real stop is,
        and a bounded wait, so an engine's own stop handler kills the tool it started. Then a
        recorded tool-pgids line is killed only while it still carries that run's FAKE_RUNS marker
        (a reused pid is someone else's), and a bounded loop sweeps and kills until a deadline (a
        tool exec'd by an engine in its last moments needs more than one pass); every pid is read
        again right before its signal. Own children are reaped first; an engine that needs to reap
        its tool does so in CLOSE_GRACE. When environ is unreadable the recorded and marker proofs
        see nothing; the own-child assert still cannot fire, because _kill SIGKILLs and reaps every
        own child before it (NEXT 631 r3 nit 6). The sweep loop runs on its own 5 s deadline,
        because the SIGINT wait above may already have spent CLOSE_GRACE (NEXT 631 r4 M1), and both
        the sweep and the closing proof cover every runs root a plant recorded under (r3 N9)."""
        if not self.procs and not self.run_dirs:
            return
        markers = {str(run_dir.parents[1]) for run_dir in self.run_dirs}
        for proc in self.procs:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
        deadline = time.monotonic() + CLOSE_GRACE
        for proc in self.procs:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
        # Reap own children first, so a tool started by a surviving engine in the exec window
        # is caught by the scan below (NEXT 631 r3 nit 3, same ordering as kill_all).
        for proc in self.procs:
            _kill(proc)
        for run_dir in self.run_dirs:                 # the fake engine's own sleep tool
            run_marker = str(run_dir.parents[1])
            try:
                lines = (run_dir / "tool-pgids").read_text().split()
            except OSError:
                lines = []
            for line in lines:
                try:
                    pid = int(line)
                except ValueError:
                    continue
                if carries_env(pid, "FAKE_RUNS", run_marker):
                    _kill_group(pid)
        # Bounded loop on its OWN deadline (NEXT 631 r4 M1): the SIGINT wait above may already have
        # spent CLOSE_GRACE on a child that ignores or is slow on SIGINT, and reusing that deadline
        # would run zero sweeps and leave an unrecorded tool alive. Every runs root is swept (N9).
        # Exit early once 3 consecutive sweeps find no carrier, else spin until the deadline.
        sweep_deadline = time.monotonic() + 5.0
        if markers:
            empty_sweeps = 0
            while time.monotonic() < sweep_deadline:
                found = {marker: env_carriers("FAKE_RUNS", marker) for marker in markers}
                if not any(found.values()):
                    empty_sweeps += 1
                    if empty_sweeps >= 3:
                        break
                else:
                    empty_sweeps = 0
                    for marker, carriers in found.items():
                        for pid in carriers:
                            if carries_env(pid, "FAKE_RUNS", marker):
                                _kill_group(pid)
                time.sleep(0.1)
        # Closing proof: every own child is reaped, and no marker carrier survives in any runs root.
        assert wait_until(lambda: all(proc.poll() is not None for proc in self.procs), 2), \
            f"the close left its own child(ren) alive: {[p.pid for p in self.procs if p.poll() is None]}"
        for marker in markers:
            assert wait_until(lambda: not env_carriers("FAKE_RUNS", marker), 5), \
                f"a process of this plant outlived the close: {env_carriers('FAKE_RUNS', marker)}"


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


def wait_tool(run_dir: Path) -> None:
    """NEXT 580b: the engine has recorded its tool, not merely opened tool-pgids. The fakes save
    run.json and then start the tool; a stop landing in that window was seen in a -n 4 run to leave
    `sleep 300` alive with no line in tool-pgids for any sweep to find."""
    assert wait_until(lambda: tool_recorded(run_dir), 30), (
        f"the engine never recorded its tool in {run_dir / 'tool-pgids'}")


def call_ids(runs_root: Path) -> set[str]:
    """The run ids that have any file in .quickstart/."""
    ids = set()
    for f in (runs_root / QDIR).iterdir() if (runs_root / QDIR).is_dir() else ():
        for suffix in manager_module.CALL_SUFFIXES:          # csec F8 M2: the real list (`.start` too)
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


HELD_ID = "20261112_140000"                 # the id of a synthetic held call


def held(obj, *, remove=(), new_site=False, use_site=None, token=None, run_id=HELD_ID) -> dict:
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
    run_dir = runs_root / SITE / run_id
    assert wait_until(lambda: (run_dir / "run.json").is_file())
    wait_tool(run_dir)                                    # NEXT 580b: a stop before the tool starts leaks it
    assert_marker_readable(run_dir, "FAKE_RUNS", str(runs_root))     # NEXT 631: the proof before the stop
    with pytest.raises(RunInProgress) as refused:
        m.start_quickstart("start")
    assert (refused.value.site, refused.value.run_id, refused.value.here) == (SITE, run_id, True)
    assert qs.launcher.calls == []
    assert m.stop(site, run_id)
    assert_no_tool_left(run_dir, timeout=30)

    hold = tmp_path / "go"
    qs.launcher.env["FAKE_QS_HOLD"] = str(hold)            # the reverse: a quickstart child is running
    qs_id = m.start_quickstart("start")
    with pytest.raises(RunInProgress) as refused:
        m.start(request())
    # this console's own call, before its run folder: here, so the refusal is never "another console's" (X NIT-5)
    assert (refused.value.site, refused.value.run_id, refused.value.here) == (None, qs_id, True)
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
        assert (refused.value.site, refused.value.run_id, refused.value.here) == (SITE, OLD_ID, False)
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
    # NEXT 468 (468-BLOCK-3D): the dead engine's recorded tool group is still alive, so a start is refused until it is
    # gone — the console kills nothing here. The operator's by-hand kill, then a start is accepted as before.
    with pytest.raises(ToolLeftRunning) as refused:
        m.start(request())
    assert str(refused.value) == manager_module.DEAD_RUN_LEFT_RUNNING
    groups = [int(x) for x in (runs_root / OTHER_SITE / script_id / "tool-pgids").read_text().split() if x.isdigit()]
    assert groups
    for pgid in groups:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    assert wait_until(lambda: not any(alive(pgid) for pgid in groups), 30)
    assert call(m)["object"]["status"] == "ask"
    assert m.start(request())[1] == f"{RUN_ID}-2"          # the held call's files keep RUN_ID
    assert engine.poll() is None                           # detection only: nothing was killed


def test_script_form_plant_runs_the_no_net_preexec(plants, runs_root, monkeypatch, tmp_path):
    """NEXT 554, on every box: the console-script plant starts its child with tests/netns.py's preexec (wrapped here so
    it leaves a mark, then runs the real one: on root this plant too gets its own namespace), and keeps its own session."""
    mark = tmp_path / "preexec-ran"
    real = netns.no_net_child()

    def stand_in() -> None:
        open(mark, "w").close()
        if real is not None:
            real()

    monkeypatch.setattr(netns, "no_net_child", lambda: stand_in)
    engine = plants.script_form(runs_root, OTHER_SITE, "20261101_090000")
    assert mark.is_file()
    assert os.getsid(engine.pid) == engine.pid


def test_script_form_plant_has_no_network_namespace_when_root(plants, runs_root):
    """NEXT 554: on root (the VM, where coord/suite.sh runs) the live `python …/bin/scan run …` plant sits in a net
    namespace that is not the host's (/proc/1) nor this process's, with lo as its one interface: what coord/scan-procs.py
    needs to skip it (NEXT 471). Fails, never skips, on root when the namespace did not take."""
    if os.geteuid() != 0:
        pytest.skip("needs root: off root the plant stays in the host namespace, which scan-procs.py counts (the safe side)")
    engine = plants.script_form(runs_root, OTHER_SITE, "20261101_090000")
    theirs = os.readlink(f"/proc/{engine.pid}/ns/net")
    assert re.fullmatch(r"net:\[[0-9]+\]", theirs)
    assert theirs != os.readlink("/proc/1/ns/net")
    assert theirs != os.readlink(f"/proc/{os.getpid()}/ns/net")
    lines = Path(f"/proc/{engine.pid}/net/dev").read_text().splitlines()
    assert lines[0].startswith("Inter-|") and lines[1].startswith(" face |")
    assert [line.split(":", 1)[0].strip() for line in lines[2:]] == ["lo"]
    argv = Path(f"/proc/{engine.pid}/cmdline").read_bytes().split(b"\0")[:-1]
    assert [a.decode() for a in argv[1:3]] == [str(plants.tmp / "bin" / "scan"), "run"]   # the shape is unchanged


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
    monkeypatch.setattr(manager_module, "_proc_cmdline", lambda pid: None)   # an unreadable argv
    monkeypatch.setattr(manager_module, "_proc_argv", lambda pid: None)      # both readers (MF1)
    seen.clear()
    assert m.running_run() is None and seen == []

    # no second copy of the rule in the manager: its one "scanengine.cli" is start()'s own argv
    tree = ast.parse(Path(manager_module.__file__).read_text())
    literals = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)]
    assert literals.count("scanengine.cli") == 1
    assert not hasattr(manager_module, "is_engine_argv")


# --- csec F8: a reused pid is no engine by its start record (`<pid> <ticks> <boot_id>`) ------------------------
# The live holders here are `sleep`s (plants.sleeper) whose argv only the faked is_engine_argv calls the engine's, so no
# engine-looking command line lives on the box (builder-pitfalls: suite.sh's "a real scan runs"). Ticks and boot id are
# read here on their own, not through the helper under test, so a parse slip on either side shows (M4).

BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
needs_proc = pytest.mark.skipif(not BOOT_ID.is_file(), reason="no procfs: no start record is written (argv only)")
REUSED = ("ticks", "boot")                 # the two certain answers; every other shape is "cannot tell"


def start_ticks(pid: int) -> int:
    """Field 22 of /proc/<pid>/stat, after the last ')'."""
    return int(Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()[19])


def this_boot() -> str:
    return BOOT_ID.read_text(encoding="ascii").strip()


def record_text(pid: int, *, ticks_off: int = 0, boot: str | None = None, rec_pid: int | None = None) -> str:
    return f"{pid if rec_pid is None else rec_pid} {start_ticks(pid) + ticks_off} {boot or this_boot()}\n"


def plant_record(path: Path, pid: int, kind: str) -> None:
    """A start record of shape `kind` at `path`. Every cannot-tell shape carries a "reused" verdict (other ticks)
    inside, so a reader that took it would answer wrongly."""
    reused = record_text(pid, ticks_off=1)
    other = this_boot()
    other = ("1" if other[0] != "1" else "2") + other[1:]
    bodies = {"same": record_text(pid), "ticks": reused, "boot": record_text(pid, boot=other),
              "pid": record_text(pid, ticks_off=1, rec_pid=pid + 1), "junk": "a reused pid, honest\n",
              "torn": reused[:-1], "oversize": reused + " " * 200, "crlf": reused[:-1] + "\r\n"}
    if kind == "none":
        return
    if kind == "symlink":
        target = path.parent / "elsewhere.start"
        target.write_text(reused)
        path.symlink_to(target)
    elif kind == "fifo":
        os.mkfifo(path, 0o600)
    else:
        path.write_text(bodies[kind])


@needs_proc
@pytest.mark.parametrize("kind", ["ticks", "boot", "same", "none", "pid", "junk", "torn", "oversize", "crlf",
                                  "symlink", "fifo"])
def test_a_reused_engine_pid_is_no_engine_by_its_start_record(qs, plants, runs_root, monkeypatch, kind):
    """csec F8 (a)-(d): engine.pid names a live process whose argv reads as the engine's. engine.start from another
    boot, or with other start ticks, makes it a reused pid: no start refused, recover marks the run interrupted, and
    SAFETY NEXT 187's `_engine_gone` says gone. A matching record, or none, junk, torn, oversize, a link, a FIFO or
    another pid's record (cannot tell), keeps today's argv-only answer: the engine, the run left running."""
    m = qs.build().manager
    sleeper = plants.sleeper()
    run_dir = plant_run(runs_root, OLD_ID, state="running", pid=sleeper.pid)
    plant_record(run_dir / "engine.start", sleeper.pid, kind)
    monkeypatch.setattr(quickstart_launch, "is_engine_argv", lambda argv: True)
    reused = kind in REUSED
    assert ScanManager._engine_pid_state(run_dir) == (not reused, False, False)
    assert manager_module._engine_gone(run_dir) is reused
    running = m.running_run()
    assert (running is None) if reused else running == {"site": SITE, "run_id": OLD_ID, "here": False}
    assert m.recover() == ([OLD_ID] if reused else [])
    assert RunState.load(run_dir).state == ("interrupted" if reused else "running")
    assert sleeper.poll() is None                          # the holder is never signalled


@needs_proc
@pytest.mark.parametrize("kind", ["ticks", "boot", "same", "pid", "symlink"])
def test_a_quickstart_marker_on_a_reused_pid_is_pruned_with_its_start_record(qs, plants, runs_root, monkeypatch,
                                                                             kind):
    """csec F8 (e): a `.quickstart/<id>.pid` marker (either start kind writes one) on a reused pid refuses no start, and
    the prune takes the call's files, its `.start` too; a marker its record proves (or cannot tell) is kept, as today."""
    m = qs.build().manager
    sleeper = plants.sleeper()
    paths = call_paths(runs_root, OLD_ID)
    private_mkdir(paths.answer.parent, exist_ok=True)
    paths.answer.write_text("")
    paths.pid.write_text(f"{sleeper.pid}\n")
    start = paths.pid.parent / f"{OLD_ID}.start"
    plant_record(start, sleeper.pid, kind)
    monkeypatch.setattr(quickstart_launch, "is_engine_argv", lambda argv: True)
    reused = kind in REUSED
    running = m.running_run()
    assert (running is None) if reused else running["run_id"] == OLD_ID
    m.recover()                                            # prunes .quickstart/
    assert [paths.pid.exists(), paths.answer.exists(), os.path.lexists(start)] == [not reused] * 3
    assert sleeper.poll() is None


@needs_proc
@pytest.mark.parametrize("kind", ["classic", "quickstart"])
def test_each_start_writes_a_start_record_and_its_settle_takes_it(plants, runs_root, tmp_path, kind):
    """csec F8 M1/M2: both start kinds write `.quickstart/<id>.start` (the child's pid, start ticks and this boot,
    owner-only) right after the busy marker; once the child is gone and the call settled, no `.start` is left."""
    (tmp_path / "sites").mkdir()
    m = ScanManager(runs_root, launcher=lambda *a: plants.module_form(), clock=CLOCK, sites_root=tmp_path / "sites",
                    quickstart_launcher=lambda *a: plants.module_form())
    run_id = m.start(request())[1] if kind == "classic" else m.start_quickstart("start")
    child = plants.procs[-1]
    marker = call_paths(runs_root, run_id).pid
    start = marker.parent / f"{run_id}.start"
    assert marker.read_text() == f"{child.pid}\n"
    assert start.is_file(), f"no start record beside the {kind} marker"
    assert start.read_text() == record_text(child.pid)
    assert stat.S_IMODE(start.lstat().st_mode) == 0o600
    os.kill(child.pid, signal.SIGKILL)                     # the watcher reaps it and settles the call
    assert wait_until(lambda: m._active is None, 30)
    assert not marker.exists() and not os.path.lexists(start)


@pytest.mark.parametrize("suffix", [".json", ".engine.log", ".pid", ".start"])
def test_any_one_call_file_alone_keeps_its_id_taken(rec_manager, runs_root, suffix):
    """csec F8 r1 minor 2: `_call_files_exist` / `_run_id_taken` by themselves (no prune before them) count each of a
    call's files, `.start` included: an id with only a stale record is never issued beside it."""
    qdir = runs_root / QDIR
    private_mkdir(qdir, exist_ok=True)
    assert rec_manager._call_files_exist(RUN_ID) is False
    (qdir / f"{RUN_ID}{suffix}").write_text("1 2 3\n")
    assert rec_manager._call_files_exist(RUN_ID) is True
    assert rec_manager._run_id_taken(RUN_ID) is True


@pytest.mark.parametrize("marked", ["own", "other"])
def test_an_own_marker_takes_its_start_record_and_another_calls_stays(rec_manager, runs_root, marked):
    """csec F8 r1 minor 1 (spec v2 M2): `_unlink_own_marker_locked` takes the `.start` only in the branch where the marker
    is still this child's; a marker another console rewrote under the same id keeps its record, and both stay."""
    paths = call_paths(runs_root, RUN_ID)
    private_mkdir(paths.pid.parent, exist_ok=True)
    own, other = 4242, 4343
    paths.pid.write_text(f"{own if marked == 'own' else other}\n")
    paths.start.write_text("theirs\n")
    with rec_manager._lock:
        took = rec_manager._unlink_own_marker_locked(RUN_ID, own)
    assert took is (marked == "own")
    assert [paths.pid.exists(), os.path.lexists(paths.start)] == [marked == "other"] * 2


def test_a_lone_start_record_keeps_its_id_taken_and_is_pruned(rec_manager, runs_root):
    """csec F8 M2: a `.start` is one of the call's files: its id is never issued again while it lies there, and the
    prune settles it like the others (a stale record beside a new marker would read a live call as reused)."""
    qdir = runs_root / QDIR
    private_mkdir(qdir, exist_ok=True)
    (qdir / f"{RUN_ID}.start").write_text("1 2 3\n")
    assert rec_manager.start_quickstart("start") != RUN_ID
    assert not os.path.lexists(qdir / f"{RUN_ID}.start")


@needs_proc
@pytest.mark.parametrize("unreadable", ["boot_id", "start_ticks"])
@pytest.mark.parametrize("kind", ["ticks", "boot"])
def test_a_record_that_cannot_be_checked_is_cannot_tell(plants, tmp_path, monkeypatch, unreadable, kind):
    """csec F8 fail-closed table: this boot's id, or the holder's stat, unreadable: never "reused", whatever the record
    says (the caller then keeps the argv-only answer)."""
    sleeper = plants.sleeper()
    record = tmp_path / "engine.start"
    plant_record(record, sleeper.pid, kind)
    assert manager_module._pid_reused(sleeper.pid, record) is True
    monkeypatch.setattr(manager_module.startrecord, unreadable, lambda *a: None)
    assert manager_module._pid_reused(sleeper.pid, record) is (unreadable == "start_ticks" and kind == "boot")


@needs_proc
@pytest.mark.parametrize("exc", [OSError(28, "No space left on device (test)"), ValueError("no procfs (test)")])
@pytest.mark.parametrize("kind", ["classic", "quickstart"])
def test_a_start_record_that_cannot_be_written_refuses_nothing(plants, runs_root, tmp_path, monkeypatch, caplog,
                                                               kind, exc):
    """csec F8 failure path: no record is no refusal; the start goes on, its marker read by argv only (as before), and
    the log says so."""
    def fails(path, pid):
        raise exc

    monkeypatch.setattr(manager_module.startrecord, "write_record", fails)
    (tmp_path / "sites").mkdir()
    m = ScanManager(runs_root, launcher=lambda *a: plants.module_form(), clock=CLOCK, sites_root=tmp_path / "sites",
                    quickstart_launcher=lambda *a: plants.module_form())
    with caplog.at_level("WARNING"):
        run_id = m.start(request())[1] if kind == "classic" else m.start_quickstart("start")
    child = plants.procs[-1]
    marker = call_paths(runs_root, run_id).pid
    assert marker.read_text() == f"{child.pid}\n" and not os.path.lexists(marker.parent / f"{run_id}.start")
    assert "start record" in caplog.text
    assert m.running_run()["run_id"] == run_id
    os.kill(child.pid, signal.SIGKILL)
    assert wait_until(lambda: m._active is None, 30)


@needs_proc
@pytest.mark.parametrize("planted", ["file", "symlink"])
def test_a_start_record_never_writes_over_what_is_there(tmp_path, planted):
    """csec F8 M3: O_CREAT|O_EXCL|O_NOFOLLOW: an existing record, or a link, is never written through."""
    from scanengine import startrecord
    target, path = tmp_path / "target", tmp_path / "x.start"
    target.write_text("theirs\n")
    if planted == "file":
        path.write_text("theirs\n")
    else:
        path.symlink_to(target)
    with pytest.raises(FileExistsError):
        startrecord.write_record(path, os.getpid())
    assert target.read_text() == "theirs\n" and path.read_text() == "theirs\n"
    fresh = tmp_path / "y.start"
    startrecord.write_record(fresh, os.getpid())
    assert fresh.read_text() == record_text(os.getpid()) and stat.S_IMODE(fresh.lstat().st_mode) == 0o600


@pytest.mark.parametrize("raw,want", [
    (b"12 34 " + b"a" * 36 + b"\n", (12, 34, "a" * 36)),
    (b"12 34 " + b"a" * 36, None), (b"12 34 " + b"a" * 36 + b"\n\n", None), (b"012 34 " + b"a" * 36 + b"\n", None),
    (b"0 34 " + b"a" * 36 + b"\n", None), (b"12 -34 " + b"a" * 36 + b"\n", None), (b"12  34 " + b"a" * 36 + b"\n", None),
    (b"12 34 " + b"A" * 36 + b"\n", None), (b"12 34 " + b"a" * 35 + b"\n", None), (b"\xd9\xa1 34 " + b"a" * 36 + b"\n", None),
    (b"12 " + b"3" * 21 + b" " + b"a" * 36 + b"\n", None), (b"", None), (b"12 34 " + b"a" * 36 + b"\n" + b" " * 200, None)])
def test_the_start_record_parse_is_strict(raw, want):
    """csec F8 nit 4: one full-match line, under the cap; anything else is no record (cannot tell)."""
    from scanengine import startrecord
    assert startrecord.parse_record(raw) == want


CHILD_RECORD = ("import json, os, sys\nfrom pathlib import Path\nfrom scanengine import startrecord\n"
                "run_dir = Path(sys.argv[1])\n"
                "(run_dir / 'engine.pid').write_text(f'{os.getpid()}\\n')\n"
                "startrecord.write_record(run_dir / 'engine.start', os.getpid())\n"
                "os.execv(sys.executable, [sys.executable, *json.loads(os.environ['PLANT_ARGV'])])\n")


@needs_proc
def test_a_live_engines_own_start_record_reads_as_the_engine_on_real_proc(runs_root, tmp_path):
    """csec F8 M4, no monkeypatch anywhere: a real child writes engine.pid and its own record through the one
    scanengine helper, as cli.py does, then execs into the module-form fake (an engine's argv, as plants.module_form;
    exec keeps field 22). The console's reader must call it the engine: a writer/reader slip would make every live
    engine read reused, and recover would then kill a live scan's tools. The child lives only inside this test."""
    run_dir = plant_run(runs_root, OLD_ID, state="running")
    scratch, log = tmp_path / "plant", tmp_path / "child.log"
    (scratch / "runs").mkdir(parents=True)
    (scratch / "sites").mkdir()
    ready = scratch / "ready"
    fake = [FAKE, *build_argv(sys.executable, OLD_ID)[1:]]
    with open(log, "wb") as out:
        child = subprocess.Popen([sys.executable, "-c", CHILD_RECORD, str(run_dir)], cwd=REPO_ROOT,
                                 stdin=subprocess.DEVNULL, stdout=out, stderr=out, start_new_session=True,
                                 env={"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(scratch / "runs"),
                                      "SCAN_SITES_DIR": str(scratch / "sites"), "FAKE_QS_HOLD": str(scratch / "never"),
                                      "FAKE_WATCH_READY": str(ready), "PLANT_ARGV": json.dumps(fake)})
    try:
        assert wait_until(lambda: ready.is_file() or child.poll() is not None, 30)
        assert ready.is_file(), log.read_text(errors="replace")
        assert (run_dir / "engine.start").read_text() == record_text(child.pid)
        assert ScanManager._engine_pid_state(run_dir) == (True, False, False)
        assert ScanManager._is_engine(child.pid, record=run_dir / "engine.start") is True
        assert ScanManager(runs_root, clock=CLOCK).running_run() == {"site": SITE, "run_id": OLD_ID, "here": False}
    finally:
        child.kill()
        child.wait()


# --- NEXT 246b: a marker naming a pid caught inside execve -------------------------------------

def _render_exec_window(monkeypatch, pid: int, empty_reads: int | None = 1) -> list[int]:
    """Render one live pid's execve window deterministically (NEXT 324's seam, not a sleep window): the
    one /proc read the busy rule makes says empty for the first `empty_reads` looks (`None`: always, a
    child held in the window), then the pid's real cmdline. Nothing else about the pid is faked, so
    `_argv_pending` still decides on the real /proc/stat and exe link. Returns a one-slot read counter.
    `_proc_argv` is faked too, so the base sha's `_is_engine` (which reads it) sees the same window: the
    RED is the reported bug, not a missing patch."""
    real_cmdline, real_argv = manager_module._proc_cmdline, manager_module._proc_argv
    reads = [0]

    def cmdline(p):
        if p != pid:
            return real_cmdline(p)
        reads[0] += 1
        if empty_reads is None or reads[0] <= empty_reads:
            return b""
        return real_cmdline(p)

    monkeypatch.setattr(manager_module, "_proc_cmdline", cmdline)
    monkeypatch.setattr(manager_module, "_proc_argv", lambda p: None if p == pid else real_argv(p))
    return reads


def _plant_marker(runs_root: Path, run_id: str, pid: int) -> Path:
    """`.quickstart/<run_id>.pid`, as start()/start_quickstart() write it after `Popen` returns."""
    marker = runs_root / QDIR / f"{run_id}.pid"
    private_mkdir(marker.parent, exist_ok=True)
    marker.write_text(f"{pid}\n")
    return marker


def _proc_state(pid: int) -> bytes | None:
    try:
        return manager_module._stat_state(Path(f"/proc/{pid}/stat").read_bytes())
    except OSError:
        return None


def test_next246b_a_marker_naming_a_pid_still_in_the_exec_window_refuses_the_start(qs, plants, runs_root,
                                                                                   monkeypatch):
    """NEXT 246b: a second console asks the busy rule about this console's just-written
    `.quickstart/<id>.pid` while the child is inside execve (empty cmdline). It cannot tell yet, and
    after the bounded look-again it still cannot: the pid counts as an engine, so the start is refused.
    On the base sha the empty read is "not an engine" and the start is launched (RED). The bound is
    pinned here (m1): 4 reads and 3 sleeps of 10 ms per check, so raising either constant fails."""
    m = qs.build().manager
    sleeps: list[float] = []
    real_time = manager_module.time
    monkeypatch.setattr(manager_module, "time",
                        SimpleNamespace(sleep=sleeps.append, monotonic=real_time.monotonic))
    held = plants.sleeper()                            # the child stays in the window for the whole check
    reads = _render_exec_window(monkeypatch, held.pid, empty_reads=None)
    _plant_marker(runs_root, WINDOW_ID, held.pid)
    assert m.running_run() == {"site": None, "run_id": WINDOW_ID, "here": False}
    assert reads[0] == 4 and sleeps == [0.01] * 3      # ENGINE_ARGV_LOOKS, then LOOKS - 1 waits
    with pytest.raises(RunInProgress) as refused:
        m.start_quickstart("start")
    assert refused.value.run_id == WINDOW_ID and refused.value.here is False
    assert reads[0] == 2 * 4 and sleeps == [0.01] * 6  # the busy check is made again under the lock
    assert manager_module.ENGINE_ARGV_LOOKS * manager_module.ENGINE_ARGV_LOOK_WAIT <= 0.05


def test_next246b_a_pid_that_leaves_the_window_as_a_non_engine_is_not_in_the_way(qs, plants, runs_root,
                                                                                  monkeypatch):
    """The bounded look-again is what keeps a recycled pid honest: its first read is empty (mid-exec),
    its next is the argv of some other program, so it is no engine and the start is allowed with no
    false refusal. On the base sha `_proc_cmdline` is never read by `_is_engine` (RED: no look-again)."""
    m = qs.build().manager
    other = plants.sleeper()
    reads = _render_exec_window(monkeypatch, other.pid, empty_reads=1)
    _plant_marker(runs_root, WINDOW_ID, other.pid)
    assert m.running_run() is None
    assert reads[0] >= 2, "the empty read must be looked at again, not refused at once"


def test_next246b_a_pid_that_leaves_the_window_as_the_engine_is_in_the_way(qs, plants, runs_root, monkeypatch):
    """The look-again lets a real engine finish exec: the first read is empty, the next is the engine's
    argv, so the run is named and the start refused (base: the empty read alone is "not an engine")."""
    m = qs.build().manager
    engine = plants.module_form()
    reads = _render_exec_window(monkeypatch, engine.pid, empty_reads=1)
    _plant_marker(runs_root, WINDOW_ID, engine.pid)
    assert m.running_run() == {"site": None, "run_id": WINDOW_ID, "here": False}
    assert reads[0] >= 2


def test_next246b_a_zombie_with_an_empty_cmdline_is_no_engine(qs, plants, runs_root, monkeypatch):
    """An empty cmdline alone is not an engine: a zombie's argv cannot be laid out either, and a
    just-exited child must never refuse the next start (`_argv_pending`'s zombie exclusion, NEXT 324).
    A guard for the fix: without that exclusion the fail-closed branch would refuse here."""
    m = qs.build().manager
    gone = subprocess.Popen([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    plants.procs.append(gone)                          # teardown reaps it
    assert wait_until(lambda: _proc_state(gone.pid) == b"Z", 30), "the child did not become a zombie"
    _render_exec_window(monkeypatch, gone.pid, empty_reads=None)
    _plant_marker(runs_root, WINDOW_ID, gone.pid)
    assert m.running_run() is None


def test_next246b_a_live_pid_whose_cmdline_cannot_be_read_is_no_engine(qs, plants, runs_root, monkeypatch):
    """Unchanged boundary (out of this item's scope): a read that cannot happen is no evidence of an
    engine, so the start is allowed, as before NEXT 246b."""
    m = qs.build().manager
    other = plants.sleeper()
    real_cmdline, real_argv = manager_module._proc_cmdline, manager_module._proc_argv
    monkeypatch.setattr(manager_module, "_proc_cmdline",
                        lambda p: None if p == other.pid else real_cmdline(p))
    monkeypatch.setattr(manager_module, "_proc_argv", lambda p: None if p == other.pid else real_argv(p))
    _plant_marker(runs_root, WINDOW_ID, other.pid)
    assert m.running_run() is None


def test_next246b_a_cmdline_with_no_argument_is_no_engine(qs, plants, runs_root, monkeypatch):
    """INPUT SHAPES (checklist 2): an exec with argc 0 gives `/proc/<pid>/cmdline` a NUL or NULs, not an
    empty read (measured: b"\\x00", never b""). It has no argv at all, so it is no engine — and it is not
    the execve window either, so it is never looked at again."""
    m = qs.build().manager
    other = plants.sleeper()
    real_cmdline = manager_module._proc_cmdline
    monkeypatch.setattr(manager_module, "_proc_cmdline",
                        lambda p: b"\x00" if p == other.pid else real_cmdline(p))
    _plant_marker(runs_root, WINDOW_ID, other.pid)
    assert m.running_run() is None


def test_next246b_an_unreadable_cmdline_falls_back_to_the_kernel_argv(qs, plants, runs_root, monkeypatch):
    """MF1: macOS has no procfs, so `_proc_cmdline` (the /proc reader, a module function on every
    platform) always answers None there, and the end-of-file block binds `_proc_argv` to
    app/darwinproc's kernel read instead. The busy rule must fall back to that argv: an emulated
    macOS host sees the live engine, names its run and refuses the start. Without the fallback the
    busy rule failed OPEN on macOS (every outside run "not an engine")."""
    m = qs.build().manager
    engine = plants.module_form()                      # a live plant whose kernel argv is the engine's
    real_argv = manager_module._proc_argv
    asked: list[int] = []

    def kernel_argv(pid):
        asked.append(pid)
        return real_argv(pid)

    monkeypatch.setattr(manager_module, "_proc_cmdline", lambda pid: None)   # no /proc on macOS
    monkeypatch.setattr(manager_module, "_proc_argv", kernel_argv)            # darwinproc's read
    _plant_marker(runs_root, WINDOW_ID, engine.pid)
    assert m.running_run() == {"site": None, "run_id": WINDOW_ID, "here": False}
    with pytest.raises(RunInProgress) as refused:
        m.start_quickstart("start")
    assert refused.value.run_id == WINDOW_ID and refused.value.here is False
    assert engine.pid in asked                           # the fallback read the kernel's argv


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
    assert m.start(request())[1] == f"{RUN_ID}-2"          # the held call's files keep RUN_ID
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
    assert m1.quickstart_phase() == {"phase": "starting", "site": None, "run_id": run_id, "here": True,
                                     "kind": "quickstart", "stoppable": False,
                                     "stopping": False, "stop_failed": False, "stop_phase": None}

    h2 = qs.build()
    m2 = h2.manager                                        # the restarted console
    for start in (lambda: m2.start(request()), lambda: m2.start_quickstart("start")):
        with pytest.raises(RunInProgress) as refused:
            start()
        assert refused.value.run_id == run_id
    assert m2.quickstart_phase() == {"phase": "starting", "site": None, "run_id": run_id, "here": False,
                                     "kind": None, "stoppable": False,
                                     "stopping": False, "stop_failed": False, "stop_phase": None}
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
    run_id = m.start_quickstart("confirm", ack=token, answer=ask["run_id"])
    run_dir = runs_root / site / run_id
    wait_run(run_dir)
    wait_tool(run_dir)                                    # NEXT 580b: wait for the record, not the file
    assert_marker_readable(run_dir, "FAKE_QS_TAG", qs.launcher.tag)  # NEXT 631: the proof before the stop
    assert m.active() == (site, run_id)
    assert m.stop(site, run_id) is True
    ran = answered(m)
    assert ran["object"]["status"] == "ran" and ran["site"] == site
    assert json.loads((run_dir / "run.json").read_text())["state"] == "stopped"
    assert qs.launcher.procs[-1].poll() is not None
    assert_no_tool_left(run_dir, tag=qs.launcher.tag, timeout=30)


def test_same_second_run_id_elsewhere_does_not_confuse_the_slot(qs, plants, runs_root):
    m = qs.build().manager
    ask = call(m)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    run_id = m.start_quickstart("confirm", ack=token, answer=ask["run_id"])
    child = qs.launcher.procs[-1]
    wait_run(runs_root / site / run_id)                    # no poll yet: the slot is unresolved
    wait_tool(runs_root / site / run_id)                   # NEXT 580b: the stop must find the tool recorded
    assert_marker_readable(runs_root / site / run_id, "FAKE_QS_TAG", qs.launcher.tag)  # NEXT 631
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
    assert_no_tool_left(runs_root / site / run_id, tag=qs.launcher.tag, timeout=30)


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
    site, run_id = h.manager.start(request())
    assert h.envs[-1]["SCAN_SITES_DIR"] == str(qs.sites)       # the classic child too
    run_dir = runs_root / SITE / run_id
    assert wait_until(lambda: (run_dir / "run.json").is_file())
    wait_tool(run_dir)                                         # NEXT 580b: a stop before the tool starts leaks it
    assert_marker_readable(run_dir, "FAKE_RUNS", str(runs_root))     # NEXT 631: the proof before the stop
    assert h.manager.stop(site, run_id)                          # one scan at a time, in tests too
    assert_no_tool_left(run_dir, timeout=30)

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
    run_id = m.start_quickstart("confirm", ack=token, answer=ask["run_id"])
    paths = call_paths(runs_root, run_id)
    site_log = runs_root / site / f".{run_id}.engine.log"
    wait_run(runs_root / site / run_id)
    wait_tool(runs_root / site / run_id)                   # NEXT 580b: the stop must find the tool recorded
    assert_marker_readable(runs_root / site / run_id, "FAKE_QS_TAG", qs.launcher.tag)  # NEXT 631
    assert paths.log.is_file() and not site_log.exists()   # nothing has looked at the slot yet
    assert m.active() == (site, run_id)                    # the first match moves the log
    assert site_log.is_file() and not paths.log.exists()
    assert paths.answer.exists()                           # the child's stdout is still open on it
    with open(site_log, "a") as log:
        log.write("engine: a line in the moved log\n")
    assert "a line in the moved log" in site_log.read_text()
    assert purge.classify(site_log.name) == "raw"
    assert purge._belongs_to(site_log.name) == (run_id, True)
    assert m.stop(site, run_id)
    assert answered(m)["object"]["status"] == "ran"
    assert "a line in the moved log" in site_log.read_text()
    assert call_ids(runs_root) == {first}                  # the ran call left nothing in .quickstart
    assert_no_tool_left(runs_root / site / run_id, tag=qs.launcher.tag, timeout=30)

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
    run_id = m.start_quickstart("confirm", ack=token, answer=ask["run_id"])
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
    run_id = m.start_quickstart("confirm", ack=token, answer=ask["run_id"])
    child = qs.launcher.procs[-1]
    paths = call_paths(runs_root, run_id)
    wait_run(runs_root / site / run_id)                    # the fake waits here until SIGINT
    assert m.quickstart_phase() == {"phase": "running", "site": site, "run_id": run_id, "here": True,
                                    "kind": "quickstart", "stoppable": True,
                                    "stopping": False, "stop_failed": False, "stop_phase": None}
    assert paths.answer.exists() and not paths.log.exists()
    os.kill(child.pid, signal.SIGINT)                      # release it
    ran = answered(m)
    assert m.quickstart_phase() == {"phase": "answered", "site": site, "run_id": run_id, "here": True,
                                    "kind": None, "stoppable": False,
                                    "stopping": False, "stop_failed": False, "stop_phase": None}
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
        m.start_quickstart("confirm", ack=TOKEN, answer=HELD_ID)
    m.last_answer = held(ask_obj(), remove=(OTHER,))
    for ack in (STALE, "tök-one", "\udcff", None, "", TOKEN + " ", 7):
        with pytest.raises(StaleAnswer):
            m.start_quickstart("confirm", ack=ack, answer=HELD_ID)
    for obj in (choose_obj([{"cidr": NET["cidr"], "remove": [OTHER]}]),
                {**ask_obj(), "status": "refused"}, ask_obj(None), ask_obj(""), None):
        m.last_answer = held(obj)
        with pytest.raises(StaleAnswer):
            m.start_quickstart("confirm", ack=TOKEN, answer=HELD_ID)
    m.last_answer = held(ask_obj())
    with pytest.raises(StaleAnswer):
        m.start_quickstart("continue", ack=TOKEN, answer=HELD_ID)          # no such action
    assert recorder.calls == []

    m.last_answer = held(ask_obj(), remove=(OTHER,))
    run_id = m.start_quickstart("confirm", ack=TOKEN, answer=HELD_ID)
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
            results.append(m.start_quickstart("confirm", ack=TOKEN, answer=HELD_ID))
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
    run_id = m.start_quickstart("choose", cidr=NET["cidr"], ack=TOKEN, site="acme", answer=HELD_ID)
    argv = recorder.calls[-1]
    assert argv == build_argv(sys.executable, run_id, remove=(OTHER, THIRD))
    assert removes(argv) == [OTHER, THIRD] and "--i-am-authorised" not in argv
    calls = len(recorder.calls)
    for cidr in (THIRD, None, "", NET["cidr"] + " ", ["192.0.2.0/24"]):
        relaunch(m, choose_obj(choices))
        with pytest.raises(StaleAnswer):
            m.start_quickstart("choose", cidr=cidr, answer=HELD_ID)
    for bad in ([{"cidr": NET["cidr"], "remove": ["192.0.2.0/24 --new-site"]}],
                [{"cidr": NET["cidr"], "remove": ["not-a-cidr"]}],
                [{"cidr": NET["cidr"], "remove": OTHER}], "nope", None):
        m.last_answer = held(choose_obj(bad))
        with pytest.raises(StaleAnswer):
            m.start_quickstart("choose", cidr=NET["cidr"], answer=HELD_ID)
    m.last_answer = held(ask_obj())
    with pytest.raises(StaleAnswer):                       # choose against an ask
        m.start_quickstart("choose", cidr=NET["cidr"], answer=HELD_ID)
    assert len(recorder.calls) == calls


def test_use_site_binds_to_the_held_cover_list(rec_manager, recorder):
    m = rec_manager
    m.last_answer = held(cover_obj(), remove=(OTHER,))
    form_site = "".join(["ac", "me"])                      # equal to the held name, not the same str
    run_id = m.start_quickstart("use_site", site=form_site, ack=ACME_ACK, answer=HELD_ID)
    argv = recorder.calls[-1]
    assert argv == build_argv(sys.executable, run_id, remove=(OTHER,), use_site="acme", token=ACME_ACK)
    assert argv[-6:] == ["--remove", OTHER, "--use-site", "acme", "--i-am-authorised", ACME_ACK]
    calls = len(recorder.calls)
    for site, ack in (("nobody", ACME_ACK), ("old", ACME_ACK), ("old", None), ("acme", BETA_ACK),
                      ("acme", "tök-acme"), ("acme", None), ("acme", STALE), (None, ACME_ACK)):
        relaunch(m, cover_obj(), remove=(OTHER,))
        with pytest.raises(StaleAnswer):
            m.start_quickstart("use_site", site=site, ack=ack, answer=HELD_ID)
    m.last_answer = held(ask_obj())                        # a plain ask has no list to use
    with pytest.raises(StaleAnswer):
        m.start_quickstart("use_site", site="acme", ack=TOKEN, answer=HELD_ID)
    assert len(recorder.calls) == calls


def test_new_site_then_confirm_repeats_new_site(qs, runs_root):
    m = qs.build().manager
    qs.launcher.env["FAKE_QS"] = "choose"
    qs.launcher.env["FAKE_QS_COVERED"] = json.dumps([{"site": "acme", "allow": NET["cidr"]}])
    assert call(m)["object"]["status"] == "choose"
    choose = m.last_answer
    cover = call(m, "choose", cidr=NET["cidr"], answer=choose["run_id"])
    assert cover["object"]["cover"] and cover["remove"] == (OTHER,)
    new = call(m, "new_site", answer=cover["run_id"])
    assert qs.launcher.calls[-1][8:] == ["--remove", OTHER, "--new-site"]
    assert new["new_site"] is True and new["remove"] == (OTHER,)
    t2 = new["object"]["screen"]["token"]
    assert new["object"]["status"] == "ask" and new["object"]["cover"] is None and t2
    qs.launcher.env["FAKE_FINISH"] = "1"
    ran = call(m, "confirm", ack=t2, answer=new["run_id"])
    assert qs.launcher.calls[-1][8:] == ["--remove", OTHER, "--new-site", "--i-am-authorised", t2]
    assert ran["object"]["status"] == "ran" and ran["site"] == new["site"]
    assert ran["new_site"] is True and ran["token"] == t2


def test_cover_actions_refused_where_the_contract_offers_none(rec_manager, recorder):
    m = rec_manager
    m.last_answer = held(cover_obj(cover_new=False))
    with pytest.raises(StaleAnswer):                       # the site cap: no new site offered
        m.start_quickstart("new_site", answer=HELD_ID)
    m.last_answer = held(cover_obj())
    with pytest.raises(StaleAnswer, match="Choose one of the listed sites"):    # F8
        m.start_quickstart("confirm", ack=ACME_ACK, answer=HELD_ID)
    m.last_answer = held(ask_obj())
    with pytest.raises(StaleAnswer):                       # a plain ask offers no new site
        m.start_quickstart("new_site", answer=HELD_ID)
    assert recorder.calls == []
    m.last_answer = held(cover_obj(), remove=(OTHER,))
    run_id = m.start_quickstart("new_site", ack=ACME_ACK, answer=HELD_ID)
    assert recorder.calls[-1] == build_argv(sys.executable, run_id, remove=(OTHER,), new_site=True)


# --- test infra: a held test that fails leaves no fake behind (pen 21:1x, brief (C)) -------------

def test_a_failing_held_test_leaves_no_fake_tool(qs, runs_root):
    """The fake's `sleep 300` is in its own session (pid == pgid, as a real tool is), so killing the fake's
    group does not reach it: a held test that fails before it stops its scan must still leave nothing, and
    QsLauncher.close() is the teardown every such test has."""
    m = qs.build().manager
    ask = call(m)
    run_id = m.start_quickstart("confirm", ack=ask["object"]["screen"]["token"], answer=ask["run_id"])
    run_dir = runs_root / ask["site"] / run_id
    wait_run(run_dir)
    wait_tool(run_dir)                                    # m-1: read the record once the tool is in it, never a half-written file
    tool = int((run_dir / "tool-pgids").read_text().split()[0])
    engine = qs.launcher.procs[-1]
    assert os.getpgid(tool) == tool != engine.pid and alive(tool)
    try:
        with pytest.raises(AssertionError):
            try:
                raise AssertionError("a held test fails before it stops its scan")
            finally:
                qs.launcher.close()                     # what the fixture's teardown runs
        assert engine.poll() is not None
        gone = wait_until(lambda: not alive(tool), 10)
    finally:
        if alive(tool):                                 # never leave it behind, even when this pin fails
            with contextlib.suppress(ProcessLookupError):
                os.killpg(tool, signal.SIGKILL)
    assert gone, "the fake tool's own session outlived QsLauncher.close()"


def test_qs_launcher_close_never_signals_a_stranger_in_a_recorded_run(tmp_path):
    """NEXT 631 follow-up (kill_all's fail-open, in this launcher's teardown): a recorded tool-pgids
    line need not name this launcher's own process any more (a reused pid). close() kills a recorded
    group only while its leader still carries this launcher's FAKE_QS_TAG."""
    launcher = QsLauncher(tmp_path / "net.json")
    runs = tmp_path / "runs"
    run_dir = runs / SITE / RUN_ID
    run_dir.mkdir(parents=True)
    stranger = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    (run_dir / "tool-pgids").write_text(f"{stranger.pid}\n")
    launcher.envs.append({"SCAN_RUNS_DIR": str(runs)})
    try:
        launcher.close()
        assert not wait_until(lambda: stranger.poll() is not None, 2), \
            "QsLauncher.close signalled a pid that does not carry its FAKE_QS_TAG"
    finally:
        try:
            os.killpg(stranger.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            stranger.wait(timeout=30)
        except subprocess.TimeoutExpired:
            stranger.kill()


def test_qs_launcher_close_scan_rechecks_the_marker_before_each_kill(tmp_path, monkeypatch):
    """NEXT 631 r3 minor 1: the scan loop in QsLauncher.close re-reads carries_env before each kill,
    so a kernel-reused pid is never signalled (the same guard kill_all has)."""
    launcher = QsLauncher(tmp_path / "net.json")
    runs = tmp_path / "runs"
    run_dir = runs / SITE / RUN_ID
    run_dir.mkdir(parents=True)
    stranger = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    (run_dir / "tool-pgids").write_text(f"{stranger.pid}\n")
    launcher.envs.append({"SCAN_RUNS_DIR": str(runs)})
    real, calls = env_carriers, [0]

    def patched_env_carriers(name, value):
        calls[0] += 1
        # First call returns the real carriers plus the stranger, so the scan sees it
        return real(name, value) + ([stranger.pid] if calls[0] == 1 else [])
    monkeypatch.setattr(sys.modules[__name__], "env_carriers", patched_env_carriers)
    try:
        launcher.close()
        assert not wait_until(lambda: stranger.poll() is not None, 2), \
            "QsLauncher.close scan signalled a pid that does not carry its FAKE_QS_TAG"
    finally:
        try:
            os.killpg(stranger.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            stranger.wait(timeout=30)
        except subprocess.TimeoutExpired:
            stranger.kill()


def test_plants_close_never_signals_a_stranger_recorded_in_a_run(tmp_path):
    """NEXT 631 follow-up: the same fail-open in Plants.close — a tool-pgids line a run recorded need
    not name that run's process any more. A recorded pid is killed only while it still carries the
    run's FAKE_RUNS marker."""
    plants = Plants(tmp_path)
    runs = tmp_path / "runs"
    run_dir = runs / OTHER_SITE / RUN_ID
    run_dir.mkdir(parents=True)
    plants.run_dirs.append(run_dir)
    stranger = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    (run_dir / "tool-pgids").write_text(f"{stranger.pid}\n")
    try:
        plants.close()
        assert not wait_until(lambda: stranger.poll() is not None, 2), \
            "Plants.close signalled a pid that does not carry its FAKE_RUNS marker"
    finally:
        try:
            os.killpg(stranger.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            stranger.wait(timeout=30)
        except subprocess.TimeoutExpired:
            stranger.kill()


def test_plants_close_scan_rechecks_the_marker_before_each_kill(tmp_path, monkeypatch):
    """NEXT 631 r3 minor 1: the scan loop in Plants.close re-reads carries_env before each kill,
    so a kernel-reused pid is never signalled (the same guard kill_all has). Plants.close needs a
    run_dir to compute its marker, so register one."""
    plants = Plants(tmp_path)
    runs = tmp_path / "runs"
    run_dir = runs / OTHER_SITE / RUN_ID
    run_dir.mkdir(parents=True)
    plants.run_dirs.append(run_dir)
    stranger = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    (run_dir / "tool-pgids").write_text(f"{stranger.pid}\n")
    real, calls = env_carriers, [0]

    def patched_env_carriers(name, value):
        calls[0] += 1
        # First call returns the real carriers plus the stranger, so the scan sees it
        return real(name, value) + ([stranger.pid] if calls[0] == 1 else [])
    monkeypatch.setattr(sys.modules[__name__], "env_carriers", patched_env_carriers)
    try:
        plants.close()
        assert not wait_until(lambda: stranger.poll() is not None, 2), \
            "Plants.close scan signalled a pid that does not carry its FAKE_RUNS marker"
    finally:
        try:
            os.killpg(stranger.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            stranger.wait(timeout=30)
        except subprocess.TimeoutExpired:
            stranger.kill()


def test_plants_close_sweeps_every_runs_root_a_plant_recorded(tmp_path):
    """NEXT 631 r3 N9: a plant may record runs under more than one root (SCAN_RUNS_DIR differs
    between its two shapes). close's marker set, sweep and closing proof cover every root, not only
    the first: a tool that appears after its engine's last moment has no tool-pgids line, so only
    the sweep under its own runs root can find it."""
    rig = Plants(tmp_path)
    roots = [tmp_path / "runs-a", tmp_path / "runs-b"]
    tools = []
    try:                                          # B4-n: a failed setup wait reaps what was started
        for i, root in enumerate(roots):
            run_dir = root / OTHER_SITE / f"run-{i}"
            run_dir.mkdir(parents=True)
            tool = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    env={**os.environ, "FAKE_RUNS": str(root)},
                                    start_new_session=True)
            tools.append(tool)
            def carries_this_root(pid=tool.pid, marker=str(root)):
                return carries_env(pid, "FAKE_RUNS", marker)
            assert wait_until(carries_this_root, 5), "a planted tool never set its marker"
            if i == 0:                            # the second root's tool is unrecorded: sweep only
                (run_dir / "tool-pgids").write_text(f"{tool.pid}\n", encoding="utf-8")
            rig.run_dirs.append(run_dir)
        rig.close()
        assert not alive(tools[0].pid) and not alive(tools[1].pid), \
            "a tool under a runs root the plant did not record first outlived the close"
    finally:
        _reap(*tools)


def _close_rig(cls, tmp_path):
    """A close harness with a marker its sweep looks for: Plants needs a run_dir to derive its
    FAKE_RUNS marker, QsLauncher's tag is always set (NEXT 631 r3 N8)."""
    if cls is Plants:
        harness = Plants(tmp_path)
        runs = tmp_path / "runs"
        run_dir = runs / OTHER_SITE / RUN_ID
        run_dir.mkdir(parents=True)
        harness.run_dirs.append(run_dir)
        return harness, "FAKE_RUNS", str(runs)
    harness = QsLauncher(tmp_path / "net.json")
    return harness, "FAKE_QS_TAG", harness.tag


def _ignore_sigint_child(ready: Path) -> subprocess.Popen:
    """An own child that ignores SIGINT and holds for good, so proc.wait spends the whole SIGINT
    deadline on it (NEXT 631 r4 M1). `ready` proves the handler is installed before close runs."""
    code = ("import pathlib, signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); "
            f"pathlib.Path({str(ready)!r}).write_text('1'); time.sleep(60)")
    return subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)


def _reap(*procs) -> None:
    """SIGKILL each test-made process still unreaped (and its group, when it leads one) and reap it.
    A process the rig's close already waited for has its returncode set: its pid is only a zombie
    kept alive by this handle, and signalling it would hit a pgid the test no longer owns (NEXT 631
    r4 M2). An unreaped process keeps both, so it is killed as before."""
    for proc in procs:
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.mark.parametrize("cls", [Plants, QsLauncher])
def test_close_cleans_a_tool_that_appears_after_the_first_sweep(tmp_path, cls):
    """NEXT 631 r3 suite fix, over both close harnesses (r3 N8): under load a tool exec'd by an
    engine in its last moments can appear after the first env_carriers sweep. close now has a
    bounded loop (deadline 5 s) that sweeps, kills, waits, and repeats; this test pins that loop."""
    rig, name, value = _close_rig(cls, tmp_path)
    # A tool that appears after the first sweep would have run; the bounded loop must find it.
    late_tool = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env={**os.environ, name: value},
                                 start_new_session=True)
    assert wait_until(lambda: carries_env(late_tool.pid, name, value), 5), \
        "late tool never set its marker"

    # The first env_carriers call sees nothing (the sweep ran before the tool); the rest see it.
    real_env_carriers = env_carriers
    call_count = [0]

    def delayed_env_carriers(n, v):
        call_count[0] += 1
        if call_count[0] == 1:
            return []
        return real_env_carriers(n, v)

    orig_env_carriers = sys.modules[__name__].env_carriers
    sys.modules[__name__].env_carriers = delayed_env_carriers
    try:
        rig.close()
        assert not alive(late_tool.pid), \
            f"{cls.__name__}.close left late tool {late_tool.pid} alive (sweeps: {call_count[0]})"
    finally:
        sys.modules[__name__].env_carriers = orig_env_carriers
        _reap(late_tool)


@pytest.mark.parametrize("cls", [Plants, QsLauncher])
def test_close_returns_quickly_when_nothing_is_left(tmp_path, cls):
    """NEXT 631 r3 suite fix, over both close harnesses (r3 N8): the bounded loop must exit early
    once 3 consecutive sweeps find no carrier, not spin for the full deadline. A close with nothing
    to clean should return in well under 2 seconds."""
    rig, _name, _value = _close_rig(cls, tmp_path)
    # No processes started, no marker carriers
    start = time.monotonic()
    rig.close()
    elapsed = time.monotonic() - start
    # 3 empty sweeps at 0.1 s each = ~0.3 s max, plus overhead
    assert elapsed < 2.0, \
        f"{cls.__name__}.close with nothing to clean took {elapsed:.2f}s (should be < 2s)"


@pytest.mark.parametrize("cls", [Plants, QsLauncher])
def test_close_sweeps_after_a_child_spends_the_sigint_deadline(tmp_path, monkeypatch, cls):
    """NEXT 631 r4 M1: the sweep loop has its own 5 s deadline. An own child that ignores SIGINT
    spends the whole SIGINT deadline (CLOSE_GRACE, patched to 1 s here) in proc.wait; the old code
    reused that spent deadline, ran zero sweeps and left an unrecorded tool (no tool-pgids line)
    alive until the closing proof raised. The tool must be killed and close must return clean."""
    monkeypatch.setattr(sys.modules[__name__], "CLOSE_GRACE", 1.0)
    rig, name, value = _close_rig(cls, tmp_path)
    ready = tmp_path / "sigint-ignored"
    stubborn = _ignore_sigint_child(ready)
    tool = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env={**os.environ, name: value},
                            start_new_session=True)
    # The try opens right after the Popens (NEXT 631 r4 N10): a setup wait that fails must still
    # reap both, and stubborn ignores SIGINT on its own for 60 s.
    try:
        rig.procs.append(stubborn)                # an own child whose wait spends the deadline
        assert wait_until(lambda: ready.is_file(), 10), "the own child never installed its SIGINT ignore"
        assert wait_until(lambda: carries_env(tool.pid, name, value), 5), "tool never set its marker"
        start = time.monotonic()
        rig.close()
        elapsed = time.monotonic() - start
        assert not alive(tool.pid), \
            f"{cls.__name__}.close left the unrecorded tool {tool.pid} alive"
        assert elapsed < 5.0, f"{cls.__name__}.close took {elapsed:.2f}s"
    finally:
        _reap(stubborn, tool)


def _unreadable_environ(monkeypatch) -> None:
    """Every read of /proc/<pid>/environ raises, as under hidepid: no marker can be proven for any
    pid, so only a signal the child acts on itself can reach the tool it started."""
    real = Path.read_bytes

    def read_bytes(self):
        if re.fullmatch(r"/proc/\d+/environ", str(self)):
            raise PermissionError(13, "Permission denied (the hidepid stand-in)")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)


def test_qs_launcher_close_stops_the_child_so_its_own_tool_goes_when_environ_is_unreadable(
        qs, runs_root, monkeypatch):
    """NEXT 631 follow-up (the review's probe D on this launcher): close() asks the child to stop
    before it kills anything, as a real stop does, so the child's own handler kills its tool. With no
    readable marker a recorded group cannot be proven this launcher's, and SIGKILL-first left the
    tool behind; SIGINT-first leaves nothing."""
    m = qs.build().manager
    ask = call(m)
    run_id = m.start_quickstart("confirm", ack=ask["object"]["screen"]["token"], answer=ask["run_id"])
    run_dir = runs_root / ask["site"] / run_id
    wait_run(run_dir)
    wait_tool(run_dir)
    tool = int((run_dir / "tool-pgids").read_text().split()[0])
    # The environ is unreadable only for this close: the fixture's own teardown close runs after
    # the context manager has undone the patch, so it can reap a survivor by tag (NEXT 631 r3 N5).
    with monkeypatch.context() as mp:
        _unreadable_environ(mp)
        qs.launcher.close()
    assert wait_until(lambda: not alive(tool), 10), \
        "the tool outlived a close that could read no marker (the child's own stop must reach it)"


def test_plants_close_stops_the_engine_first_so_its_tool_goes(plants, runs_root, monkeypatch):
    """NEXT 631 follow-up: the same order in Plants.close. With no readable marker the recorded line
    is no longer killed blind, so the engine's own stop handler, reached by SIGINT-first, is what
    takes the tool."""
    engine = plants.script_form(runs_root, OTHER_SITE, OLD_ID)
    run_dir = runs_root / OTHER_SITE / OLD_ID
    tool = int((run_dir / "tool-pgids").read_text().split()[0])
    assert os.getpgid(tool) == tool != engine.pid and alive(tool)
    # The environ is unreadable only for this close: the fixture's own teardown close runs after
    # the context manager has undone the patch, so it can reap a survivor by marker (NEXT 631 r3 N5).
    with monkeypatch.context() as mp:
        _unreadable_environ(mp)
        plants.close()
    assert wait_until(lambda: not alive(tool), 10), \
        "the plant's tool outlived a close with no readable marker (the engine's own stop must reach it)"


# --- restart and the last thing that happened (pinned 10) -------------------------------------

def test_restart_treats_a_quickstart_run_like_a_classic_one(qs, runs_root):
    m1 = qs.build().manager
    ask = call(m1)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    run_id = m1.start_quickstart("confirm", ack=token, answer=ask["run_id"])
    child = qs.launcher.procs[-1]
    run_dir = runs_root / site / run_id
    wait_run(run_dir)
    wait_tool(run_dir)                                    # m-1: read the record once the tool is in it, never a half-written file
    tool = int((run_dir / "tool-pgids").read_text().split()[0])

    m2 = qs.build().manager                                # the restarted console
    assert m2.running_run() == {"site": site, "run_id": run_id, "here": False}
    assert m2.quickstart_phase() == {"phase": "running", "site": site, "run_id": run_id, "here": False,
                                     "kind": None, "stoppable": False,
                                     "stopping": False, "stop_failed": False, "stop_phase": None}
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


# --- pen xhigh review of c9171f1 (APPROVE-WITH-MINORS) -----------------------------------------

class ExitedProc:
    """Popen-shaped, no process behind it: poll() says the child has exited, wait() blocks until
    released, so the test holds open the window in which the watcher has not read the answer
    (the reviewer's probe, MINOR-1)."""

    def __init__(self, pid: int):
        self.pid, self.returncode, self.go = pid, 2, threading.Event()

    def poll(self):
        return 2

    def wait(self, timeout=None):
        self.go.wait(30)
        return 2


class HeldProc:
    """Popen-shaped, no process behind it: alive (poll() None) until released; then exited."""

    def __init__(self, pid: int):
        self.pid, self.returncode, self.go = pid, None, threading.Event()

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.go.wait(30)
        self.returncode = 2
        return 2


class RaisingProc:
    """Popen-shaped: still running as far as poll() can tell, and wait() raises."""

    def __init__(self, pid: int):
        self.pid, self.returncode = pid, None

    def poll(self):
        return None

    def wait(self, timeout=None):
        raise OSError("wait failed (test)")


@pytest.fixture
def stubs():
    """The Popen-shaped stubs a test hands out; every one is released at teardown."""
    made = []
    yield made
    for proc in made:
        if hasattr(proc, "go"):
            proc.go.set()


def stub_launcher(stubs, make, answer_obj=None, *, log_text="", run_site=None, runs_root=None):
    """A quickstart launcher that starts no process: it writes the answer file (the object as JSON,
    or nothing), the log, and optionally the run folder of `run_site` with the stub's pid as its
    engine.pid, as the engine would, and returns `make(pid)`."""
    def launcher(argv, out_path, log_path, env):
        run_id = argv[argv.index("--run-id") + 1]
        proc = make(dead_pid())
        private_mkdir(Path(out_path).parent, exist_ok=True)
        obj = answer_obj(run_id) if callable(answer_obj) else answer_obj
        Path(out_path).write_text("" if obj is None else json.dumps(obj))
        Path(log_path).write_text(log_text)
        if run_site is not None:
            run_dir = runs_root / run_site / run_id
            run_dir.mkdir(parents=True)
            (run_dir / "engine.pid").write_text(f"{proc.pid}\n")
        stubs.append(proc)
        return proc
    return launcher


def test_an_exited_child_with_its_answer_unread_keeps_the_slot(harness, stubs, tmp_path):
    (tmp_path / "sites").mkdir()
    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, ExitedProc, ask_obj(), log_text="engine: asked\n")).manager
    m.start_quickstart("start")
    for start in (lambda: m.start_quickstart("start"), lambda: m.start(request())):
        with pytest.raises(RunInProgress):
            start()
    assert m.running_run()["here"] is True
    assert len(stubs) == 1                                 # no second child in the window
    stubs[0].go.set()
    ans = answered(m, 30)
    assert ans["object"] is not None and ans["object"]["screen"]["token"] == TOKEN   # the answer survived


def test_a_watcher_whose_wait_raises_keeps_the_slot(harness, stubs, tmp_path, caplog):
    (tmp_path / "sites").mkdir()
    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, RaisingProc, ask_obj())).manager
    run_id = m.start_quickstart("start")
    assert wait_until(lambda: "waiting for the child failed" in caplog.text)
    assert not wait_until(lambda: m.last_answer is not None or m.running_run() is None, 1.0)
    with pytest.raises(RunInProgress) as refused:          # never freed on an exception
        m.start_quickstart("start")
    assert refused.value.run_id == run_id
    assert call_paths(m.runs_root, run_id).answer.exists()


def test_an_unreadable_command_line_never_deletes_a_calls_files(rec_manager, recorder, plants, runs_root,
                                                                monkeypatch):
    sleeper = plants.sleeper()                             # a live pid
    paths = call_paths(runs_root, "20261101_060000")
    private_mkdir(paths.answer.parent, exist_ok=True)
    paths.answer.write_text("{}")
    paths.log.write_text("scan: an earlier call\n")
    paths.pid.write_text(f"{sleeper.pid}\n")
    real_argv, real_cmdline = manager_module._proc_argv, manager_module._proc_cmdline
    monkeypatch.setattr(manager_module, "_proc_argv", lambda pid: None)    # its cmdline cannot be read
    monkeypatch.setattr(manager_module, "_proc_cmdline", lambda pid: None)  # both readers (MF1, m2)
    rec_manager.recover()
    assert paths.answer.exists() and paths.log.exists() and paths.pid.exists()
    rec_manager.start_quickstart("start")                  # M5: an unreadable argv refuses no start
    answered(rec_manager)
    assert paths.answer.exists() and paths.log.exists() and paths.pid.exists()
    monkeypatch.setattr(manager_module, "_proc_argv", real_argv)    # readable, and not an engine: gone
    monkeypatch.setattr(manager_module, "_proc_cmdline", real_cmdline)
    rec_manager.recover()
    assert not paths.answer.exists() and not paths.log.exists() and not paths.pid.exists()


def test_the_slot_lock_serialises_two_consoles(rec_manager, recorder, runs_root):
    lock = runs_root / QDIR / ".slot.lock"
    private_mkdir(lock.parent, exist_ok=True)
    classic = rec_manager.launcher                         # the Harness: its argvs are the classic launches
    for start, launched in ((lambda: rec_manager.start_quickstart("start"), lambda: len(recorder.calls)),
                            (lambda: rec_manager.start(request()), lambda: len(classic.argvs))):
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)  # another console holds the slot lock
        fcntl.flock(fd, fcntl.LOCK_EX)
        done = threading.Event()
        thread = threading.Thread(target=lambda: (start(), done.set()), daemon=True)
        thread.start()
        try:
            assert not done.wait(0.5)                      # it waits: no busy check, no launch yet
            assert launched() == 0
        finally:
            os.close(fd)                                   # released: the start goes ahead
        thread.join(30)
        assert done.is_set() and launched() == 1
        if not classic.argvs:
            answered(rec_manager)                          # the quickstart call's slot is free again
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600


def test_confirm_sends_the_held_token_not_the_forms(rec_manager, recorder):
    held_token = "".join(["a1b2", "c3e0"])
    form_ack = "".join(["a1b2", "c3e0"])
    assert form_ack == held_token and form_ack is not held_token
    rec_manager.last_answer = held(ask_obj(held_token))
    rec_manager.start_quickstart("confirm", ack=form_ack, answer=HELD_ID)
    assert recorder.calls[-1][-1] is held_token


def test_after_the_reap_the_site_comes_from_the_answer_not_the_pid(harness, stubs, runs_root, tmp_path):
    (tmp_path / "sites").mkdir()
    real = "net-real"

    def ran(run_id):
        return {**ask_obj(), "status": "ran", "rc": 0, "site": real, "run_dir": str(runs_root / real / run_id)}

    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, HeldProc, ran, log_text="engine: ran\n",
                                                  run_site=real, runs_root=runs_root)).manager
    run_id = m.start_quickstart("start")                   # no poll from here on
    recycled = runs_root / FIRST_SITE / run_id             # met first, and its engine.pid is that pid now
    recycled.mkdir(parents=True)
    (recycled / "engine.pid").write_text(f"{stubs[0].pid}\n")
    stubs[0].go.set()
    ans = answered(m, 30)
    assert ans["site"] == real
    assert (runs_root / real / f".{run_id}.engine.log").read_text() == "engine: ran\n"
    assert not (runs_root / FIRST_SITE / f".{run_id}.engine.log").exists()


def test_an_answerless_call_keeps_the_slots_site(harness, stubs, runs_root, tmp_path):
    (tmp_path / "sites").mkdir()
    real = "net-real"
    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, HeldProc, None, log_text="engine: died\n",
                                                  run_site=real, runs_root=runs_root)).manager
    run_id = m.start_quickstart("start")
    assert m.active() == (real, run_id)                    # resolved while it ran
    stubs[0].go.set()
    ans = answered(m, 30)
    assert ans["object"] is None and ans["site"] == real
    assert "engine: died" in ans["log_tail"]
    assert (runs_root / real / f".{run_id}.engine.log").is_file()


def _gate_engine_log_reads(monkeypatch):
    """Hold every read of an engine log until released: the watcher's window, made visible."""
    gate, entered = threading.Event(), threading.Event()
    real_read = Path.read_text

    def slow_read(self, *args, **kwargs):
        if self.name.endswith(".engine.log"):
            entered.set()
            gate.wait(30)
        return real_read(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", slow_read)
    return gate, entered


def _short_child_launcher(log_text="scan: refused (test)\n"):
    """A classic launcher whose child is a real `python -c pass` that exits at once, its log written."""
    def launcher(argv, log_path, env):
        private_mkdir(Path(log_path).parent, exist_ok=True)
        Path(log_path).write_text(log_text)
        return subprocess.Popen([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return launcher


def test_a_classic_refusal_is_held_before_the_slot_frees(runs_root, monkeypatch):
    m = ScanManager(runs_root, launcher=_short_child_launcher(), clock=CLOCK)
    gate, entered = _gate_engine_log_reads(monkeypatch)
    m.start(request())
    try:
        assert entered.wait(10)                            # the child is dead, its words being read
        seen = (m.running_run(), m.last_error)             # a poll here must not free the slot
    finally:
        gate.set()
    assert seen[0] is not None and seen[0]["here"] is True and seen[1] is None
    assert wait_until(lambda: m.running_run() is None)
    assert m.last_error == "scan: refused (test)"         # set before the slot was seen free


def test_a_classic_watcher_never_writes_a_newer_runs_error(runs_root, monkeypatch):
    m = ScanManager(runs_root, launcher=_short_child_launcher(), clock=CLOCK)
    gate, entered = _gate_engine_log_reads(monkeypatch)
    m.start(request())
    newer = {"site": SITE, "run_id": "20261112_150000", "proc": subprocess.Popen(
        [sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL)}
    try:
        assert entered.wait(10)
        with m._lock:
            m._active = newer                              # a newer run holds the slot by now
    finally:
        gate.set()
    newer["proc"].wait(30)
    assert not wait_until(lambda: m.last_error is not None, 1.0)
    assert m._active is newer                              # and its slot is left alone


def test_a_dead_answerless_child_is_matched_before_its_reap(harness, runs_root, tmp_path):
    """The reviewer's pin: a child that dies with no answer and no poll, its run folder there: its
    log lands in that site, found by the pid match made before the reap."""
    (tmp_path / "sites").mkdir()

    def launcher(argv, out_path, log_path, env):
        run_id = argv[argv.index("--run-id") + 1]
        private_mkdir(Path(out_path).parent, exist_ok=True)
        Path(out_path).write_text("")
        Path(log_path).write_text("engine: died\n")
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.5)"],
                                stdin=subprocess.DEVNULL)
        run_dir = runs_root / "net-real" / run_id
        run_dir.mkdir(parents=True)
        (run_dir / "engine.pid").write_text(f"{proc.pid}\n")
        return proc

    m = harness(sites_root=tmp_path / "sites", quickstart_launcher=launcher).manager
    run_id = m.start_quickstart("start")                   # no poll from here on
    ans = answered(m, 30)
    assert ans["object"] is None and ans["site"] == "net-real"
    assert (runs_root / "net-real" / f".{run_id}.engine.log").read_text() == "engine: died\n"


def test_a_raising_before_reap_check_is_no_match(harness, stubs, tmp_path, monkeypatch):
    (tmp_path / "sites").mkdir()

    def broken_waitid(*args):
        raise RuntimeError("waitid broke (test)")

    monkeypatch.setattr(os, "waitid", broken_waitid)
    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, HeldProc, ask_obj())).manager
    m.start_quickstart("start")
    stubs[0].go.set()
    assert answered(m, 30)["object"]["status"] == "ask"   # the watcher carried on


def test_recover_prunes_under_the_slot_flock(rec_manager, plants, runs_root):
    paths = call_paths(runs_root, "20261101_070000")       # console B: launched, marker not written yet
    private_mkdir(paths.answer.parent, exist_ok=True)
    paths.answer.write_text("")
    paths.log.write_text("scan: b's live call\n")
    fd = os.open(runs_root / QDIR / ".slot.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)                         # B holds the slot lock meanwhile
    done = threading.Event()
    thread = threading.Thread(target=lambda: (rec_manager.recover(), done.set()), daemon=True)
    try:
        thread.start()
        assert not done.wait(0.5)                          # A's recover waits for it
        assert paths.answer.exists() and paths.log.exists()
        child = plants.module_form()
        paths.pid.write_text(f"{child.pid}\n")            # B writes its marker, then lets go
    finally:
        os.close(fd)
    assert done.wait(10)
    assert paths.answer.exists() and paths.log.exists() and paths.pid.exists()   # a live call: kept


def test_a_classic_start_marks_the_slot_for_another_console(plants, recorder, runs_root):
    a = ScanManager(runs_root, launcher=lambda argv, log_path, env: plants.module_form(), clock=CLOCK)
    site, run_id = a.start(request())                      # an engine-shaped child, no run folder yet
    child = plants.procs[-1]
    marker = call_paths(runs_root, run_id).pid
    assert marker.read_text().strip() == str(child.pid)
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    classic = []

    def b_launcher(argv, log_path, env):
        classic.append(argv)
        return subprocess.Popen([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL)

    b = ScanManager(runs_root, launcher=b_launcher, quickstart_launcher=recorder, clock=CLOCK)
    for start in (lambda: b.start(request()), lambda: b.start_quickstart("start")):
        with pytest.raises(RunInProgress) as refused:
            start()
        assert refused.value.run_id == run_id
    assert classic == [] and recorder.calls == []
    assert a.stop(site, run_id)                            # SIGINT: the held fake exits
    assert wait_until(lambda: not marker.exists())         # the classic watcher took its marker


def test_a_classic_run_id_never_reuses_a_calls_files(qs, runs_root):
    m = qs.build().manager
    ask = call(m)                                          # the held ask's log: .quickstart/<RUN_ID>.engine.log
    assert ask["run_id"] == RUN_ID and RUN_ID in call_ids(runs_root)
    assert m.start(request())[1] == f"{RUN_ID}-2"


def test_a_held_slot_lock_is_a_refusal_not_a_wait(rec_manager, recorder, runs_root):
    rec_manager.slot_lock_wait = 0.3
    classic = rec_manager.launcher
    private_mkdir(runs_root / QDIR, exist_ok=True)
    fd = os.open(runs_root / QDIR / ".slot.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        for start in (lambda: rec_manager.start_quickstart("start"), lambda: rec_manager.start(request())):
            outcome = []

            def run():
                try:
                    outcome.append(start())
                except RunInProgress as exc:
                    outcome.append(exc)

            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            thread.join(3)
            assert not thread.is_alive()                   # bounded: never a wait without end
            assert isinstance(outcome[0], SlotBusy) and isinstance(outcome[0], RunInProgress)
    finally:
        os.close(fd)
    assert recorder.calls == [] and classic.argvs == []


# --- P3-ANSWER-BIND-25N: a click names the answer it was made on ---------------------------------

BOUND_CLICKS = [
    ("confirm", lambda: held(ask_obj()), {"ack": TOKEN}),
    ("choose", lambda: held(choose_obj([{"cidr": NET["cidr"], "remove": [OTHER]}])), {"cidr": NET["cidr"]}),
    ("use_site", lambda: held(cover_obj()), {"site": "acme", "ack": ACME_ACK}),
    ("new_site", lambda: held(cover_obj()), {}),
]


def test_a_stale_answer_id_is_refused(rec_manager, recorder):
    for action, make, kwargs in BOUND_CLICKS:
        rec_manager.last_answer = make()
        with pytest.raises(StaleAnswer):
            rec_manager.start_quickstart(action, answer="20261112_130000", **kwargs)
    assert recorder.calls == [] and recorder.procs == []


def test_a_missing_answer_id_is_refused(rec_manager, recorder):
    for action, make, kwargs in BOUND_CLICKS:
        for answer in (None, "", 7, [HELD_ID]):
            rec_manager.last_answer = make()
            with pytest.raises(StaleAnswer):
                rec_manager.start_quickstart(action, answer=answer, **kwargs)
    assert recorder.calls == [] and recorder.procs == []


def test_a_replayed_form_after_a_new_ask_is_refused(rec_manager, recorder):
    earlier = "20261112_140000"
    rec_manager.last_answer = held(ask_obj(), run_id="20261112_140500")    # a new ask, the same token
    with pytest.raises(StaleAnswer):
        rec_manager.start_quickstart("confirm", ack=TOKEN, answer=earlier)  # the form of the earlier one
    assert recorder.calls == [] and recorder.procs == []


# --- pen xhigh review of bae2aad (re-review 3) ---------------------------------------------------

def _qs_held_plant_launcher(plants):
    """A quickstart launcher whose child is a held engine-shaped fake (Plants.module_form)."""
    def launcher(argv, out_path, log_path, env):
        private_mkdir(Path(out_path).parent, exist_ok=True)
        Path(out_path).write_text("")
        Path(log_path).write_text("scan: b's call (test)\n")
        return plants.module_form()
    return launcher


def _hold_slot_flock(runs_root: Path) -> int:
    private_mkdir(runs_root / QDIR, exist_ok=True)
    fd = os.open(runs_root / QDIR / ".slot.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def test_a_late_classic_watcher_never_unlinks_another_consoles_marker(plants, recorder, runs_root,
                                                                       monkeypatch):
    """The reviewer's deterministic collision (MAJOR-1), turned around: A's classic refusal is reaped,
    its watcher late; console B, in the same frozen second, prunes A's dead marker and starts a call;
    A's watcher must leave B's marker, and console C is refused."""
    a = ScanManager(runs_root, launcher=_short_child_launcher(), clock=CLOCK)
    gate, entered = _gate_engine_log_reads(monkeypatch)
    _, a_id = a.start(request())
    try:
        assert entered.wait(10)                            # A's child reaped, A's watcher not done
        b = ScanManager(runs_root, launcher=_short_child_launcher(),
                        quickstart_launcher=_qs_held_plant_launcher(plants), clock=CLOCK)
        b_id = b.start_quickstart("start")
        b_child = plants.procs[-1]
        marker = call_paths(runs_root, b_id).pid
        assert marker.read_text().strip() == str(b_child.pid)
    finally:
        gate.set()
    assert wait_until(lambda: a._active is None, 10)
    assert marker.read_text().strip() == str(b_child.pid)     # B's marker survives A's watcher
    classic = []

    def c_launcher(argv, log_path, env):
        classic.append(argv)
        return subprocess.Popen([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL)

    c = ScanManager(runs_root, launcher=c_launcher, quickstart_launcher=recorder, clock=CLOCK)
    for start in (lambda: c.start(request()), lambda: c.start_quickstart("start"),
                  lambda: a.start(request())):
        with pytest.raises(RunInProgress) as refused:
            start()
        assert refused.value.run_id == b_id
    assert classic == [] and recorder.calls == []


def test_a_quickstart_watcher_settles_nothing_another_console_rewrote(harness, stubs, plants, runs_root,
                                                                      tmp_path):
    """Its marker names another pid by the time it settles: it reads no answer by that name and
    unlinks neither the answer nor the marker (MAJOR-1)."""
    (tmp_path / "sites").mkdir()
    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, HeldProc, ask_obj())).manager
    run_id = m.start_quickstart("start")
    other = plants.module_form()
    paths = call_paths(runs_root, run_id)
    paths.pid.write_text(f"{other.pid}\n")                 # another console's call by now
    theirs = json.dumps(choose_obj([{"cidr": NET["cidr"], "remove": []}]))
    paths.answer.write_text(theirs)
    stubs[0].go.set()
    assert wait_until(lambda: m._active is None, 30)
    assert paths.pid.read_text().strip() == str(other.pid)
    assert paths.answer.read_text() == theirs              # neither read as ours nor removed
    ans = m.last_answer
    assert ans is not None and ans["run_id"] == run_id and ans["object"] is None
    with pytest.raises(RunInProgress) as refused:
        m.start_quickstart("start")
    assert refused.value.run_id == run_id and refused.value.site is None


def test_a_classic_watcher_leaves_a_marker_that_names_another_pid(plants, runs_root, monkeypatch):
    """MAJOR-1 on the classic watcher alone: by the time it settles, the marker under its id names
    another console's live child (pruned and rewritten meanwhile); it is left, and it still refuses."""
    m = ScanManager(runs_root, launcher=_short_child_launcher(), clock=CLOCK)
    gate, entered = _gate_engine_log_reads(monkeypatch)
    _, run_id = m.start(request())
    marker = call_paths(runs_root, run_id).pid
    try:
        assert entered.wait(10)
        other = plants.module_form()
        marker.write_text(f"{other.pid}\n")
    finally:
        gate.set()
    assert wait_until(lambda: m._active is None, 10)
    assert marker.read_text().strip() == str(other.pid)
    with pytest.raises(RunInProgress) as refused:
        m.start(request())
    assert refused.value.run_id == run_id


def test_a_watcher_that_cannot_take_the_slot_flock_leaves_the_marker(runs_root, monkeypatch, caplog):
    m = ScanManager(runs_root, launcher=_short_child_launcher(), clock=CLOCK)
    m.slot_lock_wait = 0.2
    gate, entered = _gate_engine_log_reads(monkeypatch)
    _, run_id = m.start(request())
    marker = call_paths(runs_root, run_id).pid
    fd = None
    try:
        assert entered.wait(10)
        fd = _hold_slot_flock(runs_root)                   # another console holds the slot lock
        gate.set()
        assert wait_until(lambda: m._active is None, 10)
    finally:
        gate.set()
        if fd is not None:
            os.close(fd)
    assert marker.exists()                                 # a dead pid: it blocks nothing
    assert m.last_error == "scan: refused (test)" and m.running_run() is None


def test_a_quickstart_watcher_without_the_slot_flock_still_reads_its_answer(harness, stubs, runs_root,
                                                                            tmp_path):
    (tmp_path / "sites").mkdir()
    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, HeldProc, ask_obj())).manager
    m.slot_lock_wait = 0.2
    run_id = m.start_quickstart("start")
    fd = _hold_slot_flock(runs_root)
    try:
        stubs[0].go.set()
        ans = answered(m, 30)
    finally:
        os.close(fd)
    assert ans["run_id"] == run_id and ans["object"]["status"] == "ask"
    assert call_paths(runs_root, run_id).pid.exists()     # left: a dead pid blocks nothing


class _LogRecorder(Recorder):
    """The Recorder plus the call's log file, as `launch` opens it: a settled call keeps its log."""

    def __call__(self, argv, out_path, log_path, env) -> subprocess.Popen:
        proc = super().__call__(argv, out_path, log_path, env)
        Path(log_path).touch()
        return proc


def test_a_run_id_is_never_reissued_after_its_files_are_pruned(harness, tmp_path, runs_root):
    """P3-RUNID-1: three calls in one frozen second, the first one's files pruned by the third start:
    three ids, and a form with call 1's answer id is stale against call 3's answer."""
    (tmp_path / "sites").mkdir()
    rec = _LogRecorder()
    try:
        rec.answer = json.dumps(ask_obj()).encode()
        m = harness(sites_root=tmp_path / "sites", quickstart_launcher=rec).manager
        ids = [call(m)["run_id"] for _ in range(3)]
        assert len(set(ids)) == 3, ids
        assert ids[0] not in call_ids(runs_root)          # pruned by the third start
        with pytest.raises(StaleAnswer):
            m.start_quickstart("confirm", ack=TOKEN, answer=ids[0])
        assert len(rec.calls) == 3
    finally:
        rec.close()


def test_a_classic_start_never_reissues_a_settled_calls_id(rec_manager, recorder, runs_root):
    first = call(rec_manager)["run_id"]                    # settled: no file of it is left
    assert first not in call_ids(runs_root)
    assert rec_manager.start(request())[1] != first


def test_an_id_pruned_from_another_console_is_never_issued(rec_manager, recorder, runs_root):
    paths = call_paths(runs_root, RUN_ID)                  # another console's dead call, this second
    private_mkdir(paths.answer.parent, exist_ok=True)
    paths.answer.write_text("")
    paths.pid.write_text(f"{dead_pid()}\n")
    run_id = rec_manager.start_quickstart("start")
    assert not paths.answer.exists()                       # pruned
    assert run_id != RUN_ID


def test_a_classic_marker_is_written_under_the_slot_flock(plants, runs_root, monkeypatch):
    """M2b: the marker exists at the moment the start lets the slot lock go."""
    m = ScanManager(runs_root, launcher=lambda argv, log_path, env: plants.module_form(), clock=CLOCK)
    real = m._slot_flock
    seen = []

    @contextlib.contextmanager
    def spy():
        with real():
            yield
            seen.append(sorted(p.name for p in (runs_root / QDIR).glob("*.pid")))

    deferred = []

    class LaterThread(threading.Thread):                   # the watcher runs only after start returns
        def start(self):
            deferred.append(self)

    monkeypatch.setattr(m, "_slot_flock", spy)
    monkeypatch.setattr(manager_module, "threading", SimpleNamespace(Thread=LaterThread))
    _, run_id = m.start(request())
    assert seen and seen[0] == [f"{run_id}.pid"]
    for thread in deferred:
        threading.Thread.start(thread)


def test_recover_that_cannot_take_the_slot_flock_skips_the_prune(rec_manager, runs_root, caplog):
    """M8, M8b: recover() with the slot lock held elsewhere returns, says so, and prunes nothing."""
    rec_manager.slot_lock_wait = 0.2
    paths = call_paths(runs_root, OLD_ID)
    private_mkdir(paths.answer.parent, exist_ok=True)
    paths.answer.write_text("")
    paths.pid.write_text(f"{dead_pid()}\n")
    fd = _hold_slot_flock(runs_root)
    try:
        with caplog.at_level("WARNING"):
            assert rec_manager.recover() == []
    finally:
        os.close(fd)
    assert "not pruned this time" in caplog.text
    assert paths.answer.exists() and paths.pid.exists()


def test_a_classic_marker_that_cannot_be_written_stops_the_child(plants, runs_root, monkeypatch):
    """NIT-2: fail closed. The child is stopped, the slot is free, and the start raises."""
    m = ScanManager(runs_root, launcher=lambda argv, log_path, env: plants.module_form(), clock=CLOCK)
    real_open = os.open

    def no_marker(path, *args, **kwargs):
        if str(path).endswith(".pid") and f"/{QDIR}/" in str(path):
            raise OSError(28, "No space left on device (test)")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", no_marker)
    with pytest.raises(OSError):
        m.start(request())
    child = plants.procs[-1]
    assert child.poll() is not None                        # stopped and reaped before the raise
    assert m._active is None and m.running_run() is None


def test_an_id_seen_in_a_busy_check_is_never_issued(rec_manager, recorder, runs_root):
    """P3-RUNID-1, seen: a poll meets another console's call; its files go (that console pruned
    them); this console's next id is still another."""
    paths = call_paths(runs_root, RUN_ID)
    private_mkdir(paths.answer.parent, exist_ok=True)
    paths.answer.write_text("")
    paths.pid.write_text(f"{dead_pid()}\n")
    assert rec_manager.running_run() is None               # seen; a dead pid blocks nothing
    paths.answer.unlink()
    paths.pid.unlink()
    assert rec_manager.start_quickstart("start") != RUN_ID


def test_an_id_recover_pruned_is_never_issued(rec_manager, recorder, runs_root):
    """P3-RUNID-1, pruned: recover() takes another console's dead call; the id stays taken."""
    paths = call_paths(runs_root, RUN_ID)
    private_mkdir(paths.answer.parent, exist_ok=True)
    paths.answer.write_text("")
    paths.pid.write_text(f"{dead_pid()}\n")
    rec_manager.recover()
    assert not paths.answer.exists() and not paths.pid.exists()
    assert rec_manager.start_quickstart("start") != RUN_ID


def _no_quickstart_marker(path, pid):
    raise OSError(28, "No space left on device (test)", str(path))


def test_a_quickstart_marker_that_cannot_be_written_stops_the_child(qs, tmp_path, monkeypatch, caplog):
    """3310e85 concern 2: fail closed, as the classic start (NIT-2). The live child is stopped and
    reaped before the raise, the slot is free, and no watcher reads an answer under CALL_TAKEN."""
    m = qs.build().manager
    qs.launcher.env["FAKE_QS_HOLD"] = str(tmp_path / "never")      # a live child until it is killed
    monkeypatch.setattr(m, "_write_marker", _no_quickstart_marker)
    with pytest.raises(OSError):
        m.start_quickstart("start")
    assert len(qs.launcher.procs) == 1 and qs.launcher.procs[0].poll() is not None
    assert m._active is None and m.running_run() is None
    with pytest.raises(OSError):                           # free: the next start is no RunInProgress
        m.start_quickstart("start")
    assert all(p.poll() is not None for p in qs.launcher.procs)
    assert not wait_until(lambda: m.last_answer is not None, 1.0)  # no watcher, nothing held
    assert "nothing read" not in caplog.text


def test_a_failed_marker_write_keeps_the_held_answer(rec_manager, recorder, monkeypatch):
    """6b6e26d re-read NIT: a quickstart start whose busy marker cannot be written keeps the last thing
    that happened (the held answer, the last error); only a quickstart start that succeeds clears them.
    Only the marker case is tested here: a launch that raises never reached the clear, which comes after
    the launcher call. The classic start() is not this: it clears both before it launches (T3 high NIT-5)."""
    m = rec_manager
    before = held(ask_obj(TOKEN))
    m.last_answer, m.last_error = before, "the last refusal (test)"
    monkeypatch.setattr(m, "_write_marker", _no_quickstart_marker)
    with pytest.raises(OSError):
        m.start_quickstart("confirm", ack=TOKEN, answer=HELD_ID)
    assert len(recorder.calls) == 1 and m._active is None
    assert m.last_answer is before and m.last_error == "the last refusal (test)"


class StubbornProc:
    """Popen-shaped, no process behind it: a kill does nothing and a timed wait times out; an
    untimed wait blocks until released, then it has exited."""

    def __init__(self, pid: int):
        self.pid, self.returncode, self.go = pid, None, threading.Event()

    def poll(self):
        return self.returncode

    def kill(self):
        pass

    def wait(self, timeout=None):
        if timeout is not None:
            raise subprocess.TimeoutExpired("stubborn (test)", timeout)
        self.go.wait(30)
        self.returncode = 2
        return 2


def test_a_quickstart_child_that_will_not_die_keeps_the_slot(harness, stubs, tmp_path, monkeypatch):
    """The other side of fail closed: a child that outlives the kill stays this process's slot,
    watched, until it exits (the classic path's rule); its answer is never read without a marker."""
    (tmp_path / "sites").mkdir()
    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, StubbornProc, ask_obj())).manager
    monkeypatch.setattr(m, "_write_marker", _no_quickstart_marker)
    with pytest.raises(OSError):
        m.start_quickstart("start")
    assert m._active is not None and m.running_run()["here"] is True
    for start in (lambda: m.start_quickstart("start"), lambda: m.start(request())):
        with pytest.raises(RunInProgress):
            start()
    assert len(stubs) == 1
    stubs[0].go.set()
    assert wait_until(lambda: m._active is None, 30)
    assert m.last_answer is not None and m.last_answer["object"] is None


def test_an_unflocked_watcher_rechecks_the_marker_after_the_read(harness, stubs, plants, runs_root,
                                                                 tmp_path, monkeypatch):
    """3310e85 xhigh re-read MINOR-A: without the slot flock, a marker rewritten by another console
    between the answer read and the return is CALL_TAKEN, never the answer read by that name."""
    (tmp_path / "sites").mkdir()
    m = harness(sites_root=tmp_path / "sites",
                quickstart_launcher=stub_launcher(stubs, HeldProc, ask_obj())).manager
    m.slot_lock_wait = 0.2
    run_id = m.start_quickstart("start")
    marker = call_paths(runs_root, run_id).pid
    other = plants.module_form()
    real_read = manager_module._read_answer
    rewrites = []

    def read_then_rewrite(path):
        obj = real_read(path)
        if not rewrites and Path(path) == call_paths(runs_root, run_id).answer:
            marker.write_text(f"{other.pid}\n")            # another console pruned and reused the id
            rewrites.append(path)
        return obj

    monkeypatch.setattr(manager_module, "_read_answer", read_then_rewrite)
    fd = _hold_slot_flock(runs_root)
    try:
        stubs[0].go.set()
        ans = answered(m, 30)
    finally:
        os.close(fd)
    assert rewrites, "the answer was never read"
    assert ans["run_id"] == run_id and ans["object"] is None
    assert ans["log_tail"] == manager_module.CALL_TAKEN
    assert marker.read_text().strip() == str(other.pid)    # left: never settled without the flock


def test_the_fake_run_lists_every_stage_a_real_run_plans(qs, runs_root):
    """Swayam's test 29 Nov 16:03 ('only two stages'): a real run lists every planned stage in run.json from its first save
    (scanengine/cli.py: the selected scan stages, then vulns, analyse and the post stages, each queued); the kit's fake had two.
    It now plans every stage a real run plans, in the engine's order: the first running, the rest queued; a stop leaves none queued."""
    from scanengine import pipeline
    # NEXT 343 T8 review r0 MF-2: with the fragile tiers off there is no `fragile` stage, so a real run plans no row for
    # it (the CLI leaves it out; the pipeline drops a caller-built one).
    real = [*[s for s in pipeline.STAGE_ORDER if s != "fragile"], "vulns", "analyse", *pipeline.POST_STAGES]
    m = qs.build().manager
    ask = call(m)
    site, token = ask["site"], ask["object"]["screen"]["token"]
    run_id = m.start_quickstart("confirm", ack=token, answer=ask["run_id"])
    run_dir = runs_root / site / run_id
    wait_run(run_dir)
    wait_tool(run_dir)                                     # NEXT 580b: the stop must find the tool recorded
    assert_marker_readable(run_dir, "FAKE_QS_TAG", qs.launcher.tag)     # NEXT 631: the proof before the stop
    stages = json.loads((run_dir / "run.json").read_text())["stages"]
    assert list(stages) == real
    assert [s["state"] for s in stages.values()] == ["running"] + ["queued"] * (len(real) - 1)
    assert m.stop(site, run_id) is True
    assert answered(m)["object"]["status"] == "ran"
    after = json.loads((run_dir / "run.json").read_text())["stages"]
    assert_no_tool_left(run_dir, tag=qs.launcher.tag, timeout=30)
    assert after["discover"]["state"] == "stopped" and after["discover"]["reason"] == "interrupted"
    assert all(s["state"] == "stopped" and s["reason"] == "run stopped before this stage" for k, s in after.items() if k != "discover")
