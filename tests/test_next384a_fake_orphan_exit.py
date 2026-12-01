"""NEXT 384(a) (pen 1 Dec): a fake engine never outlives the process that started it. tests/fake_quickstart.py and
tests/fake_engine.py start in a session of their own (as app.quickstart_launch.launch and the manager start the engine)
and may wait for good (FAKE_QS_HOLD, a confirmed run with no FAKE_FINISH), so when the pytest worker that started one
is killed, no teardown runs and the fake lived on for hours (two seen 1 Dec, 10.5 h and 3.5 h). Each fake records its
parent at start; once the parent changes (it was orphaned) it kills the tool groups it started, writes one stderr line
"FAKE ORPHANED: parent <old> gone" and exits 97, a code no stop gives, so a Stop test can never take that exit for one
it caused. Never on a timer: a slow parent is still its parent. A normal Stop never fires it (both kinds)."""
import glob
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from app.quickstart_launch import build_argv, is_test_fake_argv
from test_manager import alive, harness, runs_root, wait_until      # noqa: F401  (fixtures)
from test_manager_quickstart import plants, qs                       # noqa: F401  (fixtures)
from test_manager_stop_own import KINDS, Own, sent, tool_pgids       # noqa: F401  (fixtures)
from test_quickstart_launch import FAKE, fake                        # noqa: F401  (fixtures)

HERE = Path(__file__).resolve().parent
FAKE_ENGINE = HERE / "fake_engine.py"
ORPHANED_RC = 97
LINE = "FAKE ORPHANED: parent "
# A parent that lives only until the fake is under way: it starts the fake in its own session (as launch() does), waits
# until ORPHAN_WAIT (a glob) matches a non-empty file (ORPHAN_EMPTY_OK=1: any file, a touched ready flag), prints the
# fake's pid and exits, which orphans the fake. The fake's argv and env come in through the environment as JSON, so
# orphan() checks that argv itself with the conftest guard's own test (review SHOULD-2): this relay starts fakes only.
PARENT = """
import glob, json, os, subprocess, sys, time
err = open(os.environ["ORPHAN_ERR"], "wb")
p = subprocess.Popen(json.loads(os.environ["ORPHAN_ARGV"]), start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=err, env=json.loads(os.environ["ORPHAN_ENV"]),
                     cwd=os.environ["ORPHAN_CWD"])
give_up = time.monotonic() + 60
def ready():
    return any(os.environ.get("ORPHAN_EMPTY_OK") == "1" or os.path.getsize(f) > 0 for f in glob.glob(os.environ["ORPHAN_WAIT"]))
while not ready() and time.monotonic() < give_up and p.poll() is None:
    time.sleep(0.02)
print(p.pid, flush=True)
"""


def orphan(argv, env, wait_glob, tmp_path, empty_ok=False):
    """Start `argv` (a fake under this interpreter, else the test fails before anything starts) under a parent that exits
    once `wait_glob` matches; the fake's pid and its stderr file."""
    argv = [str(a) for a in argv]
    assert argv[0] == sys.executable and is_test_fake_argv(argv, cwd=HERE.parent), argv
    err = tmp_path / "fake.err"
    done = subprocess.run([sys.executable, "-c", PARENT], capture_output=True, timeout=90, check=True,
                          env={"PATH": os.environ.get("PATH", ""), "ORPHAN_ERR": str(err),
                               "ORPHAN_ARGV": json.dumps([str(a) for a in argv]), "ORPHAN_ENV": json.dumps(env),
                               "ORPHAN_CWD": str(HERE.parent), "ORPHAN_WAIT": str(wait_glob),
                               "ORPHAN_EMPTY_OK": "1" if empty_ok else "0"})
    return int(done.stdout.split()[-1]), err


def exits(pid, *groups, within=10.0) -> tuple[bool, bool]:
    """(did `pid` exit within `within` s, were its tool groups gone by then too), both read before this test kills
    anything (review SHOULD-1: a kill here first made the tool check vacuous). Then, pass or fail, whatever is left of
    the fake and its tools is killed by exact pid (this test's own children's children, fakes only)."""
    went = tools_gone = False
    try:
        went = wait_until(lambda: not alive(pid), within)
        tools_gone = wait_until(lambda: not any(alive(t) for t in groups), within if went else 0.1)
    finally:
        for p in ([] if went else [pid]) + ([] if tools_gone else list(groups)):
            for kill in (os.killpg, os.kill):
                try:
                    kill(p, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
    return went, tools_gone


def test_the_orphan_exit_code_is_97():
    import fake_engine
    assert fake_engine.ORPHANED_RC == ORPHANED_RC


def test_a_held_quickstart_fake_exits_once_orphaned(tmp_path):
    ready = tmp_path / "watching"
    env = {"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(tmp_path / "runs"),
           "SCAN_SITES_DIR": str(tmp_path / "sites"), "FAKE_QS_HOLD": str(tmp_path / "never"),
           "FAKE_WATCH_READY": str(ready)}
    (tmp_path / "sites").mkdir()
    pid, err = orphan([sys.executable, FAKE, "--json", "--site-per-network", "--run-id", "20261201_230001"],
                      env, ready, tmp_path, empty_ok=True)
    went, _ = exits(pid)
    assert went, "an orphaned held fake quickstart kept running"
    assert err.read_text().strip().endswith("gone") and LINE in err.read_text()


def test_a_running_fake_engine_exits_once_orphaned_and_kills_its_tool(tmp_path):
    runs = tmp_path / "runs"
    argv = [sys.executable, FAKE_ENGINE, "run", "--site", "lab", "--range", "192.0.2.0/29", "--profile", "quick",
            "--stages", "discover,ports", "--run-id", "20261201_230002"]
    pid, err = orphan(argv, {"PATH": os.environ.get("PATH", ""), "FAKE_RUNS": str(runs)},
                      runs / "lab" / "20261201_230002" / "tool-pgids", tmp_path)
    tools = tool_pgids(runs / "lab" / "20261201_230002")
    assert tools
    went, tools_gone = exits(pid, *tools)
    assert went, "an orphaned running fake engine kept running"
    assert tools_gone, "the orphaned fake engine left its tool running"
    assert LINE in err.read_text()


def test_a_confirmed_quickstart_run_exits_once_orphaned_and_kills_its_tool(fake, tmp_path):
    token = fake.call()[0]["screen"]["token"]
    run_id = "20261201_230003"
    argv = build_argv(sys.executable, run_id, token=token)
    argv = [argv[0], FAKE, *argv[4:]]                          # no `-m scanengine.cli quickstart`: the fake drops it anyway
    env = {"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(fake.runs), "SCAN_SITES_DIR": str(fake.sites),
           "FAKE_QS_NET": str(fake.net_file), **fake.env}
    pid, err = orphan(argv, env, fake.runs / "*" / run_id / "tool-pgids", tmp_path)
    found = glob.glob(str(fake.runs / "*" / run_id))
    assert found
    tools = tool_pgids(Path(found[0]))
    assert tools
    went, tools_gone = exits(pid, *tools)
    assert went, "an orphaned confirmed fake quickstart kept running"
    assert tools_gone, "the orphaned fake quickstart left its tool running"
    assert LINE in err.read_text()


@KINDS
def test_a_normal_stop_never_fires_the_orphan_watch(kind, qs, runs_root, sent):
    o = Own(qs, kind, stop_grace=5)
    run = o.start()
    assert o.m.stop_own(run.run_id) == "stopped"
    run.proc.wait(timeout=30)
    assert run.proc.returncode != ORPHANED_RC
    o.finished()                     # review MUST-1: the manager moves the quickstart log, then frees the slot: read after
    logs = list(Path(runs_root).rglob("*.engine.log"))      # both kinds: runs/<site>/.<id>.engine.log once the site is known
    assert logs and all(LINE not in p.read_text(errors="replace") for p in logs)
