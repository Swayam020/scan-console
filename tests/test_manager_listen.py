"""NEXT 495a, spec 2026-12-06-passive-listener-design.md §6.6 (test 6): the console proves and kills a listener's
process group from the two run.json rows cli writes, and the died-alone sweep kills the listener's group before its
NEXT 383 raw sweep, restricted to those two rows so no other tool's group is reached.

The group's shape is the listener's own: /usr/bin/timeout leads, the capture binary is its member. Offline: the fake
capture binary only sleeps; the FakeProc seam covers the MF1 negative case with no process at all."""
import json
import os
import subprocess
import sys
from pathlib import Path

from test_guard import RAW_HIT_KEPT
from test_manager import (  # noqa: F401
    RUN_ID,
    SITE,
    STARTED,
    alive,
    fake_proc,
    plant_run,
    runs_root,
    wait_until,
)
from test_next383_388_389_raw_keep import plant_raw

from app import manager as manager_module
from app.manager import ScanManager
from scanengine.guard import LISTEN_TIMEOUT_BIN, LISTEN_TIMER_TOOL, LISTEN_TOOL
from scanengine.run import RunState, StageState


def listener_rows(binary: str, *, timer: bool = True) -> dict:
    rows = {LISTEN_TOOL: {"path": binary, "version": "tcpdump version 4.99.0", "privileged": True}}
    if timer:
        rows[LISTEN_TIMER_TOOL] = {"path": LISTEN_TIMEOUT_BIN, "version": "timeout (GNU coreutils) 8.32",
                                   "privileged": False}
    return rows


def sleeping_fake(tmp_path: Path) -> Path:
    script = tmp_path / "fake-tcpdump"
    script.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(60)\n", encoding="utf-8")
    script.chmod(0o755)
    return script


def real_listener_group(script: Path) -> subprocess.Popen:
    """A real group with the listener's shape: timeout leads, the fake capture binary is its member."""
    return subprocess.Popen([LISTEN_TIMEOUT_BIN, "60", str(script)], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def reap(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, 9)
    except ProcessLookupError:
        pass
    proc.wait(timeout=10)


def test_the_rows_are_the_guards_two_listener_tools():
    """The console's copy and the guard's names cannot drift: a renamed row would leave a capture unchecked."""
    from scanengine import guard as guard_mod
    assert manager_module.LISTENER_TOOLS == frozenset({guard_mod.LISTEN_TOOL, guard_mod.LISTEN_TIMER_TOOL})
    assert manager_module.LISTENER_TOOLS == frozenset({"tcpdump-listen", "tcpdump-listen-timer"})


def test_the_died_alone_sweep_kills_the_listener_group_and_sweeps(runs_root, tmp_path):
    script = sleeping_fake(tmp_path)
    proc = real_listener_group(script)
    try:
        run_dir = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")},
                            tools=listener_rows(str(script)))
        (run_dir / "tool-pgids").write_text(f"{proc.pid}\n")
        raw = plant_raw(run_dir)
        ScanManager(runs_root)._sweep_died_alone(SITE, RUN_ID)
        assert wait_until(lambda: not alive(proc.pid), timeout=10)
        assert json.loads(raw.read_text()) == RAW_HIT_KEPT          # the NEXT 383 sweep ran once the group was gone
    finally:
        reap(proc)


def test_a_group_the_listener_rows_do_not_prove_is_left_alone(runs_root, tmp_path, fake_proc):
    """The died-alone call is restricted to the two listener rows: an nmap-led group is neither signalled nor named."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")},
                        tools=listener_rows("/opt/tcpdump"))
    (run_dir / "tool-pgids").write_text("5000\n6000\n")
    fake = fake_proc(leaders={5000, 6000},
                     exes={5000: "/usr/bin/timeout", 6000: "/usr/bin/nmap"},
                     argvs={5000: ["/usr/bin/timeout", "-s", "TERM", "-k", "5", "70", "/opt/tcpdump"],
                            6000: ["/usr/bin/nmap", "-sn", "-n", "192.0.2.5"]})
    manager_module.kill_tool_groups(run_dir, {LISTEN_TOOL: {"path": "/opt/tcpdump"},
                                              LISTEN_TIMER_TOOL: {"path": LISTEN_TIMEOUT_BIN}}, started=STARTED)
    assert fake.killed == [5000]                # the listener's own group is killed
    assert 6000 not in fake.dead_groups         # no nmap row in the call's own tools: its group is not reached


def test_the_died_alone_sweep_kills_only_the_listener_group_not_another_tool(runs_root, fake_proc):
    """r2 F5: the MF1 restriction is pinned through `_sweep_died_alone` itself: a live nmap-led group is neither
    signalled nor forgotten, so the raw sweep waits (and the listener's own group is killed)."""
    tools = {**listener_rows("/opt/tcpdump"), "nmap": {"path": "/usr/bin/nmap", "version": None, "privileged": True}}
    run_dir = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")}, tools=tools)
    (run_dir / "tool-pgids").write_text("5000\n6000\n")
    raw = plant_raw(run_dir)
    fake = fake_proc(leaders={5000, 6000}, exes={5000: "/usr/bin/timeout", 6000: "/usr/bin/nmap"},
                     argvs={5000: ["/usr/bin/timeout", "-s", "TERM", "-k", "5", "70", "/opt/tcpdump"],
                            6000: ["/usr/bin/nmap", "-sn", "-n", "192.0.2.5"]})
    ScanManager(runs_root)._sweep_died_alone(SITE, RUN_ID)
    assert fake.killed == [5000]                    # the listener's own group only
    assert 6000 not in fake.dead_groups             # nmap's group is never signalled
    assert json.loads(raw.read_text()) != RAW_HIT_KEPT   # and the nmap group still reads live: no raw sweep


def test_the_timer_row_proves_a_group_only_as_its_leader(runs_root, fake_proc):
    """r2 F4 (§6.6): testssl runs `timeout` for its openssl calls, so the timer row's `timeout` path must not prove a
    testssl group whose own leader is gone; the listener group is still proved by its timeout leader."""
    tools = {**listener_rows("/opt/tcpdump"),
             "nmap": {"path": "/usr/bin/nmap", "version": None, "privileged": True},
             "testssl": {"path": "/opt/testssl.sh", "version": None, "privileged": False}}
    run_dir = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")}, tools=tools)
    (run_dir / "tool-pgids").write_text("5000\n6000\n7000\n")
    fake = fake_proc(leaders={5000, 6000},
                     exes={5000: "/usr/bin/timeout", 6000: "/usr/bin/nmap",
                           7001: "/usr/bin/timeout", 7002: "/usr/bin/openssl"},
                     pgrps={7001: 7000, 7002: 7000}, sids={7001: 7000, 7002: 7000},
                     ticks={7001: 900, 7002: 900}, after_ticks={900},
                     argvs={5000: ["/usr/bin/timeout", "-s", "TERM", "-k", "5", "70", "/opt/tcpdump"],
                            6000: ["/usr/bin/nmap", "-sn", "-n", "192.0.2.5"]})
    killed = manager_module.kill_tool_groups(
        run_dir, {LISTEN_TOOL: {"path": "/opt/tcpdump"}, LISTEN_TIMER_TOOL: {"path": LISTEN_TIMEOUT_BIN}},
        started=STARTED)
    assert killed == [5000]                         # the listener's timeout leader still proves its group
    assert 7000 not in fake.dead_groups             # an orphaned testssl group is not proved by its timeout member


def test_with_the_timer_row_removed_nothing_is_signalled_and_tools_gone_is_false(runs_root, fake_proc):
    """MF1: the live timeout leader fails the kill's own check, so a member may not prove the group; the run is not
    swept while that group reads live."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")},
                        tools=listener_rows("/opt/tcpdump", timer=False))
    (run_dir / "tool-pgids").write_text("5000\n")
    raw = plant_raw(run_dir)
    fake = fake_proc(leaders={5000}, exes={5000: "/usr/bin/timeout", 5001: "/opt/tcpdump"},
                     pgrps={5001: 5000}, sids={5001: 5000},
                     argvs={5000: ["/usr/bin/timeout", "-s", "TERM", "-k", "5", "70", "/opt/tcpdump"],
                            5001: ["/opt/tcpdump", "-i", "eth0"]})
    ScanManager(runs_root)._sweep_died_alone(SITE, RUN_ID)
    assert fake.killed == []
    assert json.loads(raw.read_text()) != RAW_HIT_KEPT           # no sweep while the group reads live
    assert ScanManager(runs_root)._tools_gone(run_dir) is False


def test_a_dead_engine_stop_kills_the_listener_group(runs_root, fake_proc):
    run_dir = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")},
                        tools=listener_rows("/opt/tcpdump"))
    (run_dir / "engine.pid").unlink()          # a dead engine: no pid proving one lives (0 is "cannot tell", round 3)
    (run_dir / "tool-pgids").write_text("5000\n")
    fake = fake_proc(leaders={5000}, exes={5000: "/usr/bin/timeout"},
                     argvs={5000: ["/usr/bin/timeout", "-s", "TERM", "-k", "5", "70", "/opt/tcpdump"]})
    assert ScanManager(runs_root)._stop_dead_engine(SITE, RUN_ID) is True
    assert fake.killed == [5000]
    assert RunState.load(run_dir).state == "stopped"


def test_the_forced_stops_kill_uses_the_full_run_tools(runs_root, fake_proc):
    """r2 F13(b): the forced Stop's own method (app/manager.py `_kill_tool_groups`) is driven, not the module function:
    it is handed run.json's whole tools, so the timer row leads the proof."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", stages={"web": StageState(state="running")},
                        tools=listener_rows("/opt/tcpdump"))
    (run_dir / "tool-pgids").write_text("5100\n")
    fake = fake_proc(leaders={5100}, exes={5100: "/usr/bin/timeout"})
    assert ScanManager(runs_root)._kill_tool_groups(run_dir) == ""
    assert fake.killed == [5100]
