"""NEXT 254: tests/fake_engine.py's FAKE_STAGE_FILES mode plans and stops a run as the real cli does.

The real cli queues the scan stages it was asked for, then vulns, analyse and the post stages, all from
its first save (scanengine/cli.py, `stages=` in cmd_run). After a Stop the scan stages still to come
read `stopped` "run stopped before this stage", the running one "stopped by user" (guard.Stopped),
vulns and analyse still run (scanengine/pipeline.py run_pipeline, after its stage loop) and the post
stages read `stopped` "run stopped before this stage" (_post_stage). Synthetic data only, no network.
"""
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import live_fixture
from helpers import carries_env, env_carriers

REPO = Path(__file__).resolve().parents[1]
FAKE = REPO / "tests" / "fake_engine.py"
RUN_ID = "20261130_070000"
WAIT = 30.0
CLOSE_GRACE = 10.0                  # s: SIGINT to the engine, its own stop, then SIGKILL (NEXT 631)
POST = ["vulns", "analyse", "analyst", "report"]


def wait_until(predicate, timeout=WAIT) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return bool(predicate())


def _carriers(runs: Path) -> list[int]:
    """The live processes, this one aside, whose environment holds FAKE_RUNS=<runs>: the one shared
    /proc marker scan (helpers.env_carriers, NEXT 631 nit 4)."""
    return env_carriers("FAKE_RUNS", str(runs))


class Run:
    def __init__(self, tmp_path: Path, stages: str, *, n: int = 4):
        self.runs = tmp_path / "runs"
        self.files = live_fixture.write_stage_dirs(tmp_path / "stage-files", n,
                                                   live_fixture.site_scope(tmp_path))
        self.gate = tmp_path / "gate"
        env = {**os.environ, "FAKE_RUNS": str(self.runs), "FAKE_STAGE_FILES": str(self.files),
               "FAKE_GATE": str(self.gate)}
        self.proc = subprocess.Popen([sys.executable, str(FAKE), "run", "--site", "lab", "--range",
                                      "192.0.2.0/24", "--profile", "standard", "--stages", stages,
                                      "--run-id", RUN_ID], cwd=REPO, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.dir = self.runs / "lab" / RUN_ID

    def state(self) -> dict | None:
        try:
            return json.loads((self.dir / "run.json").read_text())
        except (OSError, ValueError):
            return None

    def stage(self, name: str) -> dict:
        return (self.state() or {}).get("stages", {}).get(name, {})

    def running(self, name: str) -> bool:
        return self.stage(name).get("state") == "running"

    def open(self, k: int) -> None:
        self.gate.write_text(str(k))

    def close(self) -> None:
        """NEXT 631: nothing of the run outlives the test. SIGINT first, as the engine's own stop is,
        and a bounded wait: its handler kills the `sleep 300` it started, which a SIGKILL never lets
        it do (the first two tests here leaked exactly that on every suite run). Then anything left
        carrying this run's marker is SIGKILLed (the scan's list is re-checked right before each
        signal), and the marker check proves the run is gone; a survivor fails the test here, never
        leaks quietly."""
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGINT)
            try:
                self.proc.wait(timeout=CLOSE_GRACE)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc.wait(timeout=WAIT)
        for pid in _carriers(self.runs):
            if not carries_env(pid, "FAKE_RUNS", str(self.runs)):
                continue                 # one scan saw it; a stranger's pid by the signal (nit 3)
            try:
                if os.getpgid(pid) == pid:
                    os.killpg(pid, signal.SIGKILL)
                else:
                    os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        if _carriers(self.runs):
            wait_until(lambda: _carriers(self.runs) == [], 5)     # a killed tool leaves /proc in a moment
        left = _carriers(self.runs)
        assert not left, f"a process of run {self.dir.name} outlived Run.close: {left}"


def test_the_first_save_queues_vulns_analyse_and_the_post_stages_as_the_cli_does(tmp_path):
    run = Run(tmp_path, "discover,ports,versions")
    try:
        assert wait_until(lambda: run.running("discover"))
        state = run.state()
        assert list(state["stages"]) == ["discover", "ports", "versions", *POST]
        assert [s["state"] for s in state["stages"].values()] == ["running"] + ["queued"] * 6
    finally:
        run.close()


def test_stages_already_named_are_not_planned_twice(tmp_path):
    run = Run(tmp_path, ",".join(live_fixture.ORDER))       # what tests/test_feed_live.py passes
    try:
        assert wait_until(lambda: run.running("discover"))
        assert list(run.state()["stages"]) == ["discover", "ports", "versions", *POST]
    finally:
        run.close()


def test_close_leaves_no_tool_of_the_run_alive(tmp_path):
    """NEXT 631: the two tests above used to leak their `sleep 300` on every suite run, because the
    engine was SIGKILLed and its tool lives in a session of its own. close() now SIGINTs the engine
    first, so its handler kills its own tool, and checks the run's marker after the close; this pins
    that on a live tool with no stop of the test's own."""
    run = Run(tmp_path, "discover,ports,versions")
    live_tool = lambda: [pid for pid in _carriers(run.runs) if pid != run.proc.pid]  # noqa: E731
    assert wait_until(lambda: run.running("discover"))
    assert wait_until(live_tool, WAIT), "the tool never started"
    run.close()
    assert run.state()["state"] == "stopped", \
        "Run.close did not let the engine write its own stop (a SIGKILL leaves it running)"
    assert _carriers(run.runs) == []


def test_close_never_signals_a_pid_that_does_not_carry_its_marker(tmp_path, monkeypatch):
    """NEXT 631 nit 3 (the review's probe C): close() takes its carrier list from one /proc scan and
    signals later, so a pid that scan saw may be a stranger's by then (a reused number). Here
    _carriers returns the real carriers plus a live stranger on its first call; close() reads
    carries_env again right before each signal and leaves the stranger alone."""
    run = Run(tmp_path, "discover,ports,versions")
    assert wait_until(lambda: run.running("discover"))
    assert wait_until(lambda: [p for p in _carriers(run.runs) if p != run.proc.pid], WAIT), \
        "the tool never started"
    stranger = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    real, calls = _carriers, [0]

    def carriers(runs):                               # the scan saw the marker on a stranger's pid
        calls[0] += 1
        return real(runs) + ([stranger.pid] if calls[0] == 1 else [])
    monkeypatch.setattr(sys.modules[__name__], "_carriers", carriers)
    try:
        run.close()
        assert not wait_until(lambda: stranger.poll() is not None, 2), \
            "Run.close signalled a pid that does not carry its FAKE_RUNS marker"
    finally:
        try:
            os.killpg(stranger.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            stranger.wait(timeout=30)
        except subprocess.TimeoutExpired:
            stranger.kill()


def test_a_full_gated_run_ends_as_the_pipeline_does(tmp_path):
    run = Run(tmp_path, "discover,ports,versions")
    try:
        for k, name in enumerate(["discover", "ports", "versions", "vulns", "analyse"]):
            assert wait_until(lambda name=name: run.running(name)), name
            run.open(k + 1)
        assert run.proc.wait(timeout=WAIT) == 0
        state = run.state()
        assert state["state"] == "done"
        assert all(state["stages"][s]["state"] == "done" for s in ["discover", "ports", "versions", "vulns", "analyse"])
        assert state["stages"]["analyst"]["state"] == "skipped"
        assert state["stages"]["analyst"]["reason"] == "no analyst configured for this site"
        assert state["stages"]["report"]["state"] == "done"
        assert (run.dir / "inventory.json").is_file()
    finally:
        run.close()


def test_a_stop_mid_versions_still_runs_vulns_and_analyse(tmp_path):
    run = Run(tmp_path, "discover,ports,versions,tls")
    try:
        run.open(2)
        assert wait_until(lambda: run.running("versions"))
        assert not (run.dir / "inventory.json").exists()
        run.proc.send_signal(signal.SIGINT)
        assert run.proc.wait(timeout=WAIT) == 1
        state = run.state()
        stages = state["stages"]
        assert state["state"] == "stopped" and state["finished"]
        assert [stages[s]["state"] for s in ("discover", "ports")] == ["done", "done"]
        assert (stages["versions"]["state"], stages["versions"]["reason"]) == ("stopped", "stopped by user")
        assert (stages["tls"]["state"], stages["tls"]["reason"]) == ("stopped", "run stopped before this stage")
        assert [stages[s]["state"] for s in ("vulns", "analyse")] == ["done", "done"]
        for name in ("analyst", "report"):
            assert (stages[name]["state"], stages[name]["reason"]) == ("stopped", "run stopped before this stage")
        assert (run.dir / "inventory.json").is_file() and (run.dir / "vulns.json").is_file()
        assert not (run.dir / "versions.json").exists()      # the stopped stage lands nothing of its own
        assert not [p for p in (run.dir / "tool-pgids").read_text().split() if _alive(int(p))]
    finally:
        run.close()


def test_a_stop_uses_the_stopped_variant_of_a_stage_s_files_when_there_is_one(tmp_path):
    run = Run(tmp_path, "discover,ports,versions")
    (run.files / "versions-stopped").mkdir()
    (run.files / "versions-stopped" / "versions.json").write_text('{"partial": true}')
    (run.files / "analyse-stopped").mkdir()
    (run.files / "analyse-stopped" / "inventory.json").write_text('[{"stopped": true}]')
    try:
        run.open(2)
        assert wait_until(lambda: run.running("versions"))
        run.proc.send_signal(signal.SIGINT)
        assert run.proc.wait(timeout=WAIT) == 1
        assert json.loads((run.dir / "versions.json").read_text()) == {"partial": True}
        assert json.loads((run.dir / "inventory.json").read_text()) == [{"stopped": True}]
        assert (run.dir / "findings.json").is_file()        # the rest of analyse's files, from analyse/
    finally:
        run.close()


def test_the_stopped_stage_files_from_live_fixture_read_as_a_stop_mid_versions(tmp_path):
    scope = live_fixture.site_scope(tmp_path)
    root = live_fixture.write_stage_dirs(tmp_path / "files", 6, scope, stopped_in="versions", read=2)
    versions = json.loads((root / "versions-stopped" / "versions.json").read_text())
    assert len(versions) == 2
    inventory = json.loads((root / "analyse-stopped" / "inventory.json").read_text())
    assert len(inventory) == 6
    assert sum(1 for d in inventory if any(p.get("product") for p in d.get("ports", []))) == 2


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
