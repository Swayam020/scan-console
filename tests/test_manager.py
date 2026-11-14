"""The scan manager: start, status, stop and recovery, with tests/fake_engine.py as the engine.

Every child here is the fake engine, so these tests cover the manager's own bookkeeping — the
command line it builds, the one active slot, the kill path, the run listing, the recovery pass —
without a single scanning tool. Synthetic data only (RFC 5737 ranges); no network, no real scan.

Two shapes the brief leaves open are pinned here so the page tasks can rely on them: a status()
dict carries run.json's own keys (`state`, `stages`, the id under `id`) plus elapsed_s and
current_stage, and a history() row is that same shape for its run, flat or nested under "run" —
`row_fields` reads either.
"""
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.manager import RunInProgress, ScanManager, ScanRequest
from scanengine.run import RunState, StageState

FAKE_ENGINE = Path(__file__).resolve().parent / "fake_engine.py"
REPO_ROOT = FAKE_ENGINE.parents[1]
SITE = "lab"
OTHER_SITE = "other"                      # a second site, for the run listing
EID = "2026-11-lab"
RANGE = "192.0.2.0/29"                    # what a run scans
STAGES = ["discover", "ports"]
IST = timezone(timedelta(hours=5, minutes=30))
CLOCK = datetime(2026, 11, 12, 14, 50, tzinfo=IST)      # every manager below starts from this clock
RUN_ID = CLOCK.strftime("%Y%m%d_%H%M%S")                # the id that clock picks: 20261112_145000
STARTED = "2026-11-12T14:49:30+05:30"                   # 30 s before CLOCK: elapsed_s is 30
FINISHED = "2026-11-12T14:52:00+05:30"


def request(baseline: bool = True, stages: list[str] | None = None) -> ScanRequest:
    """The form a New-scan page posts."""
    return ScanRequest(site=SITE, engagement=EID, range=RANGE, profile="quick",
                       stages=stages or list(STAGES), baseline=baseline)


def dead_pid() -> int:
    """A pid that was alive and is reaped, so os.kill(pid, 0) raises ProcessLookupError."""
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait(timeout=60)
    return proc.pid


def alive(pid: int) -> bool:
    """Is that pid — or, for a tool started in its own session, that group — still running?

    A killed process the parent has not reaped yet is a zombie that still answers signal 0, so the
    state in /proc decides; the tests all wait for a real death, not a half-death."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:                                     # gone between the two calls
        return False
    return stat.rsplit(") ", 1)[1].split()[0] != "Z"


def wait_until(predicate, timeout: float = 5.0) -> bool:
    """Poll a condition for up to `timeout` s: a child process needs a moment, never longer."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return bool(predicate())


def row_fields(row: dict) -> dict:
    """A history() row's run fields, whether the row flattens run.json or nests it under "run"."""
    nested = row.get("run")
    return {**(nested if isinstance(nested, dict) else {}), **row}


def row_id(row: dict):
    fields = row_fields(row)
    return fields.get("id") or fields.get("run_id")


def plant_run(runs_root: Path, run_id: str, *, site: str = SITE, state: str = "done",
              stages: dict[str, StageState] | None = None, pid: int | None = None,
              started: str = STARTED) -> Path:
    """Write runs_root/<site>/<run_id>/ with a run.json and an engine.pid, as the engine would."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True)
    RunState(id=run_id, range=RANGE, profile="quick", started=started, scanner_ip="192.0.2.6",
             privileged=False, stages=stages if stages is not None else
             {"discover": StageState(state="done", counts={"live": 3})},
             state=state, finished=None if state == "running" else FINISHED,
             site=site, engagement=EID, scope_sha256=None).save(run_dir)
    (run_dir / "engine.pid").write_text(f"{dead_pid() if pid is None else pid}\n")
    return run_dir


class Harness:
    """A ScanManager whose engine is tests/fake_engine.py, plus everything needed to take it down.

    The launcher is the manager's seam: it checks the command line (the real CLI's own argv) and
    swaps `scanengine.cli` for the fake script, keeping the log file, the new session, the cwd and
    the env the manager was given, with the fake's own switches on top."""

    def __init__(self, runs_root: Path, *, env: dict | None = None, engine: bool = True,
                 clock: datetime | None = CLOCK, **manager_kwargs):
        self.runs_root = runs_root
        self.env = {"FAKE_RUNS": str(runs_root), **(env or {})}
        self.engine = engine                          # False: start a child that exits at once
        self.argvs: list[list[str]] = []
        self.log_paths: list[Path] = []
        self.envs: list[dict] = []                    # what the manager told each child
        self.procs: list[subprocess.Popen] = []
        if clock is None:
            self.manager = ScanManager(runs_root, launcher=self, **manager_kwargs)
        else:
            self.manager = ScanManager(runs_root, launcher=self, clock=clock, **manager_kwargs)

    def __call__(self, argv, log_path, env) -> subprocess.Popen:
        assert argv[:3] == [sys.executable, "-m", "scanengine.cli"], f"not the engine CLI: {argv}"
        command = ([sys.executable, str(FAKE_ENGINE), *argv[3:]] if self.engine
                   else [sys.executable, "-c", "pass"])
        log_path = Path(log_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log = open(log_path, "ab")
        proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True,
                                cwd=REPO_ROOT, env={**env, **self.env})
        self.argvs.append(list(argv))
        self.log_paths.append(log_path)
        self.envs.append(dict(env))
        self.procs.append(proc)
        return proc

    def kill_all(self) -> None:
        """No child of this test outlives it: every tool group any run folder recorded, then every
        engine we started (and, with it, whatever it left behind)."""
        for pgids in self.runs_root.rglob("tool-pgids"):
            for line in pgids.read_text().split():
                try:
                    os.killpg(int(line), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
        for proc in self.procs:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()


@pytest.fixture
def runs_root(tmp_path) -> Path:
    """An empty runs root with one site folder in it: the engine would make that folder itself, but
    the engine log sits beside it and has to be openable before the child starts."""
    root = tmp_path / "runs"
    (root / SITE).mkdir(parents=True)
    return root


@pytest.fixture
def harness(runs_root):
    """Build managers over one runs root; every engine they start is killed at teardown."""
    built: list[Harness] = []

    def build(**kwargs) -> Harness:
        h = Harness(runs_root, **kwargs)
        built.append(h)
        return h

    yield build
    for h in built:
        h.kill_all()


def test_start_launches_the_engine_and_the_run_folder_appears(harness, runs_root):
    h = harness()
    assert h.manager.start(request()) == (SITE, RUN_ID)
    run_dir = runs_root / SITE / RUN_ID
    assert wait_until(run_dir.is_dir), "the fake engine never got as far as the run folder"
    assert int((run_dir / "engine.pid").read_text()) == h.procs[0].pid
    assert h.manager.active() == (SITE, RUN_ID)             # ours, and only ours
    status = h.manager.status(SITE, RUN_ID)
    assert status["state"] == "running"                     # the child lives, so this is the truth
    assert status["current_stage"] == "discover"            # the stage the engine put in "running"
    assert h.log_paths == [runs_root / SITE / f".{RUN_ID}.engine.log"]


def test_a_second_start_is_refused_while_one_is_running(harness, runs_root):
    h = harness()
    h.manager.start(request())
    assert wait_until(lambda: h.manager.active() is not None)
    with pytest.raises(RunInProgress) as exc:
        h.manager.start(request())
    assert exc.value.site == SITE
    assert h.manager.active() == (SITE, RUN_ID)              # still the first run, unchanged
    assert len(h.procs) == 1                                 # the refusal launched nothing


def test_start_builds_the_engine_command_line_and_picks_a_free_run_id(harness, runs_root):
    (runs_root / SITE / RUN_ID).mkdir()             # a run started in the same second exists
    h = harness(engine=False)                       # a child that exits at once: only the argv here
    assert h.manager.start(request()) == (SITE, f"{RUN_ID}-2")
    assert h.argvs[0] == [sys.executable, "-m", "scanengine.cli", "run",
                          "--site", SITE, "--engagement", EID, "--range", RANGE,
                          "--profile", "quick", "--stages", "discover,ports",
                          "--run-id", f"{RUN_ID}-2"]
    assert h.log_paths[0] == runs_root / SITE / f".{RUN_ID}-2.engine.log"
    off = harness(engine=False)                     # the baseline box unticked asks for a flag
    off.manager.start(request(baseline=False))
    assert off.argvs[0][-1] == "--no-baseline"
    full = harness(engine=False)                    # the full web box ticked asks for its flag
    req = request()
    req.full_web = True
    full.manager.start(req)
    assert full.argvs[0][-1] == "--full-web" and "--full-web" not in h.argvs[0]


def test_the_launcher_is_told_where_the_runs_live(harness, runs_root):
    """The engine and this console have to agree on one runs tree (scanengine/cli.py runs_dir)."""
    h = harness(engine=False)                       # a child that exits at once: only the env here
    h.manager.start(request())
    assert h.envs[0]["SCAN_RUNS_DIR"] == str(runs_root)     # the folder the page will watch
    assert h.envs[0]["PATH"] == os.environ["PATH"]          # the rest of the environment carries over


def test_a_new_start_clears_the_refusal_of_the_run_before_it(harness, runs_root):
    h = harness(env={"FAKE_REFUSE": "1"})
    assert h.manager.last_error is None
    h.manager.start(request())
    assert wait_until(lambda: bool(h.manager.last_error)), "the refusal left no record"
    h.env = {"FAKE_RUNS": str(runs_root), "FAKE_FINISH": "1"}    # this child runs and finishes
    assert h.manager.start(request()) == (SITE, RUN_ID)          # the same id: the refusal wrote nothing
    assert h.manager.last_error is None                # a new run is not the old run's refusal
    assert wait_until(lambda: h.manager.active() is None)
    assert (runs_root / SITE / RUN_ID).is_dir()


def test_a_run_that_finishes_clears_the_active_slot_and_reports_done(harness, runs_root):
    h = harness(env={"FAKE_FINISH": "1"})
    assert h.manager.start(request()) == (SITE, RUN_ID)
    assert wait_until(lambda: h.manager.active() is None), "the watcher never cleared the run"
    assert h.manager.status(SITE, RUN_ID)["state"] == "done"


def test_stop_sigsint_the_engine_and_its_tool_group_goes_with_it(harness, runs_root):
    h = harness()
    h.manager.start(request())
    run_dir = runs_root / SITE / RUN_ID
    assert wait_until(lambda: (run_dir / "tool-pgids").is_file()), "no tool group was recorded"
    tool_pgid = int((run_dir / "tool-pgids").read_text().split()[0])
    engine_pid = int((run_dir / "engine.pid").read_text())
    assert alive(tool_pgid)
    assert h.manager.stop(SITE, RUN_ID) is True
    assert wait_until(lambda: not alive(tool_pgid)), "the sleep in its own group is still running"
    assert wait_until(lambda: not alive(engine_pid)), "the engine survived its own SIGINT"
    assert wait_until(lambda: h.manager.active() is None)
    assert h.manager.status(SITE, RUN_ID)["state"] == "stopped"


def test_stop_forces_a_kill_when_the_engine_ignores_sigint(harness, runs_root):
    h = harness(env={"FAKE_IGNORE_SIGINT": "1"}, stop_grace=1)
    h.manager.start(request())
    run_dir = runs_root / SITE / RUN_ID
    assert wait_until(lambda: (run_dir / "tool-pgids").is_file()), "no tool group was recorded"
    tool_pgid = int((run_dir / "tool-pgids").read_text().split()[0])
    engine_pid = int((run_dir / "engine.pid").read_text())
    began = time.time()
    assert h.manager.stop(SITE, RUN_ID) is True
    assert time.time() - began >= 0.9                       # it waited the grace period out
    assert wait_until(lambda: not alive(engine_pid)), "the engine ignored SIGINT forever"
    assert wait_until(lambda: not alive(tool_pgid)), "a tool group survived the forced kill"
    state = RunState.load(run_dir)
    assert state.state == "stopped"
    assert state.stages["discover"].state == "stopped"
    assert state.stages["discover"].reason == "killed by console"
    assert wait_until(lambda: h.manager.active() is None)


def test_a_forced_stop_reaches_a_tool_that_started_after_the_stop_began(harness, runs_root):
    """A guard may still be starting a tool when the kill goes out, so the manager re-reads
    tool-pgids until a pass finds nothing new; one read would leave this sleep running."""
    h = harness(env={"FAKE_IGNORE_SIGINT": "1", "FAKE_LATE_TOOL": "0.3"}, stop_grace=1)
    h.manager.start(request())
    run_dir = runs_root / SITE / RUN_ID
    assert wait_until(lambda: (run_dir / "tool-pgids").is_file()), "no tool group was recorded"

    def pgids() -> list[int]:
        return [int(line) for line in (run_dir / "tool-pgids").read_text().split()]

    assert h.manager.stop(SITE, RUN_ID) is True
    assert wait_until(lambda: len(pgids()) == 2), "the engine never started its tool after the stop"
    assert wait_until(lambda: not any(alive(pgid) for pgid in pgids())), \
        "a tool group started during the kill survived it"


def test_stop_only_works_for_the_run_that_is_running(harness, runs_root):
    h = harness()
    h.manager.start(request())
    assert h.manager.stop(SITE, "20261112_160000") is False  # a run id this console is not running
    assert h.manager.active() == (SITE, RUN_ID)              # so nothing was stopped
    assert h.manager.stop(SITE, RUN_ID) is True


def test_recover_marks_a_dead_running_run_interrupted_and_leaves_the_rest(runs_root):
    mine = plant_run(runs_root, RUN_ID, state="running",
                     stages={"discover": StageState(state="running", started=STARTED)})
    live = plant_run(runs_root, "20261112_153000", state="running", pid=os.getpid())
    finished = plant_run(runs_root, "20261112_144500")       # state done
    (runs_root / SITE / "notarun").mkdir()                   # junk, and a run without a pid file
    manager = ScanManager(runs_root)
    assert sorted(manager.recover()) == [RUN_ID]
    state = RunState.load(mine)
    assert state.state == "interrupted"
    assert state.stages["discover"].state == "stopped"
    assert state.stages["discover"].reason == "console restarted"
    assert RunState.load(live).state == "running"            # its engine.pid is a live process
    assert RunState.load(finished).state == "done"           # a finished run is nobody's business
    assert ScanManager(runs_root).recover() == []            # a second pass has nothing to fix


def test_status_rejects_a_bad_site_or_run_id(runs_root):
    plant_run(runs_root, RUN_ID)
    manager = ScanManager(runs_root)
    assert manager.status("../x", RUN_ID) is None             # nothing may climb out of runs_root
    assert manager.status("../x/run.json", RUN_ID) is None
    assert manager.status("Lab", RUN_ID) is None              # a site name is lower case
    assert manager.status(SITE, "../20261112_145000") is None
    assert manager.status(SITE, "not-a-run-id") is None
    assert manager.status(SITE, "20261112_14500") is None
    assert manager.status(SITE, "2026-11-12T145000") is None
    assert manager.status(SITE, "20261112_145000/../x") is None
    assert manager.status(SITE, "20261112_150000") is None    # a valid id with no run folder


def test_status_reports_a_run_whose_engine_died_as_interrupted_with_its_elapsed_time(runs_root):
    plant_run(runs_root, RUN_ID, state="running", stages={"discover": StageState(
        state="running", started=STARTED), "ports": StageState(state="queued")})
    status = ScanManager(runs_root, clock=lambda: CLOCK).status(SITE, RUN_ID)
    assert status["state"] == "interrupted"        # run.json says running, but engine.pid is dead
    assert 29 <= status["elapsed_s"] <= 32         # CLOCK minus the start it recorded: 30 s
    assert status["current_stage"] == "discover"   # the stage it never got out of


def test_history_is_newest_first_and_skips_junk(runs_root):
    plant_run(runs_root, "20261112_145000")
    plant_run(runs_root, "20261112_150000")
    plant_run(runs_root, "20261112_144500", site=OTHER_SITE)
    (runs_root / SITE / "notarun").mkdir()                             # not a run id
    (runs_root / SITE / "audit.jsonl").write_text("{}\n")              # not a folder
    (runs_root / SITE / "20261112_130000").mkdir()                     # no run.json in it
    junk = runs_root / SITE / "20261112_120000"
    junk.mkdir()
    (junk / "run.json").write_text("{ not json")                       # unreadable
    manager = ScanManager(runs_root)
    # the unreadable run is listed, not hidden: a scan was launched and something went wrong, and a
    # history that drops it says it never happened (brief item 6/7)
    assert [row_id(r) for r in manager.history()] == ["20261112_150000", "20261112_145000",
                                                      "20261112_144500", "20261112_120000"]
    assert [row_fields(r).get("site") for r in manager.history()] == [SITE, SITE, OTHER_SITE, SITE]
    assert row_fields(manager.history()[-1])["state"] == "unreadable"
    assert [row_id(r) for r in manager.history(site=SITE)] == ["20261112_150000",
                                                              "20261112_145000",
                                                              "20261112_120000"]
    assert manager.history(site="nosite") == []


def test_an_engine_that_refuses_to_start_leaves_its_stderr_in_last_error(harness, runs_root):
    h = harness(env={"FAKE_REFUSE": "1"})
    assert h.manager.start(request()) == (SITE, RUN_ID)
    assert wait_until(lambda: bool(h.manager.last_error)), "the watcher recorded nothing"
    assert "no in-scope addresses in 192.0.2.0/29" in h.manager.last_error
    assert h.manager.active() is None
    assert not (runs_root / SITE / RUN_ID).exists()           # nothing was created for it


def test_log_tail_is_the_running_stage_log_then_the_engine_log(runs_root):
    running = plant_run(runs_root, RUN_ID, state="running", pid=os.getpid(),
                        stages={"discover": StageState(state="running"),
                                "ports": StageState(state="queued")})
    tool_log = "".join(f"line {n}\n" for n in range(1, 41))
    (running / "discover.log").write_text(tool_log)
    (running / "ports.log").write_text("a queued stage has no log yet\n")
    (runs_root / SITE / f".{RUN_ID}.engine.log").write_text("engine: starting discover\n")
    manager = ScanManager(runs_root)
    assert manager.log_tail(SITE, RUN_ID) == tool_log         # the stage under way, not the engine
    tail = manager.log_tail(SITE, RUN_ID, max_bytes=8)
    assert len(tail.encode()) <= 8 and tail.endswith("line 40\n")
    finished = plant_run(runs_root, "20261112_150000")        # no stage running: the engine log
    (runs_root / SITE / ".20261112_150000.engine.log").write_text("engine: run finished\n")
    assert manager.log_tail(SITE, "20261112_150000") == "engine: run finished\n"
    plant_run(runs_root, "20261112_144500")                   # a run folder with nothing logged
    assert manager.log_tail(SITE, "20261112_144500") == ""
    assert manager.log_tail("../x", RUN_ID) == ""             # a bad name tails nothing
    assert manager.log_tail(SITE, "20261112_160000") == ""    # nor does a run that is not there


def test_log_tail_follows_the_newest_log_of_a_multi_tool_stage(runs_root):
    """ports writes naabu.log then ports.log, tls and ssh one log per target under tls/ and ssh/:
    the tail is whichever of the running stage's logs was written last."""
    running = plant_run(runs_root, RUN_ID, state="running", pid=os.getpid(),
                        stages={"tls": StageState(state="running")})
    (running / "tls").mkdir()
    (running / "tls" / "192.0.2.5_443.log").write_text("first target\n")
    newer = running / "tls" / "192.0.2.6_443.log"
    newer.write_text("second target\n")
    os.utime(running / "tls" / "192.0.2.5_443.log", (1, 1))
    manager = ScanManager(runs_root)
    assert manager.log_tail(SITE, RUN_ID) == "second target\n"
    ports = plant_run(runs_root, "20261112_150000", state="running", pid=os.getpid(),
                      stages={"ports": StageState(state="running")})
    (ports / "naabu.log").write_text("naabu found 3 ports\n")
    assert manager.log_tail(SITE, "20261112_150000") == "naabu found 3 ports\n"
