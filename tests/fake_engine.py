"""tests/fake_engine.py: a stand-in for `python -m scanengine.cli run …` for the manager tests.

app/manager.py launches the engine as a child process, so these tests launch this script instead.
It takes the same flags, makes the same first writes to the run folder (engine.pid, run.json,
tool-pgids), spawns one tool-like child of its own (`sleep 300` in its own session, so its pid is
its pgid, exactly as the guard records it) and then waits for a signal: SIGINT kills the tool group
and writes state `stopped`, as the engine's guard does. run.json records that sleep as a tool of
this run, because app/manager.py will only kill a group whose leader is one of the tools the run
recorded. It scans nothing and touches no network.

Env switches (set by the test's launcher):
  FAKE_RUNS=DIR             runs root: the run folder is DIR/<site>/<run id> (required)
  FAKE_WATCH_READY=FILE     touch FILE once the orphan watch is on (NEXT 384(a): an orphaned fake kills its
                            tools and exits 97, never on a timer)
  FAKE_IGNORE_SIGINT=1      ignore SIGINT, so only the manager's forced kill stops it
  FAKE_LATE_TOOL=SEC        with FAKE_IGNORE_SIGINT: SEC after a SIGINT, start one more tool and
                            record it, as a guard still mid-way through starting one would
  FAKE_JUNK_PIDS=1          also leave one torn line (`not-a-pid`) in tool-pgids, as an append that
                            was cut off would: a group the console cannot reach
  FAKE_FINISH=1             write state `done` and exit at once
  FAKE_REFUSE=1             one stderr line and exit 2, with no run folder at all
  FAKE_SIGINT_LOG=FILE      append one `sigint` line to FILE per SIGINT, before acting on it
                            (diagnostic only: the stop pins count signals at the sender)
  FAKE_LATE_HANDLER=SEC     make the folder and run.json `running` with no stage started, wait SEC,
                            then install the SIGINT handler and start the first stage (the engine's
                            own order: folder, then handler, then stages; I-2)
  FAKE_LEAVE_TOOL=1         on SIGINT exit at once, leaving the tool group alive and recorded in
                            tool-pgids, run.json still `running` (an engine that died mid-stop)
  FAKE_POST_STAGE=STAGE:SEC[,STAGE:SEC…]  on SIGINT kill the tool, then for each step mark STAGE
                            running (`between`: no stage running; the step before it is `done`), sleep
                            SEC; then write state `stopped` and exit (the post-scan stages and the save
                            gaps between them)
                            NEXT 375: SEC `g` holds the step until the file FAKE_POST_GATE holds a number
                            above the step's index (0-based), so a test lets a gap end by a file, not a wall clock
  FAKE_DONE_ON_SIGINT=1     on SIGINT kill the tool, finish: every stage and the run `done`, exit 0
                            (a scan that finished while it was being stopped)
  FAKE_RECORD_STALL=SEC     sleep SEC between starting the tool and recording its pgid in tool-pgids:
                            the window the 580b stop hits, where a live tool has no record to sweep
                            (NEXT 631)
  FAKE_FIRST_SAVE_AFTER=SEC sleep SEC between engine.pid and the first run.json save: the gap in which the
                            folder exists and status() has no run.json to read, widened (NEXT 166)
  FAKE_ESTIMATE_S=SEC       the first stage's counts carry `estimate_s` SEC, as the pipeline records
                            it at the stage's start (the step estimate's input, P2 §7.4)
  FAKE_STAGE_FILES=DIR      with FAKE_GATE=FILE: the real cli's plan and stop (NEXT 254). run.json lists
                            the --stages scan stages, then vulns, analyse, analyst and report, all
                            `queued` from the first save (scanengine/cli.py). Each up to analyse runs,
                            in that order, until FILE holds a number above its index (0-based), then
                            DIR/<stage>/* is copied into the run folder (the files that stage writes)
                            and it is `done`; then analyst `skipped` (no analyst configured for this
                            site), report `done`, the tool killed, the run `done`, exit 0 (the live
                            feed's run, P2b). A SIGINT is the guard's stop, as the pipeline runs it:
                            the tool killed; the running scan stage `stopped` "stopped by user" with
                            only DIR/<stage>-stopped/* (if any) landed; the scan stages after it
                            `stopped` "run stopped before this stage"; vulns and analyse still run
                            (DIR/<stage>/*, then DIR/<stage>-stopped/* over it); analyst and report
                            `stopped` "run stopped before this stage"; the run `stopped`, exit 1.
                            The other SIGINT switches above still win over this stop

Without FAKE_LATE_HANDLER the handler is installed before the first stage starts, as the engine's is
(scanengine/cli.py: install_stop_handler just before run_pipeline): a stop sent once a stage reads
`started` always finds it.
"""
import argparse
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))    # the repo root, for scanengine

from scanengine.run import RunState, StageState, now_iso        # noqa: E402

# NEXT 384(a): a fake never outlives the process that started it. It runs in a session of its own and may wait for good,
# so when its parent (a pytest worker, the render kit) is killed no teardown runs and the fake lived on for hours. The
# watch fires only when the parent changes from the one recorded at start, never on a timer: it kills the tool groups
# this fake started, writes ORPHANED_LINE to stderr and exits ORPHANED_RC, a code no stop gives (a Stop test can never
# take it for one it caused). FAKE_WATCH_READY=FILE (tests only): touched once the watch is on.
ORPHANED_RC = 97
ORPHANED_LINE = "FAKE ORPHANED: parent {parent} gone"
WATCH_S = 0.5
OWN_TOOLS: list[subprocess.Popen] = []   # the tools this fake started (each leads its own session: pid == pgid)
OWN_LOCK = threading.Lock()          # held by a start and by the watch's exit: no tool starts once the watch fires


def spawn_own(argv: list[str]) -> subprocess.Popen:
    """One tool-like child in its own session (pid == pgid, as the guard records it), known to the watch."""
    with OWN_LOCK:
        tool = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        OWN_TOOLS.append(tool)
    return tool


def watch_parent() -> None:
    """Start the orphan watch (NEXT 384(a)); the first thing each fake's main() does."""
    parent = os.getppid()

    def watch() -> None:
        while os.getppid() == parent:
            time.sleep(WATCH_S)
        OWN_LOCK.acquire()                                  # never released: the process ends below
        for tool in OWN_TOOLS:
            if tool.returncode is not None:                 # already reaped here: its pid may be someone else's now
                continue
            try:
                os.killpg(tool.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            os.write(2, (ORPHANED_LINE.format(parent=parent) + "\n").encode())
        except OSError:
            pass
        os._exit(ORPHANED_RC)

    threading.Thread(target=watch, name="fake-orphan-watch", daemon=True).start()
    ready = os.environ.get("FAKE_WATCH_READY")
    if ready:
        Path(ready).touch()


def parse(argv):
    """The flags `scan run` takes, so a wrong command line is a refusal here too."""
    p = argparse.ArgumentParser(prog="fake engine")
    p.add_argument("cmd")                                       # "run", the manager's argv[3]
    p.add_argument("--site", required=True)
    p.add_argument("--engagement")                              # absent: a free run (D-24a)
    p.add_argument("--range", required=True)
    p.add_argument("--profile", required=True)
    p.add_argument("--stages", required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--no-baseline", action="store_true")
    return p.parse_args(argv)


def estimate_counts() -> dict:
    """FAKE_ESTIMATE_S as the counts a stage starts with: `{"estimate_s": SEC}`, or nothing."""
    value = os.environ.get("FAKE_ESTIMATE_S")
    return {} if value is None else {"estimate_s": float(value)}


def post_steps(state, run_dir, spec: str) -> None:
    """FAKE_POST_STAGE's steps, in order: `STAGE:SEC` marks STAGE running (the one before it done),
    `between:SEC` leaves no stage running; each saved, then held SEC seconds."""
    for idx, step in enumerate(spec.split(",")):
        name, _, seconds = step.rpartition(":")
        for stage in state.stages.values():
            if stage.state == "running":
                stage.state, stage.finished = "done", now_iso()
        if name != "between":
            stage = state.stages.setdefault(name, StageState())
            stage.state, stage.started = "running", now_iso()
        state.save(run_dir)
        if seconds == "g":                  # NEXT 375: held until the test's gate file passes this step
            gate = Path(os.environ["FAKE_POST_GATE"])
            give_up = time.monotonic() + 120      # a test that never opens it must not hang a suite
            while gate_value(gate) <= idx and time.monotonic() < give_up:
                time.sleep(0.005)
        else:
            time.sleep(float(seconds))


def gate_value(gate: Path) -> int:
    """FAKE_GATE's number; 0 while the file is absent, empty or still being written."""
    try:
        return int(gate.read_text().strip() or 0)
    except (OSError, ValueError):
        return 0


PLANNED_AFTER = ("vulns", "analyse", "analyst", "report")   # cli.py: vulns, analyse, *POST_STAGES
LOCAL_STAGES = ("vulns", "analyse")         # pipeline.run_pipeline runs these after a Stop too
POST_STAGES = ("analyst", "report")         # pipeline.POST_STAGES
BEFORE = "run stopped before this stage"    # the pipeline's reason for a stage a Stop never reached


def planned(stages: list[str]) -> list[str]:
    """The cli's plan: the scan stages asked for, then vulns, analyse and the post stages (once each)."""
    return [s for s in stages if s not in PLANNED_AFTER] + list(PLANNED_AFTER)


def land(files: Path, run_dir: Path, name: str, *, normal: bool = True, stopped: bool = False) -> None:
    """Copy DIR/<name>/* (when `normal`), then DIR/<name>-stopped/* over it (when `stopped`)."""
    for src_dir in ([files / name] if normal else []) + ([files / f"{name}-stopped"] if stopped else []):
        for src in sorted(src_dir.glob("*")) if src_dir.is_dir() else []:
            shutil.copyfile(src, run_dir / src.name)


def run_staged(state, run_dir: Path, files: Path, gate: Path, kill_own_tools, stopped=lambda: False) -> int:
    """FAKE_STAGE_FILES: each stage up to analyse runs until the gate passes it, lands its files, ends
    done; `stopped()` true is the guard's stop, finished as the pipeline finishes one. Returns the exit code."""
    for i, (name, stage) in enumerate(list(state.stages.items())):
        if name in POST_STAGES or stopped():
            break
        if stage.state != "running":
            stage.state, stage.started = "running", now_iso()
            state.save(run_dir)
        while gate_value(gate) <= i and not stopped():
            time.sleep(0.05)
        if stopped() and name not in LOCAL_STAGES:      # the scan stage the stop caught
            land(files, run_dir, name, normal=False, stopped=True)
            stage.state, stage.reason, stage.finished = "stopped", "stopped by user", now_iso()
            state.save(run_dir)
            break
        land(files, run_dir, name, stopped=stopped())
        stage.state, stage.finished = "done", now_iso()
        state.save(run_dir)
    if stopped():
        kill_own_tools()
        for name, stage in state.stages.items():
            if stage.state == "queued" and name not in LOCAL_STAGES:
                stage.state, stage.reason = "stopped", BEFORE
        state.save(run_dir)
        for name in LOCAL_STAGES:
            stage = state.stages.get(name)
            if stage is None or stage.state == "done":
                continue
            stage.state, stage.started = "running", now_iso()
            state.save(run_dir)
            land(files, run_dir, name, stopped=True)
            stage.state, stage.finished = "done", now_iso()
            state.save(run_dir)
        state.state, state.finished = "stopped", now_iso()
        state.save(run_dir)
        return 1
    if "analyst" in state.stages:
        state.stages["analyst"].state = "skipped"
        state.stages["analyst"].reason = "no analyst configured for this site"
    if "report" in state.stages:
        report = state.stages["report"]
        report.state, report.started, report.finished = "done", now_iso(), now_iso()
    kill_own_tools()
    state.state, state.finished = "done", now_iso()
    state.save(run_dir)
    return 0


def main(argv) -> int:
    watch_parent()
    args = parse(argv)
    if args.cmd != "run":
        print(f"fake engine: expected the run command, got {args.cmd!r}", file=sys.stderr)
        return 2
    run_dir = Path(os.environ["FAKE_RUNS"]) / args.site / args.run_id
    if os.environ.get("FAKE_REFUSE") == "1":        # a refusal happens before any folder exists
        print(f"scan: refused: no in-scope addresses in {args.range}", file=sys.stderr)
        return 2
    run_dir.mkdir(parents=True)
    (run_dir / "engine.pid").write_text(f"{os.getpid()}\n")
    first_save_after = os.environ.get("FAKE_FIRST_SAVE_AFTER")
    if first_save_after is not None:                # NEXT 166: the folder is there, run.json not yet
        time.sleep(float(first_save_after))
    staged = os.environ.get("FAKE_STAGE_FILES")
    names = args.stages.split(",")
    names = planned(names) if staged is not None else names    # NEXT 254: the cli's whole plan
    stages = {name: StageState() for name in names}
    first = stages[names[0]]                        # the first stage is the one under way
    state = RunState(id=args.run_id, range=args.range, profile=args.profile, started=now_iso(),
                     scanner_ip="192.0.2.6", privileged=False, stages=stages, state="running",
                     site=args.site, engagement=args.engagement, scope_sha256=None,
                     # the guard records the tool it is about to start, and the console matches a
                     # group leader against this before killing it: our sleep has to be in there
                     tools={"sleep": {"path": shutil.which("sleep") or "/bin/sleep",
                                      "version": None, "privileged": False}})
    late_handler = os.environ.get("FAKE_LATE_HANDLER")
    if late_handler is not None:                    # run.json `running`, no stage started yet
        state.save(run_dir)
        time.sleep(float(late_handler))
    if os.environ.get("FAKE_FINISH") == "1":
        first.state, first.started = "running", now_iso()
        state.state, state.finished = "done", now_iso()
        for stage in state.stages.values():
            stage.state = "done"
        state.save(run_dir)
        return 0
    tools: list[subprocess.Popen] = []              # filled once the first stage runs

    def spawn_tool() -> subprocess.Popen:
        """One tool-like child, in its own session so its pid is its pgid, as the guard records it.
        The guard knows the tool from the instant it starts, so it is tracked here before the record
        is written: a stop landing in that window still kills it (NEXT 631)."""
        tool = spawn_own(["sleep", "300"])
        tools.append(tool)
        record_stall = os.environ.get("FAKE_RECORD_STALL")    # NEXT 631: the window before the record
        if record_stall is not None:
            time.sleep(float(record_stall))
        with open(run_dir / "tool-pgids", "a") as pgids:           # pgid == pid: new session
            pgids.write(f"{tool.pid}\n")
        return tool

    sigint_log = os.environ.get("FAKE_SIGINT_LOG")

    def log_sigint() -> None:
        if sigint_log:
            with open(sigint_log, "a") as log:
                log.write("sigint\n")

    def kill_own_tools() -> None:
        for tool in list(tools):
            try:
                os.killpg(tool.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            tool.wait()                       # a group whose leader is a zombie still answers

    def finish(run_state: str, reason: str | None) -> None:
        state.state, state.finished = run_state, now_iso()
        for stage in state.stages.values():
            if run_state == "done":
                stage.state = "done"
            elif stage.state == "running":
                stage.state, stage.reason = "stopped", reason
        state.save(run_dir)

    def stop_on_sigint(*_):
        """What the guard does: kill the tool's group, reap it, mark the run stopped, leave."""
        log_sigint()
        kill_own_tools()
        finish("stopped", "interrupted")
        raise SystemExit(1)

    def leave_a_tool(*_):
        """An engine that dies on the stop before it stops anything: its tool scans on."""
        log_sigint()
        os._exit(1)

    post_stage = os.environ.get("FAKE_POST_STAGE")

    def post_scan_on_sigint(*_):
        """The engine after its stop: the tools are gone, the local post-scan stages still run."""
        log_sigint()
        kill_own_tools()
        for stage in state.stages.values():
            if stage.state == "running":
                stage.state, stage.reason = "stopped", "interrupted"
        post_steps(state, run_dir, post_stage)
        finish("stopped", "interrupted")
        raise SystemExit(1)

    def done_on_sigint(*_):
        """The scan finished while the stop was on its way."""
        log_sigint()
        kill_own_tools()
        finish("done", None)
        raise SystemExit(0)

    late_after = os.environ.get("FAKE_LATE_TOOL")   # seconds, or None: no second tool

    def ignore_and_start_one_more_tool(*_):
        """Still ignoring the stop, and one tool starts `late_after` s into it: a stop that reads
        tool-pgids once has already looked, so it would leave this group running."""
        log_sigint()
        threading.Timer(float(late_after), spawn_tool).start()

    def ignore(*_):
        log_sigint()

    stop = []

    def stop_staged(*_):
        """FAKE_STAGE_FILES: the guard's stop, finished by run_staged as the pipeline finishes one."""
        log_sigint()
        stop.append(True)

    ignoring = os.environ.get("FAKE_IGNORE_SIGINT") == "1"    # only the manager's kill stops it
    if ignoring:
        handler = ignore_and_start_one_more_tool if late_after is not None else ignore
    elif os.environ.get("FAKE_LEAVE_TOOL") == "1":
        handler = leave_a_tool
    elif post_stage is not None:
        handler = post_scan_on_sigint
    elif os.environ.get("FAKE_DONE_ON_SIGINT") == "1":
        handler = done_on_sigint
    elif staged is not None:
        handler = stop_staged
    else:
        handler = stop_on_sigint
    signal.signal(signal.SIGINT, handler)           # before any stage starts (I-2)
    first.state, first.started = "running", now_iso()
    first.counts.update(estimate_counts())
    state.save(run_dir)
    spawn_tool()
    if os.environ.get("FAKE_JUNK_PIDS") == "1":
        # one line that is not a pid at all, as a torn append would leave: no group to kill
        with open(run_dir / "tool-pgids", "a") as pgids:
            pgids.write("not-a-pid\n")
    die_gate = os.environ.get("FAKE_DIE_ALONE")
    if die_gate is not None:
        # NEXT 383: an engine that dies on its own mid-call (no run end, run.json still `running`), its tools gone
        while not Path(die_gate).exists():
            time.sleep(0.05)
        kill_own_tools()
        os._exit(3)
    if staged is not None:
        return run_staged(state, run_dir, Path(staged), Path(os.environ["FAKE_GATE"]), kill_own_tools,
                          stopped=lambda: bool(stop))
    while True:
        time.sleep(0.1)

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
