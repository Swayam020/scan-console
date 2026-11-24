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
  FAKE_IGNORE_SIGINT=1      ignore SIGINT, so only the manager's forced kill stops it
  FAKE_LATE_TOOL=SEC        with FAKE_IGNORE_SIGINT: SEC after a SIGINT, start one more tool and
                            record it, as a guard still mid-way through starting one would
  FAKE_JUNK_PIDS=1          also leave one torn line (`not-a-pid`) in tool-pgids, as an append that
                            was cut off would: a group the console cannot reach
  FAKE_FINISH=1             write state `done` and exit at once
  FAKE_REFUSE=1             one stderr line and exit 2, with no run folder at all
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


def main(argv) -> int:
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
    stages = {name: StageState() for name in args.stages.split(",")}
    first = stages[args.stages.split(",")[0]]       # the first stage is the one under way
    first.state, first.started = "running", now_iso()
    state = RunState(id=args.run_id, range=args.range, profile=args.profile, started=now_iso(),
                     scanner_ip="192.0.2.6", privileged=False, stages=stages, state="running",
                     site=args.site, engagement=args.engagement, scope_sha256=None,
                     # the guard records the tool it is about to start, and the console matches a
                     # group leader against this before killing it: our sleep has to be in there
                     tools={"sleep": {"path": shutil.which("sleep") or "/bin/sleep",
                                      "version": None, "privileged": False}})
    state.save(run_dir)
    if os.environ.get("FAKE_FINISH") == "1":
        state.state, state.finished = "done", now_iso()
        for stage in state.stages.values():
            stage.state = "done"
        state.save(run_dir)
        return 0
    def spawn_tool() -> subprocess.Popen:
        """One tool-like child, in its own session so its pid is its pgid, as the guard records it."""
        tool = subprocess.Popen(["sleep", "300"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        with open(run_dir / "tool-pgids", "a") as pgids:           # pgid == pid: new session
            pgids.write(f"{tool.pid}\n")
        return tool

    sleeper = spawn_tool()
    if os.environ.get("FAKE_JUNK_PIDS") == "1":
        # one line that is not a pid at all, as a torn append would leave: no group to kill
        with open(run_dir / "tool-pgids", "a") as pgids:
            pgids.write("not-a-pid\n")

    def stop_on_sigint(*_):
        """What the guard does: kill the tool's group, reap it, mark the run stopped, leave."""
        try:
            os.killpg(sleeper.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        sleeper.wait()                            # a group whose leader is a zombie still answers
        state.state, state.finished = "stopped", now_iso()
        for stage in state.stages.values():
            if stage.state == "running":
                stage.state, stage.reason = "stopped", "interrupted"
        state.save(run_dir)
        raise SystemExit(1)

    late_after = os.environ.get("FAKE_LATE_TOOL")   # seconds, or None: no second tool

    def ignore_and_start_one_more_tool(*_):
        """Still ignoring the stop, and one tool starts `late_after` s into it: a stop that reads
        tool-pgids once has already looked, so it would leave this group running."""
        threading.Timer(float(late_after), spawn_tool).start()

    ignoring = os.environ.get("FAKE_IGNORE_SIGINT") == "1"    # only the manager's kill stops it
    if ignoring and late_after is not None:
        signal.signal(signal.SIGINT, ignore_and_start_one_more_tool)
    else:
        signal.signal(signal.SIGINT, signal.SIG_IGN if ignoring else stop_on_sigint)
    while True:
        time.sleep(0.1)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
