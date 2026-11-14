"""The scan manager: one run at a time, launched as a child of this process.

The console never calls a scanning tool itself (spec §7 "M2 decisions"): it starts
`python -m scanengine.cli run …` the same way an operator would — with SCAN_RUNS_DIR set to the
runs tree it reads, so engine and console cannot drift apart — watches the child and the run
folder the engine writes, and can stop a run — politely with SIGINT first, then by killing the
whole process group, the engine's and every tool group the guard recorded, re-reading that list
until a pass finds no new group. Everything it reports comes from run.json, so a run outlives this
process: `recover()` fixes up what a crashed console left behind, and `status()` reports a dead
engine's run as interrupted without rewriting it.

The launcher is the seam the tests use: pass any callable that takes (argv, log_path, env) and
returns a Popen, and the manager never touches the real CLI."""
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol

from app.console import unreadable_row
from scanengine.run import RUN_ID_RE, RunState, now_iso
from scanengine.site import NAME_RE

LOG = logging.getLogger("scan-console.manager")
REPO_ROOT = Path(__file__).resolve().parents[1]        # the engine is launched from the repo root
# the logs a running stage writes, as run-folder globs: a stage that calls several tools, or one
# tool per target, is tailed at whichever of its logs was written last
STAGE_LOGS = {"discover": ("discover.log", "arp.txt"), "ports": ("naabu.log", "ports.log"),
              "versions": ("versions.log",), "smb": ("smb.log",),
              "web": ("httpx.log", "web-pass-a.log", "web-pass-b.log"), "tls": ("tls/*.log",), "ssh": ("ssh/*.log",)}
TOOL_KILL_PASSES = 5        # re-reads of tool-pgids in a forced kill: a tool may still be starting


class RunInProgress(Exception):
    """One run at a time across all sites: a second start is a refusal, not a queue."""

    def __init__(self, site: str, run_id: str):
        super().__init__(f"site {site} is already running run {run_id}: one scan at a time")
        self.site, self.run_id = site, run_id


@dataclass
class ScanRequest:
    """What the New-scan form posts, in the order the engine's `run` command takes it."""
    site: str
    engagement: str
    range: str
    profile: str
    stages: list[str]
    baseline: bool
    analyst: bool = True        # False passes --no-analyst: no model call, no notes in the report
    full_web: bool = False      # True passes --full-web: nuclei on every web service, none carried


class Launcher(Protocol):
    def __call__(self, argv: list[str], log_path: Path, env: dict) -> subprocess.Popen: ...


def default_launcher(argv: list[str], log_path: Path, env: dict) -> subprocess.Popen:
    """Run the engine detached in its own session, appending its output to the run's engine log.

    The session is what makes `stop`'s killpg reach every tool the guard later spawns inside it.
    The log sits beside the run folder, not inside it: the folder does not exist until the
    engine creates it, and a refusal must leave nothing behind but this file. `env` is this
    process's environment plus SCAN_RUNS_DIR, which is where the engine puts its run folder."""
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)     # a first-time site has no folder yet
    with open(log_path, "ab") as log:                      # Popen dups the fd; we just open it
        return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True,
                                cwd=REPO_ROOT, env=env)


def _pid_alive(pid: int) -> bool:
    """Signal 0: is that pid there at all? Permission denied still counts as there."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass                                               # already gone, or not ours to kill


def _decode_tail(chunk: bytes) -> str:
    """Decode a tail cut at a byte boundary: one partial character at either end is dropped."""
    for lead in range(4):                                  # a continuation byte without its lead
        part = chunk[lead:] if lead else chunk
        for drop in range(4):                              # a lead byte whose bytes got cut off
            try:
                return (part[:len(part) - drop] if drop else part).decode("utf-8")
            except UnicodeDecodeError:
                continue
    return ""


def _elapsed(started: str | None, now: datetime) -> int | None:
    if not started:
        return None
    try:
        began = datetime.fromisoformat(started)
    except ValueError:
        return None
    if began.tzinfo is None:
        began = began.astimezone()                         # a naive stamp is this machine's time
    return int((now - began).total_seconds())


class ScanManager:
    """Bookkeeping for the one scan this console may run: start, status, stop, recover.

    `clock` is normally `datetime.now`, but a fixed datetime may be passed to freeze it (tests).
    `stop_grace` is how long SIGINT gets before the kill. `last_error` holds the engine's own
    words when a run died without ever creating its folder — the refusal a guard printed — and
    the next `start` clears it, so it is never read as the current run's problem."""

    def __init__(self, runs_root: Path, launcher: Launcher = default_launcher,
                 clock=datetime.now, python: str = sys.executable, stop_grace: float = 15.0):
        self.runs_root = Path(runs_root)
        self.launcher = launcher
        self.clock = clock if callable(clock) else (lambda: clock)
        self.python = python
        self.stop_grace = stop_grace
        self.last_error: str | None = None
        self._lock = threading.Lock()
        self._active: dict | None = None                   # {"site","run_id","proc"} while alive

    # -- starting and stopping ---------------------------------------------------------------

    def start(self, req: ScanRequest) -> tuple[str, str]:
        """Launch the engine for this request and return its (site, run id) immediately.

        The id comes from our own clock, so the page can watch a folder that does not exist yet;
        a second run in the same second gets -2, -3 … (the engine accepts the same shape). The
        child is told where the runs live, so it writes the tree this console reads."""
        with self._lock:
            current = self._active_locked()
            if current is not None:
                raise RunInProgress(current[0], current[1])
            base = self.clock().strftime("%Y%m%d_%H%M%S")
            run_id, n = base, 1
            while (self.runs_root / req.site / run_id).exists():
                n += 1
                run_id = f"{base}-{n}"
            argv = [self.python, "-m", "scanengine.cli", "run",
                    "--site", req.site, "--engagement", req.engagement,
                    "--range", req.range, "--profile", req.profile,
                    "--stages", ",".join(req.stages), "--run-id", run_id]
            if not req.baseline:
                argv.append("--no-baseline")
            if not req.analyst:
                argv.append("--no-analyst")
            if req.full_web:
                argv.append("--full-web")
            log_path = self.runs_root / req.site / f".{run_id}.engine.log"
            env = {**os.environ, "SCAN_RUNS_DIR": str(self.runs_root)}
            self.last_error = None             # this run is not the last one's refusal
            proc = self.launcher(argv, log_path, env)
            self._active = {"site": req.site, "run_id": run_id, "proc": proc}
            threading.Thread(target=self._watch, daemon=True,
                             args=(req.site, run_id, proc, log_path)).start()
            return (req.site, run_id)

    def _watch(self, site: str, run_id: str, proc: subprocess.Popen, log_path: Path) -> None:
        """One thread per child: reap it, free the slot, and keep a refusal's stderr."""
        proc.wait()
        with self._lock:
            if self._active is not None and self._active["proc"] is proc:
                self._active = None
        if not (self.runs_root / site / run_id).exists():
            # no run folder at all: the engine got as far as printing why, at most
            try:
                lines = log_path.read_text(errors="replace").splitlines()
            except OSError:
                lines = []
            self.last_error = "\n".join(lines[-20:])

    def active(self) -> tuple[str, str] | None:
        """The (site, run id) of the run this console is running, while its child lives."""
        with self._lock:
            return self._active_locked()

    def stop(self, site: str, run_id: str) -> bool:
        """SIGINT the engine of the active run; after stop_grace, kill everything by force: the
        engine's session, then every tool group the guard wrote down, late ones included."""
        with self._lock:
            if self._active_locked() != (site, run_id):
                return False                               # only the run that is running
            proc = self._active["proc"]
        try:
            os.kill(proc.pid, signal.SIGINT)               # the engine stops its tools and exits
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + self.stop_grace
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if proc.poll() is None:                            # it ignored SIGINT: kill the session
            _kill_group(proc.pid)                          # own session: pgid == pid
            self._kill_tool_groups(self.runs_root / site / run_id)
            self._mark_stopped(self.runs_root / site / run_id, "killed by console")
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:              # SIGKILL cannot be ignored, only stalled
                proc.kill()
        return True

    def _kill_tool_groups(self, run_dir: Path) -> None:
        """Kill every tool group the guard recorded, re-reading the list between passes: a guard
        mid-way through starting a tool writes its pgid after the first read, so one pass would
        leave that group scanning. A pass that finds nothing new ends it — a tool started in the
        middle of the kill just costs one more pass, and the passes are bounded."""
        killed: set[int] = set()
        for _ in range(TOOL_KILL_PASSES):
            fresh = [pgid for pgid in self._tool_pgids(run_dir) if pgid not in killed]
            if not fresh:
                return
            for pgid in fresh:
                _kill_group(pgid)                          # tools the guard started outside it
                killed.add(pgid)
            time.sleep(0.05)                               # let a tool starting now record itself

    # -- reading -------------------------------------------------------------------------------

    def status(self, site: str, run_id: str) -> dict | None:
        """run.json plus elapsed_s and current_stage, or None: bad name, no folder, bad json.

        run.json says `running` only if we can see a live engine: our own child, or the pid the
        engine recorded. Otherwise the report says `interrupted` — a dead child's last word
        stays as it was written, we do not rewrite another process's file from a GET."""
        run_dir = self._run_dir(site, run_id)
        if run_dir is None:
            return None
        state = self._load(run_dir)
        if state is None:
            return None
        status = asdict(state)
        if status["state"] == "running" and not self._engine_alive(site, run_id, run_dir):
            status["state"] = "interrupted"
        status["elapsed_s"] = _elapsed(state.started, self._now())
        status["current_stage"] = next(
            (name for name, s in state.stages.items() if s.state == "running"), None)
        return status

    def log_tail(self, site: str, run_id: str, max_bytes: int = 16384) -> str:
        """The tail of what the run is doing now: the running stage's own log, else the engine's."""
        run_dir = self._run_dir(site, run_id)
        if run_dir is None or max_bytes <= 0:
            return ""
        status = self.status(site, run_id)
        stage = status.get("current_stage") if status else None
        paths = []
        if stage in STAGE_LOGS:                            # a stage name is still just a name
            logs = [p for pattern in STAGE_LOGS[stage] for p in run_dir.glob(pattern)
                    if p.is_file()]
            if logs:
                paths.append(max(logs, key=lambda p: p.stat().st_mtime))
        paths.append(self.runs_root / site / f".{run_id}.engine.log")
        for path in paths:
            try:
                data = path.read_bytes()
            except OSError:
                continue
            return _decode_tail(data[-max_bytes:])
        return ""

    def history(self, site: str | None = None) -> list[dict]:
        """Every run folder of a run id's shape, newest first, from every site or one: a run whose
        run.json we can read as its own state says, and one whose run.json exists and we cannot read
        as `unreadable` (audit item 7) — a run a power loss left half-written is a run that happened,
        and a list that drops it says it never did. A run id starts with its start time, so the ids
        sort in that order; junk, and a run-id folder with no run.json at all, is not a run."""
        rows = []
        for run_dir in self._run_dirs(site):
            state = self._load(run_dir)
            if state is None:
                if not (run_dir / "run.json").is_file():
                    continue                            # an empty or foreign folder, not a run
                row = unreadable_row(run_dir)
            else:
                row = asdict(state)
            row["site"], row["run_id"] = run_dir.parent.name, run_dir.name   # the path is the truth
            rows.append(row)
        rows.sort(key=lambda row: row["run_id"], reverse=True)
        return rows

    # -- recovery ------------------------------------------------------------------------------

    def recover(self) -> list[str]:
        """Fix what a dead engine left: every run.json saying `running` over a dead engine.pid
        becomes `interrupted`, its running stages `stopped`. A live pid is left alone, and so is a
        run.json this manager cannot read — there is nothing to rewrite and no state to trust, but
        the folder is named in the log, so an abandoned run is never silently skipped (item 7)."""
        fixed = []
        for run_dir in self._run_dirs():
            if self._active and (run_dir.parent.name, run_dir.name) == self.active():
                continue                                   # this console is running it
            state = self._load(run_dir)
            if state is None:
                if (run_dir / "run.json").is_file():
                    LOG.warning("run %s/%s: run.json is unreadable, left out of recovery",
                                run_dir.parent.name, run_dir.name)
                continue
            if state.state != "running" or self._engine_pid_alive(run_dir):
                continue
            state.state, state.finished = "interrupted", now_iso()
            self._stop_running_stages(state, "console restarted")
            state.save(run_dir)
            fixed.append(run_dir.name)
        return fixed

    # -- internals -------------------------------------------------------------------------------

    def _now(self) -> datetime:
        now = self.clock()
        return now if now.tzinfo else now.astimezone()     # naive clocks are local time

    def _active_locked(self) -> tuple[str, str] | None:
        active = self._active
        if active is None:
            return None
        if active["proc"].poll() is not None:              # dead: free the slot (watcher agrees)
            self._active = None
            return None
        return (active["site"], active["run_id"])

    def _run_dir(self, site, run_id) -> Path | None:
        """runs_root/<site>/<run id>, but only for names that cannot climb or smuggle."""
        if not (isinstance(site, str) and NAME_RE.fullmatch(site)
                and isinstance(run_id, str) and RUN_ID_RE.fullmatch(run_id)):
            return None
        return self.runs_root / site / run_id

    def _run_dirs(self, site: str | None = None) -> list[Path]:
        if site is not None:
            if not (isinstance(site, str) and NAME_RE.fullmatch(site)):
                return []
            bases = [self.runs_root / site]
        else:
            bases = [d for d in (self.runs_root.iterdir() if self.runs_root.is_dir() else ())
                     if d.is_dir()]
        return [folder for base in bases if base.is_dir() for folder in base.iterdir()
                if folder.is_dir() and RUN_ID_RE.fullmatch(folder.name)]

    @staticmethod
    def _load(run_dir: Path) -> RunState | None:
        try:
            return RunState.load(run_dir)
        except (OSError, ValueError, KeyError, TypeError):     # junk, half-written, newer version
            return None

    def _engine_alive(self, site: str, run_id: str, run_dir: Path) -> bool:
        if self.active() == (site, run_id):
            return True                                    # our own child, reaped by our watcher
        return self._engine_pid_alive(run_dir)

    @staticmethod
    def _engine_pid_alive(run_dir: Path) -> bool:
        try:
            pid = int((run_dir / "engine.pid").read_text().strip())
        except (OSError, ValueError):
            return False                                   # no pid file: nothing proves it lives
        return _pid_alive(pid)

    @staticmethod
    def _tool_pgids(run_dir: Path) -> list[int]:
        """The pgids the guard recorded, one per line; a tool started in its own session."""
        try:
            lines = (run_dir / "tool-pgids").read_text().split()
        except OSError:
            return []
        return [int(line) for line in lines if line.isdigit()]

    def _mark_stopped(self, run_dir: Path, reason: str) -> None:
        """After a forced kill the engine wrote nothing: say here what its run looks like."""
        state = self._load(run_dir)
        if state is None or state.state != "running":
            return
        state.state, state.finished = "stopped", now_iso()
        self._stop_running_stages(state, reason)
        state.save(run_dir)

    @staticmethod
    def _stop_running_stages(state: RunState, reason: str) -> None:
        for stage in state.stages.values():
            if stage.state == "running":
                stage.state, stage.reason = "stopped", reason
