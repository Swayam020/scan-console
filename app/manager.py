"""The scan manager: one run at a time, launched as a child of this process.

The console never calls a scanning tool itself (spec §7 "M2 decisions"): it starts
`python -m scanengine.cli run …` the same way an operator would — with SCAN_RUNS_DIR set to the
runs tree it reads, so engine and console cannot drift apart — watches the child and the run
folder the engine writes, and can stop a run — politely with SIGINT first, then by killing the
whole process group, the engine's and every tool group the guard recorded, re-reading that list
until a pass finds no new group. A run whose engine is already gone is stopped rather than refused:
`kill_tool_groups` reaches the groups the guard left behind, but kills a group only once its leader
is checked to be one of this run's tools still, because a pid written down minutes ago may be some
unrelated program's by now. A line of that list that is not 1 to 10 ASCII digits worth 1 .. 2**31-1
— a torn append, two pids run together, a hand-edit, bytes that are not text — names no group this
console can kill, so it is reported (stderr, the site's audit log, and the reason written into
run.json), never dropped as if the file had said nothing. Everything it reports comes from
run.json, so a run outlives this process: `recover()` fixes up what a crashed console left behind,
and `status()` reports a dead engine's run as interrupted without rewriting it.

The launcher is the seam the tests use: pass any callable that takes (argv, log_path, env) and
returns a Popen, and the manager never touches the real CLI."""
import json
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
from scanengine.run import RUN_ID_RE, RunState, now_iso, private_mkdir, run_id_ok
from scanengine.site import NAME_RE

LOG = logging.getLogger("scan-console.manager")
REPO_ROOT = Path(__file__).resolve().parents[1]        # the engine is launched from the repo root
# the logs a running stage writes, as run-folder globs: a stage that calls several tools, or one
# tool per target, is tailed at whichever of its logs was written last
STAGE_LOGS = {"discover": ("discover.log", "arp.txt"), "ports": ("naabu.log", "ports.log"),
              "versions": ("versions.log", "versions/*.log"), "smb": ("smb.log",),
              "web": ("httpx.log", "web-pass-a.log", "web-pass-b.log"), "tls": ("tls/*.log",), "ssh": ("ssh/*.log",)}
TOOL_KILL_PASSES = 5        # re-reads of tool-pgids in a forced kill: a tool may still be starting
KILLED_BY_CONSOLE = "killed by console"        # what a forced kill leaves on the stage under way


JUNK_SHOWN = 40                  # at most this many characters of each junk line's repr in a note
JUNK_NAMED = 20                  # at most this many junk lines named in a note; the rest are counted


def _junk_entry(line: str) -> str:
    """One junk line as a note names it: its repr, or, when that is longer than JUNK_SHOWN, the
    start of it ending in "…" plus the line's length, so a 5000-character line cannot fill the
    run.json reason and the audit log. The cut is made on the repr, so escapes count too."""
    whole = repr(line)
    if len(whole) <= JUNK_SHOWN:
        return whole
    shown = line[:JUNK_SHOWN]
    while len(repr(shown + "…")) > JUNK_SHOWN:
        shown = shown[:-1]
    return f"{shown + '…'!r} ({len(line)} chars)"


def _junk_pgids_note(junk: list[str]) -> str:
    """One sentence counting every tool-pgids line that names no process group (audit 18) and
    naming the first JUNK_NAMED of them ("…, and N more"), so its size is bounded. A line the guard
    did not write — a torn append, a hand-edit — names no group this console can kill, so a tool may
    still be scanning: said out loud, never dropped as if the file had said nothing."""
    named = ", ".join(_junk_entry(line) for line in junk[:JUNK_NAMED])
    more = f", and {len(junk) - JUNK_NAMED} more" if len(junk) > JUNK_NAMED else ""
    return ("tool-pgids held " + ("a line" if len(junk) == 1 else f"{len(junk)} lines")
            + " that is not a process group id: " + named + more)


class RunInProgress(Exception):
    """One run at a time across all sites: a second start is a refusal, not a queue."""

    def __init__(self, site: str, run_id: str):
        super().__init__(f"site {site} is already running run {run_id}: one scan at a time")
        self.site, self.run_id = site, run_id


@dataclass
class ScanRequest:
    """What the New-scan form posts, in the order the engine's `run` command takes it."""
    site: str
    engagement: str | None   # None: a free run, no --engagement (the engine reads the site's acknowledgement)
    range: str
    profile: str
    stages: list[str]
    baseline: bool
    analyst: bool = True        # False passes --no-analyst: no model call, no notes in the report
    full_web: bool = False      # True passes --full-web: nuclei on every web service, none carried
    allow_gaps: bool = False    # True passes --allow-gaps: a doctor gap is recorded, not fatal
    hosts: tuple[str, ...] = ()   # names beside the range, one --target each, as posted


class Launcher(Protocol):
    def __call__(self, argv: list[str], log_path: Path, env: dict) -> subprocess.Popen: ...


def default_launcher(argv: list[str], log_path: Path, env: dict) -> subprocess.Popen:
    """Run the engine detached in its own session, appending its output to the run's engine log.

    The session is what makes `stop`'s killpg reach every tool the guard later spawns inside it.
    The log sits beside the run folder, not inside it: the folder does not exist until the
    engine creates it, and a refusal must leave nothing behind but this file. `env` is this
    process's environment plus SCAN_RUNS_DIR, which is where the engine puts its run folder."""
    log_path = Path(log_path)
    private_mkdir(log_path.parent, exist_ok=True)   # a first-time site has no folder yet (SAFE3)
    with open(log_path, "ab") as log:                      # Popen dups the fd; we just open it
        return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True,
                                cwd=REPO_ROOT, env=env)


def _pid_alive(pid: int) -> bool:
    """Signal 0: is that one pid there at all?

    A pid of 0 or less is not alive and never reaches os.kill: kill(0, 0) and kill(-n, 0) ask about
    a process group, never one process, so an engine.pid of 0 or -1 would read as a live engine.
    Permission denied still counts as there (a process we may not signal is a process). No such
    process, and a number os.kill refuses outright (OverflowError: no pid_t holds it; ValueError),
    count as gone. Every caller hands in an int (`_engine_pid_alive` parses engine.pid with int())."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except (ProcessLookupError, OverflowError, ValueError):
        return False
    return True


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass                                               # already gone, or not ours to kill


# The four reads a pid-based kill needs, as module functions so a test can hand kill_tool_groups a
# pid that is no process on this machine at all and say exactly what /proc claims about it.
def _session_id(pid: int) -> int:
    return os.getsid(pid)


def _proc_exe(pid: int) -> str | None:
    """The real path of the binary that pid runs, or None when /proc cannot say: no procfs, a pid
    that is gone, a process whose files are not ours to read."""
    try:
        return os.path.realpath(f"/proc/{pid}/exe")
    except OSError:
        return None


def _proc_argv(pid: int) -> list[str] | None:
    """That pid's own argv from /proc, or None. NUL-separated, so a tool started as a script
    through an interpreter (testssl.sh under bash) names the run's tool as argv[1]."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    return [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part] or None


PGID_MAX = 2 ** 31 - 1                                     # the largest pid_t


PGID_DIGITS = len(str(PGID_MAX))                           # 10: no pid_t needs more


def _pgid(line: str) -> int | None:
    """The process group a tool-pgids line names, or None when it names none: ASCII digits only
    ("²" is a digit to isdigit but not to int), at most PGID_DIGITS characters in all, and a value of
    1 .. PGID_MAX. "0" would mean our own group; a longer line (two pids joined by a torn append, or
    one padded with zeros past any pid_t) is no pgid, whatever its value. The length is checked on
    the whole line before int() runs, and int() parses only the digits left after the leading zeros,
    so it never meets more than PGID_DIGITS digits (nor Python's 4300-digit limit)."""
    if not (line.isascii() and line.isdigit()) or len(line) > PGID_DIGITS:
        return None
    value = int(line.lstrip("0") or "0")
    return value if 0 < value <= PGID_MAX else None


def _tool_pgid_lines(run_dir: Path) -> list[str]:
    """tool-pgids, one entry per line, [] when it cannot be read. Read as ASCII with every other
    byte replaced (U+FFFD), never in the locale's strict encoding: a byte that is not text makes its
    own line junk, and cannot raise out of a kill or stop the lines beside it from parsing."""
    try:
        return (run_dir / "tool-pgids").read_bytes().decode("ascii", "replace").split()
    except OSError:
        return []


def _tool_pgids(run_dir: Path) -> list[int]:
    """The pgids the guard recorded, one per line; a tool started in its own session."""
    return [pgid for pgid in map(_pgid, _tool_pgid_lines(run_dir)) if pgid is not None]


def _tool_pgid_junk(run_dir: Path) -> list[str]:
    """The distinct lines of tool-pgids that name no process group at all (audit 18), in file
    order: a torn append or a hand-edit names no group to kill, so it is handed back to be reported,
    never filtered away."""
    return list(dict.fromkeys(line for line in _tool_pgid_lines(run_dir) if _pgid(line) is None))


def _tool_exes(tools: dict) -> set[str]:
    """Every binary path the run recorded in run.json, resolved the way /proc resolves an exe."""
    exes = set()
    for entry in (tools or {}).values():           # an old or hand-made run.json may say null
        path = entry.get("path") if isinstance(entry, dict) else None
        if isinstance(path, str) and path:
            exes.add(os.path.realpath(path))
    return exes


def _is_run_tool(pgid: int, exes: set[str]) -> bool:
    """Whether that group's leader is one of this run's tools: its own binary, or, when the leader
    is an interpreter, the script it was started with — testssl.sh is a shell script, so its group
    leader's exe is bash and the run's tool is the script in argv[1]."""
    if _proc_exe(pgid) in exes:
        return True
    argv = _proc_argv(pgid)
    return bool(argv) and len(argv) > 1 and os.path.realpath(argv[1]) in exes


def kill_tool_groups(run_dir: Path, tools: dict | None,
                     skip: frozenset[int] | set[int] = frozenset()) -> list[int]:
    """Kill the tool groups this run's guard recorded whose leader is still one of its tools, and
    return the pgids killed (audit 1, 14 Nov).

    A guard starts every tool in its own session, so killing the engine never reaches it, and an
    engine that was SIGTERM'd, OOM-killed or crashed leaves nmap, naabu and nuclei firing at the
    client network with nothing left to stop them. By then a recorded pid may have been recycled, so
    a group is killed only when that pid still leads its own session AND its leader resolves — by
    /proc/<pid>/exe, or by argv[1] for a script — to a path run.json recorded for this run's tools.
    Anything else is left running and named in the log; a group that has already died, that is not
    ours to signal, or a machine without procfs is skipped, never an error. `skip`: groups an earlier
    pass already handled, so a re-read of the list neither re-checks nor re-logs them."""
    killed, exes = [], _tool_exes(tools)
    for pgid in _tool_pgids(run_dir):
        if pgid in skip:
            continue
        try:
            # a group that is gone (ProcessLookupError), not ours (PermissionError) or a machine
            # without procfs (FileNotFoundError) is an OSError of some kind, and a number the
            # kernel call refuses outright is an OverflowError or ValueError: all of them a skip
            ours = _session_id(pgid) == pgid and _is_run_tool(pgid, exes)
        except (OSError, OverflowError, ValueError):
            ours = False
        if not ours:
            LOG.warning("pgid %d is no longer a scan tool; not killed", pgid)
            continue
        _kill_group(pgid)
        killed.append(pgid)
    return killed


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
    """Whole seconds since `started`, or None: no stamp, a stamp that is not a string (run.json is
    whatever was written to it), one that will not parse, or one at the edge of time whose local
    conversion or subtraction cannot be done (a naive year 1 or 9999 stamp)."""
    if not isinstance(started, str) or not started:
        return None
    try:
        began = datetime.fromisoformat(started)
        if began.tzinfo is None:
            began = began.astimezone()                     # a naive stamp is this machine's time
        return int((now - began).total_seconds())
    except (ValueError, OverflowError):
        return None


class ScanManager:
    """Bookkeeping for the one scan this console may run: start, status, stop, recover.

    `clock` is normally `datetime.now`, but a fixed datetime may be passed to freeze it (tests).
    `stop_grace` is how long SIGINT gets before the kill. `last_error` holds the engine's own
    words when a run died without ever creating its folder — the refusal a guard printed, or, if it
    printed nothing, a sentence naming the engine log — and the next `start` clears it, so it is
    never read as the current run's problem."""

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
        child is told where the runs live, so it writes the tree this console reads. A range the
        form left empty is no range — an empty `--range` would be a CIDR of "" to the CLI — and
        every hostname is its own `--target`, which the engine resolves itself."""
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
                    "--site", req.site]
            if req.engagement is not None:             # "" is still passed, and the engine refuses it
                argv += ["--engagement", req.engagement]
            if req.range:
                argv += ["--range", req.range]
            argv += ["--profile", req.profile, "--stages", ",".join(req.stages),
                     "--run-id", run_id]
            for name in req.hosts:                     # one flag per name, never one joined value
                argv += ["--target", name]
            if not req.baseline:
                argv.append("--no-baseline")
            if not req.analyst:
                argv.append("--no-analyst")
            if req.full_web:
                argv.append("--full-web")
            if req.allow_gaps:
                argv.append("--allow-gaps")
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
            # a child that died before it wrote a line leaves an empty tail, and an empty error is
            # a failure the page shows with nothing said about it (audit item 16)
            self.last_error = ("\n".join(lines[-20:])
                               or f"the engine exited without writing anything to {log_path}")

    def active(self) -> tuple[str, str] | None:
        """The (site, run id) of the run this console is running, while its child lives."""
        with self._lock:
            return self._active_locked()

    def stop(self, site: str, run_id: str) -> bool:
        """SIGINT the engine of the active run; after stop_grace, kill everything by force: the
        engine's session, then every tool group the guard wrote down, late ones included.

        A run this console is not running is stopped rather than refused when its engine has already
        died: those tool groups are precisely what nothing else can reach, and its run.json is still
        saying `running`. Anything else — no such run, a run already over, an engine still alive —
        stays a refusal, which the page reports as it always has."""
        with self._lock:
            running = self._active_locked() == (site, run_id)
            proc = self._active["proc"] if running else None
        if proc is None:
            return self._stop_dead_engine(site, run_id)
        try:
            os.kill(proc.pid, signal.SIGINT)               # the engine stops its tools and exits
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + self.stop_grace
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if proc.poll() is None:                            # it ignored SIGINT: kill the session
            _kill_group(proc.pid)                          # own session: pgid == pid
            run_dir = self.runs_root / site / run_id
            # a tool-pgids line that names no group is a tool this kill cannot reach: the operator's
            # stderr and the site's audit log are told, and the run says so in its own reason, so it
            # is never dropped in silence (audit 18)
            note = self._kill_tool_groups(run_dir)
            self._mark_stopped(run_dir, f"{KILLED_BY_CONSOLE}; {note}" if note
                               else KILLED_BY_CONSOLE)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:              # SIGKILL cannot be ignored, only stalled
                proc.kill()
        return True

    def _stop_dead_engine(self, site: str, run_id: str) -> bool:
        """Stop a run whose engine is already gone: kill the groups it left, and write the stop that
        engine never got to record."""
        run_dir = self._run_dir(site, run_id)              # a name that cannot climb or smuggle
        if run_dir is None:
            return False
        state = self._load(run_dir)
        if state is None or state.state != "running" or self._engine_pid_alive(run_dir):
            return False               # no such run, already over, or an engine still working on it
        kill_tool_groups(run_dir, state.tools)
        # junk lines are named here too, as on the forced stop: never dropped in silence (audit 18)
        note = self._report_junk_pgids(run_dir, _tool_pgid_junk(run_dir))
        reason = "engine gone, stopped by console"
        return self._mark_stopped(run_dir, f"{reason}; {note}" if note else reason)

    def _kill_tool_groups(self, run_dir: Path) -> str:
        """Kill the tool groups the guard recorded, re-reading the list between passes: a guard
        mid-way through starting a tool writes its pgid after the first read, so one pass would
        leave that group scanning. A pass that finds nothing new ends it — a tool started in the
        middle of the kill just costs one more pass, and the passes are bounded. Every group is
        checked first, because a pid written down minutes ago can be an unrelated program's by now.

        Returns "" or the one sentence about the lines that are not a process group id at all, for
        the caller to put in the run's reason; it is also written to stderr and the audit log, once,
        here, where the file was read."""
        state = self._load(run_dir)
        tools = state.tools if state is not None else {}
        seen: set[int] = set()
        junk: dict[str, None] = {}                         # an ordered set: O(1) per line
        for _ in range(TOOL_KILL_PASSES):
            for line in _tool_pgid_junk(run_dir):
                junk.setdefault(line)                      # the same torn line on every pass
            fresh = [pgid for pgid in _tool_pgids(run_dir) if pgid not in seen]
            if not fresh:
                break
            kill_tool_groups(run_dir, tools, skip=seen)   # checked kill; a group it skips is left alone
            seen.update(fresh)
            time.sleep(0.05)                     # let a tool starting now record itself
        return self._report_junk_pgids(run_dir, list(junk))

    def _report_junk_pgids(self, run_dir: Path, junk: list[str]) -> str:
        """Say the one sentence in the two places a person looks — this process's stderr, as it
        happens, and this site's guard log, the file the scope page shows (one record, in the
        guard's own shape, so its row reads like every other row there) — and hand it back."""
        if not junk:
            return ""
        note = _junk_pgids_note(junk)
        try:
            print(f"scan: warning: {run_dir.parent.name}/{run_dir.name}: {note}", file=sys.stderr)
        except (OSError, ValueError):   # a closed or broken stderr: the audit log is still written
            pass
        record = {"ts": now_iso(), "run": run_dir.name, "result": "NOTED", "tool": "tool-pgids",
                  "reason": note}
        try:
            audit = self.runs_root / run_dir.parent.name / "audit.jsonl"
            private_mkdir(audit.parent, exist_ok=True)               # owner-only (SAFE3)
            with open(audit, "a") as f:                    # the guard appends to the same file
                f.write(json.dumps(record) + "\n")
        except OSError:
            pass                    # a note that cannot be written must not abort the kill
        return note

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
        becomes `interrupted`, its running stages `stopped`, and the tool groups it recorded — still
        scanning, with nothing left to stop them — killed. A live pid is left alone, and so is a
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
            kill_tool_groups(run_dir, state.tools)          # before rewriting: they may still run
            note = self._report_junk_pgids(run_dir, _tool_pgid_junk(run_dir))     # audit 18
            state.state, state.finished = "interrupted", now_iso()
            self._stop_running_stages(state, f"console restarted; {note}" if note
                                      else "console restarted")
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
        """runs_root/<site>/<run id>, but only for names that cannot climb or smuggle: the engine's
        `run_id_ok` (ASCII, at most RUN_ID_MAX), like every other console route (NEXT 74)."""
        if not (isinstance(site, str) and NAME_RE.fullmatch(site)
                and isinstance(run_id, str) and run_id_ok(run_id)):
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

    def _mark_stopped(self, run_dir: Path, reason: str) -> bool:
        """After a forced kill, or an engine that died without writing anything, say here what its
        run looks like; False when there was no running run in there to stop."""
        state = self._load(run_dir)
        if state is None or state.state != "running":
            return False
        state.state, state.finished = "stopped", now_iso()
        self._stop_running_stages(state, reason)
        state.save(run_dir)
        return True

    @staticmethod
    def _stop_running_stages(state: RunState, reason: str) -> None:
        for stage in state.stages.values():
            if stage.state == "running":
                stage.state, stage.reason = "stopped", reason


# macOS has no procfs, so the two /proc reads above answer nothing there: no recorded group ever
# resolved to one of the run's tools, and a forced stop killed nothing and left nmap, naabu and
# nuclei firing. On that host the same two questions are asked of the kernel (app/darwinproc.py).
# Bound here, at the end, so every line above stays where the notes that cite it say it is.
if sys.platform == "darwin":
    from app.darwinproc import proc_argv as _proc_argv  # noqa: E402,F811
    from app.darwinproc import proc_exe as _proc_exe  # noqa: E402,F811
