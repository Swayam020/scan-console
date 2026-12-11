"""The scan manager: one run at a time, launched as a child of this process.

The console never calls a scanning tool itself (spec §7 "M2 decisions"): it starts
`python -m scanengine.cli run …` the same way an operator would — with SCAN_RUNS_DIR set to the
runs tree it reads, so engine and console cannot drift apart — watches the child and the run
folder the engine writes, and can stop a run — politely with SIGINT first, then by killing the
whole process group, the engine's and every tool group the guard recorded, re-reading that list
until a pass finds no new group. A run whose engine is already gone is stopped rather than refused:
`kill_tool_groups` reaches the groups the guard left behind, but kills a group only once a process
in it — its leader, or a member when the leader is gone (NEXT 190 a: a tool that forks workers) —
is checked to be one of this run's tools still, because a pid written down minutes ago may be some
unrelated program's by now. A line of that list that is not 1 to 10 ASCII digits worth 1 .. 2**31-1
— a torn append, two pids run together, a hand-edit, bytes that are not text — names no group this
console can kill, so it is reported (stderr, the site's audit log, and the reason written into
run.json), never dropped as if the file had said nothing. Everything it reports comes from
run.json, so a run outlives this process: `recover()` fixes up what a crashed console left behind,
and `status()` reports a dead engine's run as interrupted without rewriting it.

The launcher is the seam the tests use: pass any callable that takes (argv, log_path, env) and
returns a Popen, and the manager never touches the real CLI.

The same one slot takes a second kind of start, `start_quickstart` (P3 "Scan this network", spec
§5.1): `scan quickstart --json --site-per-network` through app/quickstart_launch.py, its seam
`quickstart_launcher`. Each click is checked against the answer this console holds (`last_answer`)
before anything is launched, under the one lock, so two clicks cannot both pass. Both kinds of start
refuse while any scan is running (`_refuse_start_locked`, §5.5): this process's slot, a live quickstart child
a `.quickstart/<id>.pid` marker names, or a run reading `running` whose engine.pid is a live engine,
"an engine" meaning exactly `quickstart_launch.is_engine_argv` of that pid's argv (M5). A call's files
start in `runs/.quickstart/`; once its run folder appears the log moves to the classic
`runs/<site>/.<id>.engine.log` (M2), and the rest is deleted once the child is gone (M1)."""
import errno
import fcntl
import json
import logging
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Literal, Protocol, TypeVar, cast

from app import quickstart_launch
from app.quickstart_launch import QUICKSTART_DIR, QuickstartLauncher, build_argv, call_paths, launch
from scanengine import sitelock
from scanengine import startrecord
from scanengine.auditlog import append as audit_append
from scanengine.run import RUN_ID_RE, RunState, now_iso, private_mkdir, run_id_ok
from scanengine.site import NAME_RE

_T = TypeVar("_T")   # what `while_site_idle`'s edit returns

LOG = logging.getLogger("scan-console.manager")

# NEXT 388(c): the only lines the console shows from the web stage's per-call logs (STAGE_LOGS["web"]): what nuclei and
# httpx write on stderr (briefs/next383-notes.md): their [INF]/[WRN]/[ERR]/[FTL]/[DBG] lines and nuclei's -stats lines.
# Never a JSON row (httpx's results, response headers included) or a finding line (with its extracted-results), which a
# run from before 388 still holds in those logs; a log with nothing else shows nothing.
WEB_LOG_LINE = re.compile(r"\[(?:INF|WRN|ERR|FTL|DBG)\] |\[\d+:\d{2}:\d{2}\] \|")


def web_log_lines(lines) -> list[str]:
    """NEXT 388(c): the stderr-side lines of the web stage's logs, in order (WEB_LOG_LINE, matched at the start)."""
    return [line for line in lines if WEB_LOG_LINE.match(line)]


def sweep_run_raw(runs_root: Path, run_dir: Path) -> int:
    """NEXT 383: scanengine.guard.scrub_raw_output on every results file listed in this one run folder
    (guard.sweep_listed: only paths inside it, RUNS-KEEP-1N), for a run whose engine never reached its own run end (a
    forced Stop, an engine that died alone). The caller has seen the engine and the run's tools gone. A file that
    cannot be cleaned is kept (P-4 KEEP) and said as one SCRUB-FAILED line in the site's guard log; returns how many.
    Never raises."""
    from scanengine import guard as _guard          # the engine's module: loaded only when a sweep is due
    failed = []

    def audit(target: str, reason: str) -> None:
        failed.append(target)
        tool = "httpx" if Path(target).name.startswith("httpx") else "nuclei"
        record = {"ts": now_iso(), "run": run_dir.name, "result": "SCRUB-FAILED", "tool": tool,
                  "args": [target[:200]], "reason": reason, "by": "console"}
        try:
            audit_append(runs_root / run_dir.parent.name / "audit.jsonl", record)
        except Exception:  # noqa: BLE001  # broad: an audit line that cannot be written only warns; it never aborts the sweep or a stop
            LOG.warning("run %s: a SCRUB-FAILED line could not be written", run_dir.name)

    def scrub(path: Path) -> None:
        try:
            _guard.scrub_raw_output(path)
        except Exception as exc:  # noqa: BLE001  # broad: a scrub failure of one file becomes its SCRUB-FAILED audit line; the sweep goes on
            audit(str(path), f"the raw exchange could not be dropped from the output: {exc}")
    try:
        _guard.sweep_listed(run_dir, scrub,
                            failed=lambda rel, exc: audit(rel, f"a listed output path could not be read: {exc}"))
    except Exception:  # noqa: BLE001  # broad: a failed sweep never aborts a stop or a reap; the failure is logged
        LOG.exception("run %s: the raw-output sweep failed", run_dir.name)
    return len(failed)


def record_run_raw(runs_root: Path, run_dir: Path, lock=None) -> None:
    """NEXT 383 + 388(b): sweep_run_raw, then the web stage's `raw_scrub_failed` in run.json set to what is left
    (removed when nothing is), so the report says it after a Stop too. run.json is read and written under `lock`
    (the manager's run.json write lock, which _mark_stopped takes too). Never raises."""
    left = sweep_run_raw(runs_root, run_dir)
    try:
        with lock if lock is not None else ExitStack():
            state = RunState.load(run_dir)
            web = state.stages.get("web")
            if web is None:
                return
            counts = dict(web.counts) if isinstance(web.counts, dict) else {}
            new = counts | {"raw_scrub_failed": left} if left else \
                {k: v for k, v in counts.items() if k != "raw_scrub_failed"}
            if new != counts:
                web.counts = new
                state.save(run_dir)
    except Exception:  # noqa: BLE001  # broad: an unreadable run.json never aborts cleanup; the audit lines already written stand
        LOG.warning("run %s: the raw-output count could not be written to run.json", run_dir.name)

# SAFETY NEXT 162 (pen 22:01): the client's LAN console is its own process with its own manager, so it never sees this
# console's failed-stop record. While a run is kept as `last_stop_failed`, an empty file of this name sits in its run folder:
# written (never through a link) when the stop fails, removed when the record drops. The LAN feed reads only whether it
# is there (feedview.stop_unconfirmed). After a restart of this console the record is gone but the file stays: the LAN
# view keeps saying the stop was not confirmed, which is true (fail closed).
STOP_MARKER = "stop-not-confirmed"


# NEXT 162 b SHOULD-2: the flags the marker is opened with. O_NONBLOCK: this runs under self._lock, so a FIFO of that name can
# never block it (a write-only open of a FIFO with no reader fails with ENXIO, which is logged)
STOP_MARKER_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK


# SAFETY NEXT 187 b S1: how the small files a phase read can open under self._lock, in any run folder, are read (tool-pgids,
# engine.pid, a quickstart pid marker, the stop marker's body): never through a link (O_NOFOLLOW: the last path part), never
# blocking (O_NONBLOCK: a FIFO opens at once and the fstat check then refuses it unread), a regular file only, at most a cap
# of bytes. Anything else is an OSError, which every caller reads as unreadable (the marker is then kept: fail closed)
SAFE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
PID_FILE_MAX = 64                     # a pid line: 10 digits and a newline, with room
MARKER_BODY_MAX = 4096                # the stop marker's JSON body (S4)
TOOL_PGIDS_MAX = 1 << 20              # one line per tool group (~11 bytes): far past any run. A kill reads it too (it must
                                      # reach every group), so never a small cap


def _read_small(path: Path, cap: int) -> bytes:
    """The bytes of a regular file of at most `cap` bytes, opened with SAFE_READ_FLAGS; else OSError (FileNotFoundError when
    nothing is there, so a caller can tell missing from unreadable)."""
    fd = os.open(path, SAFE_READ_FLAGS)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        if info.st_size > cap:
            raise OSError(errno.EFBIG, "larger than its cap", str(path))
        chunks, total = [], 0
        while total <= cap:
            chunk = os.read(fd, cap + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    if total > cap:                                        # it grew after the fstat
        raise OSError(errno.EFBIG, "larger than its cap", str(path))
    return b"".join(chunks)


def _marker_launched(run_dir: Path) -> bool:
    """SAFETY NEXT 187 b S4: whether the run's STOP_MARKER says tools had been launched when its stop failed (N-3), read the
    S1 way. False only for a body that is exactly a JSON object whose `launched` is false; anything else, an old empty marker,
    junk, or a read that fails, is True (fail closed: a missing tool-pgids then cannot be checked)."""
    try:
        body = json.loads(_read_small(run_dir / STOP_MARKER, MARKER_BODY_MAX))
    except (OSError, ValueError):
        return True
    return not (isinstance(body, dict) and body.get("launched") is False)


def _mark_stop_unconfirmed(run_dir: Path, launched: bool = True) -> None:
    """Create the run's STOP_MARKER, 0600, holding `{"launched": <bool>}` (SAFETY NEXT 187 b S4: whether tools had been
    launched, N-3, so a restarted console still knows); an OSError is logged, never raised.

    O_NOFOLLOW guards only the last part of the path (the marker's own name is never followed when it is a link); run_dir
    itself is trusted (the console's own run folder). O_NONBLOCK and the fstat check (a regular file, else it is logged and
    left alone, nothing written) keep anything but a plain file from holding up the manager lock. The body replaces any old
    one (ftruncate after the check, never O_TRUNC before it)."""
    try:
        fd = os.open(run_dir / STOP_MARKER, STOP_MARKER_FLAGS, 0o600)
    except OSError as exc:
        LOG.warning("run %s: the stop-not-confirmed marker was not written (%s)", run_dir.name, type(exc).__name__)
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            LOG.warning("run %s: the stop-not-confirmed marker is not a regular file", run_dir.name)
        else:
            os.ftruncate(fd, 0)
            os.write(fd, json.dumps({"launched": bool(launched)}).encode("ascii"))
    except OSError as exc:
        LOG.warning("run %s: the stop-not-confirmed marker was not checked (%s)", run_dir.name, type(exc).__name__)
    finally:
        os.close(fd)


def _unmark_stop_unconfirmed(run_dir: Path) -> None:
    """Remove the run's STOP_MARKER (a link itself, never its target); missing is fine; an OSError is logged, never raised."""
    try:
        (run_dir / STOP_MARKER).unlink(missing_ok=True)
    except OSError as exc:
        LOG.warning("run %s: the stop-not-confirmed marker was not removed (%s)", run_dir.name, type(exc).__name__)
REPO_ROOT = Path(__file__).resolve().parents[1]        # the engine is launched from the repo root
# the logs a running stage writes, as run-folder globs: a stage that calls several tools, or one
# tool per target, is tailed at whichever of its logs was written last
STAGE_LOGS = {"discover": ("discover.log", "arp.txt"), "ports": ("naabu.log", "ports.log"),
              "versions": ("versions.log", "versions/*.log"), "smb": ("smb.log",),
              "web": ("httpx.log", "web-pass-a.log", "web-pass-b.log"), "tls": ("tls/*.log",),
              "ssh": ("ssh/*.log",), "winreg": ("winreg/*.log",)}
TOOL_KILL_PASSES = 5        # re-reads of tool-pgids in a forced kill: a tool may still be starting
LISTENER_TOOLS = frozenset({"tcpdump-listen", "tcpdump-listen-timer"})   # NEXT 495 §6.6: timeout leads the group; the
#                             capture binary is its member. Kept here by name (the guard's LISTEN_TOOL/LISTEN_TIMER_TOOL);
#                             a test pins the two together, so a rename cannot leave a live capture unchecked.
LEADER_ONLY_TOOLS = frozenset({"tcpdump-listen-timer"})   # NEXT 495 r2 F4: timeout is the timer row's path, and testssl
#                             runs `timeout` for its openssl calls: that row proves a group only as its leader, never as a
#                             member, so "every other tool left exactly as today" (§6.6) stays true. The capture binary's
#                             own row still proves an orphaned tcpdump.
# NEXT 246b: the busy rule's look-again at a live pid whose cmdline reads empty (NEXT 324's execve window: a
# second console can read this console's just-written `.quickstart/<id>.pid` while the child is still inside
# execve, before the kernel lays out argv). 4 reads, at most 3 x 10 ms = ~30 ms of wait, then the pid counts
# as an engine: a start in doubt is refused, never allowed.
ENGINE_ARGV_LOOKS = 4
ENGINE_ARGV_LOOK_WAIT = 0.01
KILLED_BY_CONSOLE = "killed by console"        # what a forced kill leaves on the stage under way
GONE_STOPPED_BY_CONSOLE = "engine gone, stopped by console"   # a run its engine left `running`
# the stages an engine still runs after its stop (scanengine/pipeline.py: the local KB lookup and the
# analysis), which send no packets: a stop waits on them, up to post_grace, while no tool lives (I-9)
POST_SCAN_STAGES = frozenset({"vulns", "analyse"})
TOOLS_GONE_WAIT = 2.0       # s a killed tool group gets to die before a stop says it is still there
# s a "no stage running" read of a `running` run must last, unbroken, before the post-scan wait forces:
# the engine saves run.json between two stages (vulns done, then analyse running), and one read that
# lands in that save gap must not SIGKILL an engine about to write its findings (P2-T1-I1-26N)
BETWEEN_GRACE = 0.5
NO_STOP_FIELDS = {"kind": None, "stoppable": False, "stopping": False, "stop_failed": False,
                  "stop_phase": None}


def _run_key(rec: dict) -> str | None:
    """NEXT 201 edge (pen 29 Nov): 'site/run id' of a failed stop's record, else None. The pages key their re-read of the
    runs' markers on it, so a second failed stop (another run) moves their signal though stop_failed stays True."""
    site, run_id = rec.get("site"), rec.get("run_id")
    return f"{site}/{run_id}" if isinstance(site, str) and site and isinstance(run_id, str) and run_id else None


def stop_fields(phase: dict) -> dict:
    """The five stop fields of a `quickstart_phase()` dict, each NO_STOP_FIELDS' value when absent
    (the state route's `own`: one shape)."""
    return {key: phase.get(key, default) for key, default in NO_STOP_FIELDS.items()}


StopResult = Literal["stopped", "done", "stale", "stopping", "stop_out", "not_started", "not_stopped"]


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
    """One run at a time across all sites: a second start is a refusal, not a queue. `here` is
    True when the scan in the way is this console's own (its slot), so a refusal with no site to
    name yet can say "a scan is starting" rather than "another console's" (X NIT-5): wording only,
    every busy decision is the same."""

    def __init__(self, site: str, run_id: str, here: bool = False):
        super().__init__(f"site {site} is already running run {run_id}: one scan at a time")
        self.site, self.run_id, self.here = site, run_id, here


class SlotBusy(RunInProgress):
    """Another console holds the slot lock (`.quickstart/.slot.lock`) past SLOT_LOCK_WAIT: it is
    starting or settling a scan, so this start is a refusal like any other while a scan runs."""

    def __init__(self):
        Exception.__init__(self, "another console is starting a scan: one scan at a time")
        self.site, self.run_id, self.here = None, None, False


class ToolLeftRunning(RunInProgress):
    """A start refused while an earlier run may still have a tool alive: a stop that said `not_stopped`
    left a checked tool group of that run alive, or one that cannot be checked (P2-T2-RULINGS-26N, O-1),
    or (NEXT 468, 468-BLOCK-3D) a run whose engine stopped while its recorded tool groups still live.
    Its str, the fixed sentence the routes show beside the run's link, says which and how: no new scan
    starts until it is gone. The stop record is memory only: a restarted console forgets it (P2 I-8),
    but its run's STOP_MARKER stays, and a start is refused by that too until the run's engine and tools
    are confirmed gone (SAFETY NEXT 187)."""

    def __init__(self, site: str, run_id: str, note: str | None = None):
        Exception.__init__(self, note or TOOL_LEFT_RUNNING)
        self.site, self.run_id, self.here = site, run_id, True


class StopFinishing(ToolLeftRunning):
    """This console's stop is still finishing (its last checks, about 2.5 s at most) after the engine
    has exited and the slot is free: a start then is refused with STOP_FINISHING, never a generic
    "a scan is running" (F-1, P2-FIX2-RULINGS-26N N-1). No new state: the phase reads `idle`."""

    def __init__(self, site: str, run_id: str):
        super().__init__(site, run_id, STOP_FINISHING)


TOOL_LEFT_RUNNING = "a stopped scan left a tool running: stop it by hand"
# NEXT 468 (468-BLOCK-3D, Swayam 3 Dec): a run.json still `running` over an engine that is not alive, whose recorded
# tool groups still live: no new scan starts until they are gone, and the /ui Stop clears them (stop_stale_run ->
# _stop_dead_engine). A record that cannot be checked keeps TOOLS_UNCHECKED, never this promise.
DEAD_RUN_LEFT_RUNNING = "a scan whose engine stopped left a tool running: stop the earlier scan to clear its leftover tools"
# NEXT 468 r1 (pen ruling m1, cautious) + round 2 nit 2: such a run whose tool record or engine.pid cannot be checked: no
# Stop is offered (no kill on groups that cannot be verified), and the way out is said plainly. A console restart clears it:
# `recover` marks the run interrupted (it kills only groups it can verify, so the by-hand check comes first). Under 200
# characters (the Scan page).
DEAD_RUN_UNCHECKED = ("an earlier scan stopped, but its tool record or engine.pid cannot be checked: check by hand that none "
                      "of its tools is still running, then restart the console to clear this")
# NEXT 468 round 2 (pen rulings 1 and 4, nit 2) and round 3 (nit 4): a run whose engine.pid names a live pid whose identity
# cannot be told (its argv cannot be read, or the pid can only be junk: 1 or lower, this console's own or its parent's, as
# SAFETY NEXT 187 b S3's `_engine_gone` reads them). No Stop, no kill, and a restart does NOT clear it: `recover` leaves the
# run exactly as main left a live pid (only a dead identity is dead). The way out (round 3 nit 4: said as the operator does
# it, never a false "clears once…": in the double fault the tool record is unreadable too, so no read can see a group gone):
# check by hand that none of its tools is still running, then move that run's engine.pid aside and restart the console,
# whose recovery then marks the run interrupted. Under 200 characters (the Scan page).
DEAD_RUN_UNIDENTIFIED = ("an earlier scan's engine may still be running and cannot be identified: check by hand that none "
                         "of its tools is still running, then move that run's engine.pid aside and restart the console")
# the record cannot be checked (run.json or its tools unreadable): kept, never cleared on a guess (pen 26 Nov). SAFETY NEXT 187 b
# (pen 03:0x): no restart advice: since 187 a restart only leads to the marker's STOP_LEFT_UNCHECKED refusal
TOOLS_UNCHECKED = "a stopped scan's tools cannot be checked: check by hand that none is still running (the runbook's by-hand step)"
STOP_FINISHING = "a stop is still finishing; try again in a few seconds"
# SAFETY NEXT 187: a stop-not-confirmed marker that outlived the console that wrote it (a restart: its record lived in memory,
# P2 I-8). Its run's engine or a checked tool group is alive, or either cannot be checked: no new scan starts until it is gone.
STOP_LEFT_RUNNING = "a scan whose stop was not confirmed may still be running: stop it by hand"
STOP_LEFT_UNCHECKED = ("a scan whose stop was not confirmed cannot be checked: check by hand, then remove its "
                       "stop-not-confirmed file")


SLOT_LOCK_WAIT = 3.0                # seconds a start waits for another console's slot lock
# the log tail of a call whose marker another console took over before its watcher settled it
CALL_TAKEN = "another console took over this call's files before its answer was read"


STALE_SCREEN = "This screen is out of date: ask again"
CHOOSE_A_LISTED_SITE = "Choose one of the listed sites"      # a plain confirm on a cover ask (F8)


class StaleAnswer(Exception):
    """A quickstart click that does not match the answer this console holds: none held, another
    status, an unknown action, or a token, network or site the held answer never offered. Nothing
    is launched; the page asks again (the route's 409)."""

    def __init__(self, message: str = STALE_SCREEN):
        super().__init__(message)


ANSWER_MAX = 4 * 1024 * 1024        # an answer file larger than this is no answer
# the statuses the quickstart contract answers with under --site-per-network: `widened` is not one,
# a widening is shown on the one `ask` screen (QSPN-WIDEN-2)
ANSWER_STATUSES = ("ask", "choose", "refused", "ran")
CALL_SUFFIXES = (".engine.log", ".json", ".pid", ".start")   # a call's files in .quickstart/ (call_paths; .start: csec F8)
SLOT_LOCK = ".slot.lock"            # in .quickstart/: one start at a time across consoles (NIT-7)
TAIL_LINES = 20                     # what a call with no answer shows of its log, as `_watch` does
TAIL_BYTES = 64 * 1024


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
    count as gone. Every caller hands in an int (`_read_pid` parses engine.pid with int())."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except (ProcessLookupError, OverflowError, ValueError):
        return False
    return True


def _pid_reused(pid: int, record: Path) -> bool:
    """csec F8: True only when it is certain that the live process on `pid` is not the one whose start `record` (beside
    the pid file, scanengine.startrecord) describes: the record reads the S1 way, parses strictly and names this pid, and
    it is from another boot, or from this boot with other start ticks than the holder's now. Every other case is False,
    "cannot tell" (no record, a link, FIFO, junk, another pid's record, this boot's id or the holder's stat unreadable),
    and the caller keeps the argv-only answer, which errs to "engine". Read only once the pid is alive; no wall clock."""
    try:
        parsed = startrecord.parse_record(_read_small(record, startrecord.RECORD_MAX))
    except OSError:
        return False
    if parsed is None or parsed[0] != pid:
        return False
    boot = startrecord.boot_id()
    if boot is None:
        return False
    if parsed[2] != boot:
        return True                                        # no process outlives a reboot
    ticks = startrecord.start_ticks(pid)
    return ticks is not None and ticks != parsed[1]


def _engine_gone(run_dir: Path) -> bool | None:
    """SAFETY NEXT 187: whether this run's engine is confirmed gone. True: engine.pid names a pid that no process holds
    (kill(pid, 0) says ESRCH: `_pid_alive`), or a live pid whose argv reads and is no engine's (the pid reused after the
    engine died: M5's one identity check, which errs to "engine"). False: a live engine. None, cannot tell (the caller keeps
    the marker: fail closed): no engine.pid, a line that is no pid (`_read_pid`), a live pid whose argv cannot be read (a
    zombie, a process whose files are not ours), or a pid that can only be junk (1, this console's own or its parent's: the
    engine writes its own pid; NEXT 187 b S3). Reads only; never signals anything but 0."""
    pid = _read_pid(run_dir / "engine.pid")
    if pid is None or pid <= 1 or pid in (os.getpid(), os.getppid()):
        return None                                        # SAFETY NEXT 187 b S3: init or this console is never its engine: junk
    if not _pid_alive(pid):
        return True
    if _pid_reused(pid, run_dir / "engine.start"):      # csec F8: another process holds the pid now
        return True
    argv = _proc_argv(pid)
    if argv is None:
        return None
    return not quickstart_launch.is_engine_argv(argv)


def _kill_group(pgid: int) -> None:
    """SIGKILL every process in that group. pgid 1 would be os.kill(-1, ...): every process this user may
    signal; 0 or a negative number names the caller's own group, and this console's own group
    (os.getpgrp()) would be itself. Each is refused here, with a logged line, before the kernel is
    asked: defence in depth, because every target this module signals is a tool-pgids line that already
    passed _pgid and the scans (NEXT 190 a r1 n4)."""
    if pgid <= 1 or pgid == os.getpgrp():
        LOG.warning("refusing to kill process group %d: it is this console's own group or every process", pgid)
        return
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass                                               # already gone, or not ours to kill


# The five reads a pid-based kill needs (`_session_id`, `_proc_exe`, `_proc_argv`, `_proc_cmdline`, `_argv_pending`), and
# `_kill_group`, as module functions so a test can hand kill_tool_groups a pid that is no process on this machine at all
# and say exactly what /proc claims about it (tests/test_manager.py FakeProc).
def _session_id(pid: int) -> int:
    return os.getsid(pid)


def _stat_state(stat: bytes) -> bytes | None:
    """The state letter of a /proc/<pid>/stat line, read after the LAST ')' (comm may hold ')' and any byte, so the stat is
    parsed as bytes, never decoded), or None when the line cannot be parsed."""
    parts = stat.rsplit(b")", 1)
    fields = parts[1].split() if len(parts) == 2 else []
    return fields[0] if fields else None


def _argv_pending(pid: int, cmdline: bytes | None) -> bool:
    """NEXT 324: that pid is mid-exec, its argv not laid out yet, judged on the `cmdline` the caller already read (never a
    second read of it): that read was empty, and the pid is live, not a zombie, with an exe link that reads (Popen returns
    once execve has closed the child's close-on-exec pipe, before the kernel has written the new argv and environ). Not
    an identity: a reason to look again, never to kill. A file that cannot be read (the pid is gone, or its files are not
    ours): False. A stat that cannot be parsed gives no zombie verdict (fail closed: never read as dead), so the exe link
    decides."""
    if cmdline != b"":
        return False
    try:
        if _stat_state(Path(f"/proc/{pid}/stat").read_bytes()) in (b"Z", b"X"):
            return False
        os.readlink(f"/proc/{pid}/exe")
        return True
    except OSError:
        return False


def _proc_exe(pid: int) -> str | None:
    """The real path of the binary that pid runs, or None when /proc cannot say: no procfs, a pid
    that is gone, a process whose files are not ours to read."""
    try:
        return os.path.realpath(f"/proc/{pid}/exe")
    except OSError:
        return None


def _proc_cmdline(pid: int) -> bytes | None:
    """/proc/<pid>/cmdline as the kernel gives it (b"" while an exec is laying out argv), or None when it cannot be read."""
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return None


def _argv_parts(cmdline: bytes) -> list[str]:
    """The argv a cmdline holds: NUL-separated, empty parts dropped, each decoded as UTF-8 with bad bytes replaced."""
    return [part.decode("utf-8", "replace") for part in cmdline.split(b"\x00") if part]


def _proc_argv(pid: int) -> list[str] | None:
    """That pid's own argv from /proc, or None. NUL-separated, so a tool started as a script
    through an interpreter (testssl.sh under bash) names the run's tool as argv[1]."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    return _argv_parts(raw) or None


try:
    _CLK_TCK = os.sysconf("SC_CLK_TCK")        # /proc/<pid>/stat starttime is in these ticks per second
except (AttributeError, OSError, ValueError):
    _CLK_TCK = 100


def _proc_pids() -> list[int]:
    """Every pid /proc lists, or [] when it cannot be listed (no procfs, or not ours to read): the
    member scan of NEXT 190 a proves nothing on a host that cannot be asked."""
    try:
        names = os.listdir("/proc")
    except OSError:
        return []
    pids = []
    for name in names:
        if not (name.isascii() and name.isdigit()):
            continue
        try:
            pids.append(int(name))
        except ValueError:                     # a name past int()'s 4300-digit limit: no pid
            continue
    return pids


def _stat_group(pid: int) -> tuple[bytes, int, int, int] | None:
    """(state letter, process group, session id, starttime) from ONE /proc/<pid>/stat read, parsed
    after the last ')' (comm may hold ')' and any byte, as `_stat_state` reads it); None when the
    file cannot be read or parsed. starttime is field 22: clock ticks since boot (`_CLK_TCK` a
    second). NEXT 190 a reads the group, the session and the start together, in one read."""
    try:
        stat_line = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    parts = stat_line.rsplit(b")", 1)
    fields = parts[1].split() if len(parts) == 2 else []
    if len(fields) < 20:                       # state .. starttime (field 22 overall) must all be there
        return None
    try:
        return fields[0], int(fields[2]), int(fields[3]), int(fields[19])
    except ValueError:
        return None


def _proc_uptime() -> float | None:
    """Seconds since boot, from /proc/uptime's first field; None when it cannot be read."""
    try:
        return float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _group_maybe_alive(pgid: int) -> bool:
    """Whether any process is still in that process group, asked with signal 0 (which delivers
    nothing): False when the kernel says no process is in it (ESRCH) or none of it is ours to signal
    (EPERM: this console starts its tools as itself, so a group with no process of ours cannot be one
    of its tools' groups); True otherwise, including when the question itself fails (the /proc scan
    that follows signals nothing, and only a proved group is ever killed). pgid 1 is never asked:
    os.kill(-1, 0) means EVERY process, and no guard-started tool can be pid 1 (the scan skips it too)."""
    if pgid <= 1:
        return False
    try:
        os.kill(-pgid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False
    except (OverflowError, ValueError):
        return False                           # a number the kernel refuses names no group
    except OSError:
        return True


def _groups_with_run_tools(pgids: set[int], exes: set[str],
                           started: str | None) -> tuple[set[int], set[int]]:
    """One /proc pass over the recorded groups; (proved, may-be). A member proves its group when it
    is live (state not Z/X), its process group AND its session are the recorded pgid (the guard puts
    every tool in its own session, so pgrp == sid == the recorded pid) and its exe or argv[1] resolves
    to a path run.json recorded (`_is_run_tool`, the leader's own check). A group whose own leader
    (pid == pgrp) read live in this pass is never proved by a member (MF1): a live leader that failed
    the kill's own check is positive evidence that the group is not, or is no longer, the run's tool (a
    reused pgid, or the leader exec'd into another binary), so its proof is moved to may-be and it is
    never signalled. A member that cannot be proved but started at or after the run's start
    (`_started_after_run`, fail closed) puts its group in may-be: such a group reads live (a stop never
    says stopped while it can still scan) but is never signalled, because it cannot be proved this
    run's tool. A member failing pgrp, session or starttime proves nothing. pgid 1 is skipped (init's
    group; no tool is pid 1). `exes` is the member set (`_tool_exes(tools, members=True)`): a
    LEADER_ONLY_TOOLS row (the listener's timer) never proves a group by a member (r2 F4). Never
    raises; a host without procfs proves nothing."""
    proved: set[int] = set()
    maybe: set[int] = set()
    led: set[int] = set()                      # groups whose own leader row read live in this pass
    wanted = {pgid for pgid in pgids if pgid > 1}
    if not wanted:
        return proved, maybe
    for pid in _proc_pids():
        got = _stat_group(pid)
        if got is None:
            continue
        state, pgrp, sid, start_ticks = got
        if pgrp == pid and pgrp in wanted and state not in (b"Z", b"X"):
            led.add(pgrp)                      # noted before the proved skip: a live leader blocks a member's proof
        if pgrp not in wanted or pgrp in proved or sid != pgrp or state in (b"Z", b"X"):
            continue
        try:
            run_tool = _is_run_tool(pid, exes)
        except (OSError, OverflowError, ValueError):
            run_tool = False
        if run_tool:
            proved.add(pgrp)
        elif pgrp not in maybe and _started_after_run(start_ticks, started):
            maybe.add(pgrp)
    maybe |= proved & led
    proved -= led
    return proved, maybe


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


def _tool_pgid_read(run_dir: Path) -> list[str] | None:
    """tool-pgids, one entry per line: [] when the file does not exist, None when it exists but cannot
    be read (the left-tool check fails closed on that, N-3). Read as ASCII with every other byte
    replaced (U+FFFD), never in the locale's strict encoding: a byte that is not text makes its own
    line junk, and cannot raise out of a kill or stop the lines beside it from parsing."""
    try:
        return _read_small(run_dir / "tool-pgids", TOOL_PGIDS_MAX).decode("ascii", "replace").split()   # NEXT 187 b S1
    except FileNotFoundError:
        return []
    except OSError:
        return None


def _tool_pgid_lines(run_dir: Path) -> list[str]:
    """`_tool_pgid_read`, [] when it cannot be read: a kill reaches what it can read."""
    return _tool_pgid_read(run_dir) or []


def _tools_launched(run_dir: Path) -> bool:
    """Whether this run's guard had written any tool down when a stop failed (N-3): tool-pgids holds
    a line, or cannot be read, or the check itself fails (fail closed). Never raises."""
    try:
        lines = _tool_pgid_read(run_dir)
    except Exception:  # noqa: BLE001  # broad: cannot tell means launched=True: the left-tool check keeps its refusal (fail closed)
        return True
    return lines is None or bool(lines)


def _tool_pgids(run_dir: Path) -> list[int]:
    """The pgids the guard recorded, one per line; a tool started in its own session."""
    return [pgid for pgid in map(_pgid, _tool_pgid_lines(run_dir)) if pgid is not None]


def _tool_pgid_junk(run_dir: Path) -> list[str]:
    """The distinct lines of tool-pgids that name no process group at all (audit 18), in file
    order: a torn append or a hand-edit names no group to kill, so it is handed back to be reported,
    never filtered away."""
    return list(dict.fromkeys(line for line in _tool_pgid_lines(run_dir) if _pgid(line) is None))


def _tool_exes(tools: dict | None, *, members: bool = False) -> set[str]:
    """Every binary path the run recorded in run.json, resolved the way /proc resolves an exe. A
    `tools` that is not a mapping (a hand-edited or torn run.json: null, a list) records none.
    `members=True` is the set a member may prove a group by: LEADER_ONLY_TOOLS rows are dropped
    (r2 F4: the timer row's `timeout` is also testssl's openssl timeout, so only a leader proves by it)."""
    exes = set()
    for name, entry in (tools if isinstance(tools, dict) else {}).items():   # an old run.json may say null
        if members and name in LEADER_ONLY_TOOLS:
            continue
        path = entry.get("path") if isinstance(entry, dict) else None
        if isinstance(path, str) and path:
            try:
                exes.add(os.path.realpath(path))
            except (OSError, ValueError):      # a NUL in the path: no exe this check can resolve (F-5)
                continue
    return exes


def _is_run_tool(pgid: int, exes: set[str]) -> bool:
    """Whether that group's leader is one of this run's tools: its own binary, or, when the leader
    is an interpreter, the script it was started with — testssl.sh is a shell script, so its group
    leader's exe is bash and the run's tool is the script in argv[1]."""
    if _proc_exe(pgid) in exes:
        return True
    argv = _proc_argv(pgid)
    return argv is not None and len(argv) > 1 and os.path.realpath(argv[1]) in exes


def _leads_as_run_tool(pgid: int, exes: set[str]) -> bool:
    """The kill's check: that pid still leads its own session and is one of the run's tools. A group
    that is gone, not ours, a number the kernel refuses or a host without procfs: False."""
    try:
        return _session_id(pgid) == pgid and _is_run_tool(pgid, exes)
    except (OSError, OverflowError, ValueError):
        return False


def _starting_as_run_tool(pgid: int, exes: set[str]) -> bool:
    """Whether a group the kill's check just did not match is still to be looked at again (NEXT 324): a session leader
    whose ONE cmdline read (r2 F1: never several reads, which an exec chain can slip between) says, on positive evidence
    only, that it is one of the run's tools on its way up:
    - empty, the pid live with a readable exe link (`_argv_pending`): mid-exec, argv not laid out yet;
    - argv[1] one of the run's tools (r1 M1: the exec finished after the check's own argv read), or the exe is;
    - argv[0] named exactly `env` and argv[2] one of the run's tools: the `#!/usr/bin/env bash` hop of a script tool
      (testssl.sh). The kernel runs a script's shebang interpreter as [interpreter, its one optional argument, the
      script, the script's args]; a moment later env execs bash and argv[1] is the tool.
    Never a reason to kill: the group is killed only by the kill's own check on a later pass. Anything unreadable: False."""
    try:
        if _session_id(pgid) != pgid:
            return False
        cmdline = _proc_cmdline(pgid)
        if cmdline is None:
            return False
        if cmdline == b"":
            return _argv_pending(pgid, cmdline)
        argv = _argv_parts(cmdline)

        def run_tool(i: int) -> bool:
            return len(argv) > i and os.path.realpath(argv[i]) in exes

        return (run_tool(1) or (run_tool(2) and os.path.basename(argv[0]) == "env")
                or _proc_exe(pgid) in exes)
    except (OSError, OverflowError, ValueError):
        return False


def _live_tool_groups(run_dir: Path, tools: dict | None, pgids: list[int] | None = None,
                      *, started: str | None) -> list[int]:
    """The groups of this run's tool-pgids (or of `pgids`, already read) that are still this run's,
    asked, never signalled. A group is live while a leader proves (`_leads_as_run_tool`), a member
    proves (`_groups_with_run_tools`), or — fail closed, NEXT 190 a, the pen's ruling — a live member
    in the recorded session started at or after the run's start even though it cannot be proved: that
    group is reported live (the hold says TOOL_LEFT_RUNNING, `_tools_gone` stays False, a stop never
    says stopped) but `kill_tool_groups` never signals it. A group whose own live leader failed the
    kill's own check is only ever may-be, never proved by a member (MF1). A zombie leader resolves to
    no exe and no argv, so a killed group whose leader is not reaped yet is not counted; a zombie member
    is not counted either (it cannot scan). One /proc pass answers every unproved group; a group the
    kernel no longer has is skipped without one (`_group_maybe_alive`). `started` (run.json's stamp) is
    keyword-only and has no default: a caller cannot silently lose the fail-closed liveness rule."""
    exes = _tool_exes(tools)
    groups = _tool_pgids(run_dir) if pgids is None else pgids
    live = {pgid for pgid in groups if _leads_as_run_tool(pgid, exes)}
    rest = [pgid for pgid in groups if pgid not in live and _group_maybe_alive(pgid)]
    if rest:
        proved, maybe = _groups_with_run_tools(set(rest), _tool_exes(tools, members=True), started)
        live |= proved | maybe
    return [pgid for pgid in groups if pgid in live]


def kill_tool_groups(run_dir: Path, tools: dict | None,
                     skip: frozenset[int] | set[int] = frozenset(), pending: list[int] | None = None,
                     *, started: str | None) -> list[int]:
    """Kill the tool groups this run's guard recorded, one of whose processes is still proved to be
    one of its tools, and return the pgids killed (audit 1, 14 Nov).

    A guard starts every tool in its own session, so killing the engine never reaches it, and an
    engine that was SIGTERM'd, OOM-killed or crashed leaves nmap, naabu and nuclei firing at the
    client network with nothing left to stop them. By then a recorded pid may have been recycled, so
    a group is killed only when a process in it still belongs to the recorded session (pgrp == sid ==
    the recorded pgid) AND resolves — by /proc/<pid>/exe, or by argv[1] for a script — to a path
    run.json recorded for this run's tools: its living leader (the old check), or any member of it
    (NEXT 190 a: a tool that forks workers; its leader may be gone while they still run). A member
    never proves a group whose own leader read live and failed the kill's own check (MF1): such a
    group is only may-be and is never signalled. Anything else is left running and named in the log;
    a group that has already died, that is not ours to signal, or a machine without procfs is skipped,
    never an error. A group that reads live only because a member started with the run but cannot be
    proved (the pen's fail-closed ruling) is never signalled: the callers keep saying TOOL_LEFT_RUNNING
    for it. `skip`: groups an earlier pass already handled, so a re-read of the list neither re-checks
    nor re-logs them. `pending` (NEXT 324): a group left alone because its leader is still starting
    (`_starting_as_run_tool`: mid-exec, the env hop, or matching only on a later read) is appended
    there too, so the caller looks again; it is never killed on that reading, and it is checked before
    may-be so a leader still starting inside a may-be group is never marked seen. `started` (run.json's
    stamp, for the fail-closed rule) is keyword-only and has no default: a caller cannot silently lose
    fail-closed liveness."""
    killed, exes = [], _tool_exes(tools)
    groups = [pgid for pgid in _tool_pgids(run_dir) if pgid not in skip]
    rest = []
    for pgid in groups:                        # the leader's own check first: a proved group needs no scan
        if _leads_as_run_tool(pgid, exes):
            _kill_group(pgid)
            killed.append(pgid)
        else:
            rest.append(pgid)
    proved: set[int] = set()
    maybe: set[int] = set()
    if rest:                                   # one /proc pass for every remaining group
        scan = [pgid for pgid in rest if _group_maybe_alive(pgid)]
        if scan:
            proved, maybe = _groups_with_run_tools(set(scan), _tool_exes(tools, members=True), started)
    for pgid in rest:
        if pgid in proved:                     # a member is the run's tool: the group kill reaches it
            _kill_group(pgid)
            killed.append(pgid)
        elif pending is not None and _starting_as_run_tool(pgid, exes):
            pending.append(pgid)
            LOG.info("pgid %d is starting (not identified yet); looked at again", pgid)
        elif pgid in maybe:                    # live, not proved: never signalled (pen ruling, NEXT 190 a)
            LOG.warning("pgid %d has a live member that may be one of the run's tools; not killed", pgid)
        else:
            LOG.warning("pgid %d is no longer a scan tool; not killed", pgid)
    return killed


def _parse_stamp(stamp: str | None) -> datetime | None:
    """A run.json stamp as a datetime, or None: not a non-empty string, one that will not parse, or
    one at the edge of time whose local conversion cannot be done (a naive year 1 or 9999). A naive
    stamp is this machine's time, as `_elapsed` and `_started_after_run` read one."""
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        began = datetime.fromisoformat(stamp)
        return began.astimezone() if began.tzinfo is None else began
    except (ValueError, OverflowError):
        return None


def _elapsed(started: str | None, now: datetime) -> int | None:
    """Whole seconds since `started`, or None: no stamp, a stamp that is not a string (run.json is
    whatever was written to it), one that will not parse, or one at the edge of time whose local
    conversion or subtraction cannot be done (a naive year 1 or 9999 stamp)."""
    began = _parse_stamp(started)
    if began is None:
        return None
    try:
        return int((now - began).total_seconds())
    except (ValueError, OverflowError):
        return None


def _started_after_run(start_ticks: int, started: str | None) -> bool:
    """NEXT 190 a (pen ruling, fail closed): whether a process that started `start_ticks` after boot
    began at or after the run's own start — its age (from /proc/uptime) is not longer than the run's
    (now minus run.json's `started`). True when that cannot be told at all: no `started` stamp, one that
    is not a string or will not parse, /proc/uptime unreadable, or the arithmetic failing (r1 m1: the
    member is then treated as one that started with the run, so its group reads live and is never
    signalled). Read only for a member that cannot be proved one of the run's tools: it makes its group
    read live, never a reason to signal it.

    Two limits stay, deliberately (r1 m1/m2):
    - a wall-clock step back between `started` and now can make a member that began before the run read
      as started with it; the stamp is written once, before any tool starts, and now_iso truncates to
      whole seconds, which errs toward live;
    - a pgid reused by an unrelated session leader that started after the run reads live, and is never
      signalled, until it exits (the pen's accepted cost): this rule can reject a member older than the
      run, never a newer one."""
    began = _parse_stamp(started)
    uptime = _proc_uptime()
    if began is None or uptime is None:
        return True
    try:
        return uptime - start_ticks / _CLK_TCK <= (datetime.now().astimezone() - began).total_seconds()
    except (OverflowError, ValueError, ZeroDivisionError):
        return True


# -- the quickstart call's files ---------------------------------------------------------------

def _same_token(ack, token) -> bool:
    """`ack` equals a non-empty `token`, compared as UTF-8 bytes in constant time, as
    `security.check_token` compares: a str that is not ASCII is compared, never a TypeError (m5)."""
    return (isinstance(ack, str) and isinstance(token, str) and bool(token)
            and secrets.compare_digest(ack.encode("utf-8", "replace"), token.encode("utf-8", "replace")))


def _read_pid(path: Path) -> int | None:
    """The pid a one-line pid file names (a `.quickstart/<id>.pid` marker, a run's engine.pid), or
    None: no file, or a line that is not 1 to 10 ASCII digits worth 1 .. 2**31-1 (`_pgid`'s rule); also a link, a FIFO or
    anything not a regular file, or one over PID_FILE_MAX bytes (SAFETY NEXT 187 b S1: never blocks the lock)."""
    try:
        raw = _read_small(path, PID_FILE_MAX)
    except OSError:
        return None
    return _pgid(raw.decode("ascii", "replace").strip())


def _int_line(line: str) -> int | None:
    """The integer a pid file's line spells ("0", "-1", "12"), or None: ASCII only, an optional leading "-", then 1 to
    PGID_DIGITS digits. `_pgid` refuses 0 and negatives as process groups; `_read_engine_pid` needs the number itself to
    tell a junk engine pid (1 or lower: cannot tell, round 3 nit 3) from a line that names no pid at all."""
    body = line[1:] if line.startswith("-") else line
    if not (body.isascii() and body.isdigit() and len(body) <= PGID_DIGITS):
        return None
    return int(line)


def _read_engine_pid(run_dir: Path) -> tuple[int | None, bool]:
    """One S1 read of run_dir/engine.pid (NEXT 468 r1 n3: the pid and whether the file could not be read, from the same
    open, so no question reads it twice and no TOCTOU window sits between two reads): `(pid or None, unreadable)`. A missing
    file, or a regular file whose line names no pid (a torn line), is `(None, False)`: nothing proving an engine lives. A
    line naming a pid of 1 or lower (0, -1: round 3 nit 3) is that number, never None: `_engine_pid_state` reads it as
    "cannot tell", so a junk engine.pid is never taken for a dead engine. A file that is there but cannot be read the S1
    way (`_read_small`: a link never followed, a FIFO never blocking, a regular file under PID_FILE_MAX) is `(None, True)`."""
    try:
        raw = _read_small(run_dir / "engine.pid", PID_FILE_MAX)
    except FileNotFoundError:
        return None, False
    except OSError:
        return None, True
    line = raw.decode("ascii", "replace").strip()
    pid = _pgid(line)
    if pid is not None:
        return pid, False
    junk = _int_line(line)
    return (junk if junk is not None and junk <= 1 else None), False


def _read_answer(path: Path) -> dict | None:
    """The call's one JSON object, or None: no file, more than ANSWER_MAX bytes, not one JSON value,
    not a dict, a `status` the contract does not use under the flag, or an `rc` that is not an int.
    None is "no object", which the contract says is a failure whatever the exit code."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(ANSWER_MAX + 1)
    except OSError:
        return None
    if len(raw) > ANSWER_MAX:
        return None
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict) or obj.get("status") not in ANSWER_STATUSES:
        return None
    rc = obj.get("rc")
    if not isinstance(rc, int) or isinstance(rc, bool):
        return None
    return obj


def _call_log_tail(log_path: Path) -> str:
    """A call's last TAIL_LINES log lines, or the sentence `_watch` says for an empty log: a call
    that left no answer is shown with why, never with nothing said about it (audit item 16)."""
    try:
        with open(log_path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - TAIL_BYTES))
            chunk = handle.read()
    except OSError:
        chunk = b""
    lines = chunk.decode("utf-8", "replace").splitlines()
    return "\n".join(lines[-TAIL_LINES:]) or f"the engine exited without writing anything to {log_path}"


def _call_ids(qdir: Path) -> list[str]:
    """The run ids that have a file in .quickstart/, sorted; a name that is no call's is left alone."""
    try:
        names = [entry.name for entry in qdir.iterdir()]
    except OSError:
        return []
    ids = set()
    for name in names:
        for suffix in CALL_SUFFIXES:
            if name.endswith(suffix):
                if run_id_ok(name[:-len(suffix)]):
                    ids.add(name[:-len(suffix)])
                break
    return sorted(ids)


def _unlink(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        LOG.warning("could not delete %s: %s", path, exc)


class ScanManager:
    """Bookkeeping for the one scan this console may run: start, status, stop, recover.

    `clock` is normally `datetime.now`, but a fixed datetime may be passed to freeze it (tests).
    `stop_grace` is how long SIGINT gets before the kill; `post_grace`, measured from the same
    SIGINT, how long an engine still running only its post-scan stages (vulns, analyse: no packets)
    with no tool alive is left to finish its report before the kill (P2 I-9). `last_error` holds
    the engine's own words when a run died without ever creating its folder — the refusal a guard
    printed, or, if it printed nothing, a sentence naming the engine log — and the next `start`
    clears it, so it is never read as the current run's problem.

    `last_answer` is the quickstart call's own: `{run_id, site, object, rc, finished_at, remove,
    new_site, use_site, token, log_tail}` once its child has exited (`object` None = no answer, and
    `log_tail` then says why), with the call's own flags so the next click can repeat them. Each
    start clears the other's last thing, so only one "last thing that happened" is ever shown.
    `sites_root` reaches both kinds of child as SCAN_SITES_DIR (None: the env is left as it is)."""

    def __init__(self, runs_root: Path, launcher: Launcher = default_launcher,
                 clock=datetime.now, python: str = sys.executable, stop_grace: float = 15.0,
                 post_grace: float = 120.0, sites_root: Path | None = None,
                 quickstart_launcher: QuickstartLauncher = launch):
        self.runs_root = Path(runs_root)
        self.launcher = launcher
        self.clock = clock if callable(clock) else (lambda: clock)
        self.python = python
        self.stop_grace = stop_grace
        self.post_grace = post_grace
        self.sites_root = Path(sites_root) if sites_root is not None else None
        self.quickstart_launcher = quickstart_launcher
        self.last_error: str | None = None
        self.last_answer: dict | None = None
        # {site, run_id, kind} of this console's last stop that said not_stopped, kept while a checked
        # tool group of that run lives (O-1): it refuses starts and shows stop_failed; under the lock
        self.last_stop_failed: dict | None = None
        # {site, run_id, kind} while a stop sequence of this console runs, slot freed or not: every
        # start is refused until that stop has answered (F-1, P2-T1-FIX2-26N); under the lock
        self._stop_running: dict | None = None
        # NEXT 468: {site, run_id} of the dead run whose recorded tool groups refused a start: /ui offers
        # that run's Stop (stop_needed) while the record still says so; memory only, under the lock
        self._stop_needed: dict | None = None
        self.slot_lock_wait = SLOT_LOCK_WAIT
        self._lock = threading.Lock()
        self._state_write = threading.Lock()   # NEXT 383: run.json read-modify-writes here (_mark_stopped, the raw count)
        # {"site","run_id","proc"} while alive; a quickstart slot also carries "kind": "quickstart",
        # its flags and its log path, its site None until its run folder is found, and stays until
        # its watcher has read the answer
        self._active: dict | None = None
        # every run id this console has issued, seen or pruned in .quickstart/ (P3-RUNID-1): never
        # issued again, so an answer id names one call only, and a dead call another console's
        # prune removed is never this console's next id (pen xhigh R3); under the lock
        self._issued_ids: set[str] = set()

    # -- starting and stopping ---------------------------------------------------------------

    def start(self, req: ScanRequest) -> tuple[str, str]:
        """Launch the engine for this request and return its (site, run id) immediately.

        The id comes from our own clock, so the page can watch a folder that does not exist yet;
        a second run in the same second gets -2, -3 … (the engine accepts the same shape). The
        child is told where the runs live, so it writes the tree this console reads. A range the
        form left empty is no range — an empty `--range` would be a CIDR of "" to the CLI — and
        every hostname is its own `--target`, which the engine resolves itself. It refuses while
        any scan runs, the quickstart kind's and one this process did not start, or while a stop still
        finishes or a failed stop's tool lives on (`_refuse_start_locked`)."""
        with self._lock, self._slot_flock():
            self._refuse_start_locked()
            base = self.clock().strftime("%Y%m%d_%H%M%S")
            run_id, n = base, 1
            # nor a quickstart call's id: the busy marker below shares .quickstart/<id>.pid; nor
            # any id this console has issued or seen (P3-RUNID-1)
            while ((self.runs_root / req.site / run_id).exists() or self._call_files_exist(run_id)
                   or run_id in self._issued_ids):
                n += 1
                run_id = f"{base}-{n}"
            self._issued_ids.add(run_id)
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
            env = self._child_env()
            self.last_error = None             # this run is not the last one's refusal
            self.last_answer = None            # nor the last quickstart call's answer
            proc = self.launcher(argv, log_path, env)
            # the busy marker, as a quickstart call has: the engine writes its engine.pid only
            # seconds later (after its doctor), and another console must see this run before then.
            # One that cannot be written is fail closed (NIT-2): the child is stopped and the start
            # raises; a child that will not die keeps this slot, watched, until it does
            try:
                self._write_marker(call_paths(self.runs_root, run_id).pid, proc.pid)
            except OSError as exc:
                LOG.error("run %s/%s: could not write its busy marker, stopping it: %s",
                          req.site, run_id, exc)
                if not self._stop_unmarked(proc):
                    self._active = {"site": req.site, "run_id": run_id, "proc": proc}
                    threading.Thread(target=self._watch, daemon=True,
                                     args=(req.site, run_id, proc, log_path)).start()
                raise
            self._write_start_record(call_paths(self.runs_root, run_id).start, proc.pid)   # csec F8 M1
            self._active = {"site": req.site, "run_id": run_id, "proc": proc}
            threading.Thread(target=self._watch, daemon=True,
                             args=(req.site, run_id, proc, log_path)).start()
            return (req.site, run_id)

    def while_site_idle(self, site: str, edit: Callable[[], _T]) -> _T:
        """Run `edit`, a change to `site`'s own files (P5 G3: an append to its scope.deny or scope.fragile),
        under the one lock, the slot lock and the site's own lock held EXCLUSIVE, so two edits never interleave,
        no console start of either kind begins meanwhile, and no CLI run of this site can take the site lock
        (cmd_run holds it shared from before its run folder to its end, and refuses a busy site with exit 2).
        Refused, nothing run, with `RunInProgress` while any scan of this site may be live (`_site_busy_locked`:
        every one, not the first one found), while this console's stop of such a run still finishes, or while
        anyone holds the site lock (a CLI run in its start window, a report, a purge); another console holding
        the slot lock is `SlotBusy`, a RunInProgress too. A running scan keeps the lists it started with
        (cmd_run reads the scope once), so the edit waits for it."""
        if not (isinstance(site, str) and NAME_RE.fullmatch(site)):
            raise ValueError("not a site name")
        with self._lock, self._slot_flock():
            busy = self._site_busy_locked(site)
            if busy is not None:
                raise RunInProgress(site, busy)
            stopping = self._stop_running
            if stopping is not None and stopping.get("site") in (site, None):
                raise StopFinishing(stopping["site"], stopping["run_id"])
            try:
                held = sitelock.acquire(self.runs_root / site, shared=False, block=False)
            except sitelock.LockHeld:
                raise RunInProgress(site, "") from None
            with held:
                return edit()

    def _site_busy_locked(self, site: str) -> str | None:
        """The run id of a scan of `site` that may be live ("" when the id cannot be told either), or None; under the
        lock. Every source is read, not the first live run found, and "cannot tell" counts as live (fail closed):
        - this console's slot when it names this site or no site yet;
        - any `.quickstart/<id>.pid` marker naming a live engine or a pid whose identity cannot be told, whose site is
          this one or not known yet (a call before its run folder may be this site's); a marker that is there but
          cannot be read, or a .quickstart folder that cannot be listed;
        - any folder in runs/<site>/ whose engine.pid names a live engine, cannot be read or cannot be told, whatever
          its run.json says (cmd_run writes engine.pid before run.json); a runs/<site> that is not a plain folder or
          cannot be listed."""
        active = self._active
        if active is not None and active.get("site") in (site, None):
            return str(active.get("run_id") or "")
        qdir = self.runs_root / QUICKSTART_DIR
        try:
            names = [entry.name for entry in os.scandir(qdir)]
        except FileNotFoundError:
            names = []
        except OSError:
            return ""
        for run_id in sorted({n[:-len(".pid")] for n in names if n.endswith(".pid")}):
            try:
                raw = _read_small(qdir / f"{run_id}.pid", PID_FILE_MAX)
            except FileNotFoundError:
                continue
            except OSError:
                return run_id
            pid = _pgid(raw.decode("ascii", "replace").strip())
            if pid is None:
                return run_id                               # a marker naming no pid: a start this check cannot read
            if self._engine_identity(pid, record=qdir / f"{run_id}.start") is not False and self._site_by_pid(run_id, pid) in (site, None):
                return run_id
        base = self.runs_root / site
        try:
            if not stat.S_ISDIR(os.lstat(base).st_mode):
                return ""
            folders = [entry for entry in os.scandir(base) if entry.is_dir(follow_symlinks=False)]
        except FileNotFoundError:
            return None
        except OSError:
            return ""
        for folder in folders:
            alive, unreadable, unknown = self._engine_pid_state(Path(folder.path))
            if alive or unreadable or unknown:
                return folder.name
        return None

    @staticmethod
    def _stop_unmarked(proc) -> bool:
        """Kill a child whose busy marker could not be written (its session, then itself) and reap
        it; False when it is still not gone after the wait."""
        _kill_group(proc.pid)                              # own session: pgid == pid
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            return False
        return True

    def _watch(self, site: str, run_id: str, proc: subprocess.Popen, log_path: Path) -> None:
        """One thread per child: reap it, keep a refusal's stderr, take its busy marker, free the
        slot. Only this watcher frees the slot (`_active_locked` never does), and the refusal is set
        in the same locked section, so nobody sees the slot free before the reason the run never
        started is there to read."""
        proc.wait()
        self._sweep_died_alone(site, run_id)                         # NEXT 383: outside the lock, before the slot is free
        error = None
        if not (self.runs_root / site / run_id).exists():
            # no run folder at all: the engine got as far as printing why, at most
            try:
                lines = log_path.read_text(errors="replace").splitlines()
            except OSError:
                lines = []
            # a child that died before it wrote a line leaves an empty tail, and an empty error is
            # a failure the page shows with nothing said about it (audit item 16)
            error = ("\n".join(lines[-20:])
                     or f"the engine exited without writing anything to {log_path}")
        with self._lock:
            self._unlink_own_marker_locked(run_id, proc.pid)          # its busy marker, if still its
            if self._active is not None and self._active["proc"] is proc:   # never a newer run's
                if error is not None:
                    self.last_error = error
                self._active = None

    # -- the quickstart kind of start ----------------------------------------------------------

    def start_quickstart(self, action: str, *, ack: str | None = None, cidr: str | None = None,
                         site: str | None = None, answer: str | None = None) -> str:
        """Launch one `scan quickstart --json --site-per-network` call for this click and return its
        run id at once; its answer arrives in `last_answer` when the child exits.

        Under the one lock, in this order: a click on an answer (every action but `start`) names
        that answer's run id in `answer`, and one that is not the held call's is a StaleAnswer
        (P3-ANSWER-BIND-25N: a form replayed after a newer ask with the same token binds to
        nothing); `RunInProgress` while any scan runs, a stop still finishes or a
        failed stop's tool lives on (`_refuse_start_locked`); the
        click checked against the held answer (`_bind_locked`, StaleAnswer and nothing launched when
        it does not match); `.quickstart/` pruned to the held call's files; a run id from the console
        clock that no site and no call has used; the argv (a part build_argv refuses is a stale
        click too); the launch; the child's pid written as the busy marker (0600; fail closed). The
        console never names the scan's site: the engine files it under the network's own site (spec
        §5.4). The busy check, the launch and the marker are made under `.quickstart/.slot.lock` too,
        so a second console on the same runs root sees this call's marker before it checks (NIT-7)."""
        with self._lock, self._slot_flock():
            if action != "start":
                # the answer's id is its run id: unique per call on this runs root, and the real
                # engine judges the token again, so no separate nonce is needed (pen R2, accepted)
                held = self.last_answer
                if not (isinstance(answer, str) and isinstance(held, dict) and answer == held.get("run_id")):
                    raise StaleAnswer()
            self._refuse_start_locked()
            flags = self._bind_locked(action, ack=ack, cidr=cidr, site=site)
            self._prune_calls_locked()
            run_id = self._free_run_id_locked()
            try:
                argv = build_argv(self.python, run_id, **flags)
            except ValueError as exc:                  # a held part that is no CIDR, no site name
                raise StaleAnswer() from exc
            paths = call_paths(self.runs_root, run_id)
            private_mkdir(paths.answer.parent, exist_ok=True)     # owner-only (SAFE3)
            proc = self.quickstart_launcher(argv, paths.answer, paths.log, self._child_env())
            slot = {"kind": "quickstart", "site": None, "run_id": run_id, "proc": proc,
                    "remove": flags["remove"], "token": flags["token"], "new_site": flags["new_site"],
                    "use_site": flags["use_site"], "log": paths.log}
            self._active = slot
            # a marker that cannot be written is fail closed, as the classic start's (NIT-2, 3310e85
            # concern 2): the child is stopped and the start raises; one that will not die keeps
            # this slot, watched, until it does (its answer then never read: no marker names it)
            try:
                self._write_marker(paths.pid, proc.pid)
            except OSError as exc:
                LOG.error("quickstart call %s: could not write its busy marker, stopping it: %s",
                          run_id, exc)
                if self._stop_unmarked(proc):
                    self._active = None
                else:
                    threading.Thread(target=self._watch_quickstart, daemon=True, args=(slot,)).start()
                raise
            self._write_start_record(paths.start, proc.pid)   # csec F8: marker, record, then the watcher
            # one "last thing that happened" at a time, cleared only once the start has succeeded: a
            # launch that raises and a marker that cannot be written both keep it (6b6e26d re-read NIT)
            self.last_answer = None
            self.last_error = None
            threading.Thread(target=self._watch_quickstart, daemon=True, args=(slot,)).start()
            return run_id

    def cancel_answer(self, answer: str | None) -> None:
        """Cancel on a proposal (Scan #34, SAFETY): drop the held answer when it is the `ask` or
        `choose` the page showed (`answer`, its run id, as every click on an answer names it), so the
        Scan page reopens on the true state (no proposal held: the start screen), never on a Confirm
        the operator turned down. Nothing is launched, stopped or signalled and no file changes: the
        call's files stay until the next call prunes them, as after any answer. Anything else (no
        answer held, another id, a held `ran`, refusal or answer with no object, a call or scan
        under way) is a StaleAnswer and nothing changes. One check covers both "under way" cases:
        `_active` holds a quickstart call's slot as well as a classic scan's (`self._active = slot`
        in the quickstart start above), so `_active is None` means neither runs."""
        with self._lock:
            held = self.last_answer
            obj = held.get("object") if isinstance(held, dict) else None
            if not (isinstance(held, dict) and isinstance(answer, str) and isinstance(obj, dict)
                    and answer == held.get("run_id")
                    and obj.get("status") in ("ask", "choose") and self._active is None):
                raise StaleAnswer()
            self.last_answer = None

    def _bind_locked(self, action: str, *, ack, cidr, site) -> dict:
        """The flags this click may send, taken from the held answer and never from the form (I7):
        `start` sends none; `confirm` needs a held plain `ask` and its own screen token and repeats
        the held --remove and --new-site with it (F2; a cover ask has no single token, F8); `choose`
        sends exactly that held choice's remove list; `use_site` a held cover item's own name and
        token; `new_site` the held --remove plus --new-site, only when the cover ask offers it.
        Anything else is a StaleAnswer."""
        if action == "start":
            return {"remove": (), "use_site": None, "new_site": False, "token": None}
        held = self.last_answer
        obj = held.get("object") if isinstance(held, dict) else None
        if not isinstance(held, dict) or not isinstance(obj, dict):   # no held answer, or one without an object
            raise StaleAnswer()
        status, cover = obj.get("status"), obj.get("cover")
        remove = tuple(held.get("remove") or ())
        if action == "confirm" and status == "ask":
            if cover is not None:
                raise StaleAnswer(CHOOSE_A_LISTED_SITE)
            screen = obj.get("screen")
            token = screen.get("token") if isinstance(screen, dict) else None
            if not _same_token(ack, token):
                raise StaleAnswer()
            return {"remove": remove, "use_site": None, "new_site": held.get("new_site") is True,
                    "token": token}                    # the held screen's own, never the form's
        if action == "choose" and status == "choose" and isinstance(cidr, str):
            choices = obj.get("choices")
            for choice in choices if isinstance(choices, list) else ():
                if isinstance(choice, dict) and choice.get("cidr") == cidr:
                    chosen = choice.get("remove")
                    if not isinstance(chosen, list):
                        raise StaleAnswer()
                    return {"remove": tuple(chosen), "use_site": None, "new_site": False, "token": None}
        if action == "use_site" and status == "ask" and isinstance(cover, list) and isinstance(site, str):
            for item in cover:
                use = item.get("use") if isinstance(item, dict) else None
                if not isinstance(use, dict) or item.get("site") != site:
                    continue                           # another site, or one that cannot be used
                token = use.get("token")
                if _same_token(ack, token):            # the held name, never the form's (I7)
                    return {"remove": remove, "use_site": item["site"], "new_site": False, "token": token}
        if (action == "new_site" and status == "ask" and isinstance(cover, list)
                and isinstance(obj.get("cover_new"), dict)):
            return {"remove": remove, "use_site": None, "new_site": True, "token": None}
        raise StaleAnswer()

    def _free_run_id_locked(self) -> str:
        """The console clock's id with the -2, -3 … suffix, free everywhere: no `runs/<any>/<id>`
        and no `.quickstart/<id>.*` (`start()` checks its own site only; this call has no site yet)."""
        base = self.clock().strftime("%Y%m%d_%H%M%S")
        run_id, n = base, 1
        while run_id in self._issued_ids or self._run_id_taken(run_id):     # P3-RUNID-1
            n += 1
            run_id = f"{base}-{n}"
        self._issued_ids.add(run_id)
        return run_id

    def _call_files_exist(self, run_id: str) -> bool:
        paths = call_paths(self.runs_root, run_id)
        return any(os.path.lexists(p) for p in (paths.answer, paths.log, paths.pid, paths.start))

    def _run_id_taken(self, run_id: str) -> bool:
        if self._call_files_exist(run_id):
            return True
        try:
            bases = [d for d in self.runs_root.iterdir() if d.is_dir()]
        except OSError:
            bases = []
        return any(os.path.lexists(base / run_id) for base in bases)

    @staticmethod
    def _write_marker(path: Path, pid: int) -> None:
        """The busy marker: the child's pid, owner-only. Raises OSError when it cannot be written:
        both kinds of start then stop their child and raise (NIT-2; 3310e85 concern 2)."""
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(f"{pid}\n")

    @staticmethod
    def _write_start_record(path: Path, pid: int) -> None:
        """csec F8: the child's start record beside its busy marker, written after the marker and before the watcher
        thread starts (so /proc/<pid>/stat can only be our unreaped child's). A record that cannot be written is no
        refusal: logged, and the marker is then told by argv only, as before."""
        try:
            startrecord.write_record(path, pid)
        except (OSError, ValueError) as exc:
            LOG.warning("start record %s not written (the busy marker is read by argv only): %s", path.name, exc)

    def _unlink_own_marker_locked(self, run_id: str, pid: int) -> bool:
        """Take `.quickstart/<run_id>.pid` only while it still names `pid`, the check and the unlink
        under the slot flock (MAJOR-1): another console may have pruned this dead call's marker and
        written its own under the same id. True when the marker was this child's. Without the slot
        flock (SlotBusy, OSError) the marker is left: a dead pid blocks nothing and keeps the id
        taken."""
        paths = call_paths(self.runs_root, run_id)
        marker = paths.pid
        try:
            with self._slot_flock():
                if _read_pid(marker) != pid:
                    return False
                _unlink(marker)
                _unlink(paths.start)                       # csec F8 M2: its record goes with it, only when it was its
                return True
        except (SlotBusy, OSError) as exc:
            LOG.warning("run %s: busy marker left in place: %s", run_id, exc)
            return False

    @contextmanager
    def _slot_flock(self):
        """`.quickstart/.slot.lock`, held exclusively: consoles on one runs root make their busy
        check, launch and marker write (both kinds of start) and their prune (`recover`) one at a
        time (NIT-7, pen R2). Taken without blocking, retried for `slot_lock_wait` seconds, then a
        SlotBusy refusal: a console never waits without end inside its own lock. Released when the
        fd closes."""
        qdir = self.runs_root / QUICKSTART_DIR
        private_mkdir(qdir, exist_ok=True)                 # owner-only (SAFE3)
        fd = os.open(qdir / SLOT_LOCK, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            deadline = time.monotonic() + self.slot_lock_wait
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise SlotBusy() from None
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)

    def _watch_quickstart(self, slot: dict) -> None:
        """One thread per quickstart child: reap it, read its answer into `last_answer` (none for a
        call the operator stopped that printed no valid answer), put its files where they belong,
        free the slot. All of it under the lock, so a click can never see
        the slot free before the answer it must be checked against is held. A wait that raises
        while the child may still run leaves the slot as it is (MINOR-3): busy is the safe side.
        Never raises."""
        proc, run_id = slot["proc"], slot["run_id"]
        exited_site = self._site_before_reap(run_id, proc.pid)
        try:
            proc.wait()
        except Exception:  # noqa: BLE001  # broad: a watcher must not die; an unknown wait error leaves the slot busy (fail closed)
            LOG.exception("quickstart call %s: waiting for the child failed", run_id)
            if proc.poll() is None:
                return                  # it may still run: the slot stays, never freed on an error
        if exited_site is not None:
            self._sweep_died_alone(exited_site, run_id)              # NEXT 383: as _watch
        with self._lock:
            held = None
            try:
                paths = call_paths(self.runs_root, run_id)
                stack = ExitStack()
                flocked = self._enter_slot_flock(stack, run_id)
                with stack:
                    held = self._read_own_call_locked(slot, paths, exited_site, flocked)
            except Exception:  # noqa: BLE001  # broad: a watcher must not die; the slot is freed and no answer held, never a raise
                LOG.exception("quickstart call %s: reading its answer failed", run_id)
            finally:
                if self._active is slot:
                    self._active = None
                if slot.get("stopped_by_operator") and held is not None and held.get("object") is None:
                    # a call the operator stopped that printed no answer (or a garbled one) did not
                    # "stop before answering": nothing is held, so it never reads as that (R4, M-3);
                    # a valid object it printed is held as P3 holds it (a scan done during the click)
                    held = None
                if held is not None:           # last: whoever sees the answer sees its files settled
                    self.last_answer = held

    def _sweep_died_alone(self, site: str, run_id: str) -> None:
        """NEXT 383 (pen Q1): an engine that exited with its run.json still `running` died alone (a kill, a crash) and
        never reached its run end's sweep (cli.py): its run is swept here once its tools are gone (record_run_raw). A run
        that ended, a folder that is not there and a tool still alive are left alone. Never raises."""
        try:
            run_dir = self._run_dir(site, run_id)
            if run_dir is None:
                return
            state = self._load_quiet(run_dir)
            if state is None or state.state != "running":
                return
            # NEXT 495 (§6.6): first kill the listener's own group, from those two rows only. Restricted this way the
            # proof can match only a timeout- or tcpdump-led group, so every other tool is left exactly as today (MF1:
            # the member alone may not prove a group). The NEXT 383 raw sweep then runs as on a listen-off run.
            tools = state.tools if isinstance(state.tools, dict) else {}
            listener = {name: row for name, row in tools.items() if name in LISTENER_TOOLS}
            if listener:
                kill_tool_groups(run_dir, listener, started=state.started)
            if not self._tools_gone(run_dir):
                return
            record_run_raw(self.runs_root, run_dir, self._state_write)
        except Exception:  # noqa: BLE001  # broad: a watcher must not die; the died-alone sweep is best effort and only logged
            LOG.exception("run %s: the died-alone sweep failed", run_id)

    def _enter_slot_flock(self, stack: ExitStack, run_id: str) -> bool:
        """The slot flock, entered on `stack`; False (and a warning) when it cannot be had."""
        try:
            stack.enter_context(self._slot_flock())
        except (SlotBusy, OSError) as exc:
            LOG.warning("quickstart call %s: its files are left in place, no slot lock: %s", run_id, exc)
            return False
        return True

    def _read_own_call_locked(self, slot: dict, paths, exited_site: str | None, flocked: bool) -> dict:
        """The held answer of a reaped call, read and settled only while `.quickstart/<id>.pid` still
        names this child (MAJOR-1). A marker that is gone or names another pid means another console
        pruned this dead call and may have reused its id: nothing is read or settled by that name.
        With the slot flock the check, the read and the settle are one step; without it (SlotBusy)
        the answer is read only if the marker still names this child after the read (a prune
        unlinks the answer before the marker, and a reuse writes a new answer only after both), and
        nothing is settled: a dead pid blocks nothing, and the next prune takes the files."""
        proc, run_id = slot["proc"], slot["run_id"]
        taken = {"run_id": run_id, "site": slot["site"], "object": None, "rc": proc.returncode,
                 "finished_at": now_iso(), "remove": slot["remove"], "new_site": slot["new_site"],
                 "use_site": slot["use_site"], "token": slot["token"], "log_tail": CALL_TAKEN}
        if _read_pid(paths.pid) != proc.pid:
            LOG.warning("quickstart call %s: its marker is another console's now; nothing read", run_id)
            return taken
        obj = _read_answer(paths.answer)
        # the pid is reaped and may be anyone's now: the site is the slot's, the one found
        # before the reap, or the answer's run_dir; never a pid match from here on (NIT-2)
        site = slot["site"] or exited_site or self._site_from_answer(run_id, obj)
        log_tail = None
        if obj is None:
            log = slot["log"]
            if not log.exists() and site is not None:      # moved by another console
                log = self.runs_root / site / f".{run_id}.engine.log"
            log_tail = _call_log_tail(log)
        said = obj.get("site") if obj is not None else None
        held = {"run_id": run_id, "site": said if isinstance(said, str) and said else site,
                "object": obj, "rc": proc.returncode, "finished_at": now_iso(),
                "remove": slot["remove"], "new_site": slot["new_site"],
                "use_site": slot["use_site"], "token": slot["token"], "log_tail": log_tail}
        if not flocked:
            return held if _read_pid(paths.pid) == proc.pid else taken
        # the answer is read: now it and the marker go, and the log moves if a run folder
        # exists (this call is still the current one here, so a log with none is kept)
        self._settle_call(run_id, child_dead=True, answer=obj, site=site, match_pid=False)
        return held

    def _site_before_reap(self, run_id: str, pid: int) -> str | None:
        """The pid match, made once the child has exited but before this watcher reaps it (waitid
        WNOWAIT leaves the zombie): a call that died with no answer and no poll still has its log
        moved into its run's site. While the zombie stands the pid is not reused; a poll elsewhere
        may still reap it first (the slot's site is then resolved before that poll), and then this
        is None. None too when the pid is no child of this process, or the check fails at all."""
        try:
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
        except Exception:  # noqa: BLE001  # broad: a failed waitid check is no match (None), never a raise out of the watcher
            return None
        return self._site_by_pid(run_id, pid)

    def running_run(self) -> dict | None:
        """`{site, run_id, here}` of the scan that makes a start a refusal: this process's slot
        (`here` True), else a live quickstart child's marker or a run reading `running` over a live
        engine (`here` False), else None. The same lookup `start` and `start_quickstart` refuse by."""
        with self._lock:
            return self._running_locked()

    def quickstart_phase(self) -> dict:
        """`{phase, site, run_id, here, kind, stoppable, stopping, stop_failed, stop_phase}`, plus
        `stop_note` on an idle or answered phase while a failed stop's tool lives on or cannot be
        checked (O-1; `_left_fields_locked`):
        `starting` while a child lives with no run folder found yet, `running` once `running_run()` has one,
        `answered` while an answer is held, else `idle`. The five stop fields are this console's own
        slot's (P2 §7.2: `kind` "quickstart" | "classic", `stoppable` the one predicate `stop_own`
        refuses by, `stopping`, `stop_failed`, `stop_phase` "signalled" | "finishing_report"); for
        anything else (an outside run, a held answer, idle) None, False, False, False, None, except
        that an idle or answered phase while this console's stop sequence still runs (`_stop_running`,
        the slot already freed) says `stopping` True and that stop's `kind` (T08b r3). Read
        under the lock, which a stop never holds while it waits."""
        with self._lock:
            run = self._running_locked()
            if run is not None:
                folder = run["site"] is not None and (self.runs_root / run["site"] / run["run_id"]).is_dir()
                fields = self._stop_fields_locked(run)
                if run["here"] is not True:
                    # SAFETY NEXT 187: a scan this console did not start, while a marker holds (a restart left that run's
                    # engine running after its stop did not confirm, run.json still `running`): it says so, never a plain run
                    marked = self._marked_left_locked()
                    if marked is not None:
                        fields = {**fields, "stop_failed": True, "stop_note": marked["note"], "stop_failed_run": _run_key(marked)}
                return {"phase": "running" if folder else "starting", **run, **fields}
            held = self.last_answer
            left = self._left_fields_locked()              # a failed stop's tool still alive (O-1)
            if self._stop_running is not None:
                # T08b r3 (pen ruling, 27 Nov): the engine has exited and its watcher freed the slot, but the
                # stop's answer is still coming (its tool sweep and _tools_gone): starts are refused for that
                # reason (StopFinishing), and the reply says it too, never "no stop out", so a page that
                # reads this gap keeps reading until stop_failed lands or the stop clears. Same keys.
                left = {**left, "stopping": True, "kind": left["kind"] or self._stop_running["kind"]}
            if held is not None:
                return {"phase": "answered", "site": held["site"], "run_id": held["run_id"], "here": True,
                        **left}
            return {"phase": "idle", "site": None, "run_id": None, "here": False, **left}

    def _tool_left_locked(self) -> dict | None:
        """`last_stop_failed` plus its `note` while a checked tool group of that run is still alive
        (TOOL_LEFT_RUNNING), or while that cannot be checked (TOOLS_UNCHECKED: run.json unreadable,
        its `tools` no mapping, groups recorded but no exe to check them by; tool-pgids present but
        unreadable, or holding a line that names no group; tool-pgids missing or empty although the
        record says tools had been launched (N-3); or the check raising: never cleared on a guess, a
        restart is the way out, P2 I-8); else None, the record dropped. Re-checked on every start and
        every phase read; no timer. SAFETY NEXT 171: never dropped while this console's slot still holds that run's failed
        stop with its engine not confirmed gone (`_slot_holds_failed_locked`), whatever its tool groups."""
        left = self.last_stop_failed
        if left is None:
            return None
        run_dir = self.runs_root / left["site"] / left["run_id"]
        note = self._tools_note(run_dir, bool(left.get("launched")), left["run_id"])
        if note == TOOLS_UNCHECKED:
            return {**left, "note": TOOLS_UNCHECKED}
        if note is None and not self._slot_holds_failed_locked(left["run_id"]):
            self.last_stop_failed = None
            _unmark_stop_unconfirmed(run_dir)              # NEXT 162: the LAN view's flag drops with the record
            return None
        # SAFETY NEXT 171: a tool alive, or the tools gone while this run's engine still holds the slot with its failed stop
        # (stuck after the kill): the record and the LAN marker stay; the engine is what is left running
        return {**left, "note": TOOL_LEFT_RUNNING}

    def _tools_note(self, run_dir: Path, launched: bool, run_id: str) -> str | None:
        """What a stopped run's tool groups say (O-1): TOOLS_UNCHECKED when that cannot be checked (run.json unreadable, its
        `tools` no mapping, groups recorded but no exe to check them by; tool-pgids present but unreadable, or holding a line
        that names no group; tool-pgids missing or empty although `launched` says tools had been (N-3); or the check raising),
        TOOL_LEFT_RUNNING while a checked group is alive, None when they are gone. Never raises. Shared by the failed stop's
        record (`_tool_left_locked`) and, after a restart, its marker (`_marked_note_locked`, SAFETY NEXT 187)."""
        try:
            state = self._load_quiet(run_dir)
            tools = state.tools if state is not None else None
            lines = _tool_pgid_read(run_dir)
            pgids = [pgid for pgid in map(_pgid, lines or []) if pgid is not None]
            if (state is None or not isinstance(tools, dict) or lines is None or len(pgids) != len(lines)
                    or (launched and not lines) or (pgids and not _tool_exes(tools))):
                return TOOLS_UNCHECKED
            return TOOL_LEFT_RUNNING if _live_tool_groups(run_dir, tools, pgids,
                                                          started=state.started) else None
        except Exception as exc:  # noqa: BLE001  # broad: any failure reading the tools returns TOOLS_UNCHECKED: the refusal stays
            # the cause named (N-2), not a trace: every phase read (2 s) meets the same failure
            LOG.warning("run %s: left-tool check failed (%r); the refusal stays", run_id, exc)
            return TOOLS_UNCHECKED

    def _marked_note_locked(self, run_dir: Path) -> str | None:
        """SAFETY NEXT 187: the refusal a run folder's STOP_MARKER still holds, when no record of this console speaks for it.
        None: no marker there (read as the LAN feed and the report gates read it: feedview.stop_unconfirmed, lstat + S_ISREG),
        or the run is this console's own record's or slot's (the in-memory rules, O-1 and NEXT 171, govern those), or its
        engine (`_engine_gone`) and its tool groups (`_tools_note`) are both confirmed gone: then the marker is removed here,
        the one place a marker goes without its record. Else STOP_LEFT_RUNNING (the engine, or a checked tool group, alive)
        or STOP_LEFT_UNCHECKED (either cannot be checked: kept, fail closed; the runbook's by-hand step is the way out).
        After a restart the marker's body says whether tools had been launched (NEXT 187 b S4; an old empty one says they
        had); run.json must be a regular file (lstat) before it is read, else the tools cannot be checked. Under the lock."""
        from app.feedview import stop_unconfirmed      # here, not at the top: feedview imports this module
        site, run_id = run_dir.parent.name, run_dir.name
        if not stop_unconfirmed(run_dir):
            return None
        left, slot = self.last_stop_failed, self._active
        if ((left is not None and (left["site"], left["run_id"]) == (site, run_id))
                or (slot is not None and slot.get("run_id") == run_id)):
            return None
        engine = _engine_gone(run_dir)
        if engine is False:
            return STOP_LEFT_RUNNING
        try:                                               # NEXT 187 b S1: run.json is read by RunState.load (read_text):
            plain = stat.S_ISREG(os.lstat(run_dir / "run.json").st_mode)   # a FIFO or link there would block or lead out
        except OSError:
            plain = False
        # NEXT 187 b S4: whether tools had been launched, from the marker's own body (old, empty or junk: launched)
        tools = self._tools_note(run_dir, _marker_launched(run_dir), run_id) if plain else TOOLS_UNCHECKED
        if engine is True and tools is None:
            _unmark_stop_unconfirmed(run_dir)
            LOG.info("run %s: stop-not-confirmed marker removed: its engine and tools are gone", run_id)
            return None
        return STOP_LEFT_RUNNING if tools == TOOL_LEFT_RUNNING else STOP_LEFT_UNCHECKED

    def _marked_left_locked(self) -> dict | None:
        """SAFETY NEXT 187: the newest run (by run id) whose marker still holds (`_marked_note_locked`), shaped as a failed
        stop's record with no kind, `{site, run_id, kind: None, note}`; else None. One lstat per run folder (the phase read
        already walks them all, `_outside_run`); engine.pid, /proc and tool-pgids are read only for a marked one. Under the lock."""
        found: dict | None = None
        for run_dir in self._run_dirs():
            note = self._marked_note_locked(run_dir)
            if note is not None and (found is None or run_dir.name > found["run_id"]):
                found = {"site": run_dir.parent.name, "run_id": run_dir.name, "kind": None, "note": note}
        return found

    def _dead_run_locked(self, run_dir: Path) -> tuple[bool, str | None, bool]:
        """NEXT 468: `(dead, note, unchecked)` for one run folder. `dead`: run.json is a regular file (lstat: a FIFO or a
        link there is never opened under the start lock) still `running` over an engine that `_engine_pid_state` does not
        call alive (its one S1 read and the engine identity check, as `_outside_run` reads it: what it does not call a
        running scan is this case). `note`, for a dead one: None when no recorded group is left; DEAD_RUN_LEFT_RUNNING when a
        checked group is alive and engine.pid was read (its Stop clears these); DEAD_RUN_UNCHECKED when the tool record
        cannot be read (run.json's tools no mapping, tool-pgids unreadable or holding a line that names no group, the check
        raising), or engine.pid cannot be read, while a group is alive (r1 MF1, m1: no Stop offered, fail closed);
        DEAD_RUN_UNIDENTIFIED when the engine's identity cannot be told (r1 Minor A's unreadable argv, round 2 nit 4's junk
        pid) while a group is alive (round 2 nit 2: its own words, since a restart cannot clear it). `unchecked`: engine.pid
        could not be read or its identity could not be told that read (r1 n3, Minor A, round 2 nit 4), whether or not a
        group is left — `stop_stale_run` answers its unchecked report from this flag rather than opening engine.pid again.
        The groups are read the way `_stop_dead_engine` kills them: the run's own tool-pgids, each leader checked as one of
        the run's own tools. Under the lock; reads only."""
        try:                                                # never open a FIFO or follow a link: this runs under the start lock
            if not stat.S_ISREG(os.lstat(run_dir / "run.json").st_mode):
                return False, None, False
        except OSError:
            return False, None, False
        state = self._load_quiet(run_dir)
        if state is None or state.state != "running":
            return False, None, False
        alive, unreadable, unknown = self._engine_pid_state(run_dir)      # one read, both questions (r1 n3)
        if alive:
            return False, None, False
        note = self._tools_note(run_dir, _tools_launched(run_dir), run_dir.name)
        if note is None:
            return True, None, unreadable or unknown       # nothing left to clear; still say its engine could not be checked
        if unreadable or unknown:                          # r1 MF1, Minor A: never a dead engine on an unchecked one
            return True, (DEAD_RUN_UNIDENTIFIED if unknown else DEAD_RUN_UNCHECKED), True
        if note == TOOL_LEFT_RUNNING:
            return True, DEAD_RUN_LEFT_RUNNING, False      # the scan did not stop: its Stop clears these (NEXT 468)
        return True, DEAD_RUN_UNCHECKED, False

    def _dead_run_left_locked(self) -> dict | None:
        """NEXT 468 (468-BLOCK-3D, Swayam 3 Dec): the newest run (by run id) whose recorded tool groups still live or cannot
        be checked while its engine is not alive (`_dead_run_locked`), shaped as a failed stop's record with its note, else
        None. A tool record that cannot be checked refuses (fail closed, never allowed on a guess). Under the lock."""
        found: dict | None = None
        for run_dir in self._run_dirs():
            note = self._dead_run_locked(run_dir)[1]
            if note is not None and (found is None or run_dir.name > found["run_id"]):
                found = {"site": run_dir.parent.name, "run_id": run_dir.name, "kind": None, "note": note}
        return found

    def _slot_holds_failed_locked(self, run_id: str) -> bool:
        """SAFETY NEXT 171: whether this console's slot still holds a failed stop of `run_id` whose engine is not confirmed
        gone: `stop_failed` on the slot and its proc's poll() still None (a proc with no poll, or a poll that raises, counts as
        not gone: fail closed). poll() never blocks. Once the watcher frees the slot (the engine exited), or poll() reports
        the exit, it is False and the record may drop with its tools gone. Under the lock."""
        slot = self._active
        if slot is None or slot.get("stop_failed") is not True or slot.get("run_id") != run_id:
            return False
        try:
            return slot["proc"].poll() is None
        except Exception:  # noqa: BLE001  # broad: a poll that cannot be read counts as alive: the failed-stop refusal stays
            return True

    def failed_stop(self, site: str, run_id: str) -> str | None:
        """The note (TOOL_LEFT_RUNNING / TOOLS_UNCHECKED) of a failed stop of exactly this run whose tool
        lives on or cannot be checked (O-1, `_tool_left_locked`, re-checked here as on every phase
        read), else None. Read only, under the lock: the feed says it after a reload, when the
        slot has freed and `own` is null (P2 final I-1)."""
        with self._lock:
            left = self._tool_left_locked()
            if left is not None and (left["site"], left["run_id"]) == (site, run_id):
                return left["note"]
            # SAFETY NEXT 187: no record of this run (a restart forgot it): its marker, a checked name only
            if not (isinstance(site, str) and NAME_RE.fullmatch(site) and isinstance(run_id, str) and RUN_ID_RE.fullmatch(run_id)):
                return None
            return self._marked_note_locked(self.runs_root / site / run_id)

    def stop_out(self, site: str | None = None, run_id: str | None = None) -> bool:
        """Whether this console's stop sequence is still out (`_stop_running`: set at the Stop click, cleared with its
        verdict, in one locked step with `last_stop_failed`). Read only, under the lock (NEXT 165 b): the report, CSV and
        analyst routes refuse while it is true, so the finishing gap (engine gone, slot freed, sweep still running, no
        verdict yet) never lets a report be written for what then becomes a failed stop.

        With no names: whether any stop of this console is out (NEXT 468 r1 n2: the /ui stop route asks it before a stale
        click's cleanup, so a second Stop while a cleanup is out answers `stopping`). With both: exactly that run's stop."""
        with self._lock:
            out = self._stop_running
        if site is None and run_id is None:
            return out is not None
        return out is not None and (out["site"], out["run_id"]) == (site, run_id)

    def _left_fields_locked(self) -> dict:
        """NO_STOP_FIELDS, or, while a failed stop's tool lives on or cannot be checked (O-1), that
        stop's kind, stop_failed True and `stop_note` (the sentence): a reload or a second tab still
        shows the fail-closed line."""
        left = self._tool_left_locked() or self._marked_left_locked()     # SAFETY NEXT 187: the marker after a restart too
        if left is None:
            return dict(NO_STOP_FIELDS)
        return {**NO_STOP_FIELDS, "kind": left["kind"], "stop_failed": True, "stop_note": left["note"],
                "stop_failed_run": _run_key(left)}         # NEXT 201 edge: which run's stop did not confirm (a second one moves it)

    def _stop_fields_locked(self, run: dict) -> dict:
        """The five stop fields of `run` when it is this console's own slot, else NO_STOP_FIELDS."""
        slot = self._active
        if run["here"] is not True or slot is None or slot["run_id"] != run["run_id"]:
            return dict(NO_STOP_FIELDS)
        return {"kind": "quickstart" if slot.get("kind") == "quickstart" else "classic",
                "stoppable": self._active_locked() is not None and self._stoppable_locked(slot),
                "stopping": slot.get("stopping") is True, "stop_failed": slot.get("stop_failed") is True,
                "stop_phase": slot.get("stop_phase")}

    def _stoppable_locked(self, slot: dict) -> bool:
        """Whether this slot's run can take a stop (I-2): its site known, its run folder a directory,
        its run.json `running` with at least one stage `started`. The engine installs its stop
        handler just before its first stage (scanengine/cli.py:627-628), so before that a SIGINT is a
        bare KeyboardInterrupt that leaves no run.json or a half-started one; and it runs no guarded
        tool before then (C4). The one predicate both `stop_own` and the state route's field use."""
        try:
            site = slot.get("site")
            if site is None:
                return False
            run_dir = self.runs_root / site / slot["run_id"]
            if not run_dir.is_dir():
                return False
            state = self._load_quiet(run_dir)
            return (state is not None and state.state == "running"
                    and any(getattr(stage, "started", None) for stage in state.stages.values()))
        except Exception:  # noqa: BLE001  # broad: a check that fails says not stoppable (False): no signal on an unread run (M-1)
            LOG.exception("run %s: stoppable check failed; not stoppable", slot.get("run_id"))
            return False

    def active(self) -> tuple[str, str] | None:
        """The (site, run id) of the run this console is running, while its child lives."""
        with self._lock:
            return self._active_locked()

    def stop_own(self, run_id: str) -> StopResult:
        """Stop this console's own run, once, once it has started (P2 §7.2), and say how it ended.

        Only `self._active` is ever looked at: a run this console did not start (another console's,
        a CLI run, a call a restart left) is never the slot, so its id is `stale` here, as is an
        empty or other id and a slot whose child has exited. A slot already being stopped is
        `stopping`; one that is not stoppable yet (`_stoppable_locked`) is `not_started`. Nothing is
        signalled in any of those cases. Otherwise `stopping` and `stopped_by_operator` are set under
        the lock, and the lock is let go for `_stop_sequence`: `stopped` or `done` (run.json's own
        word) only when the engine is gone, no tool group of the run is left and run.json no longer
        reads `running`; anything else, an exception included, is `not_stopped` with `stop_failed`
        set, and the slot stays `stopping` (a second Stop is refused: the operator stops it by hand)."""
        with self._lock:
            slot = self._active
            if slot is None or slot["run_id"] != run_id:
                return "stale"
            if self._active_locked() is None:              # resolves a quickstart site, then polls
                return "stale"                             # its child has exited: nothing to stop
            if slot.get("stopping"):
                return "stopping"
            if self._stop_running is not None:              # r1 n1: a cleanup (or another stop) still out: never overwritten
                return "stop_out"                          # round 2 nit 3: another stop, not this one: its own words
            if not self._stoppable_locked(slot):
                return "not_started"
            slot["stopping"] = slot["stopped_by_operator"] = True
            self._stop_running = self._stop_record(slot)
            proc, run_dir = slot["proc"], self.runs_root / slot["site"] / run_id
        return cast(StopResult, self._run_stop_sequence(slot, proc, run_dir) or "not_stopped")

    def stop_stale_run(self, run_id: str, site: str | None = None) -> dict | None:
        """NEXT 468 (STOP-CLEANUP-3D, Swayam 3 Dec): after `stop_own` found the engine already dead ("stale"), clean that
        run up the tested dead-engine way and say what was cleared.

        The run, never from the click: the one a refused start offered the Stop for, when `_stop_needed` names this run id
        and its site (r1 m4: a run id is unique only within a site, so that offer's own site decides). `site` is required
        (round 2 nit 5: both shipped clients send it, and with none this refuses rather than guesses a folder), and only
        that exact offer is acted on — `_stop_needed` must name that (site, run id) — else None: a run id armed for
        another site between two draws is never the one cleaned. Under the lock it must be the dead-run case
        (`_dead_run_locked`: run.json a regular file still `running`, no live engine by the identity check), else None,
        and no other stop of this console may be
        out (`_stop_running`: one stop at a time), else None: the caller keeps today's stale answer.

        A run whose tool record cannot be checked, or whose engine.pid or engine identity cannot be (r1 m1, m2, MF1,
        Minor A, round 2 nit 4), is never killed or rewritten: the report says `unchecked` (the route's 409) and its start
        refusal stays, from the dead-run check's own one engine.pid read (r1 n3). Else, still under the lock,
        `_stop_running` names this run (r1 MF2: every start is refused, StopFinishing, from before the kill until the
        answer), and `_stop_dead_engine` runs unchanged: it kills only the run's own recorded tool-pgids groups, each leader
        checked as one of the run's own tools, and marks the run stopped. False from it (its own gate, or a run.json
        rewritten meanwhile) is None.

        The report counts, from the same ask-never-signal check the kill uses (`_live_tool_groups`), the recorded groups that
        were alive before and gone after (`cleared`), those alive at neither read (`already_gone`), those still alive after
        (`left`), the tool-pgids lines that name no group at all (`junk`), and `unchecked` False. A group left alive, a junk
        line, or the cleanup raising is kept as a failed stop — `last_stop_failed` and the STOP_MARKER, in the same locked
        step that clears `_stop_running` (as `_run_stop_sequence` does) — so a start is refused until it is gone; the existing
        read (`_tool_left_locked`) clears both once it is. This method signals nothing itself: the one kill is
        `_stop_dead_engine`'s."""
        with self._lock:
            need = self._stop_needed
        if site is None:                                   # round 2 nit 5: no site, no folder guessing
            return None
        # r1 n6: the offered Stop names its site; only that exact offer, never a same-id folder in another site
        if need is None or need.get("site") != site or need.get("run_id") != run_id:
            return None
        dirs = [run_dir for run_dir in self._run_dirs(site) if run_dir.name == run_id]
        if len(dirs) != 1:
            if len(dirs) > 1:
                LOG.warning("stop of run %r: more than one run folder has that name; not cleaned", run_id)
            return None
        run_dir = dirs[0]
        site = run_dir.parent.name
        mine = {"site": site, "run_id": run_id, "kind": None}
        with self._lock:
            if self._stop_running is not None:             # one stop at a time: never beside another of this console
                return None
            dead, note, unchecked = self._dead_run_locked(run_dir)
            if not dead:
                return None
            if unchecked or note == DEAD_RUN_UNCHECKED:    # r1 n3: the dead-run check's one engine.pid read decides it
                LOG.warning("stop of run %r: its tool record, engine.pid or engine identity cannot be checked; nothing killed",
                            run_id)
                return {"cleared": 0, "already_gone": 0, "left": 0, "junk": 0, "unchecked": True}
            self._stop_running = mine                      # MF2: starts refused (StopFinishing) until this answers
        left = True                                        # fail closed: anything but a clean finish keeps the refusal
        try:
            state = self._load_quiet(run_dir)
            tools = state.tools if state is not None else None
            recorded = set(_tool_pgids(run_dir))           # the run's own record, the one the kill reads
            # merge fallout: main's _live_tool_groups has run.json's stamp keyword-only (NEXT 190 a fail-closed liveness)
            started = state.started if state is not None else None
            before = set(_live_tool_groups(run_dir, tools, sorted(recorded), started=started))
            cleaned = self._stop_dead_engine(site, run_id)
            after = set(_live_tool_groups(run_dir, tools, sorted(recorded), started=started))
            junk = len(_tool_pgid_junk(run_dir))
            left = bool(after) or junk > 0                 # what the kill could not stop or could not read refuses (O-1)
            if not cleaned:
                return None
            return {"cleared": len(before - after), "already_gone": len(recorded - before - after),
                    "left": len(after), "junk": junk, "unchecked": False}
        finally:
            with self._lock:
                if self._stop_running is mine:
                    self._stop_running = None
                if left:
                    launched = _tools_launched(run_dir)
                    self.last_stop_failed = {"site": site, "run_id": run_id, "kind": None, "launched": launched}
                    _mark_stop_unconfirmed(run_dir, launched)

    def stop_needed(self) -> dict | None:
        """NEXT 468: `{site, run_id}` of the dead run whose recorded tool groups refused a start, while the /ui Stop can
        still clear them (`_dead_run_locked` says DEAD_RUN_LEFT_RUNNING: run.json still `running`, no live engine, a
        checked group alive, engine.pid read). The state route offers that run's Stop from it. Any other answer drops the
        record: the groups gone, the run marked stopped, the record, engine.pid or engine identity unchecked
        (DEAD_RUN_UNCHECKED or DEAD_RUN_UNIDENTIFIED: no Stop promised where it cannot clear), or the folder gone. Only
        that one run folder is checked, so the 2 s state poll stays cheap; memory only, a restart forgets it (the next
        refused start arms it again). Under the lock."""
        with self._lock:
            need, self._stop_needed = self._stop_needed, None
            if need is None:
                return None
            run_dir = self._run_dir(need.get("site"), need.get("run_id"))
            if run_dir is not None and self._dead_run_locked(run_dir)[1] == DEAD_RUN_LEFT_RUNNING:
                self._stop_needed = need                   # still blocked: keep offering its Stop
                return {"site": need["site"], "run_id": need["run_id"]}
            return None

    def stop(self, site: str, run_id: str) -> bool:
        """Kept for NEXT 467 and the tests (the /ui Stop's dead-engine cleanup, NEXT 468, calls
        `_stop_dead_engine` through `stop_stale_run`). The direct stop:
        this console's own run goes through the one stop sequence
        `stop_own` uses (SIGINT; after stop_grace the forced kill of the engine's session and every
        tool group the guard wrote down, late ones included, unless the post-scan wait applies), once:
        a run already `stopping` is not signalled again. It returns True whatever that sequence found
        (R3, G5: this method has never said more; the /ui Stop uses `stop_own`).

        A run this console is not running is stopped rather than refused when its engine has already
        died: those tool groups are precisely what nothing else can reach, and its run.json is still
        saying `running`. Anything else — no such run, a run already over, an engine still alive —
        stays a refusal."""
        with self._lock:
            slot = self._active if self._active_locked() == (site, run_id) else None
            if slot is not None:
                if slot.get("stopping"):
                    return True                            # one stop at a time: no second SIGINT
                if self._stop_running is not None:         # r1 n1: never overwrite a stop already out (a cleanup included)
                    return True
                slot["stopping"] = slot["stopped_by_operator"] = True
                self._stop_running = self._stop_record(slot)
                proc = slot["proc"]
        if slot is None:
            return self._stop_dead_engine(site, run_id)
        self._run_stop_sequence(slot, proc, self.runs_root / site / run_id)
        return True

    @staticmethod
    def _stop_record(slot: dict) -> dict:
        return {"site": slot["site"], "run_id": slot["run_id"],
                "kind": "quickstart" if slot.get("kind") == "quickstart" else "classic"}

    def _run_stop_sequence(self, slot: dict, proc, run_dir: Path) -> str | None:
        """`_stop_sequence`, then, in one locked step: `_stop_running` cleared (starts were refused
        while it ran, F-1), and when it found the run not stopped or raised, `stop_failed` set on the
        slot (M-2) and the run kept as `last_stop_failed` (O-1), so a start is never accepted between
        the engine's exit and the stop's answer."""
        status = None
        try:
            status = self._stop_sequence(slot, proc, run_dir)
        finally:
            with self._lock:
                record = self._stop_record(slot)
                if self._stop_running == record:   # r1 n1: clear its own record only, never another stop's
                    self._stop_running = None
                if status is None:
                    slot["stop_failed"] = True
                    slot["stop_phase"] = None      # no stop runs any more: only the failure is shown (N-2)
                    # kept past the slot (its watcher may free it first): a tool of this run that
                    # is still alive refuses the next start and keeps stop_failed shown (O-1)
                    # with whether tools had been launched: a tool-pgids that is then missing
                    # cannot be checked (N-3)
                    launched = _tools_launched(run_dir)
                    self.last_stop_failed = {**record, "launched": launched}
                    # NEXT 162: under the same lock, so a phase read can never drop the record before the file is there;
                    # NEXT 187 b S4: the marker keeps `launched`, for a restarted console
                    _mark_stop_unconfirmed(run_dir, launched)
        return status

    def _set_stop_phase(self, slot: dict, phase: str) -> None:
        with self._lock:
            slot["stop_phase"] = phase

    def _stop_sequence(self, slot: dict, proc, run_dir: Path) -> str | None:
        """The one kill sequence (both entry points; called without the lock). Every signal goes to
        `proc`, the handle this console's start made, or to a tool group read from this run's own
        tool-pgids and checked by kill_tool_groups: never a pid read from engine.pid or a marker.

        SIGINT through `proc.send_signal`, which polls first, so a reaped child is never signalled
        (M-6); wait stop_grace. An engine still alive then is killed by force, unless the post-scan
        wait applies (`_post_scan_state`: its running stage is vulns or analyse, or run.json already
        says it ended, and no tool of the run is alive), which waits on until post_grace after the
        SIGINT and forces at once when a tool or a scan stage shows up again, or once no stage has
        run for BETWEEN_GRACE (I-9, G6, P2-T1-I1-26N). The force:
        the engine's session (pgid == pid, both launchers start a new session), the run's tool
        groups, run.json marked stopped. Then, on both paths (I-1), the engine is reaped (10 s), the
        tool groups swept once more and run.json marked if it still says `running`. Returns
        run.json's own `done` or `stopped` only when the engine is gone, no tool group of the run
        still leads its session as one of its tools and run.json no longer reads `running`; else
        None.

        post_grace <= stop_grace (no production caller: the defaults are 15/120 and no caller
        passes a smaller post_grace) skips the post-scan loop: a pre-check that records
        finishing_report is then followed by the force at once.
        NEXT 548: a phase pre-check read that raises always logs its own WARNING ("no
        finishing_report phase from this read"), never "forcing the stop"; the loop logs "forcing
        the stop" only for a read of its own that raises too."""
        proc.send_signal(signal.SIGINT)                    # the engine stops its tools and exits
        signalled = time.monotonic()
        self._set_stop_phase(slot, "signalled")
        while proc.poll() is None and time.monotonic() < signalled + self.stop_grace:
            time.sleep(0.05)
        finishing, between_since = False, None
        if (time.monotonic() >= signalled + self.stop_grace and self._post_scan_started(run_dir)
                and self._post_scan_state(run_dir, phase_only=True) == "wait"):
            # NEXT 538: stop_grace is over and the engine reached its local post-scan work, so the
            # stop is finishing the report. Record it now, from the engine's own run.json: a stop
            # thread that is descheduled past the engine's exit never runs the loop below, and the
            # phase used to be lost with it (test_post_scan_wait[quickstart] under suite load).
            # Only a stop the post-scan wait actually waits on: a live tool or the analyst stage is
            # forced, and a save gap is left to the loop below (forced once it lasts BETWEEN_GRACE;
            # analyse starting sooner still records the phase there); neither claims it here.
            # This read decides only the phase: one that raises logs its own WARNING and claims no
            # phase; "forcing the stop" comes only from a loop read that raises as well.
            # A stalled stop thread can record this for a prompt engine too; the watcher has freed
            # the slot by then, so the page never shows it.
            finishing = True
            self._set_stop_phase(slot, "finishing_report")
        while proc.poll() is None and time.monotonic() < signalled + self.post_grace:
            seen = self._post_scan_state(run_dir)
            if seen == "force":
                break
            if seen == "between":                          # forced once it has lasted BETWEEN_GRACE
                between_since = between_since if between_since is not None else time.monotonic()
                if time.monotonic() - between_since >= BETWEEN_GRACE:
                    break
            else:                                          # "wait": only the post-scan stages run
                between_since = None
                if not finishing:
                    finishing = True
                    self._set_stop_phase(slot, "finishing_report")
            time.sleep(0.1)
        forced = proc.poll() is None
        if forced:                                         # it did not stop: kill the session
            _kill_group(proc.pid)                          # own session: pgid == pid
            # a tool-pgids line that names no group is a tool this kill cannot reach: the operator's
            # stderr and the site's audit log are told, and the run says so in its own reason, so it
            # is never dropped in silence (audit 18)
            note = self._kill_tool_groups(run_dir)
            self._mark_stopped_quiet(run_dir, f"{KILLED_BY_CONSOLE}; {note}" if note
                                     else KILLED_BY_CONSOLE)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:                  # SIGKILL cannot be ignored, only stalled
            proc.kill()
        # the engine is gone (or will not go): what it left is swept on either path (I-1); junk
        # lines the forced pass already reported are not reported twice
        note = self._kill_tool_groups(run_dir, report=not forced)
        self._mark_stopped_quiet(run_dir, f"{GONE_STOPPED_BY_CONSOLE}; {note}" if note
                                 else GONE_STOPPED_BY_CONSOLE)   # a no-op unless still `running`
        if proc.poll() is None or not self._tools_gone(run_dir):
            return None
        # NEXT 383: the engine and its tools are gone, so nothing writes this run's results files any more: the call a
        # forced kill cut is swept here (a graceful stop's engine swept them itself; the files are then clean already)
        record_run_raw(self.runs_root, run_dir, self._state_write)
        state = self._load_quiet(run_dir)
        if state is None or state.state == "running":
            return None
        return "done" if state.state == "done" else "stopped"

    def _mark_stopped_quiet(self, run_dir: Path, reason: str) -> bool:
        """`_mark_stopped` on the stop path: a run.json it cannot read or write (one that turned to
        junk after the stop began) never aborts the reap and the after-exit sweep (F-6); the final
        read then says not_stopped."""
        try:
            return self._mark_stopped(run_dir, reason)
        except Exception:  # noqa: BLE001  # broad: a run.json that cannot be marked stopped must not abort the kill and the sweep
            LOG.warning("run %s: run.json could not be marked stopped", run_dir.name)
            return False

    def _post_scan_state(self, run_dir: Path, *, phase_only: bool = False) -> str:
        """What the engine, after its SIGINT, is doing, as the post-scan wait reads it:
        "wait": no checked tool group of the run is alive, and either every running stage is vulns or
        analyse (a stage running), or run.json no longer reads `running` at all (the engine has written
        its own end and is exiting: killing it then would only cut that short; ruling 1).
        "between": a `running` run with no stage running and no tool alive: the save gap between two
        stages, or an engine idle between them; the caller forces once it has lasted BETWEEN_GRACE (G6).
        "force": a scan stage running, a tool alive, a run.json that cannot be read, or anything this
        check raises (M-1): the force path runs.
        `phase_only` (NEXT 548): the caller reads this only to decide the finishing_report phase (the
        pre-check after stop_grace), so a raise is logged as a WARNING with its trace that says no
        phase, not "forcing the stop" (that read forces nothing). The answer is "force" either
        way."""
        try:
            state = self._load_quiet(run_dir)
            if state is None or _live_tool_groups(run_dir, state.tools, started=state.started):
                return "force"
            if state.state != "running":
                return "wait"
            running = {name for name, stage in state.stages.items() if stage.state == "running"}
            if not running:
                return "between"
            return "wait" if running <= POST_SCAN_STAGES else "force"
        except Exception:  # noqa: BLE001  # broad: any post-scan check failure forces the stop; never a reason not to kill
            if phase_only:
                LOG.warning("run %s: post-scan check failed; no finishing_report phase from this read",
                            run_dir.name, exc_info=True)
            else:
                LOG.exception("run %s: post-scan check failed; forcing the stop", run_dir.name)
            return "force"

    def _post_scan_started(self, run_dir: Path) -> bool:
        """NEXT 538: the engine reached its local post-scan work, as run.json records it.

        True once a POST_SCAN_STAGES stage (vulns, analyse) carries a truthy `started` stamp (the
        same truthiness `_stoppable_locked` reads): the pipeline sets state and started together
        before it saves (`_vulns_stage`, analyse in run_pipeline), and the fake engines record the
        same shape. So a queue that still holds vulns/analyse (a prompt stop) and a run.json that
        is missing, torn, junk, or of an older shape with no such stage is False: the phase is
        never made up. Unlike `_post_scan_state` this does not look at the run's live tools — it
        is read once the stop_grace wait is over, as one of the two checks behind the
        "finishing_report" phase (the other: `_post_scan_state` is "wait")."""
        try:
            state = self._load_quiet(run_dir)
            if state is None:
                return False
            return any(state.stages[name].started for name in POST_SCAN_STAGES
                       if name in state.stages)
        except Exception:  # noqa: BLE001  # broad: a stage check that fails makes no phase and never raises before the kill
            LOG.exception("run %s: post-scan stage check failed; no finishing_report phase", run_dir.name)
            return False

    def _tools_gone(self, run_dir: Path) -> bool:
        """No group in this run's tool-pgids still counts as this run's: no leader or member proves it
        (the kill's own check, kill_tool_groups), and no live unprovable member that started with the
        run keeps it may-be (the hold's own check, `_live_tool_groups`), allowing a killed group
        TOOLS_GONE_WAIT s to die."""
        state = self._load_quiet(run_dir)
        tools = state.tools if state is not None else {}
        started = state.started if state is not None else None
        deadline = time.monotonic() + TOOLS_GONE_WAIT
        while _live_tool_groups(run_dir, tools, started=started):
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
        return True

    def _stop_dead_engine(self, site: str, run_id: str) -> bool:
        """NEXT 468: the /ui Stop's stale cleanup (`stop_stale_run`) runs this. Stop a run whose engine
        is already gone: kill the groups it left, and write the stop that engine never got to record.
        Its gate is run.json still `running` over an engine `_engine_pid_state` does not call alive, with an engine.pid that
        is missing or read (r1 MF1: one there that cannot be read is an engine that cannot be checked: refused, never taken
        for a dead one; r1 Minor A: nor is a live pid whose argv cannot be read; round 2 nit 4: nor is a junk pid); it
        kills only the run's own recorded
        tool-pgids groups, each checked as one of its tools. The run folder and its site folder are lstat'ed, like
        run.json (round 2 nit 7, as `_dead_run_locked` walks it; round 3 nit 1: the site folder too): a folder swapped for
        a symlink is never stopped through the link."""
        run_dir = self._run_dir(site, run_id)              # a name that cannot climb or smuggle
        if run_dir is None:
            return False
        try:                                               # never open a FIFO or follow a link (as `_dead_run_locked` reads it)
            if (not stat.S_ISDIR(os.lstat(run_dir.parent).st_mode)          # round 3 nit 1: the site folder, never a link
                    or not stat.S_ISDIR(os.lstat(run_dir).st_mode)
                    or not stat.S_ISREG(os.lstat(run_dir / "run.json").st_mode)):
                return False
        except OSError:
            return False
        state = self._load(run_dir)
        if state is None or state.state != "running":
            return False               # no such run, or one already over
        alive, unreadable, unknown = self._engine_pid_state(run_dir)      # one read (r1 n3), no second engine.pid open
        if alive or unreadable or unknown:
            return False               # an engine still working on it, or one that cannot be checked
        kill_tool_groups(run_dir, state.tools, started=state.started)
        # junk lines are named here too, as on the forced stop: never dropped in silence (audit 18)
        note = self._report_junk_pgids(run_dir, _tool_pgid_junk(run_dir))
        reason = "engine gone, stopped by console"
        marked = self._mark_stopped(run_dir, f"{reason}; {note}" if note else reason)
        if self._tools_gone(run_dir):                      # NEXT 383: an engine gone mid-call never swept its run
            record_run_raw(self.runs_root, run_dir, self._state_write)
        return marked

    def _kill_tool_groups(self, run_dir: Path, *, report: bool = True) -> str:
        """Kill the tool groups the guard recorded, re-reading the list between passes: a guard
        mid-way through starting a tool writes its pgid after the first read, so one pass would
        leave that group scanning. A pass that finds nothing new ends it — a tool started in the
        middle of the kill just costs one more pass, and the passes are bounded. Every group is
        checked first, because a pid written down minutes ago can be an unrelated program's by now.

        Returns "" or the sentence(s) for the caller to put in the run's reason: the lines that are not a
        process group id at all, and (NEXT 324) the groups still starting after the last pass, each pgid
        once, not killed. Each is also written to stderr and the audit log, here. `report` False: a
        second sweep of a stop that already reported the junk lines kills the same way and does not
        report them again; a group still starting in this sweep is this sweep's own finding, so it is
        always said."""
        state = self._load_quiet(run_dir)               # a junk run.json still has its groups killed
        tools = state.tools if state is not None else {}
        started = state.started if state is not None else None
        seen: set[int] = set()
        junk: dict[str, None] = {}                         # an ordered set: O(1) per line
        pending: list[int] = []
        for _ in range(TOOL_KILL_PASSES):
            for line in _tool_pgid_junk(run_dir):
                junk.setdefault(line)                      # the same torn line on every pass
            fresh = [pgid for pgid in _tool_pgids(run_dir) if pgid not in seen]
            if not fresh:
                break
            pending = []
            # checked kill; a skipped group is left alone
            kill_tool_groups(run_dir, tools, skip=seen, pending=pending, started=started)
            seen.update(set(fresh) - set(pending))         # NEXT 324: one still starting is looked at again next pass
            time.sleep(0.05)                     # let a tool starting now record itself
        note = self._report_junk_pgids(run_dir, list(junk)) if report else ""
        if pending:                              # still starting after the last pass: not killed, and said so
            groups = list(dict.fromkeys(pending))  # a pgid written twice is named once (r1 n6)
            LOG.warning("tool group(s) %s could not be identified; not killed", groups)
            left = self._report_note(run_dir, f"tool group(s) {', '.join(map(str, groups))} could not be "
                                              f"identified (still starting); not killed")
            note = f"{note}; {left}" if note else left
        return note

    def _report_junk_pgids(self, run_dir: Path, junk: list[str]) -> str:
        """Say the one sentence in the two places a person looks — this process's stderr, as it
        happens, and this site's guard log (one record, in the
        guard's own shape, so its row reads like every other row there) — and hand it back."""
        if not junk:
            return ""
        return self._report_note(run_dir, _junk_pgids_note(junk))

    def _report_note(self, run_dir: Path, note: str) -> str:
        """One sentence about this run's tool-pgids, said to stderr and as one NOTED record in the site's guard log
        (`_report_junk_pgids`), and handed back. Neither write can abort a kill."""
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
        status["hypervisor_signatures"] = state.signatures()    # the fail-closed reading, never the raw record (hv5e SHOULD-1)
        if status["state"] == "running" and not self._engine_alive(site, run_id, run_dir):
            status["state"] = "interrupted"
        status["elapsed_s"] = _elapsed(state.started, self._now())
        status["current_stage"] = next(
            (name for name, s in state.stages.items() if s.state == "running"), None)
        return status

    # -- recovery ------------------------------------------------------------------------------

    def recover(self) -> list[str]:
        """Fix what a dead engine left: every run.json saying `running` over a dead engine.pid
        becomes `interrupted`, its running stages `stopped`, and the tool groups it recorded — still
        scanning, with nothing left to stop them — killed. A live pid is left alone, and so is one whose
        identity cannot be told (round 2, pen ruling 1: only identity False is a dead engine; its folder
        is named in the log), and so is a run.json this manager cannot read — there is nothing to rewrite
        and no state to trust, but the folder is named in the log, so an abandoned run is never silently
        skipped (item 7)."""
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
            if state.state != "running":
                continue
            alive, _unreadable, unknown = self._engine_pid_state(run_dir)
            if alive or unknown:                          # round 2 (Minor 1, option (a)): cannot tell is not dead
                if unknown:
                    LOG.warning("run %s/%s: its engine cannot be identified, left out of recovery",
                                run_dir.parent.name, run_dir.name)
                continue
            kill_tool_groups(run_dir, state.tools, started=state.started)   # before rewriting: they may still run
            note = self._report_junk_pgids(run_dir, _tool_pgid_junk(run_dir))     # audit 18
            state.state, state.finished = "interrupted", now_iso()
            self._stop_running_stages(state, f"console restarted; {note}" if note
                                      else "console restarted")
            state.save(run_dir)
            # NEXT 383 r1 (safety SHOULD-2): an engine that died with this console (a reboot) never swept its run, and a
            # Stop now finds nothing `running`: swept here once its tools are gone, its own folder only, never raised
            if self._tools_gone(run_dir):
                record_run_raw(self.runs_root, run_dir, self._state_write)
            fixed.append(run_dir.name)
        try:
            with self._lock, self._slot_flock():
                # every quickstart call a dead console left: its log moves into its site once its
                # run folder exists, and its other files go once its child is gone (M2, M6); under
                # the slot lock, so another console's call between launch and marker is never taken
                # for a dead one (pen R2)
                self._prune_calls_locked()
        except (SlotBusy, OSError) as exc:
            LOG.warning("recover: .quickstart/ not pruned this time: %s", exc)
        return fixed

    # -- internals -------------------------------------------------------------------------------

    def _now(self) -> datetime:
        now = self.clock()
        return now if now.tzinfo else now.astimezone()     # naive clocks are local time

    def _active_locked(self) -> tuple[str, str] | None:
        active = self._active
        if active is None:
            return None
        if active.get("kind") == "quickstart" and active["site"] is None:
            self._resolve_slot_site_locked(active)     # before poll() can reap the pid it matches by
        if active["proc"].poll() is not None:
            return None             # dead: its watcher frees the slot once it has read what it left
        return (active["site"], active["run_id"])

    # -- the busy rule and a quickstart call's files (spec §5.1, §5.5) -------------------------------

    def _child_env(self) -> dict:
        """What both kinds of child are told: this process's env plus the runs root and, when this
        console has one, the sites root, so the engine writes the trees this console reads (M1)."""
        env = {**os.environ, "SCAN_RUNS_DIR": str(self.runs_root)}
        if self.sites_root is not None:
            env["SCAN_SITES_DIR"] = str(self.sites_root)
        return env

    def _refuse_start_locked(self) -> None:
        """Raise the refusal a start of either kind meets now, else return (pinned 2, 2b, 2c), in this
        order: a scan running (`RunInProgress`; `here` only words it, X NIT-5; one this console did not start while a
        STOP_MARKER holds is `ToolLeftRunning` with the marker's note, SAFETY NEXT 187); this console's stop
        still finishing after its engine has exited (`StopFinishing`, F-1, N-1); a failed stop's tool
        alive or not checkable (`ToolLeftRunning`, O-1); a run whose engine stopped while its recorded tool groups still
        live or cannot be checked (`ToolLeftRunning`, NEXT 468, 468-BLOCK-3D); a STOP_MARKER whose engine or tools are not
        confirmed gone, after a restart (`ToolLeftRunning`, SAFETY NEXT 187). Detection only: nothing is killed here."""
        run = self._running_locked()
        if run is not None and run["here"] is not True:
            marked = self._marked_left_locked()            # SAFETY NEXT 187: the by-hand words before "already running"
            if marked is not None:
                raise ToolLeftRunning(marked["site"], marked["run_id"], marked["note"])
        if run is not None:
            raise RunInProgress(run["site"], run["run_id"], run["here"] is True)
        if self._stop_running is not None:
            raise StopFinishing(self._stop_running["site"], self._stop_running["run_id"])
        left = self._tool_left_locked()
        if left is not None:
            raise ToolLeftRunning(left["site"], left["run_id"], left["note"])
        dead = self._dead_run_left_locked()                # NEXT 468 (468-BLOCK-3D): a dead engine's recorded groups
        if dead is not None:
            if dead["note"] == DEAD_RUN_LEFT_RUNNING:      # the Stop clears these: /ui offers it (stop_needed)
                self._stop_needed = {"site": dead["site"], "run_id": dead["run_id"]}
            raise ToolLeftRunning(dead["site"], dead["run_id"], dead["note"])
        marked = self._marked_left_locked()                # SAFETY NEXT 187: a failed stop's marker that outlived its record
        if marked is not None:
            raise ToolLeftRunning(marked["site"], marked["run_id"], marked["note"])

    def _running_locked(self) -> dict | None:
        current = self._active_locked()
        if current is None and self._active is not None:
            # a child that has exited, what it left not read yet by its watcher: still this slot's
            current = (self._active["site"], self._active["run_id"])
        if current is not None:
            return {"site": current[0], "run_id": current[1], "here": True}
        return self._outside_run()

    def _outside_run(self) -> dict | None:
        """A scan this process is not running: a `.quickstart/<id>.pid` marker naming a live engine
        (a call a restarted console left, M6: the child writes its site before any run folder), else
        a run reading `running` whose engine.pid is a live engine (a CLI run, or one a restart left)."""
        for run_id in _call_ids(self.runs_root / QUICKSTART_DIR):
            self._issued_ids.add(run_id)                   # seen: never this console's id (P3-RUNID-1)
            paths = call_paths(self.runs_root, run_id)
            pid = _read_pid(paths.pid)
            if pid is not None and self._is_engine(pid, record=paths.start):
                return {"site": self._site_by_pid(run_id, pid), "run_id": run_id, "here": False}
        for run_dir in self._run_dirs():
            pid = _read_pid(run_dir / "engine.pid")
            if pid is None or not self._is_engine(pid, record=run_dir / "engine.start"):
                continue
            state = self._load(run_dir)
            if state is not None and state.state == "running":
                return {"site": run_dir.parent.name, "run_id": run_dir.name, "here": False}
        return None

    @staticmethod
    def _engine_identity(pid: int, *, record: Path | None) -> bool | None:
        """Whether a live pid is the engine, by the one identity check there is (M5), three ways: True (its argv is the
        engine's), False (a pid recycled after a reboot, or gone), or None (NEXT 468 r1 Minor A: the pid is alive but its
        argv cannot be read — a file that is not ours — so the engine cannot be told from one). None is "cannot tell", and
        no caller takes it for a dead engine (round 2, pen ruling 1): the Stop paths keep their refusal, `recover` leaves
        the run as it was and `status` says `running`, as main left a live pid. A live pid whose cmdline reads empty is mid-exec, in NEXT 324's window
        (`Popen` returns before the kernel lays out argv): it is looked at again a bounded number of times
        (`ENGINE_ARGV_LOOKS`), and then taken as an engine — a start in doubt is refused, never allowed (NEXT 246b). The
        /proc cmdline reader says None on macOS (no procfs), where the end-of-file block binds `_proc_argv` to the kernel's
        read: an unreadable cmdline falls back to that argv, so the rule sees the engine there too (MF1). csec F8: `record`,
        the start record beside the pid file read (None: there is none), proves a reused pid no engine (`_pid_reused`)."""
        if not _pid_alive(pid):
            return False
        if record is not None and _pid_reused(pid, record):
            return False
        for look in range(ENGINE_ARGV_LOOKS):
            cmdline = _proc_cmdline(pid)              # one read per look: never args and a second read
            if cmdline is None:
                argv = _proc_argv(pid)                # macOS: the kernel's argv (darwinproc)
                return None if argv is None else quickstart_launch.is_engine_argv(argv)
            if cmdline != b"":
                argv = _argv_parts(cmdline)
                return bool(argv) and quickstart_launch.is_engine_argv(argv)
            if not _argv_pending(pid, cmdline):
                return False               # empty but provably not mid-exec (a zombie, gone, no exe link)
            if look + 1 < ENGINE_ARGV_LOOKS:
                time.sleep(ENGINE_ARGV_LOOK_WAIT)
        return True                        # still mid-exec after the bound: cannot tell, so refuse

    @staticmethod
    def _is_engine(pid: int, *, record: Path | None) -> bool:
        """`_engine_identity` as the one-layer callers read it: True only when it is certainly the engine; an
        unreadable argv (None there) is no engine here, as it always was (NEXT 468 r1 Minor A)."""
        return ScanManager._engine_identity(pid, record=record) is True

    def _site_by_pid(self, run_id: str, pid: int | None) -> str | None:
        """The site whose `<run_id>/engine.pid` is that pid (C1: the engine writes its own pid there,
        cli.py:611), so a same-second run id in another site never makes a second match."""
        if pid is None:
            return None
        try:
            sites = sorted(d.name for d in self.runs_root.iterdir() if NAME_RE.fullmatch(d.name))
        except OSError:
            return None
        return next((s for s in sites if _read_pid(self.runs_root / s / run_id / "engine.pid") == pid), None)

    def _site_from_answer(self, run_id: str, obj: dict | None) -> str | None:
        """The site of the run folder the answer's `run_dir` names, when it is runs_root/<site>/<run_id>."""
        run_dir = obj.get("run_dir") if isinstance(obj, dict) else None
        if not isinstance(run_dir, str):
            return None
        path = Path(run_dir)
        site = path.parent.name
        if path.name != run_id or not NAME_RE.fullmatch(site):
            return None
        try:
            here = path.parent.parent.resolve() == self.runs_root.resolve()
        except (OSError, RuntimeError):
            return None
        return site if here and (self.runs_root / site / run_id).is_dir() else None

    def _resolve_slot_site_locked(self, slot: dict) -> None:
        """The quickstart slot's site, found once: the folder whose engine.pid is the child's (C1),
        cached in the slot, which also remembers where its log moved to."""
        site = self._settle_call(slot["run_id"], child_dead=False, pid=slot["proc"].pid)
        if site is not None:
            slot["site"] = site
            slot["log"] = self.runs_root / site / f".{slot['run_id']}.engine.log"

    def _held_or_current(self, run_id: str) -> bool:
        held = self.last_answer
        return ((isinstance(held, dict) and held.get("run_id") == run_id)
                or (self._active is not None and self._active["run_id"] == run_id))

    def _settle_call(self, run_id: str, *, child_dead: bool, pid: int | None = None,
                     answer: dict | None = None, site: str | None = None,
                     match_pid: bool = True) -> str | None:
        """Put one call's files where they belong, and return the site of its run folder or None
        (M2). The folder is found by the pid match (`pid`, else the call's marker) or, once the child
        is gone, by the answer's `run_dir`. When there is one, the log moves to the classic
        runs/<site>/.<run_id>.engine.log (os.replace: a running child's fd follows the inode), and
        that is all that happens while the child lives (M1: its stdout is still open on the answer
        file; deleting it would orphan the `ran` written into it). With `child_dead`, the answer and
        the marker go, and with no run folder the log goes too, unless it is the held or current
        call's. So a real run's log is never deleted and a live child's answer is never removed.
        `site`: the caller already knows it; `match_pid` False: no pid match (a reaped pid)."""
        paths = call_paths(self.runs_root, run_id)
        if site is None and match_pid:
            site = self._site_by_pid(run_id, pid if pid is not None else _read_pid(paths.pid))
        if site is None and child_dead:
            site = self._site_from_answer(run_id, answer if answer is not None else _read_answer(paths.answer))
        if site is not None and paths.log.exists():
            try:
                os.replace(paths.log, self.runs_root / site / f".{run_id}.engine.log")
            except OSError as exc:
                LOG.warning("quickstart call %s: could not move its log into %s: %s", run_id, site, exc)
        if child_dead:
            _unlink(paths.answer)
            _unlink(paths.pid)
            _unlink(paths.start)                           # csec F8 M2: never outlives its call
            if site is None and not self._held_or_current(run_id):
                _unlink(paths.log)
        return site

    def _prune_calls_locked(self) -> None:
        """Settle every call in .quickstart/ but the held and the current one: a call whose child
        is gone (`_call_is_gone`) has its files settled for good; a live one, or one whose command
        line cannot be read (MINOR-2), only has its log moved once its run folder exists. So an
        ask's or a refusal's raw output (client addresses) never outlives the next call, and a
        run's log is never lost (M2, M6)."""
        for run_id in _call_ids(self.runs_root / QUICKSTART_DIR):
            self._issued_ids.add(run_id)                   # seen or pruned: never issued (P3-RUNID-1)
            if self._held_or_current(run_id):
                continue
            paths = call_paths(self.runs_root, run_id)
            pid = _read_pid(paths.pid)
            self._settle_call(run_id, child_dead=self._call_is_gone(pid, record=paths.start), pid=pid)

    @staticmethod
    def _call_is_gone(pid: int | None, *, record: Path | None) -> bool:
        """Whether a call's child is gone, so its files may be deleted: no marker, a pid that is not
        alive, or a command line that is read and is not an engine. A command line that cannot be
        read proves nothing, and never leads to a delete (MINOR-2); it still refuses no start (M5). csec F8: a pid its
        start record proves reused (`_pid_reused`) is gone too."""
        if pid is None or not _pid_alive(pid):
            return True
        if record is not None and _pid_reused(pid, record):
            return True
        argv = _proc_argv(pid)
        return argv is not None and not quickstart_launch.is_engine_argv(argv)

    def _run_dir(self, site, run_id) -> Path | None:
        """runs_root/<site>/<run id>, but only for names that cannot climb or smuggle: the engine's
        `run_id_ok` (ASCII, at most RUN_ID_MAX), like every other console route (NEXT 74)."""
        if not (isinstance(site, str) and NAME_RE.fullmatch(site)
                and isinstance(run_id, str) and run_id_ok(run_id)):
            return None
        return self.runs_root / site / run_id

    def _run_dirs(self, site: str | None = None) -> list[Path]:
        """Every run folder, of one site or all: `<runs_root>/<site>/<run_id>` where the site's name passes NAME_RE and the
        run's RUN_ID_RE, and both are real folders (lstat: SAFETY NEXT 187 b S2, a symlinked site or run folder is never
        walked, so nothing outside runs/ is read, killed or unlinked, and no bad name reaches a refusal). A folder that
        cannot be listed is skipped."""
        def real_dir(path: Path) -> bool:
            try:
                return stat.S_ISDIR(os.lstat(path).st_mode)
            except OSError:
                return False

        def listed(path: Path) -> list[Path]:
            try:
                return list(path.iterdir())
            except OSError:
                return []
        if site is not None:
            if not (isinstance(site, str) and NAME_RE.fullmatch(site)):
                return []
            bases = [self.runs_root / site]
        else:
            bases = [d for d in listed(self.runs_root) if NAME_RE.fullmatch(d.name)]
        return [folder for base in bases if real_dir(base) for folder in listed(base)
                if RUN_ID_RE.fullmatch(folder.name) and real_dir(folder)]

    @staticmethod
    def _load(run_dir: Path) -> RunState | None:
        try:
            return RunState.load(run_dir)
        except (OSError, ValueError, KeyError, TypeError):     # junk, half-written, newer version
            return None

    def _load_quiet(self, run_dir: Path) -> RunState | None:
        """`_load` for the stop path: None for anything run.json is, a shape `_load` lets raise
        included (`stages: []` is an AttributeError), so a junk run.json never aborts a kill (xhigh
        M-1). `status` keeps `_load`, whose raise the feed reports by class."""
        try:
            return self._load(run_dir)
        except Exception:  # noqa: BLE001  # broad: any RunState failure is None; a junk run.json never aborts a kill
            LOG.warning("run %s: run.json unreadable on the stop path", run_dir.name)
            return None

    def _engine_alive(self, site: str, run_id: str, run_dir: Path) -> bool:
        """Whether this run's engine is not provably dead (NEXT 468 round 2, pen ruling 1): our own child, a live engine,
        or a pid whose identity cannot be told. Only identity False — a dead or recycled pid — reads `interrupted` in
        `status`, exactly as main left a live pid."""
        if self.active() == (site, run_id):
            return True                                    # our own child, reaped by our watcher
        alive, _unreadable, unknown = self._engine_pid_state(run_dir)
        return alive or unknown

    @staticmethod
    def _engine_pid_state(run_dir: Path) -> tuple[bool, bool, bool]:
        """One S1 read answers all three (NEXT 468 r1 n3): `(alive, unreadable, unknown)` — engine.pid names a live engine
        (`_engine_identity` is True); the file is there but cannot be read; or whether it is the engine cannot be told. That
        last is a live pid whose argv cannot be read (r1 Minor A), or a pid that can only be junk: 1 or lower, this
        console's own or its parent's (round 2 nit 4, as SAFETY NEXT 187 b S3's `_engine_gone` reads them). Only identity
        False — a dead pid, a recycled one — is a dead engine (round 2, pen ruling 1): no caller takes "cannot tell" for a
        dead engine, so `recover` leaves the run as it was and `status` says `running`, as main left a live pid. No pid file,
        or a line that names no pid: `(False, False, False)`, nothing proving an engine lives. Under the start lock, as
        every engine.pid read is; this is the one read every engine.pid question makes."""
        pid, unreadable = _read_engine_pid(run_dir)
        if unreadable or pid is None:
            return False, unreadable, False
        if pid <= 1 or pid in (os.getpid(), os.getppid()):   # S3: init or this console is never its engine: cannot tell
            return False, False, True
        identity = ScanManager._engine_identity(pid, record=run_dir / "engine.start")
        return identity is True, False, identity is None

    def _mark_stopped(self, run_dir: Path, reason: str) -> bool:
        """After a forced kill, or an engine that died without writing anything, say here what its
        run looks like; False when there was no running run in there to stop."""
        with self._state_write:                            # NEXT 383: one read-modify-write of run.json at a time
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
# NEXT 190 a's member scan (`_proc_pids`, `_stat_group`: group, session and starttime from /proc) is a
# procfs listing with no macOS counterpart here, so that host keeps the leader-only check; the fail-closed
# member rule adds no liveness there and never signals anything.
# Bound here, at the end, so every line above stays where the notes that cite it say it is.
if sys.platform == "darwin":
    from app.darwinproc import proc_argv as _proc_argv  # noqa: E402,F811
    from app.darwinproc import proc_exe as _proc_exe  # noqa: E402,F811
