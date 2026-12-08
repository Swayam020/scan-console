"""NEXT 624c2: the self-fix classifier and its records (self-fixing scans spec §3.1, §4, §6, §8).

The pipeline wraps its guard in `Observer`. The observer notes the call's own log size, delegates to
`Guard.call`, and hands the outcome (the exit code, or the exception) to a `Classifier` after the call
has ended. Only `Guard.call` is intercepted; every other attribute goes straight to the guard, so a
stage, the budget and the listener see exactly the guard they saw before.

`Classifier` reads the tool's own output for signals (§4.1), keeps the per-family congestion windows
(§4.6), the burst window (§4.5), the per-device streak, the host-cut tables and the `cut_short` set,
and writes the run.json record of §8. In mode `record` (the only mode that runs until 624d) it calls
no guard door: a slow-down or a quiet mark is simulated in its own tables, the row says `acted:
false`, and nothing a stage sends changes. A door is called only in mode `on` (624d; site load still
refuses `on`).

Reading rules (§4.1): bytes from the call's own start offset, opened as `Guard._read_regular` opens
them (no symlink, a regular file only), decoded with errors="replace", split on "\\n" only, one line
parsed at a time. A nuclei or nmap row counts only for a socket or address the call itself asked. A
signal from a call that named several addresses counts in the congestion window only: it never cuts a
host's rate or quiets a device (§4.1 M1). Anything unattributable is counted and acts on nothing.

An observer failure never changes a call's result: the pre-read is best effort (any error means "size
unknown, no signals") and the classifier's own error is recorded once as `observer: stopped: <type>`;
no fix follows it. The classifier holds its own lock and never one of the guard's (`_self_fix_lock`
stays a leaf, C5), and it never runs inside `Guard.call`.
"""
from collections import Counter, deque
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import threading
from urllib.parse import urlsplit

from scanengine import giveups
from scanengine.grammar import InputRefused, Refused
from scanengine.guard import (CUT_FAMILIES, FAMILY_KEYS, NETWORK_SIGNALS, SELF_FIX_STAGES,
                              SELF_FIX_WHY, QuietRefused, Stopped, WindowEnded)
from scanengine.intensity import KEYS, Intensity, slots_of
from scanengine.parsers import parse_ssh_audit

MODES = ("off", "record", "on")
WINDOW_CALLS = 20                 # §4.6: a family's window is its last 20 finished calls
CONGESTED_SIGNALS = 6             # §4.6: 30% of the window
CONGESTED_DEVICES = 5             # §4.6
QUIET_BURST = 3                   # §4.5: quiet marks within one window
FIX_FLOOR_S = 300                 # §6: the allowance's floor
FIX_SHARE = 25                    # §6: 25% of the stage's estimate
MAX_ACTIONS = 200                 # §5/§8: then a count
READ_CAP = 4 * 1024 * 1024        # pen R2a: the most of one call's own log a reader takes
BLOCK_STATUS = (403, 406, 429, 503)
BLOCK_DEVICES = 5                 # §4.8: same block page on 5+ devices
SILENT_CALLS = 10                 # §4.8: went_silent over the last 10 calls
SILENT_DEVICES = 5
SLOW_TOOLS = ("nuclei", "httpx", "nmap", "testssl", "ssh-audit")
NO_PROBE_STAGES = ("wazuh",)      # pipeline.NO_PROBE_STAGES: never probes a host, so it loses no "not checked" row
TOOL_FAMILY = {"nuclei": "web", "httpx": "web", "naabu": "port", "nmap": "port"}
DEFAULT_PORT = {"http": 80, "https": 443}
CLASS_ORDER = ("INPUT", "TOOL", "CONGESTION", "DEVICE", "BLOCK")
# the option values that are never a target address
_NON_TARGET_OPTIONS = ("-iL", "--exclude", "--excludefile", "-o", "-oX", "-oN", "-oG", "--script",
                       "-p", "--max-rate", "-rl", "-c", "--rate", "--ip")


def _intensity_dict(intensity) -> dict:
    """The guard's values as run.json holds them: every intensity key, no preset bookkeeping."""
    if isinstance(intensity, Intensity):
        return {key: getattr(intensity, key) for key in KEYS}
    if isinstance(intensity, dict):
        return {key: intensity.get(key) for key in KEYS}
    return {}


def _canon_ip(text):
    """A canonical IPv4 string, else None (never invents an address)."""
    if type(text) is not str:
        return None
    try:
        addr = ipaddress.IPv4Address(text)
    except (ipaddress.AddressValueError, ValueError):
        return None
    return str(addr) if str(addr) == text else None


def _socket(url: str):
    """The (address, port) a -u URL asks, or None (web._socket's rule)."""
    try:
        parts = urlsplit(url)
        port = parts.port or DEFAULT_PORT.get(parts.scheme)
    except ValueError:
        return None
    return (parts.hostname, port) if parts.hostname and port else None


def _asked_urls(args) -> list[str]:
    return [args[i + 1] for i in range(len(args) - 1) if args[i] == "-u"]


def _asked_ips(args) -> set[str]:
    """The literal IPv4 addresses among a call's arguments (a value of a non-target option is skipped)."""
    out, skip = set(), False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg in _NON_TARGET_OPTIONS:
            skip = True
            continue
        ip = _canon_ip(arg)
        if ip is None:
            # testssl's plain target is the final `ip:port` token (tls._single_argv)
            host, sep, port = arg.rpartition(":")
            if sep and port.isdigit() and 0 < int(port) <= 65535:
                ip = _canon_ip(host)
        if ip is not None:
            out.add(ip)
    return out


def _arg_value(args, name: str):
    for i in range(len(args) - 1):
        if args[i] == name:
            return args[i + 1]
    return None


def _read_regular(path: Path) -> bytes:
    """`Guard._read_regular`'s rule: no symlink, a regular file only, opened without blocking."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError(f"not a regular file: {path.name}")
        return handle.read()


def _read_regular_since(path: Path, offset: int, cap: int) -> tuple[bytes, bool]:
    """The same rules, from `offset` and at most `cap` bytes; the flag says more bytes followed."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"not a regular file: {path.name}")
        start = offset if 0 <= offset <= info.st_size else 0
        handle.seek(start)
        data = handle.read(cap)
        return data, start + len(data) < info.st_size


def _exit_kind(tool: str, rc, single: bool):
    """§4.1's per-tool exit rule: "exit" (a TOOL fault), "no_answer", or None (a result or a normal end)."""
    if type(rc) is not int:
        return None
    if tool in ("nuclei", "httpx", "naabu", "nmap"):
        return "exit" if rc != 0 else None
    if tool == "testssl":
        if rc == 246 and single:
            return "no_answer"
        if rc >= 240 and rc not in (245, 246):
            return "exit"
        return None
    return None                     # ssh-audit, nxc, ping, arp-scan, any other: its exit is a result


def fix_until(stage_start, window_left=None, budget_left=None):
    """§6: the stage's one fix deadline, or None when neither limit is known. It can only shorten a call:
    stage start + min(window_left, budget_s - used). A bool is not a duration; a negative limit puts the
    deadline in the past, so every fix call fails closed."""
    limits = [x for x in (window_left, budget_left) if type(x) in (int, float)]
    return stage_start + min(limits) if limits else None


def allowance(estimate_s) -> int:
    """§6: max(300 s, 25% of the stage's estimate); 300 s when the estimate is None ("not judged")."""
    if type(estimate_s) is not int or estimate_s < 0:
        return FIX_FLOOR_S
    return max(FIX_FLOOR_S, estimate_s * FIX_SHARE // 100)


def _now_text(clock) -> str:
    try:
        return clock().strftime("%H:%M")
    except Exception:               # broad: a clock a test broke must not fail a call
        return ""


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


class Classifier:
    """One run's classifier. Every entry point takes its own lock, so 32 observing threads number their
    rows without gaps and no two write the same table at once (test 17)."""

    @classmethod
    def open(cls, guard, tools, run_dir):
        """The classifier for a run, or None when one cannot be built: self-fix must never fail a run."""
        try:
            return cls(guard, tools, run_dir, mode="record")
        except Exception:  # broad: fail closed: no record is safer than a broken run
            return None

    def __init__(self, guard, tools, run_dir, *, mode: str = "record", clock=None):
        self._guard = guard
        self._tools = tools if isinstance(tools, dict) else {}
        self._run_dir = Path(run_dir)
        self.mode = mode if mode in ("record", "on") else "record"
        self._clock = clock or (lambda: datetime.now().astimezone())
        self.stage = ""
        self._lock = threading.Lock()
        self._closed = False
        self._error = None
        self._start_intensity = guard.current_intensity() if callable(getattr(guard, "current_intensity", None)) else None
        self.start = _intensity_dict(self._start_intensity)
        self._current = dict(self.start)
        self.end = dict(self.start)
        self._family_cuts = dict.fromkeys(CUT_FAMILIES, 0)
        self._last_cut = dict.fromkeys(CUT_FAMILIES, -10 ** 9)
        self._host_cuts: dict[str, int] = {}
        self._dev: dict[str, dict] = {}
        self._quiet: dict[str, dict] = {}
        self.quiet_ips: set[str] = set()
        self._cut_short: set[str] = set()
        self._not_checked: list[dict] = []
        self._seen_not_checked: set = set()
        self._observed: list[dict] = []
        self._observed_keys: set = set()
        self._unattributed = 0
        self._actions: list[dict] = []
        self._dropped = 0
        self._calls = 0
        self._window = {family: deque(maxlen=WINDOW_CALLS) for family in CUT_FAMILIES}
        self._marks: deque = deque(maxlen=WINDOW_CALLS)       # (call index, ip) of every quiet mark
        self._quiet_block_until = -1                          # §4.5 burst: no marks for 20 calls
        self._hash_devices: dict[str, set] = {}
        self._not_available: dict[str, str] = {}
        self._devices: dict[str, list[str]] | None = None      # MAC -> its addresses, read once (C3)

    # --- the observer's two entry points -----------------------------------------------------------
    def start_stage(self, name: str) -> None:
        with self._lock:
            self.stage = name if type(name) is str else ""

    def observe_failed(self, exc: BaseException) -> None:
        """§3.1: the classifier raised; record it once and stop fixing for the run. The call's own result
        was already settled by the observer."""
        with self._lock:
            if not self._closed:
                self._closed, self._error = True, f"stopped: {type(exc).__name__}"

    def after(self, tool, args, path, size, rc, exc) -> None:
        """Classify one finished call (its exit code, or the exception it raised). Never raises."""
        with self._lock:
            if self._closed:
                return
            self._calls += 1
            call = self._signals(tool, args, path, size, rc, exc)
            if call is None:
                return
            self._feed_window(call)
            self._act(call)
            self._burst(call)
            self._blocks(call)

    def note_not_checked(self, stage: str, rows) -> None:
        """§8: fold a stage's left-out rows into the record, with the stage name; a row is kept only with a
        fixed why word and an address-shaped item, and duplicates are dropped. A stage that never probes
        (NO_PROBE_STAGES) loses no check, so it writes no row."""
        if stage in NO_PROBE_STAGES:
            return
        with self._lock:
            for row in rows or []:
                if not isinstance(row, dict):
                    continue
                item, why = row.get("item"), row.get("why")
                if not isinstance(item, str) or _canon_ip(item) is None or why not in SELF_FIX_WHY:
                    continue
                key = (stage, item, why)
                if key in self._seen_not_checked:
                    continue
                self._seen_not_checked.add(key)
                self._not_checked.append({"stage": stage, "item": item, "why": why})

    def raise_path_rows(self, stage: str) -> list[dict]:
        """C4: a stage that raised (other than versions) lost the rows its filters would have written. The
        classifier can still say which addresses were already quiet when the stage began, from its own
        quiet record; those rows are derived here and never let a probe through (records only)."""
        if stage == "versions" or stage in NO_PROBE_STAGES or stage not in SELF_FIX_STAGES:
            return []
        here = SELF_FIX_STAGES.index(stage)
        with self._lock:
            return [{"stage": stage, "item": ip, "why": "quiet"} for ip in sorted(self.quiet_ips)
                    if self._quiet[ip].get("stage") in SELF_FIX_STAGES
                    and SELF_FIX_STAGES.index(self._quiet[ip]["stage"]) < here]

    def fold(self, name: str, counts: dict, state: str) -> None:
        """The pipeline's per-stage record call: the stage's quiet rows, the raise-path rows of C4 (never
        versions) and the ports stage's observed `filtered_after_open`. Never raises (C6: fragile's own rows
        stay out; the stage list is not widened)."""
        try:
            if name != "fragile":
                self.note_not_checked(name, (counts or {}).get("not_checked"))
            if state in ("failed", "stopped") and self.mode == "on":
                # MINOR-3: only an acted run marks addresses quiet; under `record` the stage did probe them
                self.note_not_checked(name, self.raise_path_rows(name))
            if name == "ports":
                self.observe_ports()
        except Exception:  # broad: a record must never change or fail a stage
            pass

    def observe_ports(self) -> None:
        """§4.8 `filtered_after_open`: after the ports stage, ports nmap saw filtered on at least half of
        what naabu found open, on 5 or more hosts. Read from ports.json + filtered.json; observed only."""
        try:
            ports = json.loads((self._run_dir / "ports.json").read_text(encoding="utf-8"))
            filtered = json.loads((self._run_dir / "filtered.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(ports, dict) or not isinstance(filtered, dict):
            return
        hits = 0
        for ip, rows in filtered.items():
            if not isinstance(ip, str) or not isinstance(rows, list) or not rows:
                continue
            opened = ports.get(ip)
            open_n = len(opened) if isinstance(opened, list) else 0
            if len(rows) / (len(rows) + open_n) >= 0.5:
                hits += 1
        if hits >= BLOCK_DEVICES:
            with self._lock:
                self._observe("BLOCK", "filtered_after_open")

    def current(self):
        """The guard's values as this classifier has simulated them, as an Intensity for the budget's next
        estimate; None when the guard could not report its opening values. Never raises."""
        if self._start_intensity is None:
            return None
        try:
            values = {key: self._current.get(key) for key in KEYS}
            if any(type(value) is not int for value in values.values()):
                return None
            preset = getattr(self._start_intensity, "preset", None) or "today"
            return Intensity(preset=preset, **values)
        except (TypeError, ValueError):
            return None

    def finish(self) -> dict:
        """§8's run.json `self_fix`. Called once, after the scan stages; the end values are the guard's."""
        with self._lock:
            current = self._guard.current_intensity() if callable(getattr(self._guard, "current_intensity", None)) else None
            self.end = _intensity_dict(current) if current is not None else dict(self._current)
            record = {"mode": self.mode, "start": dict(self.start), "end": dict(self.end),
                      "quiet": {ip: dict(entry) for ip, entry in self._quiet.items()},
                      "host_cuts": dict(self._host_cuts), "cut_short": sorted(self._cut_short),
                      "not_checked": list(self._not_checked), "observed": list(self._observed),
                      "unattributed": self._unattributed,
                      "observer": self._error or "ok", "actions": list(self._actions)}
            if self._dropped:
                record["actions_dropped"] = self._dropped
            if self._not_available:
                record["not_available"] = dict(self._not_available)
            return record

    # --- reading the call's outcome (§4.1) ---------------------------------------------------------
    def _signals(self, tool, args, path, size, rc, exc):
        """One call's signals, or None for a call the run is ending on (Stopped / WindowEnded)."""
        if not isinstance(tool, str):
            return None
        urls = _asked_urls(args) if tool in ("nuclei", "httpx") else []
        ips = _asked_ips(args)
        for url in urls:
            sock = _socket(url)
            if sock and _canon_ip(sock[0]):
                ips.add(sock[0])
        single = len(ips) == 1
        call = {"tool": tool, "family": TOOL_FAMILY.get(tool), "ips": ips, "single": single,
                "one": next(iter(ips)) if single else None, "signals": Counter(), "signal_ips": {},
                "timeout": False, "clean": None, "unread": False}
        if exc is not None:
            return self._from_exception(call, tool, exc)
        kind = _exit_kind(tool, rc, single)
        if kind == "exit":
            self._row("TOOL", "tool_fault", ip=call["one"])
            return call
        if kind == "no_answer":
            self._add(call, "no_answer", call["one"])
            return call
        if tool == "nuclei":
            self._nuclei(call, path, size, urls)
        elif tool == "nmap":
            self._nmap(call, path, size)
        elif tool == "httpx":
            self._httpx(call, args, urls, rc)
        elif tool == "ssh-audit" and single:
            since = self._since(path, size)
            if since is None:
                call["unread"] = True
            elif parse_ssh_audit(since) is not None:
                call["clean"] = call["one"]
        if not call["signals"] and not call["unread"] and single \
                and tool in ("nuclei", "httpx", "naabu", "nmap", "testssl"):
            call["clean"] = call["one"]
        return call

    def _from_exception(self, call, tool, exc):
        if isinstance(exc, (Stopped, WindowEnded)):
            return None                              # §4.1: the run is ending; ignored
        if isinstance(exc, QuietRefused):
            self._observe("INPUT", "quiet_refused")
        elif isinstance(exc, InputRefused):
            self._observe("INPUT", "input_refused")
        elif isinstance(exc, Refused):
            self._observe("INPUT", "refused")
        elif isinstance(exc, subprocess.TimeoutExpired):
            if tool in SLOW_TOOLS:
                call["timeout"] = True
                if call["single"]:
                    self._add(call, "slow", call["one"])
                else:
                    call["signals"]["slow"] += 1     # §4.1: a multi-address timeout feeds the window only
        else:
            self._observe("TOOL", "unknown")
        return call

    def _version_words(self, tool: str):
        """§4.1: a nuclei or nmap signal exists only under a version the give-up reader checked; else its
        words ("not checked for this version (...)") and no signal."""
        entry = self._tools.get(tool)
        version = entry.get("version") if isinstance(entry, dict) else getattr(entry, "version", None)
        words = giveups.version_check(tool, version)
        if words:
            self._not_available[tool] = words
        return words

    def _since(self, path, size) -> str | None:
        """The text the call appended to its own log, from the pre-read offset (§4.1's reading rules), or
        None when the log could not be read whole. At most READ_CAP bytes are taken; a slice past the cap
        is recorded once and acts on nothing. None is "unknown", never a clean call (MINOR-1): a call whose
        log could not be read whole is never marked clean, so it cannot reset the device's streak."""
        if path is None:
            return None                               # MUST-1: the pre-read's log_path raised; not "no log"
        try:
            data, truncated = _read_regular_since(Path(path), size if type(size) is int else 0, READ_CAP)
        except (OSError, TypeError):
            return None
        if truncated:
            self._observe("TOOL", "truncated")
            return None
        return data.decode("utf-8", "replace")

    def _nuclei(self, call, path, size, urls) -> None:
        if self._version_words("nuclei"):
            call["unread"] = True                     # MINOR-2: an unchecked version read nothing
            return
        asked = {sock for url in urls if (sock := _socket(url)) and sock[1] is not None}
        since = self._since(path, size)
        if since is None:
            call["unread"] = True                     # MINOR-1: an unread log is never a clean call
            return
        for line in since.split("\n"):
            if "Skipped" not in line:
                continue
            try:
                rows = giveups.parse_nuclei_rows(line)
            except ValueError:
                rows = []
            if not rows:
                self._unattributed += 1           # a "\r"-led or unreadable line acts on nothing
                continue
            for host, port, _times in rows:
                ip = _canon_ip(host)
                if port is not None and (host, port) in asked and ip is not None:
                    self._add(call, "no_answer", ip)      # window only unless the call named one address
                else:
                    self._unattributed += 1

    def _nmap(self, call, path, size) -> None:
        if self._version_words("nmap"):
            call["unread"] = True                     # MINOR-2: an unchecked version read nothing
            return
        seen: set = set()
        since = self._since(path, size)
        if since is None:
            call["unread"] = True                     # MINOR-1: an unread log is never a clean call
            return
        for line in giveups.last_attempt(since).split("\n"):
            for host, _cap in giveups.parse_nmap_rows(line):
                ip = _canon_ip(host)
                if ip in call["ips"]:
                    key = ip if call["single"] else None
                    if key not in seen:
                        seen.add(key)
                        self._add(call, "lossy", ip)
                else:
                    self._unattributed += 1

    def _httpx(self, call, args, urls, rc) -> None:
        if rc is None:
            call["unread"] = True                    # MINOR-2: no exit code: the call did not finish normally
            return                                   # no read
        asked = set()
        for url in urls:
            sock = _socket(url)
            ip = _canon_ip(sock[0]) if sock else None
            if ip is not None:
                asked.add((urlsplit(url).scheme, ip, sock[1]))
        out = _arg_value(args, "-o")
        if not out:
            call["unread"] = True                    # MINOR-2: no -o, no log to read whole
            return
        try:
            root = self._run_dir.resolve()
            path = (self._run_dir / out).resolve()
        except (OSError, RuntimeError):
            call["unread"] = True                    # MINOR-2: the -o path could not be resolved
            return
        if path == root or not path.is_relative_to(root):
            call["unread"] = True                    # MINOR-2: an -o outside the run folder is not read
            return                                   # PEN-M2: never read outside the run folder
        try:
            data = _read_regular(path)
        except (OSError, TypeError):
            call["unread"] = True                    # MINOR-2: the -o file could not be read whole
            return
        for line in data.decode("utf-8", "replace").split("\n"):
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                self._httpx_row(call, obj, asked)

    def _httpx_row(self, call, obj, asked) -> None:
        url = obj.get("url") if isinstance(obj.get("url"), str) else ""
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        host = obj.get("host") if isinstance(obj.get("host"), str) else ""
        scheme = obj.get("scheme") if obj.get("scheme") in ("http", "https") else ""
        if not scheme:
            scheme = parts.scheme
        ip = _canon_ip(host) or _canon_ip(parts.hostname or "")
        port = obj.get("port")
        if type(port) is not int:
            try:
                port = parts.port or DEFAULT_PORT.get(scheme)
            except ValueError:
                port = None
        status = obj.get("status_code")
        if status == 429:
            if ip is not None and (scheme, ip, port) in asked:
                self._add(call, "limited", ip)            # window only unless the call named one address
            else:
                self._unattributed += 1
        hashed = obj.get("hash")
        body = hashed.get("body_sha256") if isinstance(hashed, dict) else None
        if status in BLOCK_STATUS and isinstance(body, str) and ip is not None:
            self._hash_devices.setdefault(body, set()).add(ip)

    def _add(self, call, signal: str, ip) -> None:
        call["signals"][signal] += 1
        if ip is not None:
            call["signal_ips"].setdefault(signal, set()).add(ip)

    # --- §4.6 windows, §4.5 device rule and burst ------------------------------------------------
    def _feed_window(self, call) -> None:
        family = call["family"]
        if family not in CUT_FAMILIES:
            return
        ips = set()
        for got in call["signal_ips"].values():
            ips |= got
        self._window[family].append({"signals": Counter(call["signals"]), "ips": ips})
        if self._family_cuts[family] < 2 and self._congested(family):
            tally = Counter()
            for entry in self._window[family]:
                tally.update(entry["signals"])
            self._cut_family(family, self._first_signal(tally), changes_tally=tally, class_="CONGESTION")

    def _congested(self, family: str) -> bool:
        entries = list(self._window[family])
        bearing = sum(1 for e in entries if e["signals"])
        ips = set()
        for entry in entries:
            ips |= entry["ips"]
        return bearing >= CONGESTED_SIGNALS and len(ips) >= CONGESTED_DEVICES

    @staticmethod
    def _first_signal(tally) -> str:
        for signal in NETWORK_SIGNALS:
            if tally.get(signal):
                return signal
        return NETWORK_SIGNALS[0]

    def _floors(self, family: str) -> dict:
        start = self._start_intensity

        def value(key: str) -> int:
            got = getattr(start, key, None) if start is not None else None
            return got if type(got) is int else 0

        if family == "web":
            return {"web_rps": max(value("web_rps") // 4, slots_of(start, "nuclei") if start else 1, 1),
                    "web_device_rps": max(value("web_device_rps") // 4, 1)}
        return {"port_rate": max(value("port_rate") // 4, slots_of(start, "nmap") if start else 1, 1),
                "port_device_rate": max(value("port_device_rate") // 4, 1)}

    def _cut_family(self, family: str, signal: str, *, changes_tally=None, class_="CONGESTION") -> None:
        """§4.6: one family cut, simulated in `_current` (record mode calls no door). A cut past the limit
        changes nothing; a cut that moves no key writes no row (n1). The window empties after a cut."""
        if self._family_cuts[family] >= 2:
            return
        keys = FAMILY_KEYS[family]
        before = {key: self._current.get(key) or 0 for key in keys}
        floors = self._floors(family)
        self._family_cuts[family] += 1
        after = {key: min(before[key], max(floors[key], before[key] // 2)) for key in keys}
        for key in keys:
            self._current[key] = after[key]
        self._window[family].clear()
        self._last_cut[family] = self._calls
        changed = {key: [before[key], after[key]] for key in keys if after[key] != before[key]}
        if changed:
            self._row(class_, "slowed", family=family, signals=changes_tally,
                      changes=changed, signal=signal)

    def _act(self, call) -> None:
        if not call["signals"]:
            if call["clean"] is not None:
                self._clean(call["clean"])
            return
        if call["timeout"] and not call["single"] and call["family"] in CUT_FAMILIES:
            if self._family_cuts[call["family"]] >= 1:        # C1: timed out during a family cut
                self._cut_short |= call["ips"]
        if not call["single"]:
            return                                           # §4.1 M1: window only
        ip = call["one"]
        network = [signal for signal in NETWORK_SIGNALS if call["signals"].get(signal)]
        if not network or ip is None:
            return
        cut_before = self._host_cuts.get(ip, 0)
        if cut_before >= 1 and (call["timeout"] or call["signals"].get("no_answer")
                                or call["signals"].get("lossy")):
            self._cut_short.add(ip)                          # C1: a cut plus a later timeout or give-up
        if cut_before < 2:
            self._host_cuts[ip] = cut_before + 1
            self._row("DEVICE", "host_slowed", ip=ip, signals=self._counts(call, network),
                      changes={"cuts": [cut_before, cut_before + 1]},
                      signal=self._first_signal(call["signals"]))
        device = self._dev.setdefault(ip, {"streak": Counter(), "quiet": False})
        for signal in network:
            # §4.5: "another socket or another call": two give-up lines for one address in one call
            # (two sockets) are a second no_answer, not one
            device["streak"][signal] += call["signals"][signal]
        if self._quiet_allowed(call["family"]) and not device["quiet"] \
                and self._quiet_ready(device["streak"]):
            self._mark_quiet(ip, call["family"], device["streak"])

    @staticmethod
    def _counts(call, network) -> dict:
        return {signal: call["signals"][signal] for signal in network if call["signals"].get(signal)}

    @staticmethod
    def _quiet_ready(streak) -> bool:
        """§4.5: a second no_answer (another socket or call), or no_answer plus slow, since the last clean."""
        return streak.get("no_answer", 0) >= 2 or (streak.get("no_answer", 0) >= 1 and streak.get("slow", 0) >= 1)

    def _quiet_allowed(self, family) -> bool:
        if self._calls <= self._quiet_block_until:           # §4.5 burst: no marks for 20 calls
            return False
        if family in CUT_FAMILIES:
            if self._congested(family):
                return False                                 # §4.5: at the congestion threshold, host cuts only
            if self._calls - self._last_cut[family] < WINDOW_CALLS:
                return False                                 # §4.5: within 20 calls of a family cut
        return True

    def _clean(self, ip) -> None:
        if ip is not None:
            self._dev.setdefault(ip, {"streak": Counter(), "quiet": False})["streak"] = Counter()

    def _mark_quiet(self, ip: str, family, streak) -> None:
        if ip in self.quiet_ips:
            return
        device = self._dev.setdefault(ip, {"streak": Counter(), "quiet": False})
        device["quiet"] = True
        signals = {"no_answer": streak.get("no_answer", 0), "slow": streak.get("slow", 0)}
        self.quiet_ips.add(ip)
        self._quiet[ip] = {"stage": self.stage, "at": _now_text(self._clock), "cause": "device",
                           "signals": signals}
        self._marks.append((self._calls, ip))
        self._row("DEVICE", "quiet", ip=ip, signals=signals, signal=self._first_signal(streak))
        # C3 (the pen, 624b minor 6): a device with any quiet address gets no deep step on any sibling
        # address, so every address that shares its MAC is quiet too. Siblings do not count toward the
        # burst window: they are the same device, not three separate ones.
        for sibling in self._siblings(ip):
            if sibling in self.quiet_ips:
                continue
            self.quiet_ips.add(sibling)
            self._quiet[sibling] = {"stage": self.stage, "at": _now_text(self._clock), "cause": "device",
                                    "signals": dict(signals), "via": ip}
            self._row("DEVICE", "quiet", ip=sibling, signals=signals, signal=self._first_signal(streak))

    def _siblings(self, ip: str) -> list[str]:
        """The other addresses of ip's device, from hosts.json (one MAC), read once; [] without a MAC."""
        if self._devices is None:
            self._devices = {}
            try:
                hosts = json.loads((self._run_dir / "hosts.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                hosts = []
            for host in hosts if isinstance(hosts, list) else []:
                mac = host.get("mac") if isinstance(host, dict) else None
                other = _canon_ip(host.get("ip")) if isinstance(host, dict) else None
                if isinstance(mac, str) and mac.strip() and other is not None:
                    self._devices.setdefault(mac.strip().lower(), []).append(other)
        return [other for ips in self._devices.values() if ip in ips for other in ips if other != ip]

    def _burst(self, call) -> None:
        """§4.5: 3 quiet marks within the last 20 observed calls (any family, testssl included) -> cause
        link, one family cut on the third mark's family if web/port and a cut is left, then 20 quiet calls."""
        if self._calls <= self._quiet_block_until:
            return
        recent = [(index, ip) for index, ip in self._marks if index > self._calls - WINDOW_CALLS]
        if len({ip for _index, ip in recent}) < QUIET_BURST:
            return
        for _index, ip in recent:
            if ip in self._quiet:
                self._quiet[ip]["cause"] = "link"
        family = call["family"]
        if family in CUT_FAMILIES and self._family_cuts[family] < 2:
            tally = Counter(call["signals"]) or Counter({"no_answer": 1})
            self._cut_family(family, self._first_signal(tally), changes_tally=tally, class_="CONGESTION")
        self._quiet_block_until = self._calls + WINDOW_CALLS

    # --- §4.8 observed-only signals ---------------------------------------------------------------
    def _blocks(self, call) -> None:
        for family in CUT_FAMILIES:
            entries = list(self._window[family])[-SILENT_CALLS:]
            if len(entries) < SILENT_CALLS:
                continue
            if not all(e["signals"].get("no_answer") or e["signals"].get("slow") for e in entries):
                continue
            ips = set()
            for entry in entries:
                ips |= entry["ips"]
            if len(ips) >= SILENT_DEVICES:
                self._observe("BLOCK", "went_silent", family=family)
        for _body, ips in self._hash_devices.items():
            if len(ips) >= BLOCK_DEVICES:
                self._observe("BLOCK", "same_block_page")

    def _observe(self, class_: str, signal: str, **extra) -> None:
        key = (class_, signal, extra.get("family"))
        if key in self._observed_keys:
            return
        self._observed_keys.add(key)
        self._observed.append({"class": class_, "signal": signal, "stage": self.stage,
                               "acted": False, **extra})

    def _row(self, class_: str, action: str, *, ip=None, family=None, signals=None,
             changes=None, signal=None, result=None) -> None:
        if len(self._actions) >= MAX_ACTIONS:
            self._dropped += 1
            return
        row = {"n": len(self._actions) + 1, "at": _now_text(self._clock), "stage": self.stage,
               "class": class_, "action": action, "signals": dict(signals or {}),
               "acted": self.mode == "on"}
        if family is not None:
            row["family"] = family
        if ip is not None:
            row["ip"] = ip
        if signal is not None:
            row["signal"] = signal
        if changes:
            row["changes"] = changes
        if result is not None:
            row["result"] = result
        self._actions.append(row)


class Observer:
    """§3.1: the thin guard proxy. Only `call` is intercepted; every other attribute goes to the guard.
    The pre-read is best effort and the classifier never changes the call's own result."""

    def __init__(self, guard, classifier: Classifier):
        object.__setattr__(self, "_guard", guard)
        object.__setattr__(self, "_classifier", classifier)

    def __getattr__(self, name):
        return getattr(self._guard, name)

    def __setattr__(self, name, value):
        if name in ("_guard", "_classifier"):
            object.__setattr__(self, name, value)
        else:
            setattr(self._guard, name, value)

    def call(self, tool, args, log_name, timeout=None, *, exclusive=False, env_extra=None):
        path = size = None
        try:
            path = self._guard.log_path(log_name)
        except Exception:                            # broad: §3.1, the pre-read is best effort
            path = size = None
        else:
            try:
                size = path.stat().st_size
            except OSError:
                size = 0        # not there yet: the call's whole log is new, so read it from its start
        rc = exc = None
        try:
            rc = self._guard.call(tool, args, log_name, timeout=timeout, exclusive=exclusive,
                                  env_extra=env_extra)
        except BaseException as caught:              # broad: the result re-raises unchanged, abort included
            exc = caught
        try:
            self._classifier.after(tool, args, path, size, rc, exc)
        except Exception as failed:                  # broad: an observer failure never changes the result
            try:
                self._classifier.observe_failed(failed)
            except Exception:                        # broad: and recording it cannot fail the call either
                pass
        if exc is not None:
            raise exc
        return rc


# --- the report's words (§8). Only a record whose mode is `on` ever reaches the client report. ---------
def acted(record) -> bool:
    return isinstance(record, dict) and record.get("mode") == "on"


def _signals_of(value) -> dict | None:
    """A signals mapping of whole counts, else None (NIT-2: a junk field prints nothing and never raises)."""
    if not isinstance(value, dict) or not all(type(v) is int for v in value.values()):
        return None
    return value


def _no_answer(signals) -> bool:
    return any(signals.get(key) for key in ("no_answer", "slow", "lossy"))


def _family_tail(signals) -> str:
    """§8's family trigger clause: no answer, asked to slow down, or both."""
    no_answer, limited = _no_answer(signals), bool(signals.get("limited"))
    if no_answer and limited:
        return "got no answer in time and others asked the scanner to slow down"
    if limited:
        return "asked the scanner to slow down"
    return "got no answer in time"


def _host_clause(signals) -> str:
    """§8's host trigger clause: their checks, they, or both."""
    no_answer, limited = _no_answer(signals), bool(signals.get("limited"))
    if no_answer and limited:
        return "some of their checks got no answer in time and they also asked the scanner to slow down"
    if limited:
        return "they asked the scanner to slow down"
    return "some of their checks got no answer in time"


def _family_sentence(row: dict, key: str, before, after) -> str:
    family = "web" if row.get("family") == "web" else "port"
    scope = "to each device" if key.endswith(("_device_rps", "_device_rate")) else "in total"
    return (f"The scan slowed its {family} checks down at {row.get('at')} because many checks to different "
            f"devices {_family_tail(row.get('signals') or {})}: from at most {before} to {after} requests a "
            f"second {scope}.")


def method_lines(record) -> list[str]:
    """§8's method section, after the speed line: family cuts, host cuts, serialised rounds and retries."""
    if not acted(record):
        return []
    rows = [r for r in record.get("actions") or [] if isinstance(r, dict)]
    out = []
    for row in rows:
        if row.get("action") == "slowed" and row.get("family") in CUT_FAMILIES:
            changes = row.get("changes")
            if (not isinstance(row.get("at"), str) or not isinstance(changes, dict)
                    or _signals_of(row.get("signals")) is None):
                continue                              # NIT-5/NIT-2: never print an unchecked field
            for key, moved in changes.items():
                if (isinstance(moved, list) and len(moved) == 2
                        and type(moved[0]) in (int, float) and type(moved[1]) in (int, float)):
                    out.append(_family_sentence(row, key, moved[0], moved[1]))
    hosts = [r for r in rows if r.get("action") == "host_slowed" and isinstance(r.get("ip"), str)
             and _signals_of(r.get("signals")) is not None]
    if hosts:
        n = len({r["ip"] for r in hosts})
        tally = Counter()
        for row in hosts:
            tally.update(row.get("signals") or {})
        out.append(f"It checked {_plural(n, 'device')} more slowly after {_host_clause(tally)}.")
    serial = [r for r in rows if r.get("action") == "serialised"]
    if serial:
        devices = len({r.get("ip") for r in serial if r.get("ip")})
        out.append(f"It checked the secure (TLS) services of {_plural(devices, 'device')} in smaller rounds, "
                   f"because {'it has' if devices == 1 else 'they have'} more of them than the scan checks "
                   f"together at once.")
    retried = [r for r in rows if r.get("action") == "retried"]
    if retried:
        passed = sum(1 for r in retried if r.get("result") == "recovered")
        out.append(f"{_plural(len(retried), 'check')} failed once and were repeated; "
                   f"{passed} passed when repeated.")
    return out


def gap_lines(record, name_of=None) -> list[str]:
    """§8's "What the scan could not check": quiet devices (device and link causes), cut_short devices and
    the retries that did not happen. Record-only, input_refused and unknown rows never appear here."""
    if not acted(record):
        return []
    name_of = name_of or (lambda ip: ip)
    quiet = record.get("quiet") if isinstance(record.get("quiet"), dict) else {}
    out = []
    for ip, entry in sorted(((ip, e) for ip, e in quiet.items()
                             if isinstance(e, dict) and e.get("cause") != "link"),
                            key=lambda item: str(item[0])):
        if not _canon_ip(ip) or not isinstance(entry.get("stage"), str):
            continue                                  # only a canonical address and a checked stage print
        if isinstance(entry.get("via"), str) and _canon_ip(entry["via"]):
            out.append(f"{name_of(ip)}: not checked after the {entry.get('stage')} step: another address "
                       f"of the same device stopped answering.")
            continue
        signals = entry.get("signals") if isinstance(entry.get("signals"), dict) else {}
        asked, slow = signals.get("no_answer"), signals.get("slow")
        if (asked is not None and type(asked) is not int) or (slow is not None and type(slow) is not int):
            continue                                  # NIT-2: a junk signal record prints nothing and never raises
        asked, slow = asked or 0, slow or 0
        tail = f"so the scan stopped testing it after the {entry.get('stage')} step. Later checks were not run on it."
        if slow:
            out.append(f"{name_of(ip)}: got no answer to {_plural(asked, 'check')} or they timed out, {tail}")
        else:
            out.append(f"{name_of(ip)}: got no answer to {_plural(asked, 'check')}, {tail}")
    links = Counter(e.get("stage") for e in quiet.values()
                    if isinstance(e, dict) and e.get("cause") == "link" and isinstance(e.get("stage"), str))
    for stage, n in sorted(links.items(), key=lambda item: str(item[0])):
        out.append(f"{n} device{' was' if n == 1 else 's were'} not checked after the {stage} step: many devices "
                   f"stopped answering at about the same time; this can also mean the scanner's own connection "
                   f"was struggling.")
    for ip in sorted(ip for ip in record.get("cut_short") or [] if _canon_ip(ip)):
        out.append(f"{name_of(ip)}: not fully checked: the scan stopped testing it early.")
    rows = [r for r in record.get("actions") or [] if isinstance(r, dict)]
    no_time = sum(1 for r in rows if r.get("action") == "not_retried" and r.get("result") == "not checked: no time left")
    failed = sum(1 for r in rows if r.get("action") == "not_retried" and r.get("result") == "failed again")
    if no_time:
        out.append(f"{_plural(no_time, 'check')} {'was' if no_time == 1 else 'were'} not repeated "
                   f"because the scan's time ran out.")
    if failed:
        out.append(f"{_plural(failed, 'check')} failed again when repeated and "
                   f"{'was' if failed == 1 else 'were'} not checked.")
    return out


def gap_ips(record) -> dict:
    """The addresses §7.4 joins to the no-fix words: quiet devices and every item read "not checked" (any
    why word: quiet, no_time, quiet_refused, ...); a cut_short device reads "not fully checked". Only an
    acted record contributes."""
    if not acted(record):
        return {"quiet_ips": [], "cut_short_ips": []}
    quiet = {ip for ip in (record.get("quiet") or {}) if _canon_ip(ip)}
    for row in record.get("not_checked") or []:
        if isinstance(row, dict) and _canon_ip(row.get("item")):
            quiet.add(row["item"])
    return {"quiet_ips": sorted(quiet),
            "cut_short_ips": sorted(ip for ip in record.get("cut_short") or [] if _canon_ip(ip))}
