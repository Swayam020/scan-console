"""`read_host`: the reader's logic, kept apart from its transport.

Everything Windows-facing sits behind the injected `Remote` — the nine calls of the protocol, no
impacket anywhere in this module — so all of it is testable offline against a `FakeRemote` that
answers from a fixture under `tests/fixtures/winreg/` and records every call in order. What that
buys, pinned here: the OS block a real host answers with, including the rewrite Windows 11 needs
because Microsoft left "Windows 10" in `ProductName` at build 22000 and above; the program list
stripped, filtered, deduped and sorted; the RemoteRegistry service started only where it had to be
and put back as it was found, in a `finally` a timeout cannot skip; and a restore that fails being
reported (`restored: false`) instead of raising out of a read that otherwise worked. Synthetic
host, invented programs, RFC 5737 address.
"""
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from helpers import FIXTURES
from scanengine.readers import winreg_inv
from scanengine.readers.winreg_inv import (
    ABSENT,
    ERRORS,
    SERVICE,
    Abort,
    RemoteError,
    read_host,
)

REPO = Path(__file__).resolve().parents[1]
IP, NOW = "192.0.2.20", "2026-11-16T12:00:00+05:30"
NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
ENV_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
WOW = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
# the four service calls, the only ones whose name a host may ever hear
SERVICE_CALLS = ("service_status", "set_start_type", "start_service", "stop_service")

EXPECTED_OS = {"product": "Windows 10 Pro", "display_version": "22H2", "build": 19045,
               "ubr": 6466, "edition": "Professional", "arch": "AMD64",
               "full_build": "10.0.19045.6466"}
# the nameless and the SystemComponent entries gone, the exact repeat dropped, the WOW6432Node
# entry x86, the names stripped, and the whole thing ordered by (name.lower(), version)
EXPECTED_PROGRAMS = [
    {"name": "acme file sync", "version": "2.0.1", "publisher": "Acme Tools", "arch": "x86"},
    {"name": "Widget Toolkit", "version": "3.1.0", "publisher": "Widget Works", "arch": "x64"},
    {"name": "Zebra Backup Agent", "version": "1.2", "publisher": "Zebra Systems", "arch": "x64"},
]


def _norm(path: str) -> str:
    """A key path as the fake stores it: backslashes, no empty parts, no leading HKLM."""
    parts = [p.strip() for p in path.replace("/", "\\").split("\\") if p.strip()]
    if parts and parts[0].lower() == "hklm":
        parts = parts[1:]
    return "\\".join(parts)


class FakeKey:
    """What a successful `open_key` hands back: nothing but the path it stands for."""

    def __init__(self, path):
        self.path = path


class FakeRemote:
    """The fake transport, driven by a fixture dict: `service` is the one service's state,
    `keys` maps a key path to its `subkeys` and `values`, and `fail_error` / `fail_abort` name a
    method each call to that method must fail in that way. Every call is recorded, in order, as
    (method, ...args). A key path the fixture does not hold is a key the host does not have."""

    def __init__(self, fixture: dict):
        # A key's parents exist too, empty: a reader may open the tree one level at a time instead
        # of handing the whole path to HKLM, and both forms must answer the same.
        self.keys: dict[str, dict] = {"": {"subkeys": [], "values": {}}}        # HKLM itself
        for raw, body in fixture.get("keys", {}).items():
            path = _norm(raw)
            self.keys[path] = {"subkeys": list(body.get("subkeys", [])),
                               "values": dict(body.get("values", {}))}
            parts = path.split("\\")
            for i in range(1, len(parts)):
                self.keys.setdefault("\\".join(parts[:i]), {"subkeys": [], "values": {}})
        for child in self.keys:                       # a key's own children answer enum_subkeys
            if "\\" in child:
                head, leaf = child.rsplit("\\", 1)
                kids = self.keys[head]["subkeys"]
                if leaf not in kids:
                    kids.append(leaf)
        self._low = {p.lower(): p for p in self.keys}      # registry paths ignore case
        self.service = dict(fixture.get("service", {}))
        self.fail_error = dict(fixture.get("fail_error", {}))
        self.fail_abort = dict(fixture.get("fail_abort", {}))
        self.calls: list[tuple] = []
        self._opened: set[str] = set()

    def _fail(self, method):
        if method in self.fail_abort:
            raise Abort(self.fail_abort[method])
        if method in self.fail_error:
            raise RemoteError(self.fail_error[method])

    def _resolve(self, parent_path, path):
        for cand in (parent_path + "\\" + path, path):        # from the handle, or from HKLM
            if cand.lower() in self._low:
                return self._low[cand.lower()]
        return None

    def opened_paths(self) -> set[str]:
        """Every key this fake handed out, normalized and lowercased, whatever form the reader
        asked it in (chained under a handle, or whole from HKLM)."""
        return {p.lower() for p in self._opened}

    def service_calls(self) -> list[tuple]:
        """Only the four service calls, in the order made: what a restore test reads."""
        return [c for c in self.calls if c[0] in SERVICE_CALLS]

    # --- the registry side

    def open_hklm(self):
        self.calls.append(("open_hklm",))
        self._fail("open_hklm")
        self._opened.add("")
        return FakeKey("")

    def open_key(self, parent, path):
        self.calls.append(("open_key", path))
        self._fail("open_key")
        found = self._resolve(parent.path, path)
        if found is None:
            raise RemoteError(ABSENT)         # a key the host does not have: the one internal kind
        self._opened.add(found)
        return FakeKey(found)

    def enum_subkeys(self, key):
        self.calls.append(("enum_subkeys", key.path))
        self._fail("enum_subkeys")
        return list(self.keys[key.path]["subkeys"])

    def query_value(self, key, name):
        self.calls.append(("query_value", key.path, name))
        self._fail("query_value")
        return self.keys[key.path]["values"].get(name)

    def close_key(self, key):
        self.calls.append(("close_key", key.path))
        self._fail("close_key")

    # --- the service-control side: state the reader is allowed to change, and does change

    def service_status(self, name):
        self.calls.append(("service_status", name))
        self._fail("service_status")
        return self.service["state"], self.service["start_type"]

    def set_start_type(self, name, start_type):
        self.calls.append(("set_start_type", name, start_type))
        self._fail("set_start_type")
        self.service["start_type"] = start_type

    def start_service(self, name):
        self.calls.append(("start_service", name))
        self._fail("start_service")
        self.service["state"] = "running"

    def stop_service(self, name):
        self.calls.append(("stop_service", name))
        self._fail("stop_service")
        self.service["state"] = "stopped"


def remote(name: str) -> FakeRemote:
    return FakeRemote(json.loads((FIXTURES / "winreg" / f"{name}.json").read_text(encoding="utf-8")))


# --- the shape of a good read


def test_a_normal_read_is_the_exact_object_apart_from_the_stamp():
    fake = remote("win10_22h2")
    got = read_host(fake, IP, NOW)
    assert isinstance(got.pop("read_at"), str)        # the caller's stamp, passed straight through
    assert got == {"ip": IP, "ok": True, "error": None, "os": EXPECTED_OS,
                   "programs": EXPECTED_PROGRAMS,
                   "remote_registry": {"before": {"state": "stopped", "start_type": "manual"},
                                       "started": True, "restored": True}}


def test_the_reader_opens_the_four_keys_the_plan_names():
    """The read is these four paths and nothing wider: the OS block, the arch, and both uninstall
    views. The fake answers a chained open and a whole-path one alike, so only the paths are held
    to."""
    fake = remote("win10_22h2")
    read_host(fake, IP, NOW)
    opened = fake.opened_paths()
    for want in (NT, ENV_KEY, UNINSTALL, WOW):
        assert want.lower() in opened


def test_build_22000_and_above_is_reported_as_windows_11_with_the_raw_name_kept():
    os_block = read_host(remote("win11_26100"), IP, NOW)["os"]
    assert os_block["product"] == "Windows 11 Pro"             # what the host actually says: ...
    assert os_block["product_raw"] == "Windows 10 Pro"         # ... and what the key holds
    assert os_block["build"] == 26100
    assert os_block["full_build"] == "10.0.26100.1742"
    assert os_block["display_version"] == "24H2"


def test_display_version_falls_back_to_release_id():
    os_block = read_host(remote("release_id_no_wow"), IP, NOW)["os"]
    assert os_block["display_version"] == "2004"        # a 2004-era host has no DisplayVersion


def test_an_absent_wow6432node_key_adds_nothing_and_raises_nothing():
    """The 32-bit view is often simply not there (a 32-bit host has no WOW6432Node at all): that is
    no programs from it, not a failed read, and the native key's entries are still kept."""
    got = read_host(remote("release_id_no_wow"), IP, NOW)
    assert got["ok"] is True
    assert got["programs"] == [{"name": "acme file sync", "version": "2.0.1",
                                "publisher": "Acme Tools", "arch": "x64"}]


def test_the_native_uninstall_key_is_x64_only_on_a_64_bit_host():
    """One program per view: the native key carries the host's own word (x64 on AMD64 and ARM64,
    x86 on an x86 host), the WOW6432Node one is always x86."""
    arm = read_host(remote("arm64_host"), IP, NOW)
    assert arm["os"]["arch"] == "ARM64"
    assert [(p["name"], p["arch"]) for p in arm["programs"]] == [("acme file sync", "x86"),
                                                                 ("Widget Toolkit", "x64")]
    x86 = read_host(remote("x86_host"), IP, NOW)
    assert x86["os"]["arch"] == "x86"
    assert [(p["name"], p["arch"]) for p in x86["programs"]] == [("Widget Toolkit", "x86")]


def test_a_host_with_nothing_installed_reads_an_empty_program_list():
    assert read_host(remote("service_running"), IP, NOW)["programs"] == []


# --- the service, and the state it must be left in


def test_a_stopped_manual_service_is_started_and_stopped_in_that_order():
    fake = remote("win10_22h2")
    got = read_host(fake, IP, NOW)
    assert got["remote_registry"] == {"before": {"state": "stopped", "start_type": "manual"},
                                      "started": True, "restored": True}
    assert fake.service_calls() == [("service_status", "RemoteRegistry"),
                                    ("start_service", "RemoteRegistry"),
                                    ("stop_service", "RemoteRegistry")]
    assert fake.service == {"state": "stopped", "start_type": "manual"}   # a manual start type is
    # left exactly as found: only a disabled one may be touched, and only for the one call


def test_a_disabled_service_becomes_demand_and_is_put_back_disabled():
    fake = remote("service_disabled")
    got = read_host(fake, IP, NOW)
    assert got["remote_registry"]["before"] == {"state": "stopped", "start_type": "disabled"}
    assert got["remote_registry"]["started"] is True
    assert got["remote_registry"]["restored"] is True
    assert fake.service_calls() == [("service_status", "RemoteRegistry"),
                                    ("set_start_type", "RemoteRegistry", "demand"),
                                    ("start_service", "RemoteRegistry"),
                                    ("stop_service", "RemoteRegistry"),
                                    ("set_start_type", "RemoteRegistry", "disabled")]
    assert fake.service == {"state": "stopped", "start_type": "disabled"}


def test_an_already_running_service_is_left_alone():
    fake = remote("service_running")
    got = read_host(fake, IP, NOW)
    assert got["remote_registry"]["started"] is False
    assert got["remote_registry"]["before"] == {"state": "running", "start_type": "auto"}
    assert fake.service_calls() == [("service_status", "RemoteRegistry")]     # no start, no stop


# P10: a state that is neither running nor stopped is not this read's to touch. RemoteRegistry is
# trigger-started on Windows 8+, so another tool's connection leaves it start-pending for a moment;
# pausing, stopping or an unknown state is likewise somebody else's work. The reader starts the
# service ONLY from `stopped` (spec §3.1), so every other non-running state is read with no service
# call at all and nothing to restore.
@pytest.mark.parametrize("state", ["start-pending", "stop-pending", "paused", "unknown"])
def test_a_service_that_is_neither_stopped_nor_running_is_read_without_any_service_call(state):
    fake = _fixture("win10_22h2")
    fake.service = {"state": state, "start_type": "demand"}
    got = read_host(fake, IP, NOW)
    assert fake.service_calls() == [("service_status", "RemoteRegistry")]
    assert fake.service == {"state": state, "start_type": "demand"}      # the host untouched
    assert got["ok"] is True
    assert got["remote_registry"] == {"before": {"state": state, "start_type": "demand"},
                                      "started": False, "restored": True}


def test_a_restore_that_fails_is_reported_and_never_raises():
    """The read worked, the stop did not: the caller still gets the OS and the programs, and one
    honest `restored: false` — the password and the host are not the place to fail loudly."""
    fake = remote("stop_service_fails")
    got = read_host(fake, IP, NOW)                    # reaching this line is the first assertion
    assert got["ok"] is True
    assert got["error"] is None
    assert got["os"] == EXPECTED_OS
    assert len(got["programs"]) == 1
    assert got["remote_registry"] == {"before": {"state": "stopped", "start_type": "manual"},
                                      "started": True, "restored": False}


def test_only_the_remote_registry_service_is_ever_named():
    """Every one of the four service calls, in every fixture, names exactly the one service: a
    reader that restarted `Winmgmt` by accident would reboot a production host's sharing."""
    assert SERVICE == "RemoteRegistry"
    for name in ("win10_22h2", "win11_26100", "service_disabled", "service_running",
                 "access_denied", "auth_failed", "abort_timeout", "stop_service_fails",
                 "release_id_no_wow", "arm64_host", "x86_host"):
        fake = remote(name)
        read_host(fake, IP, NOW)
        for call in fake.service_calls():
            assert call[1] == "RemoteRegistry", (name, call)


# --- a read that did not happen


def test_access_denied_before_the_os_read_is_reported_not_raised():
    fake = remote("access_denied")
    got = read_host(fake, IP, NOW)
    assert got["ok"] is False
    assert got["error"] == "access-denied"
    assert got["ip"] == IP
    assert got["remote_registry"]["started"] is False     # the block, as far as it got: nothing ran


def test_auth_failed_on_the_first_service_call_is_reported_not_raised():
    got = read_host(remote("auth_failed"), IP, NOW)
    assert got["ok"] is False
    assert got["error"] == "auth-failed"
    assert got["remote_registry"]["started"] is False


def test_an_abort_mid_read_still_restores_the_service():
    """The timeout signal (Task 5) can land inside any registry call. The `finally` is the whole
    point of it: the service the read started is stopped again, and the object says `timeout`."""
    fake = remote("abort_timeout")
    got = read_host(fake, IP, NOW)
    assert got["ok"] is False
    assert got["error"] == "timeout"
    assert got["remote_registry"]["started"] is True
    assert got["remote_registry"]["restored"] is True
    assert fake.service_calls() == [("service_status", "RemoteRegistry"),
                                    ("start_service", "RemoteRegistry"),
                                    ("stop_service", "RemoteRegistry")]
    assert fake.service["state"] == "stopped"


# --- the module's own shape, pinned without impacket anywhere near it


def test_the_error_kinds_are_the_closed_list_the_plan_names():
    assert ERRORS == ("auth-failed", "access-denied", "no-remote-registry",
                      "smb-unreachable", "timeout", "other")
    assert RemoteError("access-denied").kind == "access-denied"
    assert Abort("timeout").kind == "timeout"


def test_abort_is_not_an_exception_so_no_except_exception_swallows_it():
    """The transport's own broad `except Exception` lines, and impacket's bare `except:`, must not be
    able to turn a timeout into a failed (or absent) read and carry on (NEXT 623a must-fix 2a)."""
    assert issubclass(Abort, BaseException)
    assert not issubclass(Abort, Exception)


# --- the restore: every way a start can fail or be cut, and every state it must leave


class StartsThenAborts(FakeRemote):
    """The host runs the start RPC and its reply is cut by the timeout: the state moved, our call
    never returned, so `started` is False while the service is really running."""

    def start_service(self, name):
        self.calls.append(("start_service", name))
        self.service["state"] = "running"
        raise Abort("timeout")


class SetsThenAborts(FakeRemote):
    """The host applies the start-type change and the reply is cut before the reader recorded it: the
    fix records `was_type` BEFORE the call, so this path is still undone."""

    def set_start_type(self, name, start_type):
        self.calls.append(("set_start_type", name, start_type))
        self.service["start_type"] = start_type
        if start_type == "demand":
            raise Abort("timeout")


class FailsRestoringTheType(FakeRemote):
    """The read worked; putting a disabled service's start type back is what fails."""

    def set_start_type(self, name, start_type):
        if start_type == "disabled":
            self.calls.append(("set_start_type", name, start_type))
            raise RemoteError("access-denied")
        super().set_start_type(name, start_type)


class TightensOnRestore(FakeRemote):
    """The fake with the one extra call a real transport has: `tighten_timeout`, recorded in order so
    the test can read where it sits against the restore calls."""

    def tighten_timeout(self):
        self.calls.append(("tighten_timeout",))


class FailsOneEntry(FakeRemote):
    """A socket that dies while the programs are walked, after the OS block was read."""

    def query_value(self, key, name):
        if key.path.endswith("zebra-agent"):
            raise RemoteError("smb-unreachable")
        return super().query_value(key, name)


def _fixture(name: str, cls=FakeRemote) -> FakeRemote:
    body = json.loads((FIXTURES / "winreg" / f"{name}.json").read_text(encoding="utf-8"))
    return cls(body)


def test_a_failed_start_leaves_a_disabled_service_disabled_and_says_restored():
    """The start fails after the start-type change: the change is undone, and the record is honest."""
    fake = _fixture("service_disabled")
    fake.fail_error["start_service"] = "access-denied"
    got = read_host(fake, IP, NOW)
    assert got["ok"] is False and got["error"] == "access-denied"
    assert got["remote_registry"]["started"] is False
    assert got["remote_registry"]["restored"] is True
    assert fake.service == {"state": "stopped", "start_type": "disabled"}


def test_a_start_aborted_before_any_reply_is_stopped_and_put_back():
    """`start_service` raises Abort itself: nothing is known to have run, the type change still goes back."""
    fake = _fixture("service_disabled")
    fake.fail_abort["start_service"] = "timeout"
    got = read_host(fake, IP, NOW)
    assert got["error"] == "timeout"
    assert got["remote_registry"]["started"] is False
    assert got["remote_registry"]["restored"] is True
    assert fake.service == {"state": "stopped", "start_type": "disabled"}


def test_a_start_whose_reply_is_cut_is_stopped_again():
    """The host is RUNNING but our start call never returned: the restore reads the state and stops it."""
    fake = _fixture("service_disabled", StartsThenAborts)
    got = read_host(fake, IP, NOW)
    assert got["error"] == "timeout"
    assert got["remote_registry"]["started"] is False
    assert got["remote_registry"]["restored"] is True
    assert fake.service == {"state": "stopped", "start_type": "disabled"}


def test_a_start_type_change_cut_before_it_was_recorded_is_put_back():
    """The change applied on the host and the reply was cut; `was_type` was recorded first, so it is undone."""
    fake = _fixture("service_disabled", SetsThenAborts)
    got = read_host(fake, IP, NOW)
    assert got["error"] == "timeout"
    assert got["remote_registry"]["restored"] is True
    assert fake.service == {"state": "stopped", "start_type": "disabled"}


def test_the_restore_tightens_the_socket_timeout_even_without_an_abort():
    """r3 minor 1: after a read that FINISHED normally nothing has aborted yet, and each restore RPC
    would then wait the full socket timeout N — a restore near N costs the out file under the
    guard's SIGKILL at N+15. The timeout is lowered before the first restore call, abort or no
    abort; only the speed-up is conditional on the transport having the call at all."""
    fake = _fixture("win10_22h2", TightensOnRestore)         # a good read, no abort anywhere
    got = read_host(fake, IP, NOW)
    kinds = [call[0] for call in fake.calls]
    assert got["remote_registry"]["restored"] is True
    assert kinds.count("tighten_timeout") == 1
    assert kinds.index("tighten_timeout") < kinds.index("stop_service")


def test_a_signal_between_two_restore_steps_only_marks_and_the_put_back_is_sent(monkeypatch):
    """r3 nit 2: the flag's own job, which the clear before each step does not cover — a signal that
    lands between the stop and the start-type put-back, OUTSIDE both try blocks. While `_RESTORING`
    is set the handler only marks, so the put-back is still sent and a disabled service is disabled
    again; a handler that raised here would leave the type at demand."""
    fake = _fixture("service_disabled")
    real_clear = winreg_inv._clear_abort
    calls = {"n": 0}

    def clearing():
        calls["n"] += 1
        if calls["n"] == 3:              # the `_clear_abort` right before the set_start_type step
            os.kill(os.getpid(), signal.SIGTERM)
        return real_clear()

    monkeypatch.setattr(winreg_inv, "_clear_abort", clearing)
    with winreg_inv._deadline(10):
        got = read_host(fake, IP, NOW)              # an escaping Abort would fail this line
    assert ("set_start_type", "RemoteRegistry", "disabled") in fake.service_calls()
    assert got["remote_registry"]["restored"] is True
    assert fake.service == {"state": "stopped", "start_type": "disabled"}


def test_restored_is_false_when_a_restore_call_fails():
    fake = _fixture("service_disabled", FailsRestoringTheType)
    got = read_host(fake, IP, NOW)
    assert got["ok"] is True                              # the read itself worked
    assert got["remote_registry"]["restored"] is False    # the type is left at demand, and it says so
    assert fake.service["start_type"] == "demand"


def test_a_failure_mid_programs_is_a_failed_read_that_keeps_what_was_read():
    """A dying socket is never "absent": the read is not ok, and it carries the OS block and the one
    program it had read before the failure."""
    fake = _fixture("win10_22h2", FailsOneEntry)
    got = read_host(fake, IP, NOW)
    assert got["ok"] is False
    assert got["error"] == "smb-unreachable"
    assert got["os"] == EXPECTED_OS
    assert got["programs"] == [{"name": "Widget Toolkit", "version": "3.1.0",
                                "publisher": "Widget Works", "arch": "x64"}]


def test_absent_is_the_internal_missing_key_kind_and_never_reported():
    assert ABSENT not in ERRORS


IMPORT_CODE = ("import sys; import scanengine.readers.winreg_inv as m;"
               "print('impacket' in sys.modules, m.SERVICE)")


def test_the_module_imports_under_the_project_python_with_no_impacket():
    """The logic half is a plain module: it has to import in the console's own venv, where impacket
    is not installed at all, so a stage can import the error kinds without the tool environment."""
    got = subprocess.run([sys.executable, "-c", IMPORT_CODE], cwd=REPO, capture_output=True,
                         text=True, env=dict(os.environ, PYTHONPATH=str(REPO)))
    assert got.returncode == 0, got.stderr
    assert got.stdout.splitlines()[0] == "False RemoteRegistry"
