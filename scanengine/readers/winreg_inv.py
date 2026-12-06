"""The reader's logic: `read_host` over an injected `Remote`, with no impacket anywhere near it.

Everything Windows-facing sits behind the nine calls of the protocol below — `ImpacketRemote`, at the
bottom of this file, is the only code that imports impacket and it does so inside `connect()`, since
the tool runs under the tool environment's own Python — so a whole read is testable offline against a
fake answering from a fixture. Its own command line is below, and that file's three rules are pinned
by `tests/test_winreg_inv_cli.py`. Three rules here, each pinned by a test in
`tests/test_winreg_inv.py`:

The service. A remote read needs `RemoteRegistry`, which on a workstation is stopped and sometimes
disabled. It is started only when it is stopped, a disabled one is set to `demand` for the read and
back to `disabled` afterwards, and all of it is undone in a `finally` a timeout cannot skip: one
login, at most one start, one stop, never a retry. Any other state that is not running — a service
already starting, stopping or paused, or one whose state cannot be named — is another tool's work:
the read is made with no service call at all. What the service looked like before comes back as
`remote_registry`, `restored: false` included — a restore that failed is reported, never raised out
of a read that otherwise worked, since the host and its programs are the reason for the call.

The name. Windows 11 left "Windows 10" in `ProductName`, so from build 22000 the name and the build
disagree and the build wins: the product is rewritten, and what the key actually holds is kept as
`product_raw`.

The programs. Both uninstall views, each with the architecture it carries: the native key reports
the host's own word (`x64` on AMD64 and ARM64, `x86` otherwise), the 32-bit view is always `x86` and
is often simply not there, which is no programs and not a failed read. An entry with no
`DisplayName` is nothing a user could uninstall and `SystemComponent` 1 is a Windows file the
uninstaller merely mentions, so both are dropped; what is left is stripped, collapsed to one line
per exact repeat and ordered by name, then version.
"""
import argparse
import json
import os
import signal
import sys
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Protocol

SERVICE = "RemoteRegistry"        # the ONLY service any call may name
ERRORS = ("auth-failed", "access-denied", "no-remote-registry", "smb-unreachable", "timeout",
          "other")
# The four keys one read opens, and nothing wider: the OS block, the architecture, the two
# uninstall views.
NT_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
ENV_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
WOW_KEY = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
NT_VALUES = ("ProductName", "DisplayVersion", "ReleaseId", "CurrentBuild", "UBR", "EditionID")
ENV_VALUES = ("PROCESSOR_ARCHITECTURE",)
ENTRY_VALUES = ("DisplayName", "DisplayVersion", "Publisher", "SystemComponent")
# Windows 11 kept the old name: from this build up `ProductName` still says "Windows 10" and the
# build number is the only one of the two that is true.
WIN11_BUILD = 22000
# A 64-bit host runs its own code natively and 32-bit code under WOW64, so its two views carry the
# two architectures; a 32-bit host has only the one it booted with.
X64_ARCHES = ("AMD64", "ARM64")
# A key the host does not have at all is the one internal kind, and it is raised ONLY by `open_key`
# on impacket's own not-found status. The 32-bit view is commonly absent and an entry can be
# enumerated and then gone: neither is a failed read. It is never reported: every other failure,
# a stalled socket included, is one of ERRORS and fails the read.
ABSENT = "absent"
# The signal state is sticky: impacket has bare `except:` blocks, so a handler that raises `Abort`
# can be swallowed. `_mapped` re-raises while this is set, and every loop checks it.
_ABORTED = {"set": False}
# While `read_host` is putting the service back, its signal handler only marks: a second signal
# (the guard's, or the alarm at N) must not cut the restore short, or the host is left changed.
_RESTORING = {"set": False}


class RemoteError(Exception):
    """A transport call that failed, carrying one of ERRORS as `kind`."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class Abort(BaseException):
    """Raised by this module's own signal handlers (`_deadline`): the read is over, restore what it
    started. A `BaseException` so no `except Exception` — ours or impacket's — can swallow it."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def _mark_aborted() -> None:
    _ABORTED["set"] = True


def _clear_abort() -> bool:
    """Acknowledge an abort (the unwind has begun) and say whether one was set, so restore can
    lower the transport's timeouts before its own calls."""
    was = _ABORTED["set"]
    _ABORTED["set"] = False
    return was


def _raise_if_aborted() -> None:
    """A sticky abort is raised again — except while `read_host` is putting the service back: then
    every step must still be sent, each has its own try, and the mark is cleared before each one, so
    the step's own reply is what says whether the restore worked (r3 nit 1)."""
    if _ABORTED["set"] and not _RESTORING["set"]:
        raise Abort("timeout")


class Remote(Protocol):
    """The nine calls this module makes; which pipe carries them is somebody else's problem."""

    def open_hklm(self) -> object: ...
    def open_key(self, parent, path: str) -> object: ...
    def enum_subkeys(self, key) -> list[str]: ...
    def query_value(self, key, name: str) -> str | int | None: ...
    def close_key(self, key) -> None: ...
    def service_status(self, name: str) -> tuple[str, str]: ...
    def set_start_type(self, name: str, start_type: str) -> None: ...
    def start_service(self, name: str) -> None: ...
    def stop_service(self, name: str) -> None: ...


def read_host(remote: Remote, ip: str, now: str) -> dict:
    """One host, one login, one read, in the shape `<run>/winreg.json` holds under `hosts`.

    A read that fails keeps whatever it had read: `ok` is false and `error` names the failure, while
    `os` and `programs` hold the partial facts, so a stage can count the host as failed and still
    say what it saw. Every start or type change that was done — or merely tried, the reply cut
    before it arrived — is undone in `finally`, and `restored` is false only when an undo failed."""
    before: dict | None = None
    read: dict = {"os": None, "programs": []}
    error = "other"                     # only a read that reaches the end of the try clears it
    started, start_tried, was_type = False, False, None
    try:
        state, start_type = remote.service_status(SERVICE)
        before = {"state": state, "start_type": start_type}
        if state == "stopped":
            # Only a stopped service is this read's to start (spec §3.1). Anything else that is not
            # running — start-pending (Windows 8+ triggers RemoteRegistry, so another tool's start may
            # be in flight), stop-pending, paused, unknown — is read with NO service call at all: it
            # may be somebody else's work, and nothing about it is ours to change or stop.
            if start_type == "disabled":
                # `demand` is what lets the one start through; put back below, never left changed.
                was_type = start_type          # recorded BEFORE the change it describes
                remote.set_start_type(SERVICE, "demand")
            start_tried = True                 # BEFORE the start: a cut reply may still have started it
            remote.start_service(SERVICE)
            started = True
        _read_registry(remote, read)
        error = None
    except (RemoteError, Abort) as exc:
        error = exc.kind if exc.kind in ERRORS else "other"   # a host that will not answer is data
    finally:
        _RESTORING["set"] = True           # a signal from here on only marks: every restore step runs
        try:
            restored = True
            if was_type is not None or start_tried:
                restored = _restore(remote, was_type, start_tried, started)
        finally:
            _RESTORING["set"] = False
            _clear_abort()                 # the read is over: the next host starts un-aborted
    return {"ip": ip, "ok": error is None, "error": error, "read_at": now, "os": read["os"],
            "programs": read["programs"],
            "remote_registry": {"before": before, "started": started, "restored": restored}}


def _read_registry(remote: Remote, read: dict) -> None:
    """The two reads that need a registry handle: the OS block, then the programs of its arch, into
    `read` as they are found, so a failure late in the walk keeps the facts read before it."""
    hklm = remote.open_hklm()
    try:
        read["os"] = _read_os(remote, hklm)
        _read_programs(remote, hklm, read["os"]["arch"], read["programs"])
    finally:
        remote.close_key(hklm)


def _read_os(remote: Remote, hklm) -> dict:
    """What the host calls itself, its build and its architecture; a host that will not say is a
    failed read, not a host running nothing."""
    with _key(remote, hklm, NT_KEY) as nt:
        values = _values_of(remote, nt, NT_VALUES)
    with _key(remote, hklm, ENV_KEY) as env:
        arch = _text(_values_of(remote, env, ENV_VALUES).get("PROCESSOR_ARCHITECTURE"))
    build, ubr = _number(values.get("CurrentBuild")), _number(values.get("UBR"))
    product = _text(values.get("ProductName"))
    reported = _win11_name(product, build)
    # a 2004-era host keeps the servicing name under `ReleaseId` instead of `DisplayVersion`
    release = _text(values.get("DisplayVersion")) or _text(values.get("ReleaseId"))
    os_block = {"product": reported, "display_version": release,
                "build": build, "ubr": ubr, "edition": _text(values.get("EditionID")),
                "arch": arch, "full_build": f"10.0.{build}.{ubr}"}
    if reported != product:
        os_block["product_raw"] = product   # what the key really holds, for whoever wants to check
    return os_block


def _win11_name(product: str, build: int) -> str:
    """Windows 11 sells itself as Windows 10: from this build up, believe the build."""
    if build >= WIN11_BUILD and product.startswith("Windows 10"):
        return "Windows 11" + product[len("Windows 10"):]
    return product


def _read_programs(remote: Remote, hklm, host_arch: str, found: list[dict]) -> None:
    """Both uninstall views into `found`, the native one first: nameless entries and Windows
    components gone, exact repeats collapsed to one line each, ordered by name and then version.
    Appended as each entry is read, so a failure part way keeps the entries before it."""
    before = len(found)
    try:
        _view(remote, hklm, UNINSTALL_KEY, "x64" if host_arch in X64_ARCHES else "x86", found)
        _view(remote, hklm, WOW_KEY, "x86", found)     # a 32-bit host has no such key at all
    finally:
        if len(found) > before:               # a partial walk is still what was read, kept as read
            _dedupe_and_sort(found, before)


def _dedupe_and_sort(found: list[dict], start: int) -> None:
    seen, kept = set(), []
    for entry in found[start:]:
        mark = (entry["name"], entry["version"], entry["publisher"], entry["arch"])
        if mark not in seen:
            seen.add(mark)
            kept.append(entry)
    found[start:] = sorted(kept, key=lambda e: (e["name"].lower(), e["version"]))


def _view(remote: Remote, hklm, path: str, arch: str, found: list[dict]) -> None:
    """One uninstall view's entries into `found`; a view the host does not have is nothing in it."""
    try:
        with _key(remote, hklm, path) as view:
            names = list(remote.enum_subkeys(view))
            for name in names:
                _raise_if_aborted()
                entry = _entry(remote, view, name, arch)
                if entry is not None:
                    found.append(entry)
    except RemoteError as exc:
        if exc.kind != ABSENT:
            raise


def _entry(remote, view, name: str, arch: str) -> dict | None:
    """One installed program, or nothing: no `DisplayName` is nothing a user could uninstall, and
    `SystemComponent` 1 is a Windows file the uninstaller only mentions."""
    try:
        with _key(remote, view, name) as sub:
            values = _values_of(remote, sub, ENTRY_VALUES)
    except RemoteError as exc:
        if exc.kind != ABSENT:
            raise
        return None                     # enumerated and then gone: nothing to report for it
    display = _text(values.get("DisplayName"))
    if not display or _number(values.get("SystemComponent")) == 1:
        return None
    return {"name": display, "version": _text(values.get("DisplayVersion")),
            "publisher": _text(values.get("Publisher")), "arch": arch}


def _values_of(remote, key, names) -> dict:
    """One open key's values, read in the same open: a name the host does not hold comes back None."""
    return {name: remote.query_value(key, name) for name in names}


@contextmanager
def _key(remote, parent, path: str):
    """One key opened under another, and handed back whatever the read then did with it."""
    opened = remote.open_key(parent, path)
    try:
        yield opened
    finally:
        remote.close_key(opened)


def _restore(remote: Remote, was_type: str | None, start_tried: bool, started: bool) -> bool:
    """Put the service back: stop it when this read started it (or its start reply was cut), then
    undo a start-type change. Both can only follow a `stopped` before-state, since `read_host`
    starts the service only from there, so this never stops a service another tool was running.
    A call that fails is one honest `restored: false`
    and no exception: the read worked, and the service can be fixed by hand. It runs with the
    abort acknowledged, so the restore itself is not refused by the sticky signal flag."""
    _clear_abort()
    if hasattr(remote, "tighten_timeout"):
        # ALWAYS, not only after an abort (r3 minor 1): a read that finished normally is followed by
        # a restore whose every RPC would otherwise wait the full socket timeout N, and under the
        # guard's SIGKILL at N+15 s that costs the out file. The speed-up itself is best-effort.
        remote.tighten_timeout()             # the guard kills at N+15 s: restore must fit inside it
    done = True
    stop = started
    if not started and start_tried:          # a cut reply: the host may be running regardless
        _clear_abort()                       # a mark from the read must not refuse this step
        try:
            state, _ = remote.service_status(SERVICE)
            stop = state != "stopped"
        except (RemoteError, Abort):
            done = False
            stop = True                      # a state we could not read is not proof it is stopped
    if stop:
        _clear_abort()                       # clear before each call, so every step is sent once
        try:
            remote.stop_service(SERVICE)
        except (RemoteError, Abort):
            done = False
    if was_type is not None:                 # it was disabled before this read; put it back that way
        _clear_abort()
        try:
            remote.set_start_type(SERVICE, was_type)
        except (RemoteError, Abort):
            done = False
    return done


def _strip_nul(value):
    """A transport string as impacket hands it over: REG_SZ data and key names carry their NUL."""
    return value.rstrip("\x00") if isinstance(value, str) else value


def _text(value) -> str:
    """A registry value as trimmed text: names come out of keys padded; absent is empty."""
    return "" if value is None else str(_strip_nul(value)).strip()


def _number(value) -> int:
    """A registry value as an int: a REG_SZ build number is as good as a REG_DWORD one, junk is 0."""
    try:
        return int(_text(value))
    except ValueError:
        return 0


# --- the transport: one SMB login, two named pipes, and the only impacket this file imports

WINREG = r"\pipe\winreg"                # the registry, for the five `rrp` calls
SVCCTL = r"\pipe\svcctl"                # the service control manager, for the eight `scmr` ones
# Windows' own numbers for a service, spelled as numbers and not as somebody else's constants: a
# rename in an impacket release must not be able to turn a read into a write on a production host.
STATES = {1: "stopped", 2: "start-pending", 3: "stop-pending", 4: "running",
          5: "continue-pending", 6: "pause-pending", 7: "paused"}
START_TYPES = {0: "boot", 1: "system", 2: "auto", 3: "demand", 4: "disabled"}
START_CODES = {name: code for code, name in START_TYPES.items()}
SERVICE_NO_CHANGE = 0xFFFFFFFF          # every field of the config a read has no opinion about
SERVICE_CONTROL_STOP = 0x1              # the one control a read sends, and the only one it may send
KEY_READ = 0x20019                      # read a registry key, nothing wider: no write, no delete
SERVICE_READ_CHANGE_START_STOP = 0x37   # query config/status, change config, start and stop: least privilege
SC_MANAGER_CONNECT = 0x1                # open the manager only: OpenServiceW needs nothing wider
# The two failures that are an answer rather than a fault: the end of an enumeration, and a value the
# host does not hold (`read_host` wants a None for that one, not a failed read).
ENUM_DONE = ("ERROR_NO_MORE_ITEMS", "STATUS_NO_MORE_ITEMS")
NO_SUCH_VALUE = ("ERROR_FILE_NOT_FOUND", "STATUS_OBJECT_NAME_NOT_FOUND")


def _codes(exc: BaseException) -> str:
    """The code names a transport failure carries, upper-cased: impacket spells the status out in what
    it raises, and the code is what decides a kind — never the English sentence next to it."""
    return f"{type(exc).__name__} {exc}".upper()


def _kind_of(exc: BaseException, connecting: bool = False, started: bool = False) -> str:
    """One transport failure as one of ERRORS: the credential, then the permission, then the host,
    then the service, then what nobody predicted. `started` is this read having started
    `RemoteRegistry`: after that a registry that stays shut is the service's fault, which the stage
    counts apart from a host that simply will not answer."""
    codes = _codes(exc)
    if isinstance(exc, OSError):                     # the socket: refused, reset, or too slow
        return "smb-unreachable"
    if "STATUS_LOGON_FAILURE" in codes or "STATUS_ACCOUNT_" in codes:
        return "auth-failed"                        # the credential, not the host: never retried
    if "ACCESS_DENIED" in codes:               # rpc_s_access_denied, STATUS_/ERROR_ACCESS_DENIED
        return "access-denied"
    if "SERVICE_DOES_NOT_EXIST" in codes or "STATUS_PIPE_NOT_AVAILABLE" in codes:
        return "no-remote-registry"           # nothing behind the pipe: the service is not listening
    if connecting:                                   # any other status at login or at first connect
        return "smb-unreachable"
    if started and "STATUS_" in codes:
        return "no-remote-registry"           # it started, and the registry is still not there
    return "other"                            # an absent key, junk, anything else a host can do


def _failed(exc: BaseException, connecting: bool = False, started: bool = False) -> RemoteError:
    """`_kind_of` wrapped as the one exception type a transport failure may leave the class as."""
    return RemoteError(_kind_of(exc, connecting, started))


class ImpacketRemote(Remote):
    """The transport, and the only code here that knows impacket exists: it imports it inside its
    methods, never at the top of the file, so the logic above still imports in the console's own venv
    where the library is not installed and never needed. One login, at most one service start, both
    pipes riding that one login, and every failure leaving as a `RemoteError` with one of ERRORS: an
    impacket type never escapes, and no write happens at all — the thirteen `rrp`/`scmr` names below
    are the whole surface, and the source test in `tests/test_winreg_inv_cli.py` is what pins it."""

    def __init__(self, ip: str, user: str, domain: str = "", password: str = "", timeout: int = 60):
        self.ip, self.user, self.domain, self.password = ip, user, domain, password
        self.timeout = int(timeout)           # the CLI's --timeout, which is also the alarm's
        self._smb = None                      # the one login; nothing in here retries
        self._dces: dict[str, object] = {}    # pipe name -> the bound dce, made on first use
        self._manager = None                  # the one service-control handle
        self._services: dict[str, object] = {}   # service name -> its open handle
        self._started = False                 # this read is why RemoteRegistry may be running

    # --- the session: one login, taken down whole

    def connect(self) -> None:
        """Log in over SMB, and nothing else: a second login is somebody else's failure to explain, so
        a host gets exactly one attempt and the pipes open themselves over it."""
        from impacket.smbconnection import SMBConnection
        with self._mapped(connecting=True):
            self._smb = SMBConnection(self.ip, self.ip, timeout=self.timeout)
            # one attempt: an NTLMv1 fallback is a second try (a second lockout) and a downgrade
            self._smb.login(self.user, self.password, self.domain, ntlmFallback=False)

    def close(self) -> None:
        """Hand the handles back and log out. Nothing here raises: by now the read is over and what it
        learned is already in the out file, so a handle the host took back first is no news."""
        if self._smb is None:                 # it never logged in, so there is nothing to take down
            return
        try:
            from impacket.dcerpc.v5 import scmr
            for handle in (self._manager, *self._services.values()):
                if handle is not None:
                    scmr.hRCloseServiceHandle(self._dces[SVCCTL], handle)
        except Exception:                     # a handle the host already dropped: see the above; broad: a best-effort close may fail for any reason
            pass
        finally:
            self._manager, self._services = None, {}
            try:
                self._smb.close()
            except Exception:                 # ... and a socket that went on its own is less; broad: a best-effort close may fail for any reason
                pass

    def _dce(self, pipe: str, uuid):
        """The bound DCE/RPC connection for one pipe, made on first use: `ncacn_np` over this login's
        own SMB session, which is how one password buys two pipes and no second login. Impacket's
        own order: `get_dce_rpc()`, `connect()` (which returns 1, never a DCE), `bind(uuid)`."""
        if pipe not in self._dces:
            from impacket.dcerpc.v5 import transport
            rpc = transport.DCERPCTransportFactory(f"ncacn_np:{self.ip}[{pipe}]")
            rpc.set_smb_connection(self._smb)     # no second login: the pipe rides this session
            dce = rpc.get_dce_rpc()
            dce.connect()
            dce.bind(uuid)
            self._dces[pipe] = dce
        return self._dces[pipe]

    def tighten_timeout(self) -> None:
        """Shorten the SMB socket's own timeout before every restore — after an abort and after a
        read that finished normally alike — so the restore and the out-file write fit inside the
        guard's N+15 s instead of each RPC waiting the full N. Best-effort: see `_restore`."""
        if self._smb is None:
            return
        try:
            self._smb.setTimeout(5)
        except Exception:                     # broad: a best-effort speed-up may fail for any reason; never fatal
            pass

    @contextmanager
    def _mapped(self, connecting: bool = False):
        """Every call runs inside this, so an impacket failure leaves as a `RemoteError` carrying one
        of ERRORS: `read_host` knows this module's two exception types and no others. The abort flag
        is checked on entry and again after the call, so a raised `Abort` that impacket's bare
        `except:` swallowed is raised again rather than letting the read run on."""
        try:
            _raise_if_aborted()
            yield
            _raise_if_aborted()
        except Abort:
            self.tighten_timeout()
            raise                             # a signal: the unwind must reach restore
        except RemoteError:
            raise                             # already mapped
        except Exception as exc:                # everything unexpected is "other", never a traceback; broad: every impacket failure becomes one RemoteError
            raise _failed(exc, connecting, self._started) from None

    # --- the registry side: five calls, four of them the read itself

    def open_hklm(self):
        """HKLM itself: the one handle every key path below is relative to, opened to read only."""
        from impacket.dcerpc.v5 import rrp
        with self._mapped():
            base = rrp.hOpenLocalMachine(self._dce(WINREG, rrp.MSRPC_UUID_RRP),
                                         samDesired=KEY_READ)["phKey"]
        return base

    def open_key(self, parent, path: str):
        """One key under another, in KEY_READ. A key the host does not have is the ONE internal
        `ABSENT`; any other open failure fails the read."""
        from impacket.dcerpc.v5 import rrp
        with self._mapped():
            try:
                opened = rrp.hBaseRegOpenKey(self._dce(WINREG, rrp.MSRPC_UUID_RRP), parent, path,
                                             samDesired=KEY_READ)["phkResult"]
            except Exception as exc:        # broad: the not-found status is read from whatever impacket raised
                if any(marker in _codes(exc) for marker in NO_SUCH_VALUE):
                    raise RemoteError(ABSENT) from None
                raise _failed(exc, started=self._started) from None
        return opened

    def enum_subkeys(self, key) -> list[str]:
        """One name at a time until the host runs out: `NO_MORE_ITEMS` is how an enumeration says it is
        finished, so it ends this loop instead of failing the read. Every other failure fails the
        read, and the sticky abort flag is checked each time round."""
        from impacket.dcerpc.v5 import rrp
        found, index = [], 0
        with self._mapped():
            dce = self._dce(WINREG, rrp.MSRPC_UUID_RRP)
            while True:
                _raise_if_aborted()
                try:
                    answer = rrp.hBaseRegEnumKey(dce, key, index)
                except Exception as exc:        # broad: the done code is read from whatever impacket raised
                    if any(marker in _codes(exc) for marker in ENUM_DONE):
                        return found
                    raise _failed(exc, started=self._started) from None
                found.append(_strip_nul(answer["lpNameOut"]))
                index += 1

    def query_value(self, key, name: str):
        """One value, decoded by impacket into text or an int. A name the host does not hold is the
        protocol's None: a fact about the host, and not a failed read. `hBaseRegQueryValue` returns
        `(type, data)`; only the data is wanted here."""
        from impacket.dcerpc.v5 import rrp
        with self._mapped():
            try:
                answer = rrp.hBaseRegQueryValue(self._dce(WINREG, rrp.MSRPC_UUID_RRP), key, name)
            except Exception as exc:        # broad: the absent-value code is read from whatever impacket raised
                if any(marker in _codes(exc) for marker in NO_SUCH_VALUE):
                    return None
                raise _failed(exc, started=self._started) from None
        return _strip_nul(answer[1])

    def close_key(self, key) -> None:
        """A handle this transport opened, handed back: five opens, five closes, none left over."""
        from impacket.dcerpc.v5 import rrp
        with self._mapped():
            rrp.hBaseRegCloseKey(self._dce(WINREG, rrp.MSRPC_UUID_RRP), key)

    # --- the service-control side: one service, read, and the two changes a read may make

    def _service(self, name: str):
        """The service's handle, under the scmanager handle, both opened once and held until `close`.
        The service is opened with query/change/start/stop only, never SERVICE_ALL_ACCESS."""
        from impacket.dcerpc.v5 import scmr
        dce = self._dce(SVCCTL, scmr.MSRPC_UUID_SCMR)
        if self._manager is None:
            # SC_MANAGER_CONNECT only: impacket's default also asks CREATE_SERVICE, which a read
            # never needs (minor 3). The service handle below carries the rights it uses.
            self._manager = scmr.hROpenSCManagerW(
                dce, dwDesiredAccess=SC_MANAGER_CONNECT)["lpScHandle"]
        if name not in self._services:
            self._services[name] = scmr.hROpenServiceW(
                dce, self._manager, name, dwDesiredAccess=SERVICE_READ_CHANGE_START_STOP)["lpServiceHandle"]
        return self._services[name]

    def service_status(self, name: str) -> tuple[str, str]:
        """Where the service is and how it is set to start, in the words `read_host` compares against.
        A number no Windows version uses comes back "unknown". `read_host` starts the service ONLY
        from "stopped" and only for the length of the read; every other state that is not "running"
        is read with no service call at all, since a service already starting, stopping or paused may
        be somebody else's work."""
        from impacket.dcerpc.v5 import scmr
        with self._mapped():
            dce = self._dce(SVCCTL, scmr.MSRPC_UUID_SCMR)
            handle = self._service(name)
            status = scmr.hRQueryServiceStatus(dce, handle)["lpServiceStatus"]
            config = scmr.hRQueryServiceConfigW(dce, handle)["lpServiceConfig"]
        return (STATES.get(status["dwCurrentState"], "unknown"),
                START_TYPES.get(config["dwStartType"], "unknown"))

    def set_start_type(self, name: str, start_type: str) -> None:
        """The one write a read makes, and the one field of the service it writes: every other field of
        the config goes back unchanged, so a start type moves for the read and moves back, and nothing
        else about the service can come out of this call different."""
        from impacket.dcerpc.v5 import scmr
        with self._mapped():
            scmr.hRChangeServiceConfigW(self._dce(SVCCTL, scmr.MSRPC_UUID_SCMR), self._service(name),
                                        SERVICE_NO_CHANGE, START_CODES[start_type], SERVICE_NO_CHANGE)

    def start_service(self, name: str) -> None:
        """The one start; `read_host` decides where it is needed and stops it again in its `finally`."""
        from impacket.dcerpc.v5 import scmr
        with self._mapped():
            scmr.hRStartServiceW(self._dce(SVCCTL, scmr.MSRPC_UUID_SCMR), self._service(name))
        self._started = True          # from here, a registry that will not open is this service's doings

    def stop_service(self, name: str) -> None:
        """The one control a read sends: stop, which is the undo of the start above."""
        from impacket.dcerpc.v5 import scmr
        with self._mapped():
            scmr.hRControlService(self._dce(SVCCTL, scmr.MSRPC_UUID_SCMR), self._service(name),
                                  SERVICE_CONTROL_STOP)


# --- the command line: one host, one read, one file, and an exit code that says which it was

PROG = "winreg-inv"                   # the tool's name: the first word of `--version`, too
EXIT_OK, EXIT_HOST_ERROR, EXIT_USAGE = 0, 3, 2
TIMEOUT_MIN, TIMEOUT_MAX = 10, 300    # the clause's own bounds: 0 would switch the alarm off


def TimeoutSeconds(text: str) -> int:
    """`--timeout` as an int the alarm can use and the clause allows: argparse answers anything else
    with the usage exit code 2, before a host, a secret or a file is touched."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number of seconds: {text!r}") from None
    if not TIMEOUT_MIN <= value <= TIMEOUT_MAX:
        raise argparse.ArgumentTypeError(
            f"{value} is outside {TIMEOUT_MIN}..{TIMEOUT_MAX} seconds")
    return value


def _parser() -> argparse.ArgumentParser:
    """One host, one secret, no secret in argv: argv is in `ps`, in the guard's audit line and in a
    stage log, and the password belongs in none of the three."""
    parser = argparse.ArgumentParser(
        prog="winreg_inv.py",
        description="Read one Windows host's OS build and installed programs over the SMB remote "
                    "registry: read-only, one login, one service started and put back")
    parser.add_argument("--target", required=True, help="the host to read, as an IPv4 address")
    parser.add_argument("--user", required=True, help="the account to log in as")
    parser.add_argument("--domain", default="", help="its domain; absent is a local account")
    parser.add_argument("--password-env", required=True, metavar="NAME",
                        help="the environment variable that holds the password")
    parser.add_argument("--timeout", required=True, type=TimeoutSeconds,
                        help="seconds for the whole read, alarm included: 10 to 300")
    parser.add_argument("--out", required=True, type=Path, help="the JSON file to write")
    parser.add_argument("--version", action="store_true",
                        help="print this reader's identity and stop: no host, no login, no file")
    return parser


@contextmanager
def _deadline(seconds: int):
    """The read's own clock (review F5): `signal.alarm(N)`, and handlers for that alarm, the guard's
    `SIGTERM` and a keyboard that all raise `Abort("timeout")` from wherever the read has got to. That
    is what makes a timeout safe on a production host: the raise unwinds through `read_host`, whose
    `finally` stops the service this read started, and the out file is still written — as `timeout`,
    with the restore it actually managed. The guard kills the process at N + 15 s, after all of this
    has had its turn. While `read_host` is restoring (`_RESTORING`), the handler only marks, so a
    second signal cannot cut the restore short and leave the service changed."""

    def aborted(signum, frame):       # the two arguments the signal module hands a handler
        _mark_aborted()               # sticky: a bare `except:` may swallow a raise
        if _RESTORING["set"]:
            return                    # while restoring, only mark: every restore step must still run
        raise Abort("timeout")

    held = {sig: signal.signal(sig, aborted)
            for sig in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)}
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)               # nothing that happens next is the read's business
        for sig, handler in held.items():
            signal.signal(sig, handler)
        _clear_abort()                # a signal handled inside this block is spent with it


def _impacket_version() -> str:
    """The identity `doctor` shows for this tool: which impacket this reader would drive. Asked for
    here, in a function, because a version line must not be the reason the logic half cannot import;
    two spellings, because the package has kept the string in both places across its versions."""
    import impacket
    for probe in (lambda: impacket.VERSION, lambda: impacket.IMPACKET_VERSION,
                  lambda: impacket.__version__):
        try:
            return str(probe())
        except AttributeError:
            pass
    try:
        from impacket.version import VERSION       # ... or in a module of its own
        return str(VERSION)
    except ImportError:
        return "unknown"              # an impacket silent about itself still drives the read fine


def main(argv, remote_factory=ImpacketRemote) -> int:
    """The whole command line: read the one host `--target` names, write the reader's object to
    `--out`, and say what happened by exit code — 0 read, 3 the host answered with an error kind, 2 a
    usage error. `remote_factory` is the seam the tests drive; the default is the transport, so the
    program needs no argument for it and no test needs impacket, a network or a host."""
    if argv == ["--version"]:                     # the identity probe, and exactly that: no target,
        print(f"{PROG} {_impacket_version()}")    # no login, nothing a user or domain could smuggle in
        return EXIT_OK
    args = _parser().parse_args(argv)             # a command line that is not this one is argparse's 2
    password = os.environ.get(args.password_env)
    if not password:
        # the name of the variable and no value of anything, since this line reaches a stage log
        print(f"{PROG}: --password-env names {args.password_env}, which holds no password",
              file=sys.stderr)
        return EXIT_USAGE
    args.out.parent.mkdir(parents=True, exist_ok=True)   # a bad path fails before a login does
    remote = remote_factory(args.target, args.user, args.domain, password, args.timeout)
    record, entered = None, False
    try:
        with _deadline(args.timeout):
            remote.connect()                      # one login, and never a retry of it
            entered = True                        # read_host is about to run: it may change the host
            record = read_host(remote, args.target, _now())
    except (RemoteError, Abort) as exc:
        if record is None:                        # a record read_host returned is kept, never replaced
            # A login that never happened touched nothing (`_refused`). A read that was entered and
            # did not return may have started the service: `_unfinished`, whose restored is false.
            record = (_unfinished(args.target, exc.kind) if entered
                      else _refused(args.target, exc.kind))
    try:
        _write(args.out, record)              # the answer lands BEFORE a close can stall
    finally:
        remote.close()                        # best-effort: what it learned is already written
    return EXIT_OK if record["ok"] else EXIT_HOST_ERROR


def _refused(ip: str, kind: str) -> dict:
    """What a transport that never logged in writes, which is the object `read_host` writes for a host
    that refuses its very first call: nothing read, nothing started, nothing to restore."""
    return {"ip": ip, "ok": False, "error": kind, "read_at": _now(), "os": None, "programs": [],
            "remote_registry": {"before": None, "started": False, "restored": True}}


def _unfinished(ip: str, kind: str) -> dict:
    """What a read that was entered and did not come back writes: it may have changed the service,
    and this process cannot say it was put back — `restored: false` (unknown), never `_refused`'s
    true. The restore itself runs in `read_host`'s finally; this is the record for a signal that cut
    through that finally before it could finish."""
    return {"ip": ip, "ok": False, "error": kind, "read_at": _now(), "os": None, "programs": [],
            "remote_registry": {"before": None, "started": False, "restored": False}}


def _write(out: Path, record: dict) -> None:
    """`--out`, written the way every other artefact here is: the bytes to a `.tmp` beside the target
    and one `os.replace` over it (the pattern of `scanengine/run.py`), so a reader killed mid-write
    leaves the previous answer and never half of this one. Every read is written, an error included:
    a missing file tells the stage nothing about which host said what."""
    tmp = out.with_name(f"{out.name}.tmp")
    tmp.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, out)


def _now() -> str:
    """The stamp the object carries, in the shape every run file uses — `scanengine.run.now_iso`,
    repeated rather than imported because this file is exec'd by its path, under the tool's own
    Python, where `scanengine` is not on the path at all."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
