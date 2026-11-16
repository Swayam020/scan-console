"""The reader's logic: `read_host` over an injected `Remote`, with no impacket anywhere near it.

Everything Windows-facing sits behind the nine calls of the protocol below — Task 5's
`ImpacketRemote` is the only code that imports impacket, and it runs under the tool environment's
own Python — so a whole read is testable offline against a fake answering from a fixture. Three
rules, each pinned by a test in `tests/test_winreg_inv.py`:

The service. A remote read needs `RemoteRegistry`, which on a workstation is stopped and sometimes
disabled. It is started only where it has to be, a disabled one is set to `demand` for the read and
back to `disabled` afterwards, and all of it is undone in a `finally` a timeout cannot skip: one
login, at most one start, one stop, never a retry. What the service looked like before comes back as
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
from contextlib import contextmanager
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
# A key the host does not have at all reaches us as "other" (Task 5's mapping). The 32-bit view is
# commonly absent and an entry can be enumerated and then gone: neither is a failed read.
ABSENT = "other"


class RemoteError(Exception):
    """A transport call that failed, carrying one of ERRORS as `kind`."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class Abort(Exception):
    """Raised by Task 5's signal handlers: the read is over, restore what it started."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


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
    """One host, one login, one read, in the shape `<run>/winreg.json` holds under `hosts`."""
    before: dict | None = None
    os_block: dict | None = None
    programs: list[dict] = []
    error = "other"                     # only a read that reaches the end of the try clears it
    started, was_type = False, None
    try:
        state, start_type = remote.service_status(SERVICE)
        before = {"state": state, "start_type": start_type}
        if state != "running":
            if start_type == "disabled":
                # `demand` is what lets the one start through; put back below, never left changed.
                remote.set_start_type(SERVICE, "demand")
                was_type = start_type
            remote.start_service(SERVICE)
            started = True
        os_block, programs = _read_registry(remote)
        error = None
    except (RemoteError, Abort) as exc:
        error = exc.kind                # a host that will not answer is data, not a traceback
    finally:
        # every read that started the service stops it again, a read cut short included
        restored = not started or _restore(remote, was_type)
    return {"ip": ip, "ok": error is None, "error": error, "read_at": now, "os": os_block,
            "programs": programs,
            "remote_registry": {"before": before, "started": started, "restored": restored}}


def _read_registry(remote: Remote) -> tuple[dict, list[dict]]:
    """The two reads that need a registry handle: the OS block, then the programs of its arch."""
    hklm = remote.open_hklm()
    try:
        os_block = _read_os(remote, hklm)
        return os_block, _read_programs(remote, hklm, os_block["arch"])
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


def _read_programs(remote: Remote, hklm, host_arch: str) -> list[dict]:
    """Both uninstall views as one list: nameless entries and Windows components gone, exact repeats
    collapsed to one line each, the whole thing ordered by name and then version."""
    found = _view(remote, hklm, UNINSTALL_KEY, "x64" if host_arch in X64_ARCHES else "x86")
    found += _view(remote, hklm, WOW_KEY, "x86")     # a 32-bit host has no such key at all
    seen, kept = set(), []
    for entry in found:
        mark = (entry["name"], entry["version"], entry["publisher"], entry["arch"])
        if mark not in seen:
            seen.add(mark)
            kept.append(entry)
    return sorted(kept, key=lambda e: (e["name"].lower(), e["version"]))


def _view(remote: Remote, hklm, path: str, arch: str) -> list[dict]:
    """One uninstall view's entries; a view the host does not have is one with nothing in it."""
    try:
        with _key(remote, hklm, path) as view:
            names = list(remote.enum_subkeys(view))
            found = [entry for name in names
                     if (entry := _entry(remote, view, name, arch)) is not None]
    except RemoteError as exc:
        if exc.kind != ABSENT:
            raise
        return []
    return found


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


def _restore(remote: Remote, start_type: str | None) -> bool:
    """Stop the service and undo the start-type change. A call that fails is one honest
    `restored: false` and no exception: the read worked, and the service can be fixed by hand."""
    done = True
    try:
        remote.stop_service(SERVICE)
    except (RemoteError, Abort):
        done = False
    if start_type is not None:              # it was disabled before this read; put it back that way
        try:
            remote.set_start_type(SERVICE, start_type)
        except (RemoteError, Abort):
            done = False
    return done


def _text(value) -> str:
    """A registry value as trimmed text: names come out of keys padded; absent is empty."""
    return "" if value is None else str(value).strip()


def _number(value) -> int:
    """A registry value as an int: a REG_SZ build number is as good as a REG_DWORD one, junk is 0."""
    try:
        return int(_text(value))
    except ValueError:
        return 0
