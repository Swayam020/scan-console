"""The transport, end to end over an offline stub `impacket` — the real `ImpacketRemote`, never the
real library.

`ImpacketRemote` is the only code in the repo that imports impacket; the logic tests inject a fake
`Remote` and never touch it. This module closes that hole offline: `tests/fakes/impacket` mirrors
the shapes of impacket 0.14 (read from the installed source, never run), the fixture puts it first on
`sys.path`, and a real read then runs through every line of the transport — the SMB login, two bound
DCE pipes, the five `rrp` calls and the eight `scmr` ones. What is pinned here:

- the real API: `get_dce_rpc()`, `connect()` returning 1, `bind(UUID)`, the response fields, the
  `(type, data)` tuple, and REG_SZ/key names arriving NUL-terminated;
- absence versus failure: a key the host does not have is the one internal `absent` and never fails
  the read; a stalled socket (`NetBIOSTimeout`, not an OSError) is a failed read, `ok: false`, with
  whatever was read kept;
- the signals through this transport: a SIGTERM mid-call unwinds into restore, the out file lands,
  and the record says `timeout`, not `ok: true`.

Synthetic host, RFC 5737 address, invented account and a planted password that is never printed.
"""
import importlib
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

import pytest

from scanengine.readers.winreg_inv import (
    ABSENT,
    ERRORS,
    SERVICE,
    ImpacketRemote,
    _deadline,
    main,
    read_host,
)
from test_winreg_inv import EXPECTED_OS, EXPECTED_PROGRAMS

REPO = Path(__file__).resolve().parents[1]
FAKES = REPO / "tests" / "fakes"
IP, USER, DOMAIN = "192.0.2.20", "scan-svc", "CORPX"
NOW = "2026-11-16T12:00:00+05:30"
PW_ENV, SECRET = "SCAN_WINREG_PASSWORD", "S3cret-planted-pw"    # pragma: allowlist secret
HANDLED = (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)


@pytest.fixture()
def stub():
    """`tests/fakes` first on `sys.path`, a fresh host, and no real impacket anywhere near it.

    Everything named `impacket*` already imported is put aside (there is no reason for any here), the
    stub is imported and checked for its `STUB` mark, and the world is put back afterwards."""
    held = {name: module for name, module in sys.modules.items()
            if name == "impacket" or name.startswith("impacket.")}
    for name in held:
        del sys.modules[name]
    sys.path.insert(0, str(FAKES))
    try:
        impacket = importlib.import_module("impacket")
        assert getattr(impacket, "STUB", False) is True, "a real impacket answered: refusing"
        state = importlib.import_module("impacket._stub")
        state.reset()
        yield state
    finally:
        sys.path.remove(str(FAKES))
        for name in list(sys.modules):
            if name == "impacket" or name.startswith("impacket."):
                del sys.modules[name]
        sys.modules.update(held)


@pytest.fixture(autouse=True)
def _no_signal_left_behind():
    held = {sig: signal.getsignal(sig) for sig in HANDLED}
    yield
    signal.alarm(0)
    for sig, handler in held.items():
        signal.signal(sig, handler)


def _cli(out: Path) -> list[str]:
    return ["--target", IP, "--user", USER, "--domain", DOMAIN, "--password-env", PW_ENV,
            "--timeout", "10", "--out", str(out)]


def _read(stub, timeout: int = 20) -> dict:
    """One real read over the stub, inside the tool's own deadline machinery."""
    remote = ImpacketRemote(IP, USER, DOMAIN, SECRET, timeout)
    try:
        with _deadline(timeout):
            remote.connect()
            return read_host(remote, IP, NOW)
    finally:
        remote.close()


# --- a read that worked, through every line the fake `Remote` never runs


def test_the_real_transport_reads_the_stub_host_end_to_end(stub):
    record = _read(stub)
    assert record == {"ip": IP, "ok": True, "error": None, "read_at": NOW, "os": EXPECTED_OS,
                      "programs": EXPECTED_PROGRAMS,
                      "remote_registry": {"before": {"state": "stopped", "start_type": "demand"},
                                          "started": True, "restored": True}}
    assert stub.now() == {"state": 1, "start": 3}          # stopped again, start type unchanged
    # one login, and no NTLMv1 fallback: a second attempt would count toward a lockout
    assert ("login", USER, DOMAIN, False) in stub.LOG
    # the two interfaces were bound, each on its own pipe, over that one SMB session
    binds = {item[2]: item[1] for item in stub.LOG if item[0] == "dce.bind"}
    assert binds == {b"338CD001-2244-31F1-AAAA-900038001003|1.0":
                     f"ncacn_np:{IP}[\\pipe\\winreg]",
                     b"367ABB81-9844-35F1-AD32-98F038001003|2.0":
                     f"ncacn_np:{IP}[\\pipe\\svcctl]"}
    # least privilege, spelled as numbers: KEY_READ on both handle opens, 0x37 on the service
    assert ("open_hklm", 0x20019) in stub.LOG
    opens = [item for item in stub.LOG if item[0] == "open"]
    assert opens and all(access == 0x20019 for _kind, _path, access in opens)
    assert ("open_service", SERVICE, 0x37) in stub.LOG
    assert SECRET not in repr(record)


def test_a_missing_uninstall_view_is_absence_not_a_failed_read(stub):
    del stub.KEYS["SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"]
    record = _read(stub)
    assert record["ok"] is True
    assert record["programs"] == [p for p in EXPECTED_PROGRAMS if p["arch"] == "x64"]
    assert ABSENT not in ERRORS


# --- absence versus failure: only a real not-found status may be swallowed


def test_a_stalled_socket_is_a_failed_read_that_keeps_what_was_read(stub):
    """impacket's NetBIOSTimeout is an Exception, not an OSError, so nothing about it says
    "missing key": it must fail the read, and the entries read before it must stay."""
    stub.QUERY_ERROR = ("zebra-agent", "DisplayVersion", stub.NetBIOSTimeout("timed out"))
    record = _read(stub)
    assert record["ok"] is False
    assert record["error"] == "other"
    assert record["programs"] == [{"name": "Widget Toolkit", "version": "3.1.0",
                                   "publisher": "Widget Works", "arch": "x64"}]


def test_an_access_denied_from_the_host_is_its_own_kind(stub):
    from impacket.dcerpc.v5 import rrp

    stub.QUERY_ERROR = ("zebra-agent", "DisplayVersion", rrp.DCERPCSessionError(5))
    record = _read(stub)
    assert record["ok"] is False
    assert record["error"] == "access-denied"


# --- the signals, through the real transport, and the out file


def test_a_sigterm_mid_call_restores_writes_the_out_file_and_is_not_ok(stub, tmp_path, monkeypatch):
    """The guard's SIGTERM lands inside a stalled RPC, with RemoteRegistry started by this read. The
    handler raises `Abort`, restore runs, the out file is written, and the record is `timeout`."""
    monkeypatch.setenv(PW_ENV, SECRET)
    stub.STALL = 0.5                            # every entry's DisplayName query hangs
    out = tmp_path / "host.json"
    timer = threading.Timer(0.3, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    began = time.monotonic()
    try:
        rc = main(_cli(out))
    finally:
        timer.cancel()
    elapsed = time.monotonic() - began
    assert rc == 3
    assert elapsed < 6, elapsed                 # the alarm, not 5 stacked 0.5 s stalls
    got = json.loads(out.read_text(encoding="utf-8"))
    assert got["ok"] is False
    assert got["error"] == "timeout"
    assert got["remote_registry"]["started"] is True       # this read is why it was running
    assert got["remote_registry"]["restored"] is True      # and this read stopped it again
    assert stub.now() == {"state": 1, "start": 3}
    assert ("control", "svc:RemoteRegistry", 1) in stub.LOG


def test_an_abort_swallowed_by_a_bare_except_is_raised_again_at_the_transport(stub):
    """impacket has bare `except:` blocks, so the handler's `Abort` can vanish. The sticky flag plus
    the check at the end of every mapped call is what stops the read from running on."""
    stub.STALL, stub.SWALLOW = 0.5, True
    remote = ImpacketRemote(IP, USER, DOMAIN, SECRET, 10)
    began = time.monotonic()
    try:
        with _deadline(1):
            remote.connect()
            record = read_host(remote, IP, NOW)
    finally:
        remote.close()
    elapsed = time.monotonic() - began
    assert record["ok"] is False
    assert record["error"] == "timeout"
    assert 0.8 <= elapsed < 5, elapsed
    assert record["remote_registry"]["restored"] is True
    assert stub.now() == {"state": 1, "start": 3}
