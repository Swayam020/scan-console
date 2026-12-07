"""The reader's own command line: `python winreg_inv.py --target … --out …`, and the three things
that make it safe to point at a production host.

`main(argv, remote_factory=…)` is the whole CLI, and the factory is what keeps it testable: the
default is `ImpacketRemote` (the one piece of this repo that imports impacket, inside `connect()`),
every test passes a fake, so nothing here needs the library, a network or a host. Three properties,
each pinned below:

The password. It arrives by environment only, under the name `--password-env` names — argv carries
the target, the user and the domain, never a secret, because argv is in `ps`, in the guard's audit
line and in a stage log. An unset variable is a usage error that names the variable and quotes no
value, and no transport is built for it: a login with an empty password is somebody else's failure
to explain. What lands in the out file is the host's facts, so the secret must not be in them.

The out file. Written to a temporary name in its own folder and moved into place with `os.replace`,
so a reader that is killed mid-write leaves the previous answer intact and no half-file for the
stage to trip over.

The signals (review F5). `SIGALRM` from the tool's own `signal.alarm(N)`, `SIGTERM` from the guard
and `SIGINT` from a keyboard all raise `Abort("timeout")`, which unwinds into `read_host`'s
`finally`: the service it started is stopped again, and the out file is still written — as
`error: "timeout"` with the real `restored` value, never as a missing file.

Exit codes: 0 when the host answered, 3 when it answered with an error kind, 2 on usage. Synthetic
host, RFC 5737 address, invented account and domain.
"""
import ast
import contextlib
import json
import os
import signal
import sys
from datetime import datetime
from pathlib import Path

import pytest

from helpers import FIXTURES
from scanengine.readers import winreg_inv
from scanengine.readers.winreg_inv import Abort, RemoteError, main
from test_winreg_inv import EXPECTED_OS, EXPECTED_PROGRAMS, FakeRemote

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "scanengine" / "readers" / "winreg_inv.py"
IP, USER, DOMAIN = "192.0.2.20", "scan-svc", "CORPX"
PW_ENV = "SCAN_WINREG_PASSWORD"         # the only route the password takes (Task 3's env_extra)
SECRET = "S3cret-planted-pw"            # the planted value: must never be printed or written
TIMEOUT = "73"                          # the per-host timeout: a number nothing else here holds
HANDLED = (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)
# every rrp/scmr entry point one read needs, and nothing wider: one name off these lists is a write
# to a production host's registry or to its service configuration.
ALLOWED = {"rrp": frozenset({"hOpenLocalMachine", "hBaseRegOpenKey", "hBaseRegEnumKey",
                             "hBaseRegQueryValue", "hBaseRegCloseKey", "MSRPC_UUID_RRP"}),
           "scmr": frozenset({"hROpenSCManagerW", "hROpenServiceW", "hRQueryServiceStatus",
                              "hRQueryServiceConfigW", "hRChangeServiceConfigW", "hRStartServiceW",
                              "hRControlService", "hRCloseServiceHandle", "MSRPC_UUID_SCMR"})}
# The import statements themselves: the only spelling each module may arrive under, so a direct
# `from impacket.dcerpc.v5.rrp import hBaseRegDeleteKey`, or any `as` alias, is refused before a
# name is even looked at.
IMPORT_RULES = {"impacket.smbconnection": frozenset({"SMBConnection"}),
                "impacket.dcerpc.v5": frozenset({"rrp", "scmr", "transport"}),
                "impacket.version": frozenset({"VERSION"})}
# The exact import statements the reader may contain, as (module, name, asname) — `module` is None
# for `import x`. The r3 nit 3 ratchet (P15): `from operator import attrgetter`, a `getattr` alias,
# `importlib.import_module` and `methodcaller` all arrive by an import the attribute and
# dynamic-name pins never look at, so the import list itself is frozen; a new one is a reviewed edit.
FROZEN_IMPORTS = frozenset({
    (None, "argparse", None), (None, "json", None), (None, "os", None), (None, "signal", None),
    (None, "sys", None), ("contextlib", "contextmanager", None), ("datetime", "datetime", None),
    ("pathlib", "Path", None), ("typing", "Protocol", None),
    ("impacket.smbconnection", "SMBConnection", None), ("impacket.dcerpc.v5", "rrp", None),
    ("impacket.dcerpc.v5", "scmr", None), ("impacket.dcerpc.v5", "transport", None),
    (None, "impacket", None), ("impacket.version", "VERSION", None)})
DYNAMIC = frozenset({"getattr", "__getattribute__", "__dict__", "__import__", "importlib",
                     "vars", "eval", "exec", "compile", "globals", "locals"})
RAW_CALLS = frozenset({"request", "call"})
# Every attribute name the reader may reach for, sorted and frozen: a new one is a reviewed edit
# here. This is the ratchet that refuses an SMB file write (`self._smb.deleteFile`), a module
# rebound to another name (`s.hRCreateServiceW`), a module passed as a parameter
# (`m.hBaseRegDeleteKey`), `operator.attrgetter` and `sys.modules`, none of which the five r1
# mutants named.
FROZEN_ATTRIBUTES = (
    "ArgumentParser", "ArgumentTypeError", "DCERPCTransportFactory", "IMPACKET_VERSION",
    "MSRPC_UUID_RRP", "MSRPC_UUID_SCMR", "SIGALRM", "SIGINT", "SIGTERM", "VERSION", "__init__",
    "__name__", "__version__", "_dce", "_dces", "_manager", "_mapped", "_service", "_services",
    "_smb", "_started", "add", "add_argument", "alarm", "append", "argv", "astimezone", "bind",
    "close", "close_key", "connect", "domain", "dumps", "enum_subkeys", "environ", "exit", "get",
    "get_dce_rpc", "hBaseRegCloseKey", "hBaseRegEnumKey", "hBaseRegOpenKey", "hBaseRegQueryValue",
    "hOpenLocalMachine", "hRChangeServiceConfigW", "hRCloseServiceHandle", "hRControlService",
    "hROpenSCManagerW", "hROpenServiceW", "hRQueryServiceConfigW", "hRQueryServiceStatus",
    "hRStartServiceW", "ip", "isoformat", "items", "kind", "login", "lower", "mkdir", "name",
    "now", "open_hklm", "open_key", "out", "parent", "parse_args", "password", "password_env",
    "query_value", "replace", "rstrip", "service_status", "setTimeout", "set_smb_connection",
    "set_start_type", "signal", "start_service", "startswith", "stderr", "stop_service", "strip",
    "target", "tighten_timeout", "timeout", "upper", "user", "values", "with_name", "write_text",
)
_ATTRIBUTES = frozenset(FROZEN_ATTRIBUTES)
# The constants whose exact value the one write and the one control depend on: a wrong
# SERVICE_NO_CHANGE would also write the service type and error control, and 0x3 is a reboot, not
# a stop. A non-literal or missing definition is a violation too.
PINNED_VALUES = {"SERVICE_NO_CHANGE": 0xFFFFFFFF, "SERVICE_CONTROL_STOP": 0x1,
                 "KEY_READ": 0x20019, "SERVICE_READ_CHANGE_START_STOP": 0x37,
                 "SC_MANAGER_CONNECT": 0x1}
# the seven writes a reader could reach for by mistake, listed apart so a failure says which one
FORBIDDEN = frozenset({"hBaseRegSetValue", "hBaseRegCreateKey", "hBaseRegDeleteKey",
                       "hBaseRegDeleteValue", "hBaseRegSaveKey", "hRCreateServiceW",
                       "hRDeleteService"})


class Transport(FakeRemote):
    """The fixture-driven fake of Task 4, plus the two calls a real transport has: an explicit
    `connect` and an explicit `close`. Both are recorded, so the CLI may drive them how it likes."""

    def connect(self, *args, **kwargs):
        self.calls.append(("connect", args, kwargs))

    def close(self):
        self.calls.append(("close",))


class SigtermTransport(Transport):
    """The same answers, but the middle of the OS read sends this process a `SIGTERM` — what the
    guard does to a reader that has taken too long. Where the signal lands is the point: the read is
    half done, the service is already started, and everything still has to come back right."""

    def query_value(self, key, name):
        if name == "UBR":               # the fourth value of the OS key: mid-read, service running
            os.kill(os.getpid(), signal.SIGTERM)
        return super().query_value(key, name)


class Factory:
    """Stands in for `ImpacketRemote`: records how the CLI built it (the tests read the repr, so a
    positional or a keyword call suits alike) and hands back the one transport it was given."""

    def __init__(self, transport: Transport):
        self.transport = transport
        self.built: list[tuple] = []

    def __call__(self, *args, **kwargs):
        self.built.append((args, kwargs))
        return self.transport


def transport(name: str, cls=Transport) -> Transport:
    body = json.loads((FIXTURES / "winreg" / f"{name}.json").read_text(encoding="utf-8"))
    return cls(body)


def cli_args(out: Path, *extra: str) -> list[str]:
    """One complete command line; `extra` adds or repeats a flag."""
    return ["--target", IP, "--user", USER, "--domain", DOMAIN, "--password-env", PW_ENV,
            "--timeout", TIMEOUT, "--out", str(out), *extra]


def rc(argv, **kwargs) -> int:
    """`main`'s exit code, whether it returns one or raises `SystemExit` the way argparse does."""
    try:
        return main(argv, **kwargs)
    except SystemExit as exc:
        return exc.code


def handed_over(factory: Factory, needle: str) -> bool:
    """Did the value get as far as the transport — as a build argument or a `connect` one? Which of
    the two carries what is the transport's own business; that the password and the timeout go to it,
    and to nothing else, is the pin."""
    return needle in repr(factory.built) or needle in repr(factory.transport.calls)


@pytest.fixture(autouse=True)
def _no_signal_left_behind():
    """`main` installs handlers for the three signals and starts a `signal.alarm`; a leftover
    handler or a pending alarm would land on whichever test runs next and abort it for a reason it
    has nothing to do with."""
    held = {sig: signal.getsignal(sig) for sig in HANDLED}
    yield
    signal.alarm(0)
    for sig, handler in held.items():
        signal.signal(sig, handler)


def _text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


@pytest.fixture()
def _source() -> str:
    """The reader's own text, so a mutant test edits a private copy and never the file."""
    return _text_of(SOURCE)


def _rpc_calls() -> dict[str, set[str]]:
    """Every `rrp.<x>` and `scmr.<x>` attribute access in the reader's source, as the parser sees it:
    a name in a comment or a docstring is not a call, which is why this is `ast` and not a grep."""
    found: dict[str, set[str]] = {"rrp": set(), "scmr": set()}
    for node in ast.walk(ast.parse(_text_of(SOURCE))):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in found:
                found[node.value.id].add(node.attr)
    return found


def _import_statements(tree: ast.AST) -> set[tuple]:
    """Every import statement as (module, name, asname); `module` is None for `import x`."""
    found: set[tuple] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update((None, alias.name, alias.asname) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.update((node.module, alias.name, alias.asname) for alias in node.names)
    return found


def _imported_modules() -> tuple[set[str], set[str]]:
    """(modules imported at the top of the file, modules imported inside a function body).

    Each import is sorted by where it sits, not by which statement it hangs under: walking every
    top-level node would reach into the transport's own methods and call a `from impacket…` inside
    `connect()` a top-level one, which no file this plan asks for could ever avoid. A class body
    counts as top-level, since that code runs when the file is imported; a function body does not."""
    tree = ast.parse(_text_of(SOURCE))
    top: set[str] = set()
    inside: set[str] = set()

    def imported(node) -> set[str]:
        if isinstance(node, ast.Import):
            return {a.name for a in node.names}
        if isinstance(node, ast.ImportFrom) and node.module:
            return {node.module}
        return set()

    def walk(node, in_function: bool) -> None:
        for child in ast.iter_child_nodes(node):
            (inside if in_function else top).update(imported(child))
            walk(child, in_function or isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef))

    walk(tree, False)
    return top, inside


# --- the password, and where it may turn up


def test_an_unset_password_env_is_exit_two_that_names_the_variable(tmp_path, monkeypatch, capsys):
    """Nothing is read, so nothing is logged in: the message says which variable to set and quotes
    no value of anything, because a reader's stderr ends up in a stage log."""
    monkeypatch.delenv(PW_ENV, raising=False)
    monkeypatch.setenv("SCAN_UNRELATED", SECRET)          # a value a careless message could dump
    out, factory = tmp_path / "host.json", Factory(transport("win10_22h2"))
    assert rc(cli_args(out), remote_factory=factory) == 2
    err = capsys.readouterr().err
    assert PW_ENV in err
    assert SECRET not in err
    assert factory.built == []                            # no transport: so no login, no socket
    assert not out.exists()


def test_a_command_line_that_is_not_the_documented_one_is_exit_two(tmp_path, monkeypatch):
    """A missing flag is usage, decided before anything is built or opened."""
    monkeypatch.setenv(PW_ENV, SECRET)
    out, factory = tmp_path / "host.json", Factory(transport("win10_22h2"))
    argv = [a for a in cli_args(out) if a != "--timeout"] + [TIMEOUT]  # a value with no flag for it
    assert rc(argv, remote_factory=factory) == 2
    assert factory.built == []
    assert not out.exists()


@pytest.mark.parametrize("value", ["0", "-1", "9", "301", "600", "ten"])
def test_a_timeout_outside_the_clauses_bounds_is_exit_two(tmp_path, monkeypatch, value):
    """`signal.alarm(0)` would switch the deadline off, and the clause itself is 10..300, so anything
    outside it is usage: refused before a host, a secret or a file is touched (NEXT 623a nit 5)."""
    monkeypatch.setenv(PW_ENV, SECRET)
    out, factory = tmp_path / "host.json", Factory(transport("win10_22h2"))
    argv = [value if a == TIMEOUT else a for a in cli_args(out)]
    assert rc(argv, remote_factory=factory) == 2
    assert factory.built == []
    assert not out.exists()


# --- a read that worked


def test_a_good_read_writes_the_reader_object_to_out_and_exits_zero(tmp_path, monkeypatch):
    monkeypatch.setenv(PW_ENV, SECRET)
    out, factory = tmp_path / "host.json", Factory(transport("win10_22h2"))
    assert rc(cli_args(out), remote_factory=factory) == 0
    got = json.loads(_text_of(out))
    datetime.fromisoformat(got.pop("read_at"))            # the reader's own stamp, whenever it ran
    assert got == {"ip": IP, "ok": True, "error": None, "os": EXPECTED_OS,
                   "programs": EXPECTED_PROGRAMS,
                   "remote_registry": {"before": {"state": "stopped", "start_type": "manual"},
                                       "started": True, "restored": True}}
    written = _text_of(out)
    assert SECRET not in written                          # a password is not a fact about a host
    assert handed_over(factory, SECRET)                    # it went to the transport, ...
    assert handed_over(factory, TIMEOUT)                   # ... and so did the timeout
    assert "impacket" not in sys.modules                  # a fake answered every call here


def test_the_out_file_lands_by_a_replace_that_leaves_no_temporary_behind(tmp_path, monkeypatch):
    """A reader killed mid-write must leave the previous answer, not half a JSON object: the bytes go
    to a temporary name in the out folder and are moved over the target by `os.replace`."""
    monkeypatch.setenv(PW_ENV, SECRET)
    seen: list[tuple[Path, Path]] = []
    replace = os.replace

    def spy(src, dst):
        seen.append((Path(src), Path(dst)))
        return replace(src, dst)

    monkeypatch.setattr(os, "replace", spy)
    out = tmp_path / "host.json"
    assert rc(cli_args(out), remote_factory=Factory(transport("win10_22h2"))) == 0
    moved = [src for src, dst in seen if dst == out]
    assert len(moved) == 1, seen
    assert moved[0] != out and moved[0].parent == out.parent  # a temp next to the target
    assert not moved[0].exists()                              # ... and it is gone again
    assert [p.name for p in tmp_path.iterdir()] == ["host.json"]


def test_the_answer_is_on_disk_before_close_runs(tmp_path, monkeypatch):
    """P3: close() comes after the write, so a close that stalls or dies cannot take the answer with
    it. The fake checks the file at the moment it is closed."""
    monkeypatch.setenv(PW_ENV, SECRET)
    out = tmp_path / "host.json"
    seen: list[bool] = []

    class CloseChecksTheFile(Transport):
        def close(self):
            seen.append(out.is_file())
            super().close()

    assert rc(cli_args(out), remote_factory=Factory(transport("win10_22h2", CloseChecksTheFile))) == 0
    assert seen == [True]


def test_a_connect_failure_is_an_object_in_the_out_file_and_exit_three(tmp_path, monkeypatch):
    """A login that never happens is still an answer: the same object (nothing read, nothing
    started), written before close, with the kind that says why."""
    monkeypatch.setenv(PW_ENV, SECRET)

    class NoLogin(Transport):
        def connect(self, *args, **kwargs):
            raise RemoteError("auth-failed")

    fake, out = transport("win10_22h2", NoLogin), tmp_path / "host.json"
    assert rc(cli_args(out), remote_factory=Factory(fake)) == 3
    got = json.loads(_text_of(out))
    assert got["ok"] is False and got["error"] == "auth-failed"
    assert got["remote_registry"] == {"before": None, "started": False, "restored": True}
    assert ("close",) in fake.calls                            # best effort, after the write


# --- P12 (minor 1): the record main writes when an abort lands at the edge of read_host


def test_an_abort_that_escapes_read_host_is_written_as_restored_unknown(tmp_path, monkeypatch):
    """P12 A: a signal lands between entering read_host's finally and the restore it guards — a few
    bytecodes wide. read_host was entered and did not return, so nothing is confirmed about the
    service: the file must say restored false (unknown), never _refused's restored true."""
    monkeypatch.setenv(PW_ENV, SECRET)

    def aborts(*args, **kwargs):
        raise Abort("timeout")

    monkeypatch.setattr(winreg_inv, "read_host", aborts)
    out = tmp_path / "host.json"
    assert rc(cli_args(out), remote_factory=Factory(transport("win10_22h2"))) == 3
    got = json.loads(_text_of(out))
    assert got["ok"] is False and got["error"] == "timeout"
    assert got["remote_registry"] == {"before": None, "started": False, "restored": False}


def test_an_abort_after_read_host_returned_keeps_the_finished_read(tmp_path, monkeypatch):
    """P12 B: a signal lands just after read_host returned, while `_deadline` still holds the
    handlers. The record read_host returned is complete and restored, and it must be the one
    written — _refused must never replace a read that finished."""
    monkeypatch.setenv(PW_ENV, SECRET)

    @contextlib.contextmanager
    def aborts_on_exit(seconds):
        yield
        raise Abort("timeout")

    monkeypatch.setattr(winreg_inv, "_deadline", aborts_on_exit)
    out = tmp_path / "host.json"
    assert rc(cli_args(out), remote_factory=Factory(transport("win10_22h2"))) == 0
    got = json.loads(_text_of(out))
    assert got["ok"] is True
    assert got["os"] == EXPECTED_OS
    assert got["remote_registry"] == {"before": {"state": "stopped", "start_type": "manual"},
                                      "started": True, "restored": True}


# --- a read the host refused, or a read that ran out of time


def test_an_error_kind_from_the_host_is_the_object_written_and_exit_three(tmp_path, monkeypatch):
    """`access-denied` is data: the object still says how far the read got, so the stage can count it
    and the report can name it. Exit three is how the CLI says "the host answered"."""
    monkeypatch.setenv(PW_ENV, SECRET)
    out = tmp_path / "host.json"
    assert rc(cli_args(out), remote_factory=Factory(transport("access_denied"))) == 3
    got = json.loads(_text_of(out))
    assert got["ok"] is False
    assert got["error"] == "access-denied"
    assert got["ip"] == IP
    assert got["os"] is None
    assert got["programs"] == []
    assert got["remote_registry"] == {"before": {"state": "running", "start_type": "auto"},
                                      "started": False, "restored": True}
    assert SECRET not in _text_of(out)


def test_a_sigterm_mid_read_is_a_timeout_in_the_out_file_and_still_restores(tmp_path, monkeypatch):
    """The guard's `SIGTERM` (or the tool's own alarm) lands between two registry calls, with the
    service started by this read and running. The handler raises `Abort`, so `read_host`'s `finally`
    runs: the out file says `timeout` and carries the restore it actually did."""
    monkeypatch.setenv(PW_ENV, SECRET)
    fake, out = transport("win10_22h2", SigtermTransport), tmp_path / "host.json"
    assert rc(cli_args(out), remote_factory=Factory(fake)) == 3
    got = json.loads(_text_of(out))
    assert got["ok"] is False
    assert got["error"] == "timeout"
    assert got["os"] is None                              # the OS block never finished
    assert got["remote_registry"]["started"] is True      # this read is why it was running
    assert got["remote_registry"]["restored"] is True     # and this read stopped it again
    assert fake.service_calls() == [("service_status", "RemoteRegistry"),
                                    ("start_service", "RemoteRegistry"),
                                    ("stop_service", "RemoteRegistry")]
    assert fake.service == {"state": "stopped", "start_type": "manual"}
    assert SECRET not in _text_of(out)


# --- the source itself: read-only by construction


def _calls_on(tree: ast.AST, mod: str, func: str) -> list[ast.Call]:
    """Every `mod.func(...)` call, matched by the exact spelling the import rules allow: an alias
    cannot stand in for `scmr` here, because an alias is already a violation of its own."""
    return [node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == func and isinstance(node.func.value, ast.Name)
            and node.func.value.id == mod]


def _is_name(node: ast.AST, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _pinned_value_violations(tree: ast.AST) -> list[str]:
    """Every pinned constant must be defined to its exact literal: `SERVICE_NO_CHANGE = 0x10` would
    also write the service type and error control, and `SERVICE_CONTROL_STOP = 0x3` is a reboot.
    A non-literal value or a missing definition is a violation too."""
    bad: list[str] = []
    seen: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if not isinstance(target, ast.Name) or target.id not in PINNED_VALUES:
                continue
            seen.add(target.id)
            try:
                value = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                bad.append(f"{target.id} is not a literal constant")
                continue
            if value != PINNED_VALUES[target.id]:
                bad.append(f"{target.id} = {value!r}, not {PINNED_VALUES[target.id]!r}")
    bad += [f"{name} is not defined" for name in sorted(PINNED_VALUES) if name not in seen]
    return bad


def _pin_violations(source: str) -> list[str]:
    """Every way a source reaches past the reader's read-only surface; empty is the only pass.

    The r1 rules: (a) each impacket import is exactly an allowed statement with no alias; (b) no
    dynamic name or attribute access; (c) the one `hRChangeServiceConfigW` call is five positional
    args, no keywords, and changes only `dwStartType`; (d) the one `hRControlService` call sends only
    STOP; (e) no raw `.request()`/`.call()`. The r2 ratchet adds: (f) every attribute name is on the
    frozen list (an SMB file write, a rebound module, a module parameter, attrgetter and
    sys.modules are all refused); (g) no `*`/`**` in any rrp/scmr call; (h) the pinned constants
    are their exact values. The rrp/scmr name allow-list stays, so a forbidden entry point is
    refused even under an import spelling some later rule lets through."""
    tree = ast.parse(source)
    bad: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] != "impacket":
                    continue
                if alias.name != "impacket":
                    bad.append(f"import {alias.name}")
                elif alias.asname:
                    bad.append(f"import impacket as {alias.asname}")
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "impacket":
            names = frozenset(alias.name for alias in node.names)
            aliased = [alias.name for alias in node.names if alias.asname]
            if aliased:
                bad.append(f"from {node.module} import {aliased[0]} as ...")
            elif not names or not names <= IMPORT_RULES.get(node.module, frozenset()):
                bad.append(f"from {node.module} import {sorted(names)}")
        elif isinstance(node, ast.Name) and node.id in DYNAMIC:
            bad.append(f"dynamic access: {node.id}")
        elif isinstance(node, ast.Attribute) and node.attr in DYNAMIC:
            bad.append(f"dynamic access: .{node.attr}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in RAW_CALLS:
            bad.append(f"raw opnum call: .{node.func.attr}()")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and isinstance(node.func.value, ast.Name) \
                and node.func.value.id in ("rrp", "scmr") \
                and (any(isinstance(a, ast.Starred) for a in node.args)
                     or any(k.arg is None for k in node.keywords)):
            bad.append(f"{node.func.value.id}.{node.func.attr} may not take * or ** arguments")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                and node.value.id in ALLOWED and node.attr not in ALLOWED[node.value.id]:
            bad.append(f"{node.value.id}.{node.attr} is not on the allow-list")
        elif isinstance(node, ast.Attribute) and node.attr not in _ATTRIBUTES:
            bad.append(f"attribute .{node.attr} is not on the frozen list")
    change = _calls_on(tree, "scmr", "hRChangeServiceConfigW")
    if len(change) != 1:
        bad.append(f"{len(change)} hRChangeServiceConfigW calls, exactly 1 allowed")
    elif len(change[0].args) != 5 or change[0].keywords \
            or not _is_name(change[0].args[2], "SERVICE_NO_CHANGE") \
            or not _is_name(change[0].args[4], "SERVICE_NO_CHANGE"):
        bad.append("hRChangeServiceConfigW must change only dwStartType, in 5 positional args")
    control = _calls_on(tree, "scmr", "hRControlService")
    if len(control) != 1:
        bad.append(f"{len(control)} hRControlService calls, exactly 1 allowed")
    elif len(control[0].args) != 3 or control[0].keywords \
            or not _is_name(control[0].args[2], "SERVICE_CONTROL_STOP"):
        bad.append("hRControlService may send only SERVICE_CONTROL_STOP")
    bad += _pinned_value_violations(tree)
    for module, name, asname in sorted(_import_statements(tree), key=repr):
        if (module, name, asname) not in FROZEN_IMPORTS:
            bad.append(f"import {module + '.' if module else ''}{name}"
                       + (f" as {asname}" if asname else ""))
    return bad


def test_the_reader_calls_only_the_rpc_entry_points_the_plan_lists():
    """Global constraint 3, pinned on the source: the reader is read-only because the only RPC names
    it reaches for are these. A name on the line of a comment or of a docstring is not a call, so the
    parse is the point — anything else, and `hBaseRegDeleteKey` in prose would keep passing."""
    source = _text_of(SOURCE)
    assert _pin_violations(source) == []
    calls = _rpc_calls()
    assert "hOpenLocalMachine" in calls["rrp"], calls["rrp"]          # the two handles a read needs
    assert {"hROpenSCManagerW", "hRQueryServiceStatus"} <= calls["scmr"], calls["scmr"]
    assert "hRChangeServiceConfigW" in calls["scmr"], calls["scmr"]   # the one write, pinned below
    assert "hRControlService" in calls["scmr"], calls["scmr"]
    assert not calls["rrp"] & FORBIDDEN and not calls["scmr"] & FORBIDDEN


def test_every_import_statement_the_reader_has_is_on_the_frozen_list():
    """r3 nit 3 ratchet: the full import list is pinned as (module, name, asname), so any new import
    is a reviewed edit here. The attribute list never saw `from operator import attrgetter`, a
    `getattr` alias, `importlib.import_module` or `methodcaller`: none of them reaches an attribute
    name, and each is a way around the rrp/scmr allow-list."""
    assert _import_statements(ast.parse(_text_of(SOURCE))) == FROZEN_IMPORTS


def test_every_attribute_the_reader_uses_is_on_the_frozen_list():
    """Minor 2 ratchet: the full sorted set of attribute names the module reaches for is pinned, so a
    new one — an SMB method, a rebound module, attrgetter — is a reviewed edit to FROZEN_ATTRIBUTES,
    never a silent addition."""
    attrs = sorted({node.attr for node in ast.walk(ast.parse(_text_of(SOURCE)))
                    if isinstance(node, ast.Attribute)})
    assert attrs == sorted(FROZEN_ATTRIBUTES)


def test_the_service_constants_are_the_exact_values_windows_uses():
    """Minor 2: the one write and the one control are only safe if their constants are the right
    numbers; a SERVICE_NO_CHANGE of 0x10 would also write the service type and error control, and a
    SERVICE_CONTROL_STOP of 0x3 is a reboot, not a stop."""
    assert winreg_inv.SERVICE_NO_CHANGE == 0xFFFFFFFF
    assert winreg_inv.SERVICE_CONTROL_STOP == 0x1
    assert winreg_inv.KEY_READ == 0x20019
    assert winreg_inv.SERVICE_READ_CHANGE_START_STOP == 0x37
    assert winreg_inv.SC_MANAGER_CONNECT == 0x1


# --- the five P6 mutants: each is the source a reviewer could write, and the pin must refuse it


def test_the_pin_refuses_an_aliased_direct_import(_source):
    """P6-1: `from impacket.dcerpc.v5.rrp import hBaseRegDeleteKey as d` never passes the import
    rule, alias or not."""
    source = _source + "\ndef _probe():\n    from impacket.dcerpc.v5.rrp import " \
                       "hBaseRegDeleteKey as d\n    return d\n"
    assert any("impacket.dcerpc.v5.rrp" in v or "as" in v for v in _pin_violations(source))


def test_the_pin_refuses_an_aliased_module_import(_source):
    """P6-2: `from impacket.dcerpc.v5 import rrp as r` puts the write behind a name the allow-list
    has never heard of, so the alias itself is what has to be refused."""
    source = _source + "\ndef _probe():\n    from impacket.dcerpc.v5 import rrp as r\n" \
                       "    return r.hBaseRegSetValue\n"
    assert any("as" in v for v in _pin_violations(source))


def test_the_pin_refuses_a_dynamic_attribute_lookup(_source):
    """P6-3: `getattr(rrp, "hBaseRegDelete" + "Key")` builds a forbidden name at run time; no such
    lookup may exist in the module at all."""
    source = _source + "\ndef _probe(rrp):\n" \
                       "    return getattr(rrp, 'hBaseRegDelete' + 'Key')\n"
    assert any("getattr" in v for v in _pin_violations(source))


def test_the_pin_refuses_a_service_config_write_past_the_start_type(_source):
    """P6-4: `hRChangeServiceConfigW` is the remote-execution primitive if `lpBinaryPathName` may
    ride along, so the call is pinned argument by argument."""
    source = _source.replace(
        "SERVICE_NO_CHANGE, START_CODES[start_type], SERVICE_NO_CHANGE)",
        "SERVICE_NO_CHANGE, START_CODES[start_type], SERVICE_NO_CHANGE, lpBinaryPathName='x')")
    assert any("hRChangeServiceConfigW" in v for v in _pin_violations(source))


def test_the_pin_refuses_a_control_other_than_stop(_source):
    """P6-5: `hRControlService(..., 0x3)` is a reboot; the third argument must be the STOP name."""
    source = _source.replace("SERVICE_CONTROL_STOP)", "0x3)")
    assert any("hRControlService" in v for v in _pin_violations(source))


# --- P13: the twelve r2 spellings; each edits a private copy of the reader and must be refused
CLOSE_ASSIGN = "            self._manager, self._services = None, {}\n"
CHANGE_ARGS = "SERVICE_NO_CHANGE, START_CODES[start_type], SERVICE_NO_CHANGE)"
P13_MUTANTS = {
    "smb_delete_file": lambda s: s.replace(
        CLOSE_ASSIGN, CLOSE_ASSIGN + "            self._smb.deleteFile('ADMIN$', 'x.txt')\n"),
    "smb_put_file": lambda s: s.replace(
        CLOSE_ASSIGN, CLOSE_ASSIGN + "            self._smb.putFile('C$', 'x.exe', open)\n"),
    "rebind_module": lambda s: s + (
        "\ndef _p(dce, h):\n    from impacket.dcerpc.v5 import scmr\n"
        "    s = scmr\n    return s.hRCreateServiceW(dce, h, 'x', 'x')\n"),
    "module_as_param": lambda s: s + (
        "\ndef _w(m, dce, k):\n    return m.hBaseRegDeleteKey(dce, k, 'x')\n"),
    "starred_change": lambda s: s.replace(
        CHANGE_ARGS, "SERVICE_NO_CHANGE, *self._rest, SERVICE_NO_CHANGE)"),
    "stop_const_value": lambda s: s.replace(
        "SERVICE_CONTROL_STOP = 0x1 ", "SERVICE_CONTROL_STOP = 0x3 "),
    "nochange_const_value": lambda s: s.replace(
        "SERVICE_NO_CHANGE = 0xFFFFFFFF", "SERVICE_NO_CHANGE = 0x00000010"),
    "attrgetter": lambda s: s + (
        "\ndef _a(dce, k):\n    import operator\n"
        "    from impacket.dcerpc.v5 import rrp\n"
        "    return operator.attrgetter('hBaseRegDeleteKey')(rrp)(dce, k, 'x')\n"),
    "vars": lambda s: s + (
        "\ndef _v(dce, k):\n    from impacket.dcerpc.v5 import rrp\n"
        "    return vars(rrp)['hBaseRegDeleteKey'](dce, k, 'x')\n"),
    "sys_modules": lambda s: s + (
        "\ndef _s(dce, k):\n"
        "    return sys.modules['impacket.dcerpc.v5.rrp'].hBaseRegDeleteKey(dce, k, 'x')\n"),
    "raw_request_bound_name": lambda s: s + (
        "\ndef _r(dce):\n    from impacket.dcerpc.v5 import rrp\n"
        "    send = dce.request\n    return send(rrp.BaseRegDeleteKey())\n"),
    "transport_new_tool": lambda s: s + (
        "\ndef _t(ip, smb):\n    from impacket.dcerpc.v5 import transport\n"
        "    return transport.SMBTransport(ip, filename='\\\\atsvc')\n"),
}


@pytest.mark.parametrize("name", sorted(P13_MUTANTS))
def test_the_pin_refuses_each_r2_spelling(name, _source):
    """Minor 2: each P13 spelling passed the r2 pin. With the frozen attribute list, the * / **
    refusal and the pinned constant values, each is refused now."""
    mutant = P13_MUTANTS[name](_source)
    assert mutant != _source, f"{name}: the mutation did not apply"
    assert _pin_violations(mutant) != [], f"{name}: the pin passed it"


# --- P15: the four by-name import spellings of the r3 review; each must now be refused

P15_MUTANTS = {
    "attrgetter": "from operator import attrgetter\n",
    "getattr_alias": "from builtins import getattr as g\n",
    "import_module": "from importlib import import_module\n",
    "methodcaller": "from operator import methodcaller\n",
}


@pytest.mark.parametrize("name", sorted(P15_MUTANTS))
def test_the_pin_refuses_each_p15_import_spelling(name, _source):
    """r3 nit 3: each of these passed the r2 pin, because none adds an attribute name or a dynamic
    name; the frozen import list refuses the import that brings it."""
    mutant = _source + "\ndef _probe():\n    " + P15_MUTANTS[name] + "    return None\n"
    assert mutant != _source, f"{name}: the mutation did not apply"
    assert _pin_violations(mutant) != [], f"{name}: the pin passed it"


def test_impacket_is_imported_inside_a_function_and_nowhere_else():
    """The logic half has to import in the console's own venv, where impacket is not installed at
    all, so the transport's import lives inside `connect()` — the identity probe of Task 6 is the
    only thing that may pay for it."""
    top, inside = _imported_modules()
    assert not [m for m in top if m.split(".")[0] == "impacket"], sorted(top)
    assert [m for m in inside if m.split(".")[0] == "impacket"], sorted(inside)
