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
import json
import os
import signal
import sys
from datetime import datetime
from pathlib import Path

import pytest

from helpers import FIXTURES
from scanengine.readers.winreg_inv import main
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
                             "hBaseRegQueryValue", "hBaseRegCloseKey"}),
           "scmr": frozenset({"hROpenSCManagerW", "hROpenServiceW", "hRQueryServiceStatus",
                              "hRQueryServiceConfigW", "hRChangeServiceConfigW", "hRStartServiceW",
                              "hRControlService", "hRCloseServiceHandle"})}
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


def _rpc_calls() -> dict[str, set[str]]:
    """Every `rrp.<x>` and `scmr.<x>` attribute access in the reader's source, as the parser sees it:
    a name in a comment or a docstring is not a call, which is why this is `ast` and not a grep."""
    found: dict[str, set[str]] = {"rrp": set(), "scmr": set()}
    for node in ast.walk(ast.parse(_text_of(SOURCE))):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in found:
                found[node.value.id].add(node.attr)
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


def test_the_reader_calls_only_the_rpc_entry_points_the_plan_lists():
    """Global constraint 3, pinned on the source: the reader is read-only because the only RPC names
    it reaches for are these. A name on the line of a comment or of a docstring is not a call, so the
    parse is the point — anything else, and `hBaseRegDeleteKey` in prose would keep passing."""
    calls = _rpc_calls()
    assert "hOpenLocalMachine" in calls["rrp"], calls["rrp"]          # the two handles a read needs
    assert {"hROpenSCManagerW", "hRQueryServiceStatus"} <= calls["scmr"], calls["scmr"]
    for mod in ALLOWED:
        extra = calls[mod] - ALLOWED[mod]
        assert not extra, f"{mod}.{sorted(extra)[0]} is not on the allow-list"
        assert not calls[mod] & FORBIDDEN, f"{mod} writes: {sorted(calls[mod] & FORBIDDEN)}"


def test_impacket_is_imported_inside_a_function_and_nowhere_else():
    """The logic half has to import in the console's own venv, where impacket is not installed at
    all, so the transport's import lives inside `connect()` — the identity probe of Task 6 is the
    only thing that may pay for it."""
    top, inside = _imported_modules()
    assert not [m for m in top if m.split(".")[0] == "impacket"], sorted(top)
    assert [m for m in inside if m.split(".")[0] == "impacket"], sorted(inside)
