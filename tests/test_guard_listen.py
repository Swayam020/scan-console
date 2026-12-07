"""NEXT 495a: the passive listener's guard door (spec 2026-12-06-passive-listener-design.md §4, §5, §6.6), tests 1-4 and 7.

Offline: every test here but the netns one (tests/test_listen_netns.py) uses a fake tcpdump and the real
/usr/bin/timeout wrapper, which sends no packet. The fixture interface name is read from /sys only; the fake
never opens a device. The door's argv, filter, vet, memfd and end classification are exercised through a real
Guard; a stop or a finish kills only the door's own process group.
"""
import ast
import fcntl
import ipaddress
import json
import os
import random
import re
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from helpers import make_scope
from scanengine import guard as guard_mod
from scanengine.grammar import Ctx, Refused
from scanengine.guard import (CHUNK_S, LISTEN_BIN, LISTEN_ENV, LISTEN_TIMEOUT_BIN, LISTEN_TOOL, MAX_BLOCKS,
                              MAX_CHUNK_BYTES, Guard, ListenCall, ListenSetup, Stopped)
from test_grammar_fuzz import DANGEROUS, SAFE

MARKER = b"listener-fixture-marker-495a"
STDERR_LINE = "listening on fake0, link-type EN10MB"
GUARD_SRC = Path(guard_mod.__file__)


# --- helpers ------------------------------------------------------------------------------------

def ethernet_iface() -> str:
    """The first Ethernet link in /sys/class/net: a name for the fake's argv, never a capture device."""
    root = Path("/sys/class/net")
    for name in sorted(os.listdir(root)):
        try:
            kind = (root / name / "type").read_text().strip()
        except OSError:
            continue
        if kind == "1" and guard_mod.LISTEN_IFACE_RE.fullmatch(name) and name not in ("any", "lo"):
            return name
    pytest.skip("this host has no Ethernet interface to name in the listener's argv")


def pcap(payloads: list[bytes], *, magic: int = 0xA1B2C3D4) -> bytes:
    head = struct.pack("<IHHIIII", magic, 2, 4, 0, 0, 1600, 1)
    return head + b"".join(struct.pack("<IIII", 1, 0, len(p), len(p)) + p for p in payloads)


def read_pcap(fd: int) -> list[bytes]:
    os.lseek(fd, 0, os.SEEK_SET)
    data = b""
    while True:
        part = os.read(fd, 65536)
        if not part:
            break
        data += part
    assert len(data) >= 24 and data[:4] == b"\xd4\xc3\xb2\xa1"
    out, at = [], 24
    while at + 16 <= len(data):
        incl = int.from_bytes(data[at + 8:at + 12], "little")
        out.append(data[at + 16:at + 16 + incl])
        at += 16 + incl
    assert at == len(data)
    return out


def _tmpdir_entries() -> set[Path]:
    """$TMPDIR's own top-level entries right now (r3 nit 2). The test lists them BEFORE a chunk, so afterwards it
    walks only what appeared while the chunk ran: never the shared scratch's millions of old files (minor 1)."""
    tmpdir = Path(os.environ.get("TMPDIR") or "/tmp")
    try:
        return set(tmpdir.iterdir())
    except OSError:
        return set()


def _new_entries(before: set[Path]) -> list[Path]:
    """The $TMPDIR entries that were not there before the chunk: each is walked whole (r3 nit 2)."""
    return sorted(_tmpdir_entries() - before)


def _same_device(path: Path, dev: int) -> bool:
    try:
        return os.stat(path).st_dev == dev
    except OSError:
        return False


def _files_holding_marker(root: Path, marker: bytes, skip: Path, *, recurse: bool) -> tuple[int, float]:
    """Read every file under root (or just its top level; a file root is read itself) and assert none holds marker;
    stay on root's mount and off symlinks, and let a file that vanished (FileNotFoundError) go: it cannot hold the
    marker. Returns (files read, seconds taken). r3 nit 3: os.walk's `dirs` is pruned to root's device before the
    walk descends, so a mount inside root (FUSE, ramfs) is never entered, let alone read."""
    started = time.monotonic()

    def done(read: int) -> tuple[int, float]:
        return read, time.monotonic() - started

    try:
        root_stat = os.stat(root)
    except OSError:
        return done(0)
    if root.is_symlink():
        return done(0)
    if not stat.S_ISDIR(root_stat.st_mode):                 # a new $TMPDIR entry that is a file
        try:
            data = root.read_bytes()
        except OSError:
            return done(0)
        assert marker not in data, root
        return done(1)
    root_dev = root_stat.st_dev
    if recurse:
        walked = []
        for folder, dirs, files in os.walk(root, followlinks=False):
            try:
                folder_dev = os.stat(folder).st_dev
            except OSError:
                dirs[:] = []
                continue
            dirs[:] = [name for name in dirs if not (Path(folder) / name).is_symlink()
                       and _same_device(Path(folder) / name, folder_dev)]
            if folder_dev == root_dev:
                walked.append((folder, files))
    else:
        try:
            walked = [(str(root), [entry.name for entry in root.iterdir() if not entry.is_dir()])]
        except OSError:
            return done(0)
    read = 0
    for folder, names in walked:
        for name in names:
            path = Path(folder) / name
            if not path.is_file() or path == skip or path.is_symlink():
                continue
            try:
                if os.stat(path).st_dev != root_dev:
                    continue
                data = path.read_bytes()
            except FileNotFoundError:                       # renamed or vacuumed between list and read
                continue
            except OSError:
                continue
            read += 1
            assert marker not in data, path
    return done(read)


def fake_tcpdump(tmp_path: Path, *, records: int = 3, sleep: float = 30.0, rc: int | None = None,
                 raw: bytes | None = None, side: Path | None = None, delay: float = 0.0) -> Path:
    """A fake tcpdump: --version prints the pinned banner; otherwise it writes a pcap to stdout (after `delay`
    seconds, to reproduce a chunk cut before its first byte), a stderr line, then at last its `side` JSON
    (pid, env and open fds), then sleeps (or exits `rc`). Side last, so a test that waits for `side` knows
    the pcap is already on its stdout."""
    path = tmp_path / "fake-tcpdump"
    payloads = [MARKER + b"-%04d" % i for i in range(records)]
    side_text = "None" if side is None else repr(str(side))
    script = f"""#!{sys.executable}
import json, os, struct, sys, time
if "--version" in sys.argv:
    print("tcpdump version 4.99.0")
    sys.exit(0)
side = {side_text}
time.sleep({delay!r})
raw = {raw!r}
if raw is None:
    hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1600, 1)
    payloads = {payloads!r}
    data = hdr + b"".join(struct.pack("<IIII", 1, 0, len(p), len(p)) + p for p in payloads)
else:
    data = raw
sys.stdout.buffer.write(data)
sys.stdout.buffer.flush()
sys.stderr.write({STDERR_LINE!r} + "\\n")
sys.stderr.flush()
if side:
    fds = []
    for n in os.listdir("/proc/self/fd"):
        try:
            fds.append(os.readlink("/proc/self/fd/" + n))
        except OSError:
            pass
    with open(side, "w") as f:
        json.dump({{"pid": os.getpid(), "env": dict(os.environ), "fds": fds, "done": False}}, f)
if {rc!r} is not None:
    sys.exit({rc!r})
time.sleep({sleep!r})
if side:
    with open(side, "w") as f:
        json.dump({{"pid": os.getpid(), "env": dict(os.environ), "fds": [], "done": True}}, f)
"""
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def fake_nmap(tmp_path: Path, started: Path, done: Path) -> Path:
    path = tmp_path / "fake-nmap"
    path.write_text(f"""#!{sys.executable}
import json, os, sys, time
fds = []
for n in os.listdir("/proc/self/fd"):
    try:
        fds.append(os.readlink("/proc/self/fd/" + n))
    except OSError:
        pass
with open({str(started)!r}, "w") as f:
    json.dump({{"pid": os.getpid(), "fds": fds}}, f)
time.sleep(3)
with open({str(done)!r}, "w") as f:
    json.dump({{"pid": os.getpid(), "done": True}}, f)
sys.exit(0)
""", encoding="utf-8")
    path.chmod(0o755)
    return path


def setup_for(iface: str, targets=("192.0.2.5", "192.0.2.10", "192.0.2.11"),
              net: str = "192.0.2.0/24", local=(), edges=()) -> ListenSetup:
    return ListenSetup(iface, ipaddress.IPv4Network(net), tuple(targets),
                       frozenset(local), frozenset(edges))


def build_guard(tmp_path: Path, *, listen: ListenSetup | None = None, listen_bin: str | None = None,
                tool_paths: dict | None = None, not_after=None, scope=None) -> Guard:
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    (tmp_path / "tpl").mkdir(exist_ok=True)
    return Guard(Ctx(scope or make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"),
                 tmp_path / "audit.jsonl", tool_paths or {}, listen=listen,
                 listen_bin=str(listen_bin) if listen_bin is not None else guard_mod.LISTEN_BIN,
                 not_after=not_after)


def ready_guard(tmp_path: Path, monkeypatch=None, **kw) -> tuple[Guard, Path]:
    """A guard whose setup vets, with a fake tcpdump: real timeout, no capture."""
    iface = kw.pop("iface", None) or ethernet_iface()
    fake = kw.pop("fake", None) or fake_tcpdump(tmp_path, **kw.pop("fake_kw", {}))
    guard = build_guard(tmp_path, listen=setup_for(iface), listen_bin=str(fake), **kw)
    ok, rid, text = guard.listen_ready()
    if not ok:
        pytest.skip(f"the listener is not usable on this host: {rid}: {text}")
    if monkeypatch is not None:
        monkeypatch.setattr(guard_mod, "CHUNK_S", 2)
        monkeypatch.setattr(guard_mod, "MIN_CHUNK_S", 1)
    return guard, fake


def audit(tmp_path: Path) -> list[dict]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def wait_for(cond, timeout=10.0, step=0.02):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return False


def pgids(run: Path) -> list[int]:
    path = run / "tool-pgids"
    return [int(x) for x in path.read_text().split()] if path.exists() else []


def group_dead(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    return False


# --- test 1: argv shape -------------------------------------------------------------------------

REFUSED_TOKENS = {"-r", "-V", "-F", "-C", "-G", "-W", "-z", "-E", "-M", "-K", "-I", "-y", "-j", "-B",
                  "-v", "--print", "-A", "-x", "-X", "-e", "-D", "-L", "-d"}


def expected_filter(targets) -> str:
    blocks = [str(n) for n in ipaddress.collapse_addresses(
        [ipaddress.IPv4Network(f"{a}/32") for a in targets])]
    arp = " or ".join(f"arp src net {b}" for b in blocks)
    src = " or ".join(f"src net {b}" for b in blocks)
    return ("ether[0] & 1 != 0 and ((arp and (" + arp + ")) or (ip and udp and ip[6:2] & 0x3fff = 0 "
            "and (" + src + ") and (src port 5353 or src port 137 or src port 138 or src port 1900 "
            "or dst port 5355 or (src port 67 and dst port 68))))")


def expected_argv(binary: str, iface: str, targets, chunk: int) -> list[str]:
    return [LISTEN_TIMEOUT_BIN, "-s", "TERM", "-k", "5", str(chunk + 10), binary, "-i", iface, "-Q", "in",
            "-p", "-n", "-U", "-s", "1600", "-c", "10000", "-Z", "tcpdump", "-w", "-", expected_filter(targets)]


@pytest.mark.parametrize("size", [1, 2, 17, 255, 4094])
def test_argv_and_filter_are_the_template_for_a_contiguous_set(tmp_path, size):
    iface = ethernet_iface()
    net = ipaddress.IPv4Network("198.18.0.0/20")      # r2 F15: RFC 2544, not a 198.51.96.0/20 slice
    scope = make_scope(["198.18.0.0/20"])
    rng = random.Random(20261206 + size)
    addresses = [str(a) for a in list(net.hosts())[:size]]
    later = addresses[1:]
    if len(addresses) > 8:                       # a random contiguous window of holes: T stays under the 64-block cap
        at = rng.randrange(2, len(addresses) - 7)
        holes = addresses[at:at + 7]
        deny, local = set(holes[:5]), set(holes[5:])
    else:
        deny = {rng.choice(later)} if later else set()
        local = {rng.choice(later)} if later else set()
    targets = tuple(a for a in addresses if a not in deny | local)
    assert targets
    edges = frozenset({str(net.network_address), str(net.broadcast_address)})
    guard = build_guard(tmp_path, listen=ListenSetup(iface, net, targets, frozenset(local), edges),
                        listen_bin=str(fake_tcpdump(tmp_path)), scope=scope)
    ok, rid, text = guard.listen_ready()
    assert ok, (rid, text)
    chunk = rng.randint(guard_mod.MIN_CHUNK_S, guard_mod.CHUNK_S)
    argv = expected_argv(str(guard._listen_bin), iface, targets, chunk)
    assert guard_mod._listen_argv(str(guard._listen_bin), iface, targets, chunk) == argv
    assert int(argv[5]) == chunk + 10 and int(argv[5]) > chunk + 5
    assert not REFUSED_TOKENS & set(argv) and argv.count("-i") == 1
    filt = argv[-1]
    assert set(filt) <= guard_mod.LISTEN_FILTER_CHARS
    blocks = [ipaddress.IPv4Network(x) for x in re.findall(r"net ([0-9./]+)", filt)]
    assert blocks and len(blocks) == 2 * len({str(b) for b in blocks})
    covered = {str(a) for b in blocks for a in b}
    assert covered == set(targets)                       # T exactly, holes stay holes
    assert not covered & deny and not covered & local and not covered & edges


def test_more_than_64_blocks_skips_with_its_reason(tmp_path):
    iface = ethernet_iface()
    targets = tuple(f"198.51.100.{2 * i}" for i in range(MAX_BLOCKS + 5)[:70])
    guard = build_guard(tmp_path, listen=setup_for(iface, targets, net="198.51.100.0/24"),
                        listen_bin=str(fake_tcpdump(tmp_path)),
                        scope=make_scope(["198.51.100.0/24"]))
    assert guard.listen_ready()[:2] == (False, "blocks")


def test_empty_targets_skip_with_no_target(tmp_path):
    guard = build_guard(tmp_path, listen=setup_for(ethernet_iface(), ()),
                        listen_bin=str(fake_tcpdump(tmp_path)))
    assert guard.listen_ready()[:2] == (False, "no-target")


@pytest.mark.parametrize("iface", ["any", "lo", "definitely-not-a-link", "bad name!"])
def test_a_link_that_is_not_an_ethernet_interface_skips(tmp_path, iface):
    guard = build_guard(tmp_path, listen=setup_for(iface), listen_bin=str(fake_tcpdump(tmp_path)))
    assert guard.listen_ready()[:2] == (False, "no-link")


def test_a_target_overlapping_deny_local_or_edge_skips_as_filter(tmp_path):
    iface = ethernet_iface()
    guard = build_guard(tmp_path, listen=setup_for(iface, ("192.0.2.10",), local=("192.0.2.10",)),
                        listen_bin=str(fake_tcpdump(tmp_path)))
    assert guard.listen_ready()[:2] == (False, "filter")
    denied = build_guard(tmp_path, listen=setup_for(iface, ("192.0.2.11",)),
                         listen_bin=str(fake_tcpdump(tmp_path)),
                         scope=make_scope(["192.0.2.0/24"], deny=["192.0.2.11/32"]))
    assert denied.listen_ready()[:2] == (False, "filter")
    edge = build_guard(tmp_path, listen=setup_for(iface, ("192.0.2.255",), edges=("192.0.2.255",)),
                       listen_bin=str(fake_tcpdump(tmp_path)))
    assert edge.listen_ready()[:2] == (False, "filter")
    off = build_guard(tmp_path, listen=setup_for(iface, ("198.51.100.9",)),
                      listen_bin=str(fake_tcpdump(tmp_path)))
    assert off.listen_ready()[:2] == (False, "filter")
    # r2 F3: the scope belt is allow minus deny, inside the engagement limit: a target in neither is refused.
    # Every address a correct T holds already passes scope.allows, so this never refuses a good T.
    outside_allow = build_guard(tmp_path, listen=setup_for(iface, ("192.0.2.200",)),
                                listen_bin=str(fake_tcpdump(tmp_path)),
                                scope=make_scope(["192.0.2.0/25"]))
    assert outside_allow.listen_ready()[:2] == (False, "filter")
    outside_limit = build_guard(tmp_path, listen=setup_for(iface, ("192.0.2.100",)),
                                listen_bin=str(fake_tcpdump(tmp_path)),
                                scope=make_scope(["192.0.2.0/24"], limit=["192.0.2.0/28"]))
    assert outside_limit.listen_ready()[:2] == (False, "filter")


def test_the_links_own_edges_are_derived_when_the_caller_names_none(tmp_path):
    """r2 F7: the guard derives the link's network and broadcast from link_net, so an empty edges set still covers them."""
    iface = ethernet_iface()
    for target in ("192.0.2.0", "192.0.2.255"):
        guard = build_guard(tmp_path, listen=setup_for(iface, (target,)),
                            listen_bin=str(fake_tcpdump(tmp_path)))
        assert guard.listen_ready()[:2] == (False, "filter"), target


def test_binary_checks_skip_with_tools(tmp_path):
    plain = tmp_path / "not-executable"
    plain.write_text("x")
    guard = build_guard(tmp_path, listen=setup_for(ethernet_iface()), listen_bin=str(plain))
    ok, rid, text = guard.listen_ready()
    assert (ok, rid) == (False, "tools") and text.startswith("the listener's tools are not usable: ")
    wrong = fake_tcpdump(tmp_path)
    wrong.write_text(f"#!{sys.executable}\nprint('not tcpdump')\n")
    wrong.chmod(0o755)
    assert build_guard(tmp_path, listen=setup_for(ethernet_iface()), listen_bin=str(wrong)).listen_ready()[:2] \
        == (False, "tools")


def test_no_rights_skips_first(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(guard_mod.tools, "has_raw_caps", lambda path: False)
    guard = build_guard(tmp_path, listen=setup_for(ethernet_iface()), listen_bin=str(fake_tcpdump(tmp_path)))
    assert guard.listen_ready() == (False, "no-rights", "listening needs capture rights (root)")


def test_env_and_tool_rows(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    # r3 nit 5: pin the literal too (spec §4.4), so a mutant adding a key to LISTEN_ENV cannot pass on the constant
    assert LISTEN_ENV == {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"} and len(LISTEN_ENV) == 2
    assert guard.env(LISTEN_TOOL) == {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"} and guard.env("nmap") != LISTEN_ENV
    rows = guard.listen_tool_rows()
    assert rows[LISTEN_TOOL]["path"] == LISTEN_BIN and rows[LISTEN_TOOL]["privileged"] is True
    assert rows[LISTEN_TOOL]["version"] == "tcpdump version 4.99.0"
    timer = rows[guard_mod.LISTEN_TIMER_TOOL]
    assert timer["path"] == LISTEN_TIMEOUT_BIN and timer["version"].startswith("timeout (GNU coreutils)")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert guard.listen_tool_rows()[guard_mod.LISTEN_TIMER_TOOL]["privileged"] is False


def test_the_listener_env_refuses_every_env_extra(tmp_path, monkeypatch):
    """Pen merge of main (623a env_extra) into 495a: the listener's environment stays exactly LISTEN_ENV. An extra
    for it, even a product-namespace one or an unset, is refused, never merged; no extra still gives the literal."""
    guard, _ = ready_guard(tmp_path, monkeypatch)
    for extra in ({"SCAN_TOKEN": "x"}, {"SCAN_TOKEN": None}, {"LD_PRELOAD": "/x.so"}):
        with pytest.raises(Refused):
            guard.env(LISTEN_TOOL, extra)
    assert guard.env(LISTEN_TOOL, None) == {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}
    assert guard.env(LISTEN_TOOL, {}) == {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}


def test_the_listener_env_extra_is_refused_before_any_audit_line(tmp_path, monkeypatch):
    """r3 nit 6: the door's call refuses an env_extra at its very top: a TypeError, no process, and no audit line of
    any kind (an ALLOWED would already have recorded the call). A valid product-namespace key is used, so only the
    listener rule can refuse it; env()'s own belt still stands as the second line."""
    guard, tc = tamper_calls(tmp_path, monkeypatch)
    fd = os.memfd_create("listen-env-extra", os.MFD_CLOEXEC)
    before = len(audit(tmp_path))
    try:
        with pytest.raises(TypeError):
            guard._call(LISTEN_TOOL, list(tc.argv), "listen.log", timeout=1, listen=tc, stdout=fd,
                        finish=threading.Event(), env_extra={"SCAN_TOKEN": "x"})
    finally:
        os.close(fd)
    assert len(audit(tmp_path)) == before and pgids(tmp_path / "run") == []


# --- test 2: no caller argv ---------------------------------------------------------------------

def test_guard_vet_and_call_refuse_the_listener_and_its_binaries(tmp_path):
    guard = build_guard(tmp_path)
    for tool in ("tcpdump", "timeout", LISTEN_TOOL):
        for args in ([], ["-i", "eth0"], list(DANGEROUS), list(SAFE), [*DANGEROUS[:3], *SAFE[:3]]):
            with pytest.raises(Refused):
                guard.vet(tool, args)
            with pytest.raises(Refused):
                guard.call(tool, args, "x.log", timeout=1)
    assert pgids(tmp_path / "run") == []


def _enclosing_functions(tree) -> dict[int, str]:
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call):
                    out[id(inner)] = node.name
    return out


def test_ast_pins_the_door_to_one_path():
    tree = ast.parse(GUARD_SRC.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "listen_chunk")
    assert [a.arg for a in fn.args.args] == ["self", "decode", "finish"]
    assert fn.args.vararg is None and fn.args.kwarg is None
    owners = _enclosing_functions(tree)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    # r2 F8: any _call that passes listen, stdout or finish (the listener's hooks) is the door's, and only the door's
    listen_calls = [n for n in calls if isinstance(n.func, ast.Attribute) and n.func.attr == "_call"
                    and any(k.arg in ("listen", "stdout", "finish") for k in n.keywords)]
    assert len(listen_calls) == 1 and owners[id(listen_calls[0])] == "listen_chunk"
    run_calls = [n for n in calls if isinstance(n.func, ast.Attribute) and n.func.attr == "_run"
                 and any(k.arg == "stdout" for k in n.keywords) and any(k.arg == "finish" for k in n.keywords)]
    assert len(run_calls) == 1 and owners[id(run_calls[0])] == "_call"
    # a Guard built with a listener is cli's to do (495b wiring); no other production module may pass it
    for path in list((GUARD_SRC.parent).rglob("*.py")) + list((GUARD_SRC.parent.parent / "app").rglob("*.py")):
        module = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(module):
            if not isinstance(node, ast.Call):
                continue
            if any(k.arg == "listen_bin" for k in node.keywords):
                pytest.fail(f"{path}: only a test may inject listen_bin")
            is_guard = (isinstance(node.func, ast.Name) and node.func.id == "Guard") \
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "Guard")
            if is_guard and any(k.arg == "listen" for k in node.keywords) and path.name != "cli.py":
                pytest.fail(f"{path}: only cli may pass listen=")


# --- test 3: tamper -----------------------------------------------------------------------------

def tamper_calls(tmp_path, monkeypatch) -> tuple[Guard, ListenCall]:
    guard, fake = ready_guard(tmp_path, monkeypatch)
    setup = guard._listen_setup
    chunk = guard_mod.CHUNK_S
    argv = guard_mod._listen_argv(str(fake), setup.iface, setup.targets, chunk)
    tc = ListenCall(setup.iface, str(setup.link_net), setup.targets, chunk,
                    guard_mod._listen_filter(setup.targets), tuple(argv))
    assert guard._listen_vet(tc) == (argv, [], ())
    return guard, tc


def test_any_changed_field_of_the_call_is_refused_after_the_slot(tmp_path, monkeypatch):
    guard, tc = tamper_calls(tmp_path, monkeypatch)
    changes = {
        "iface": "eth-other", "link_net": "192.0.2.0/25", "targets": ("192.0.2.20",),
        "chunk": tc.chunk - 1, "filter": tc.filter.replace("192.0.2.5/32", "192.0.2.5/31", 1),
        "argv": (*tc.argv[:-1], tc.argv[-1].replace("5353", "5354")),
    }
    for field, value in changes.items():
        with pytest.raises(Refused):
            guard._listen_vet(replace(tc, **{field: value}))
    # r2 F6: an interface swapped after the build, "any" included, is refused (the template is compared whole)
    with pytest.raises(Refused):
        guard._listen_vet(replace(tc, iface="any"))


def test_the_listener_hooks_run_only_together(tmp_path):
    """r2 F8: _call refuses a lone hook, so a memfd or a finish cannot reach an ordinary tool's call."""
    guard = build_guard(tmp_path)
    fd = os.memfd_create("listen-hooks", os.MFD_CLOEXEC)
    finish = threading.Event()
    nmap = ["-sn", "-n", "192.0.2.5", "-oX", "discover.xml"]
    try:
        for kwargs in ({"stdout": fd}, {"finish": finish}, {"stdout": fd, "finish": finish},
                       {"listen": ListenCall("eth0", "192.0.2.0/24", (), 10, "x", ())}):
            with pytest.raises(TypeError):
                guard._call("nmap", nmap, "discover.log", timeout=1, **kwargs)
        with pytest.raises(TypeError):
            guard._call("nmap", nmap, "discover.log", timeout=1, stdout=fd, finish=None)
    finally:
        os.close(fd)
    assert pgids(tmp_path / "run") == []


def test_a_setup_of_the_wrong_shape_is_coerced_or_skipped_never_crashes(tmp_path):
    """r2 F9: a list T still vets (coerced to a tuple), and a setup that is not a ListenSetup skips with `filter` instead
    of failing the run out of Guard.__init__."""
    setup = ListenSetup(ethernet_iface(), ipaddress.IPv4Network("192.0.2.0/24"), ["192.0.2.5"],
                        {"192.0.2.10"}, ["192.0.2.255"])
    assert setup.targets == ("192.0.2.5",) and type(setup.targets) is tuple
    assert setup.local_ips == frozenset({"192.0.2.10"}) and setup.edges == frozenset({"192.0.2.255"})
    guard = build_guard(tmp_path, listen=setup, listen_bin=str(fake_tcpdump(tmp_path)))
    assert guard.listen_ready()[0] is True
    wrong_root = tmp_path / "wrong"
    wrong_root.mkdir()
    wrong = build_guard(wrong_root, listen={"targets": ("192.0.2.5",)})
    assert wrong.listen_ready()[:2] == (False, "filter")


def test_the_hand_off_hold_refuses_the_door_and_is_audited(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    assert guard.handoff_held is False
    guard.hold_handoff()
    assert guard.handoff_held is True
    finish = threading.Event()
    before = len(audit(tmp_path))
    with pytest.raises(Refused) as caught:
        guard.listen_chunk(lambda fd: pytest.fail("no chunk may start"), finish)
    assert guard_mod.HANDOFF_REFUSAL in str(caught.value)
    lines = audit(tmp_path)[before:]
    assert any(line["result"] == "REFUSED" and line["tool"] == LISTEN_TOOL
               and line["reason"] == guard_mod.HANDOFF_REFUSAL for line in lines)
    assert pgids(tmp_path / "run") == []


# --- test 4: the door ---------------------------------------------------------------------------

def test_a_timer_end_decodes_once_and_kills_the_group(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    seen = []

    def decode(fd):
        seen.append(read_pcap(fd))
        return len(seen[-1])

    out = guard.listen_chunk(decode, threading.Event())
    assert out["end"] == "timer" and out["decoded"] is True and out["result"] == 3
    assert len(seen) == 1 and all(p.startswith(MARKER) for p in seen[0])
    recorded = pgids(tmp_path / "run")
    assert len(recorded) == 1 and group_dead(recorded[0])
    allowed = [l for l in audit(tmp_path) if l["result"] == "ALLOWED" and l["tool"] == LISTEN_TOOL]
    assert len(allowed) == 1 and allowed[0]["args"] == list(
        guard_mod._listen_argv(str(guard._listen_bin), guard._listen_setup.iface,
                               guard._listen_setup.targets, 2))


def test_the_leader_is_the_real_timeout_and_the_env_is_fixed(tmp_path, monkeypatch):
    side = tmp_path / "side.json"
    guard, _ = ready_guard(tmp_path, monkeypatch, fake_kw={"side": side})
    holder = {}

    def decode(fd):
        holder["frames"] = read_pcap(fd)
        return len(holder["frames"])

    def run():
        holder["out"] = guard.listen_chunk(decode, threading.Event())

    thread = threading.Thread(target=run)
    thread.start()
    assert wait_for(lambda: pgids(tmp_path / "run") and side.exists())
    pgid = pgids(tmp_path / "run")[0]
    assert Path(f"/proc/{pgid}/comm").read_text().strip() == "timeout"
    thread.join(20)
    assert not thread.is_alive() and holder["out"]["end"] == "timer"
    info = json.loads(side.read_text())
    assert info["env"] == LISTEN_ENV and info["pid"] != pgid and info["done"] is False
    assert group_dead(pgid)


def test_a_raising_decode_is_audited_with_its_type_name_only(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)

    def decode(fd):
        raise ValueError("payload-secret-value")

    out = guard.listen_chunk(decode, threading.Event())
    assert out["end"] == "timer" and out["result"] is None and out["decoded"] is True
    lines = [l for l in audit(tmp_path) if l["result"] == "LISTEN-DECODE-FAILED"]
    assert len(lines) == 1 and lines[0]["reason"] == "ValueError"
    assert "payload-secret-value" not in (tmp_path / "audit.jsonl").read_text()


def test_a_stop_mid_chunk_raises_stopped_and_decodes_nothing(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    seen = []
    holder = {}

    def run():
        try:
            guard.listen_chunk(lambda fd: seen.append(fd), threading.Event())
        except BaseException as exc:  # noqa: BLE001 - what the thread saw
            holder["exc"] = exc

    thread = threading.Thread(target=run)
    thread.start()
    assert wait_for(lambda: pgids(tmp_path / "run"))
    pgid = pgids(tmp_path / "run")[0]
    guard.stop()
    thread.join(20)
    assert isinstance(holder.get("exc"), Stopped) and seen == []
    assert group_dead(pgid)


def test_a_stop_during_the_doors_own_kill_is_still_stopped(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    real = guard_mod._kill_group
    seen = []

    def kill_then_stop(proc, *args, **kwargs):
        with guard._lock:
            guard.stopped = True
        real(proc, *args, **kwargs)

    monkeypatch.setattr(guard_mod, "_kill_group", kill_then_stop)
    finish = threading.Event()
    holder = {}

    def run():
        try:
            guard.listen_chunk(lambda fd: seen.append(fd), finish)
        except BaseException as exc:  # noqa: BLE001
            holder["exc"] = exc

    thread = threading.Thread(target=run)
    thread.start()
    assert wait_for(lambda: pgids(tmp_path / "run"))
    finish.set()
    thread.join(20)
    assert isinstance(holder.get("exc"), Stopped) and seen == []


def test_a_short_window_is_refused_before_any_process(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    monkeypatch.setattr(guard_mod, "CHUNK_S", 60)
    monkeypatch.setattr(guard_mod, "MIN_CHUNK_S", 10)
    guard.not_after = datetime.now(timezone.utc) + timedelta(seconds=20)
    with pytest.raises(Refused) as caught:
        guard.listen_chunk(lambda fd: pytest.fail("no decode"), threading.Event())
    assert str(caught.value) == "too little of the window left to listen"
    assert pgids(tmp_path / "run") == []
    assert any(l["result"] == "REFUSED" and l["reason"] == str(caught.value) for l in audit(tmp_path))


def test_a_window_too_short_at_the_listener_start_skips_with_reason_window(tmp_path):
    """r2 F16: §5.2's window skip runs in _listen_check, so the listener is never started with less than
    MIN_CHUNK_S + 15 s of window left (there it would refuse every chunk)."""
    guard = build_guard(tmp_path, listen=setup_for(ethernet_iface()),
                        listen_bin=str(fake_tcpdump(tmp_path)),
                        not_after=datetime.now(timezone.utc) + timedelta(seconds=20))
    assert guard.listen_ready()[:2] == (False, "window") and guard.listen_ready()[2] == \
        "too little of the window left to listen"


def test_cap_and_failed_ends(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch, fake_kw={"records": 10000, "rc": 0})
    out = guard.listen_chunk(lambda fd: len(read_pcap(fd)), threading.Event())
    assert out["end"] == "cap" and out["decoded"] is True and out["result"] == 10000

    tmp2 = tmp_path / "failed"
    tmp2.mkdir()
    guard2, _ = ready_guard(tmp2, monkeypatch, fake_kw={"rc": 1})
    out2 = guard2.listen_chunk(lambda fd: pytest.fail("a failed end is not decoded"), threading.Event())
    assert out2["end"] == "failed" and out2["rc"] == 1 and out2["decoded"] is False


def test_a_timer_end_with_no_valid_pcap_header_is_failed(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch, fake_kw={"raw": b"garbage" * 5})
    out = guard.listen_chunk(lambda fd: pytest.fail("no decode"), threading.Event())
    assert out["end"] == "failed" and out["decoded"] is False


def test_a_chunk_over_the_byte_bound_is_not_decoded(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    monkeypatch.setattr(guard_mod, "MAX_CHUNK_BYTES", 32)
    out = guard.listen_chunk(lambda fd: pytest.fail("too large to decode"), threading.Event())
    assert out["decoded"] is False


def test_listen_log_holds_stderr_only_and_no_packet_byte_touches_disk(tmp_path, monkeypatch):
    guard, fake = ready_guard(tmp_path, monkeypatch)
    tmpdir_before = _tmpdir_entries()                          # r3 nit 2: listed BEFORE the chunk
    out = guard.listen_chunk(lambda fd: len(read_pcap(fd)), threading.Event())
    assert out["decoded"] is True
    log = (tmp_path / "run" / "listen.log").read_text()
    assert STDERR_LINE in log and MARKER.decode() not in log
    # r2 F13(c), r3 minor 1 + nits 2-3: no packet byte on disk (§7.2). Scan only where a capture byte could land,
    # same mount only and never through a symlink; the fake binary's own source is excluded (its script text holds
    # the payloads). $TMPDIR is not walked whole: only entries that appeared while this chunk ran are.
    targets = [(tmp_path, True), (Path("/dev/shm"), True)]
    targets += [(entry, True) for entry in _new_entries(tmpdir_before)]
    run_user = Path(f"/run/user/{os.getuid()}")
    if run_user.exists():
        targets.append((run_user, True))
    read, seconds = 0, 0.0
    for root, recurse in targets:
        files, took = _files_holding_marker(root, MARKER, fake, recurse=recurse)
        read += files
        seconds += took
    print(f"marker scan: {read} files in {seconds:.2f} s")     # the round-3 notes quote this line


def test_the_marker_scan_names_a_planted_leak(tmp_path):
    """r3 nit 4: the scan's zero only means something if it can find a leak. A marker planted at tmp_path's top
    level is named by the top-level mode; one planted three folders deep is named by the recursive mode when the
    top-level file is skipped, and a skipped file is not read at all."""
    top = tmp_path / "leak-top.bin"
    top.write_bytes(b"prefix " + MARKER + b" suffix")
    with pytest.raises(AssertionError) as caught:
        _files_holding_marker(tmp_path, MARKER, tmp_path / "nothing-to-skip", recurse=False)
    assert str(top) in str(caught.value)
    deep = tmp_path / "nested" / "deeper" / "leak-deep.bin"
    deep.parent.mkdir(parents=True)
    deep.write_bytes(MARKER)
    with pytest.raises(AssertionError) as caught:
        _files_holding_marker(tmp_path, MARKER, top, recurse=True)
    assert str(deep) in str(caught.value)
    top.unlink()
    read, _ = _files_holding_marker(tmp_path, MARKER, deep, recurse=True)
    assert read == 0                                        # the only remaining leak is skipped, not read
    deep.unlink()
    read, _ = _files_holding_marker(tmp_path, MARKER, tmp_path / "nothing-to-skip", recurse=True)
    assert read == 0                                        # both leaks gone: the scan is clean


def test_the_built_template_is_kept_and_never_re_collapsed_per_chunk(tmp_path, monkeypatch):
    """r2 F6: _listen_check keeps the built template; a whole chunk re-collapses T and rebuilds the filter zero times."""
    guard, _ = ready_guard(tmp_path, monkeypatch)
    blocks, filters = [], []
    real_blocks, real_filter = guard_mod._listen_blocks, guard_mod._listen_filter
    monkeypatch.setattr(guard_mod, "_listen_blocks", lambda targets: blocks.append(1) or real_blocks(targets))
    monkeypatch.setattr(guard_mod, "_listen_filter", lambda targets: filters.append(1) or real_filter(targets))
    out = guard.listen_chunk(lambda fd: len(read_pcap(fd)), threading.Event())
    assert out["end"] == "timer" and blocks == [] and filters == []


def test_a_finish_already_set_starts_nothing_and_writes_no_line(tmp_path, monkeypatch):
    """r2 F10: §6.4's no-new-chunk rule: no process, no memfd, no audit line."""
    guard, _ = ready_guard(tmp_path, monkeypatch)
    finish = threading.Event()
    finish.set()
    before = len(audit(tmp_path))
    out = guard.listen_chunk(lambda fd: pytest.fail("no chunk may be decoded"), finish)
    assert out == {"end": "finish", "rc": None, "decoded": False, "result": None}
    assert pgids(tmp_path / "run") == [] and len(audit(tmp_path)) == before


def test_a_finish_cut_with_no_header_is_finish_and_not_decoded(tmp_path, monkeypatch):
    """r2 F10: a finish cut ends `finish` whatever its timing; R3-S1's failed (no header) is for timer cuts only."""
    guard, _ = ready_guard(tmp_path, monkeypatch, fake_kw={"raw": b""})
    finish = threading.Event()
    holder = {}

    def run():
        holder["out"] = guard.listen_chunk(lambda fd: pytest.fail("not decoded"), finish)

    thread = threading.Thread(target=run)
    thread.start()
    assert wait_for(lambda: pgids(tmp_path / "run"))
    finish.set()
    thread.join(20)
    assert not thread.is_alive()
    assert holder["out"]["end"] == "finish" and holder["out"]["decoded"] is False


def test_a_natural_zero_exit_with_few_records_is_failed(tmp_path, monkeypatch):
    """r2 F11: rc 0 with fewer than the cap (an outside SIGTERM, R2-n3) is `failed`, never `cap`."""
    guard, _ = ready_guard(tmp_path, monkeypatch, fake_kw={"records": 3, "rc": 0})
    out = guard.listen_chunk(lambda fd: pytest.fail("a failed end is not decoded"), threading.Event())
    assert out["end"] == "failed" and out["rc"] == 0 and out["decoded"] is False


def test_a_non_ethernet_link_skips(tmp_path, monkeypatch):
    """r2 F11: the /sys type read is pinned to 1 (Ethernet), not just the name's shape."""
    iface = ethernet_iface()
    real_read = Path.read_text

    def type_772(self, *args, **kwargs):
        if str(self) == f"/sys/class/net/{iface}/type":
            return "772\n"
        return real_read(self, *args, **kwargs)

    root = tmp_path / "v772"
    root.mkdir()
    monkeypatch.setattr(Path, "read_text", type_772)
    guard = build_guard(root, listen=setup_for(iface), listen_bin=str(fake_tcpdump(root)))
    assert guard.listen_ready()[:2] == (False, "no-link")


def test_the_pcap_walk_stops_at_the_record_cap(tmp_path, monkeypatch):
    """r2 F14: the guard, not the file's size, bounds the walk: it stops at MAX_RECORDS + 1."""
    monkeypatch.setattr(guard_mod, "MAX_RECORDS", 5)
    fd = os.memfd_create("record-cap", os.MFD_CLOEXEC)
    try:
        head = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1600, 1)
        records = b"".join(struct.pack("<IIII", 1, 0, 0, 0) for _ in range(20))   # empty records: no payload
        os.write(fd, head + records)
        valid, count = guard_mod._pcap_records(fd, 24 + len(records))
        assert valid and count == 6
    finally:
        os.close(fd)


def test_the_door_waits_on_the_finish_event_not_a_sleep(monkeypatch):
    """r2 F17: the wait is finish.wait(step), so a set finish ends it at once."""
    seen = {}

    class Finish:
        def is_set(self):
            return bool(seen)

        def wait(self, timeout):
            seen["timeout"] = timeout
            return True

    class Proc:
        def poll(self):
            return None

    monkeypatch.setattr(guard_mod, "_listen_cut", lambda proc: 0)
    assert guard_mod._listen_wait(Proc(), Finish(), 5.0, step=0.2) == (0, "finish")
    assert seen == {"timeout": 0.2}


def test_a_stop_during_the_decode_raises_stopped(tmp_path, monkeypatch):
    """r2 F18: §4.5.4's Stop wins even when it arrives inside decode()."""
    guard, _ = ready_guard(tmp_path, monkeypatch)

    def decode(fd):
        guard.stop()
        return 3

    with pytest.raises(Stopped):
        guard.listen_chunk(decode, threading.Event())


def test_the_version_banner_must_be_the_first_line(tmp_path):
    """r2 F19: the identity line is the first non-empty output line; a later copy cannot stand in for it."""
    fake = tmp_path / "two-line-tcpdump"
    fake.write_text(f"#!{sys.executable}\nprint('a note')\nprint('tcpdump version 4.99.0')\n", encoding="utf-8")
    fake.chmod(0o755)
    guard = build_guard(tmp_path, listen=setup_for(ethernet_iface()), listen_bin=str(fake))
    assert guard.listen_ready()[:2] == (False, "tools")


def test_the_chunk_memfd_is_close_on_exec(tmp_path, monkeypatch):
    """r2 F22: the memfd handed to Popen is MFD_CLOEXEC at the moment Popen reads it."""
    guard, _ = ready_guard(tmp_path, monkeypatch)
    seen = []
    real = subprocess.Popen

    def spy(*args, **kwargs):
        out = kwargs.get("stdout")
        if isinstance(out, int) and out >= 0:
            seen.append(fcntl.fcntl(out, fcntl.F_GETFD))
        return real(*args, **kwargs)

    monkeypatch.setattr(guard_mod.subprocess, "Popen", spy)
    out = guard.listen_chunk(lambda fd: 0, threading.Event())
    assert out["end"] == "timer" and seen and all(flags & fcntl.FD_CLOEXEC for flags in seen)


def test_the_listener_log_is_created_0600(tmp_path, monkeypatch):
    """r2 F23: §7.2's 0600, independent of the umask."""
    guard, _ = ready_guard(tmp_path, monkeypatch)
    guard.listen_chunk(lambda fd: 0, threading.Event())
    assert stat.S_IMODE(os.stat(tmp_path / "run" / "listen.log").st_mode) == 0o600


def test_finish_isolation_and_an_nmap_call_is_not_delayed(tmp_path, monkeypatch):
    started = tmp_path / "nmap-started.json"
    side = tmp_path / "nmap-done.json"
    nmap = fake_nmap(tmp_path, started, side)
    listener_side = tmp_path / "listener-side.json"
    guard, _ = ready_guard(tmp_path, monkeypatch, fake_kw={"side": listener_side},
                           tool_paths={"nmap": str(nmap)})
    monkeypatch.setattr(guard_mod, "CHUNK_S", 10)     # NIT 9: a slow fake still ends by finish, never by the timer
    seen, nmap_out = [], {}

    def decode(fd):
        seen.append(read_pcap(fd))
        return len(seen[-1])

    def listener():
        nmap_out["listener"] = guard.listen_chunk(decode, finish)

    def nmap_call():
        nmap_out["nmap"] = guard.call("nmap", ["-sn", "-n", "192.0.2.5", "-oX", "discover.xml"],
                                      "discover.log", timeout=30, exclusive=True)

    finish = threading.Event()
    before = pgids(tmp_path / "run")
    lt = threading.Thread(target=listener)
    lt.start()
    # defensive: no older pid exists here today (the run ends with this thread's chunk and nmap only),
    # and it cannot pass vacuously (nmap has not started yet); it would only matter if a future
    # ready_guard started a tool itself.
    assert wait_for(lambda: pgids(tmp_path / "run") != before)
    nt = threading.Thread(target=nmap_call)
    at = time.monotonic()
    nt.start()
    assert wait_for(started.exists, timeout=5)
    # M1 (next638 review): time the nmap start here, before the listener-side wait, so the 3 s bound
    # measures the "nmap not delayed" claim alone, not the listener's own startup under load.
    elapsed = time.monotonic() - at
    # side is written last (after the pcap is flushed to the memfd), so once it exists the chunk has content to cut:
    # setting finish earlier cut an empty memfd and the decoder never ran (suite next623b/next624b, 7 Dec). Bounded
    # 10 s, not a sleep: a loaded VM only delays the wait, it cannot skip the content.
    assert wait_for(listener_side.exists, timeout=10)
    assert elapsed < 3 and lt.is_alive()                         # the listener's slot is its own family
    finish.set()
    lt.join(20)
    nt.join(30)
    assert not lt.is_alive() and not nt.is_alive()
    assert nmap_out["listener"]["end"] == "finish" and len(seen) == 1 and len(seen[0]) == 3   # r2 F10
    assert nmap_out["nmap"] == 0 and json.loads(side.read_text())["done"] is True
    assert guard.stopped is False
    recorded = pgids(tmp_path / "run")                       # r2 F13(a): the finish cut killed its own group
    assert len(recorded) == 2 and all(group_dead(pgid) for pgid in recorded)
    assert all("memfd" not in link and "listen-chunk" not in link
               for link in json.loads(started.read_text())["fds"])
    assert json.loads(listener_side.read_text())["done"] is False      # killed, not slept out


# --- test 7: memfd hygiene ----------------------------------------------------------------------

def test_no_engine_fd_points_to_a_memfd_after_a_chunk(tmp_path, monkeypatch):
    guard, _ = ready_guard(tmp_path, monkeypatch)
    out = guard.listen_chunk(lambda fd: len(read_pcap(fd)), threading.Event())
    assert out["end"] == "timer"
    links = []
    for name in os.listdir("/proc/self/fd"):
        try:
            links.append(os.readlink(f"/proc/self/fd/{name}"))
        except OSError:
            pass
    assert not any("listen-chunk" in link or link.startswith("/memfd:") for link in links)
