"""NEXT 495a, spec 2026-12-06-passive-listener-design.md §11.5 test 5 (r1 M9, R2-S5): the listener's real capture,
on a veth pair inside a private network namespace and nothing else.

The child that netns.run_in_veth() forks unshares CLONE_NEWNET, makes ve0/ve1 there (IPv6 off on both ends, no address
on ve0), and this module's function runs the argv the guard builds through listen_chunk with the real tcpdump and the
real /usr/bin/timeout. Frames are injected on the peer (ve1) with AF_PACKET; tcpdump watches ve0 with -Q in, so it
sees what the segment sends to the scanner and never what the scanner sends.

Positive control (a): one raw frame sent on the listener end is counted by a watcher on the peer (the pair works).
Positive control (b): one frame for every §8.3 kept source (ARP, mDNS, NetBIOS 137/138, SSDP, LLMNR, DHCP) is in the
decoded chunk; an off-T source, a unicast reply to the listener end, an M-SEARCH and two queries are not (the filter
works). Safety check (r2 F1): a second watcher on the peer counts, through the whole chunk window, frames whose source
MAC is the listener end's; that count must be zero (ve0, the listener end, sends nothing). The captured rows' source
MACs are only the kept/dropped check, not the measurement.

Marked `slow` (real capture, ~5 s) and skipped with its reason when this host cannot make a namespace: not root, no
os.unshare, or a missing binary. On root with unshare a failure to make it FAILS, never skips. Never a real interface."""
import os
import re
import socket
import struct
import subprocess
import threading
import time
from ipaddress import IPv4Network
from pathlib import Path

import netns
import pytest
from test_guard_listen import build_guard

from scanengine.guard import (
    LISTEN_BIN,
    LISTEN_LOG,
    LISTEN_TIMEOUT_BIN,
    LISTEN_TOOL,
    ListenSetup,
    _listen_filter,
)

pytestmark = pytest.mark.slow

TARGETS = ("192.0.2.5", "192.0.2.6", "192.0.2.7")       # T: the run's targets on the link
LISTENER_MAC = netns.LISTENER_MAC
PEER_MAC = netns.PEER_MAC
GROUP_MDNS = "01:00:5e:00:00:fb"                         # 224.0.0.251
GROUP_NETBIOS = "01:00:5e:00:00:16"                      # 224.0.0.22
GROUP_LLMNR = "01:00:5e:00:00:fc"                        # 224.0.0.252
GROUP_SSDP = "01:00:5e:7f:ff:fa"                         # 239.255.255.250
BROADCAST = "ff:ff:ff:ff:ff:ff"


def _mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def _udp(dst_mac: str, src_ip: str, dst_ip: str, sport: int, dport: int, marker: str,
         src_mac: str = PEER_MAC) -> bytes:
    payload = b"MARK:" + marker.encode()
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0x495A, 0, 64, 17, 0,
                     socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    return _mac(dst_mac) + _mac(src_mac) + struct.pack("!H", 0x0800) + ip + udp


def _arp(dst_mac: str, sender_ip: str, target_ip: str, marker: str, op: int = 1) -> bytes:
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + _mac(PEER_MAC) + socket.inet_aton(sender_ip) \
        + b"\x00" * 6 + socket.inet_aton(target_ip)
    frame = _mac(dst_mac) + _mac(PEER_MAC) + struct.pack("!H", 0x0806) + body + b"MARK:" + marker.encode()
    return frame + b"\x00" * max(0, 60 - len(frame))


KEPT = {
    # one frame per §8.3 kept source; each is group-addressed and its IPv4 source is in T
    "KEEP-ARP": _arp(BROADCAST, "192.0.2.5", "192.0.2.9", "KEEP-ARP"),
    "KEEP-MDNS": _udp(GROUP_MDNS, "192.0.2.6", "224.0.0.251", 5353, 5353, "KEEP-MDNS"),
    "KEEP-NB137": _udp(GROUP_NETBIOS, "192.0.2.7", "224.0.0.22", 137, 137, "KEEP-NB137"),
    "KEEP-NB138": _udp(GROUP_NETBIOS, "192.0.2.7", "224.0.0.22", 138, 138, "KEEP-NB138"),
    "KEEP-SSDP": _udp(GROUP_SSDP, "192.0.2.5", "239.255.255.250", 1900, 1900, "KEEP-SSDP"),
    "KEEP-LLMNR": _udp(GROUP_LLMNR, "192.0.2.6", "224.0.0.252", 40000, 5355, "KEEP-LLMNR"),
    "KEEP-DHCP": _udp(BROADCAST, "192.0.2.7", "255.255.255.255", 67, 68, "KEEP-DHCP"),
}
DROPPED = {
    "DROP-OFFT": _udp(GROUP_MDNS, "198.51.100.9", "224.0.0.251", 5353, 5353, "DROP-OFFT"),
    "DROP-UNICAST": _arp(LISTENER_MAC, "192.0.2.5", "192.0.2.9", "DROP-UNICAST", op=2),
    "DROP-MSEARCH": _udp(GROUP_SSDP, "192.0.2.6", "239.255.255.250", 40001, 1900, "DROP-MSEARCH"),
    "DROP-MDNSQ": _udp(GROUP_MDNS, "192.0.2.6", "224.0.0.251", 40002, 5353, "DROP-MDNSQ"),
    "DROP-NBQ": _udp(GROUP_NETBIOS, "192.0.2.7", "224.0.0.22", 40003, 137, "DROP-NBQ"),
}
MARKER = re.compile(rb"MARK:([A-Z0-9-]+)")


def _socket(iface: str) -> socket.socket:
    # ETH_P_ALL: a SOCK_RAW socket with protocol 0 receives nothing (it can still send)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sock.bind((iface, 0))
    sock.settimeout(2.0)
    return sock


def _control_a() -> int:
    """One raw frame sent on the listener end is counted by a watcher on the peer (§11.5 positive control a).
    Returns how many frames whose source MAC is the listener end's the peer saw (r2 F1: must be >= 1)."""
    watcher = _socket(netns.PEER_END)
    count = 0
    try:
        sender = _socket(netns.LISTENER_END)
        try:
            sender.send(_udp(BROADCAST, "192.0.2.5", "255.255.255.255", 5000, 5001, "CTL-A",
                             src_mac=LISTENER_MAC))
        finally:
            sender.close()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                frame = watcher.recv(4096)
            except TimeoutError:
                break
            if frame[6:12] == _mac(LISTENER_MAC):
                count += 1
            if b"MARK:CTL-A" in frame:
                return count
    finally:
        watcher.close()
    raise AssertionError("control (a): a frame sent on the listener end did not reach the peer")


class _ListenerWatcher(threading.Thread):
    """r2 F1: count, on the peer end, frames whose source MAC is the listener end's, until stopped. This is the
    measurement §11.5 asks for (zero frames from the listener end during the chunk), not a reading of the capture."""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop_event = threading.Event()
        self.ready = threading.Event()      # r3 nit 2: set once the socket is bound: the chunk must not start first
        self.count = 0
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            sock = _socket(netns.PEER_END)
        except OSError as exc:
            self.error = exc
            self.ready.set()
            return
        self.ready.set()
        try:
            while not self.stop_event.is_set():
                try:
                    frame = sock.recv(4096)
                except TimeoutError:
                    continue
                except OSError as exc:
                    self.error = exc
                    return
                if frame[6:12] == _mac(LISTENER_MAC):
                    self.count += 1
        finally:
            sock.close()


def _send_frames() -> None:
    sock = _socket(netns.PEER_END)
    try:
        for frame in (*KEPT.values(), *DROPPED.values()):
            sock.send(frame)
    finally:
        sock.close()


def _wait_listening(log: Path, limit: float = 15.0) -> None:
    """tcpdump writes `listening on …` to stderr once its filter is installed: the signal that injecting now counts."""
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        try:
            if "listening on" in log.read_text(errors="replace"):
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise AssertionError(f"tcpdump did not start listening within {limit:.0f} s (log: {log})")


def _decode(fd: int) -> list[dict]:
    """Walk the pcap the memfd holds; one row per record with its source MAC and the frame's own marker."""
    size = os.fstat(fd).st_size
    data = os.pread(fd, size, 0) if size else b""
    if len(data) < 24:
        return []
    endian = ">" if data[:4] == b"\xa1\xb2\xc3\xd4" else "<"
    rows, off = [], 24
    while off + 16 <= len(data):
        _sec, _usec, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        record = data[off:off + incl]
        off += incl
        if len(record) < 14:
            continue
        match = MARKER.search(record)
        rows.append({"src": ":".join(f"{b:02x}" for b in record[6:12]),
                     "marker": match.group(1).decode() if match else ""})
    return rows


def _capture(tmp_path: Path) -> dict:
    """In the child's namespace: build the guard's setup for ve0, run one chunk, inject every frame, cut it."""
    run_dir = tmp_path / "run"
    setup = ListenSetup(netns.LISTENER_END, IPv4Network("192.0.2.0/24"), TARGETS, frozenset())
    guard = build_guard(tmp_path, listen=setup)
    ok, reason, text = guard.listen_ready()
    assert ok, f"the guard refused the listener setup: {reason}: {text}"
    control = _control_a()               # r2 F1: the positive control, measured on the peer end
    finish = threading.Event()
    watcher = _ListenerWatcher()         # r2 F1: measures the chunk window itself, not the capture
    watcher.start()
    assert watcher.ready.wait(5.0), "the peer watcher's socket did not bind within 5 s"   # r3 nit 2
    assert watcher.error is None, watcher.error
    box: dict = {}

    def work() -> None:
        try:
            box["chunk"] = guard.listen_chunk(_decode, finish)
        except BaseException as exc:  # noqa: BLE001  # reported to the parent as the test's own failure
            box["error"] = f"{type(exc).__name__}: {exc}"

    thread = threading.Thread(target=work, daemon=True)
    try:
        thread.start()
        _wait_listening(run_dir / LISTEN_LOG)
        _send_frames()
        time.sleep(1.0)                  # let the last frames reach tcpdump's memfd before the cut
        finish.set()
        thread.join(20.0)
    finally:
        watcher.stop_event.set()
        watcher.join(10.0)
    assert watcher.error is None, watcher.error
    assert not thread.is_alive(), "the chunk did not end after finish was set"
    assert "error" not in box, box.get("error")
    chunk = box["chunk"]
    chunk["control_a"] = control
    chunk["window_listener_src"] = watcher.count
    chunk["audit"] = [line for line in (tmp_path / "audit.jsonl").read_text().splitlines() if line]
    return chunk


def _quiet(tmp_path: Path) -> dict:
    """r2 F2 (R3-S1's prerequisite): with nothing injected, does tcpdump write the pcap global header before the chunk
    is cut? The door's own timer cuts this chunk at CHUNK_S = 1 s, so a missing header classifies `failed` (the rule
    R3-S1 rests on) and the test stops for the pen. Never cut by finish: a finish cut is `finish` by F10, whatever
    the header."""
    from scanengine import guard as guard_mod
    old = guard_mod.CHUNK_S, guard_mod.MIN_CHUNK_S
    guard_mod.CHUNK_S, guard_mod.MIN_CHUNK_S = 1, 1
    try:
        root = tmp_path / "quiet"
        root.mkdir()
        setup = ListenSetup(netns.LISTENER_END, IPv4Network("192.0.2.0/24"), TARGETS, frozenset())
        guard = build_guard(root, listen=setup)
        ok, reason, text = guard.listen_ready()
        assert ok, f"the guard refused the listener setup: {reason}: {text}"
        chunk = guard.listen_chunk(_quiet_decode, threading.Event())
    finally:
        guard_mod.CHUNK_S, guard_mod.MIN_CHUNK_S = old
    return chunk


def _quiet_decode(fd: int) -> dict:
    size = os.fstat(fd).st_size
    head = os.pread(fd, 24, 0) if size else b""
    return {"size": size, "magic": head[:4].hex(), "rows": _decode(fd)}


def _skip() -> None:
    reason = netns.veth_skip_reason()
    if reason:
        pytest.skip(reason)


def test_the_netns_chunk_keeps_the_group_frames_it_must_and_sends_nothing(tmp_path):
    _skip()
    chunk = netns.run_in_veth(lambda: _capture(tmp_path))
    assert chunk["end"] == "finish" and chunk["decoded"] is True, chunk     # r2 F10: the finish cut ends `finish`
    rows = chunk["result"]
    seen = {row["marker"] for row in rows}
    missing = set(KEPT) - seen
    present = set(DROPPED) & seen
    assert not missing, f"kept frames the filter lost: {missing}"
    assert not present, f"filtered frames reached the chunk: {present}"
    # r2 F1: the positive control saw a listener-end frame; the chunk window saw none. This is the measurement;
    # the captured rows' own source MACs below are only the kept/dropped check.
    assert chunk["control_a"] >= 1, "control (a): the peer never counted a listener-end frame"
    assert chunk["window_listener_src"] == 0, \
        f"the listener end sent {chunk['window_listener_src']} frame(s) during the chunk"
    assert {row["src"] for row in rows} == {PEER_MAC}, {row["src"] for row in rows}
    # the argv is the guard's own: timeout leads, -Q in and the setup's interface are there
    allowed = [json_line for json_line in map(_json, chunk["audit"])
               if json_line.get("result") == "ALLOWED" and json_line.get("tool") == LISTEN_TOOL]
    assert len(allowed) == 1, chunk["audit"]
    argv = allowed[0]["args"]
    assert argv[0] == LISTEN_TIMEOUT_BIN and argv[6] == LISTEN_BIN      # timeout -s TERM -k 5 WRAP tcpdump …
    assert argv[argv.index("-i") + 1] == netns.LISTENER_END and "-Q" in argv and argv[argv.index("-Q") + 1] == "in"


def _json(line: str) -> dict:
    import json
    return json.loads(line)


def test_a_quiet_chunk_still_holds_the_header_the_door_needs(tmp_path):
    """r2 F2 (R3-S1's prerequisite, spec §4.5.5): -U writes the pcap global header within about 1 s even with zero
    packets. The door's own timer cuts this chunk, so a missing header reads `failed` (R3-S1): if that happens, the
    rule itself needs the pen; it is never loosened in code."""
    _skip()
    chunk = netns.run_in_veth(lambda: _quiet(tmp_path))
    assert chunk["end"] == "timer" and chunk["decoded"] is True, chunk
    assert chunk["result"]["size"] >= 24, chunk["result"]
    assert chunk["result"]["magic"] in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1"), chunk["result"]
    assert chunk["result"]["rows"] == [], chunk["result"]


def _compile_64(tmp_path: Path) -> dict:
    targets = tuple(f"192.0.2.{n}" for n in range(1, 256, 4))      # 64 non-adjacent /32s: 64 blocks exactly
    assert len(targets) == 64
    filt = _listen_filter(targets)
    result = subprocess.run([LISTEN_BIN, "-i", netns.LISTENER_END, "-d", filt], check=False, capture_output=True,
                            text=True, timeout=30)
    return {"rc": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def test_a_64_block_filter_compiles_in_the_namespace(tmp_path):
    _skip()
    result = netns.run_in_veth(lambda: _compile_64(tmp_path))
    assert result["rc"] == 0, result["stderr"]
    assert result["stdout"].strip(), "tcpdump -d printed no program for the 64-block filter"
