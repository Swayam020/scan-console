"""NEXT 495b: the passive listener's decoder (spec docs/superpowers/specs/2026-12-06-passive-listener-design.md §8).

Pure functions over the bytes the guard hands it: no socket, no import of scope, guard or stages, and no I/O beyond
the chunk's own fd. One pcap record at a time. It **never raises into the scan**: the listener's decode wrapper
catches any exception and drops that chunk by type name only, and this module itself turns every hostile byte into a
dropped packet or an early end, never an exception.

Only a device's own announcements are kept (§8.3), and only from a source in T, the run's own target list: a belt
behind the capture filter. When the listener passes its hint matcher, a fact's names, TXT and SERVER words are
matched at decode time and dropped when that packet is done (§8.4, §9); without a matcher they stay on the returned
`Fact` for tests and fuzzing. listen.json never holds one.
"""
from __future__ import annotations

import ipaddress
import os
import re
import struct
import time
from dataclasses import dataclass, replace

from scanengine.textscrub import scrub

DECODE_S = 5                       # the wall deadline for one chunk, checked every 64 records
MAX_RECORDS = 10000                # tcpdump's -c, and this walker's own cap
SNAPLEN = 1600                     # tcpdump's -s
MAX_CHUNK_BYTES = 24 + MAX_RECORDS * (16 + SNAPLEN)     # the door's memfd bound, repeated here as the reader's
MAX_DNS_RECORDS = 64               # records per DNS packet
MAX_NAME = 255                     # bytes per DNS name
MAX_LABELS = 128                   # labels per DNS name
MAX_POINTER_HOPS = 256             # compression-pointer hops across one packet's names (NIT 1: one spoofed packet)
MAX_SERVICES = 16                  # per device, applied by the listener's merge
MAX_NAMES = 32                     # per fact, a memory bound only
SSDP_MAX_LINES = 40
SSDP_MAX_LINE = 256

SOURCES = ("arp", "mdns", "netbios", "netbios-browse", "ssdp", "llmnr", "dhcp-server")
SERVICE_RE = re.compile(r"_[a-z0-9-]{1,15}\._(tcp|udp)\.local", re.IGNORECASE)
SSDP_DEVICE_RE = re.compile(r"urn:schemas-upnp-org:device:[A-Za-z0-9]{1,32}:[0-9]{1,3}")
LINK_LOCAL = ipaddress.IPv4Network("169.254.0.0/16")

_MAGICS = {b"\xa1\xb2\xc3\xd4": ">", b"\xd4\xc3\xb2\xa1": "<",
           b"\xa1\xb2\x3c\x4d": ">", b"\x4d\x3c\xb2\xa1": "<"}
_BROADCAST_IP = "255.255.255.255"
_NB_REGISTER_OPCODES = (5, 8)      # registration and refresh (RFC 1002 §4.2.2)
_NB_BROADCAST = 0x0010             # the header's B bit: what makes a registration a broadcast request
_NB138_DIRECT_GROUP = 0x11
_NB138_NAME_LEN = 34               # 0x20, 32 encoded bytes, 0x00 (RFC 1002 §4.2.2.1)
_SMB_MAGIC = b"\xffSMB"
_SMB_TRANSACTION = 0x25            # SMB_COM_TRANSACTION
_SMB_DATA_OFFSET = 32 + 1 + 2 * 12  # the DataOffset word's byte offset from the SMB header start (word 12, byte 57)
_SMB_MIN_WORDS = 14                 # MS-CIFS 2.2.4.33.1: WordCount 14 + SetupCount (17 for a mailslot write)
# The browser HostAnnouncement body, at fixed offsets after its command byte (§8.3): a name area, OS major.minor,
# then the server-type flags little-endian. On the wire the command byte follows the datagram header, SOURCE_NAME,
# DESTINATION_NAME and the SMB Transaction's data offset; strict checks below, any failure is presence only.
_NB138_COMMAND = 1
_NB138_OS_MAJOR, _NB138_OS_MINOR = 22, 23
_NB138_FLAGS = slice(24, 28)
_NB138_HOST_MIN = 28               # the bytes the browser fields need after the command byte


class _Walk:
    """One packet's compression-pointer budget (NIT 1): every pointer hop anywhere in its names spends one."""
    __slots__ = ("hops",)

    def __init__(self) -> None:
        self.hops = MAX_POINTER_HOPS

    def hop(self) -> None:
        self.hops -= 1
        if self.hops < 0:
            raise _Bad


class _Bad(Exception):
    """A packet that fails its shape or bounds check: dropped, never the chunk."""


class _Drop(Exception):
    """A parsed packet the keep table drops whole. `kind` names the listen.json counter."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


@dataclass(frozen=True)
class Fact:
    """One kept packet, as the listener merges it. `names`, `txt` and `server` are in memory only: the listener
    matches rules against them and drops them (§8.4)."""
    ip: str
    source: str
    mac: str | None = None
    arp_sender: bool = False
    services: tuple[str, ...] = ()
    ssdp_device: tuple[str, ...] = ()
    names: tuple[str, ...] = ()
    txt: tuple[str, ...] = ()
    server: tuple[str, ...] = ()
    netbios_suffix: int | None = None
    netbios_group: bool | None = None
    browser_flags: int | None = None
    os_major: int | None = None
    os_minor: int | None = None
    # §8.4 matched at decode time (NIT 7): the rule's index, class and id; the names it matched are already dropped.
    hint_index: int | None = None
    hint_cls: str | None = None
    hint_id: str | None = None


@dataclass(frozen=True)
class DecodeResult:
    """One decoded chunk: how it ended, what was walked, and the kept facts. `counts` is §7.2's shape."""
    ended_by: str                  # eof | cut | cap | deadline | bad_header | bad_linktype
    records: int
    bytes: int
    decode_ms: int
    counts: dict
    facts: tuple[Fact, ...]


def empty_counts() -> dict:
    """The listen.json `counts` shape: packets kept per source, and dropped by class (§7.2, §8.3)."""
    return {"kept": {source: 0 for source in SOURCES}, "dropped_off_t": 0, "dropped_malformed": 0,
            "dropped_third_party": 0, "dropped_proxy": 0}


def decode_fd(fd: int, *, targets, local_ips=frozenset(), clock=time.monotonic,
              budget_s: float = DECODE_S, match=None) -> DecodeResult:
    """Decode the chunk already written to `fd`, from its current offset (the guard seeks to 0 first). `match`, when
    the listener passes it, is called on each kept Fact at decode time: it returns (rule index, class, id) or None,
    and the fact's names, TXT and SERVER words are dropped before the chunk moves on (NIT 7)."""
    return _decode(lambda n: os.read(fd, n), targets, local_ips, clock, budget_s, match)


def decode_bytes(data: bytes, *, targets, local_ips=frozenset(), clock=time.monotonic,
                 budget_s: float = DECODE_S, match=None) -> DecodeResult:
    """Decode a chunk held in memory, for tests and fuzzing; the same walk as `decode_fd`."""
    at = 0

    def read(n: int) -> bytes:
        nonlocal at
        part = data[at:at + n]
        at += len(part)
        return part

    return _decode(read, targets, local_ips, clock, budget_s, match)


class _Reader:
    """Bounded reads: at most MAX_CHUNK_BYTES leave the source; past that the stream reads as cut."""

    def __init__(self, source, limit: int = MAX_CHUNK_BYTES):
        self._source, self._left = source, limit
        self._buf, self._at, self._eof = b"", 0, False
        self.total = 0
        self.partial = False        # the last take() found fewer bytes than it asked for
        self.limit_hit = False      # the byte bound, not the source, ended the reads

    def take(self, n: int) -> bytes | None:
        self.partial = False
        while len(self._buf) - self._at < n and not self._eof:
            want = min(65536, self._left)
            if want <= 0:
                self._eof = True
                self.limit_hit = True
                break
            part = self._source(want)
            if not part:
                self._eof = True
                break
            self._left -= len(part)
            self._buf += part
        if len(self._buf) - self._at < n:
            self.partial = len(self._buf) - self._at > 0
            return None
        out = self._buf[self._at:self._at + n]
        self._at += n
        self.total += n
        if self._at > 65536:
            self._buf, self._at = self._buf[self._at:], 0
        return out


def _decode(read, targets, local_ips, clock, budget_s, match=None) -> DecodeResult:
    started = clock()
    reader = _Reader(read)
    counts = empty_counts()
    facts: list[Fact] = []
    head = reader.take(24)
    if head is None:
        return DecodeResult("bad_header", 0, reader.total, 0, counts, ())
    endian = _MAGICS.get(head[:4])
    if endian is None:
        return DecodeResult("bad_header", 0, reader.total, 0, counts, ())
    if struct.unpack(endian + "I", head[20:24])[0] != 1:
        return DecodeResult("bad_linktype", 0, reader.total, 0, counts, ())
    records, ended_by = 0, "eof"
    while True:
        header = reader.take(16)
        if header is None:                     # a clean end, or a record header cut short
            ended_by = "cut" if (reader.partial or reader.limit_hit) else "eof"
            break
        incl, orig = struct.unpack(endian + "II", header[8:16])
        if incl > SNAPLEN or incl > orig:
            ended_by = "cut"
            break
        frame = reader.take(incl)
        if frame is None:
            ended_by = "cut"
            break
        records += 1
        _one(frame, targets, local_ips, counts, facts, match)
        if records >= MAX_RECORDS:
            ended_by = "cap"
            break
        if records % 64 == 0 and clock() - started > budget_s:
            ended_by = "deadline"
            break
    decode_ms = int(max(0.0, clock() - started) * 1000)
    return DecodeResult(ended_by, records, reader.total, decode_ms, counts, tuple(facts))


def _one(frame, targets, local_ips, counts, facts, match=None) -> None:
    """One frame: a kept Fact, or exactly one dropped counter. Hostile bytes never leave a trace but the count. A
    passed `match` runs on the new facts now, so their names die with this packet (NIT 7)."""
    before = len(facts)
    try:
        _packet(frame, targets, local_ips, counts, facts, _Walk())
    except _Drop as drop:
        counts["dropped_" + drop.kind] += 1
        return
    except Exception:  # noqa: BLE001  # broad: one malformed packet must never end the chunk
        counts["dropped_malformed"] += 1
        return
    if match is not None:
        for index in range(before, len(facts)):
            facts[index] = _hinted(facts[index], match)


def _hinted(fact: Fact, match) -> Fact:
    """The fact with its in-memory text matched and dropped. A matcher failure is no hint, never a lost packet; the
    rule order is the listener's, so only the index, class and id cross back."""
    try:
        found = match(fact)
    except Exception:  # noqa: BLE001  # broad: a hint never costs the announcement it judges
        found = None
    index, cls, rid = found if found is not None else (None, None, None)
    return replace(fact, names=(), txt=(), server=(), hint_index=index, hint_cls=cls, hint_id=rid)


def _packet(frame, targets, local_ips, counts, facts, walk) -> None:
    at, ethertype = _ether(frame)
    if ethertype == 0x0806:
        _arp(frame[at:], frame[6:12], targets, local_ips, counts, facts)
    elif ethertype == 0x0800:
        _ipv4(frame, at, targets, local_ips, counts, facts, walk)
    else:
        raise _Bad


def _ether(frame) -> tuple[int, int]:
    """The frame's EtherType and the offset of its payload: at most one 802.1Q tag, group-addressed only."""
    if len(frame) < 14:
        raise _Bad
    if not frame[0] & 1:                       # group-addressed only: the capture filter's primitive, as a belt
        raise _Bad
    ethertype, at = _u16(frame[12:14]), 14
    if ethertype == 0x8100:                    # at most one 802.1Q tag
        if len(frame) < 18:
            raise _Bad
        ethertype, at = _u16(frame[16:18]), 18
    return at, ethertype


def _ipv4(frame, at, targets, local_ips, counts, facts, walk) -> None:
    src, dst, proto, ihl, total = _ipv4_header(frame, at)
    if src not in targets:                     # the belt behind the filter (§8.3)
        raise _Drop("off_t")
    if proto != 17:
        raise _Bad
    payload = frame[at + ihl:at + total]       # NIT 10: the slice ends at the IP length, once
    if len(payload) < 8:
        raise _Bad
    sport, dport, ulen = struct.unpack("!HHH", payload[:6])
    if ulen < 8 or ulen != total - ihl:        # consistent with the IP length
        raise _Bad
    if len(payload) < ulen:                    # the frame was cut short by the snaplen
        raise _Bad
    fact = _udp_fact(src, sport, dport, dst, bytes(payload[8:ulen]), counts, walk)
    if fact is not None:
        counts["kept"][fact.source] += 1
        facts.append(fact)


def _ipv4_header(frame, at) -> tuple[str, str, int, int, int]:
    """(src, dst, proto, ihl, total) of a whole, unfragmented IPv4 packet, or _Bad."""
    if len(frame) < at + 20:
        raise _Bad
    version_ihl = frame[at]
    if version_ihl >> 4 != 4:
        raise _Bad
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < at + ihl:
        raise _Bad
    total = _u16(frame[at + 2:at + 4])
    if total < ihl:
        raise _Bad
    if _u16(frame[at + 6:at + 8]) & 0x3FFF:    # MF set or a fragment offset: never a whole datagram
        raise _Bad
    return _ip(frame[at + 12:at + 16]), _ip(frame[at + 16:at + 20]), frame[at + 9], ihl, total


def _arp(body, eth_src, targets, local_ips, counts, facts) -> None:
    if len(body) < 28:
        raise _Bad
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", body[:8])
    if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4):
        raise _Bad
    sender_mac, sender, target = body[8:14], _ip(body[14:18]), _ip(body[24:28])
    if bytes(eth_src) != sender_mac:           # the Ethernet source must be the sender
        raise _Bad
    if sender_mac[0] & 1:                      # never a group or broadcast sender MAC
        raise _Bad
    if sender == "0.0.0.0":                    # an ARP probe
        raise _Bad
    if sender not in targets:
        raise _Drop("off_t")
    if op == 1 and target in local_ips:        # R3-n3: a request for the scanner itself proves nothing
        raise _Drop("third_party")
    if op not in (1, 2) or (op == 2 and sender != target):    # requests and gratuitous announces only
        raise _Bad
    counts["kept"]["arp"] += 1
    facts.append(Fact(ip=sender, source="arp", mac=_mac(sender_mac), arp_sender=True))


def _udp_fact(src, sport, dport, dst, data, counts, walk) -> Fact | None:
    """The keep table's UDP rows (§8.3). The packet's source is already in T. Returns a Fact, or None for a
    presence-only packet that still counts as kept by its own source."""
    if dport == 5355:                          # LLMNR: presence only, the question name is never decoded
        return Fact(ip=src, source="llmnr")
    if sport == 5353:
        return _mdns(data, src, walk)
    if sport == 137:
        return _netbios137(data, src, walk)
    if sport == 138:
        return _netbios138(data, src, dport, walk)
    if sport == 1900:
        return _ssdp(data, src, dport)
    if sport == 67 and dport == 68 and dst == _BROADCAST_IP:
        return _dhcp(data, src)
    raise _Drop("third_party")


# --- mDNS ---------------------------------------------------------------------------------------

def _mdns(data, src, walk) -> Fact:
    if len(data) < 12:
        raise _Bad
    flags = _u16(data[2:4])
    if not flags & 0x8000:                     # a query: dropped, and its name is never decoded
        raise _Drop("third_party")
    qd, an, ns, ar = struct.unpack("!HHHH", data[4:12])
    if an + ns + ar > MAX_DNS_RECORDS:
        raise _Bad
    at = 12
    for _ in range(qd):
        at = _skip_name(data, at, walk) + 4    # the name, then QTYPE and QCLASS (RFC 1035 §4.1.2)
        if at > len(data):
            raise _Bad
    names: list[str] = []
    services: list[str] = []
    txt: list[str] = []
    for _ in range(an + ns + ar):
        at = _mdns_record(data, at, names, services, txt, src, walk)
    names = _bounded_unique(names, MAX_NAMES)
    services = _bounded_unique(services, MAX_SERVICES)
    return Fact(ip=src, source="mdns", services=tuple(scrub(s, 64) for s in services),
                names=tuple(scrub(n, 64) for n in names), txt=tuple(txt))


def _mdns_record(data, at: int, names: list[str], services: list[str], txt: list[str], src: str,
                 walk) -> int:
    """One resource record folded into `names`, `services` and `txt`; returns the offset just past it. A sleep proxy
    answering for another address makes the whole packet not this device's own (§8.3): only an A record naming an
    address other than the packet's source, and outside 169.254/16, drops it."""
    owner, at = _dns_name(data, at, walk)
    if len(data) < at + 10:
        raise _Bad
    rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[at:at + 10])
    at += 10
    if len(data) < at + rdlen:
        raise _Bad
    rdata = data[at:at + rdlen]
    if rtype == 12:
        target, _ = _dns_name(data, at, walk)
        names.append(target)
        if SERVICE_RE.fullmatch(owner):
            services.append(owner)
    elif rtype == 1:
        if rdlen != 4:
            raise _Bad
        address = str(ipaddress.IPv4Address(rdata))
        if address != src and ipaddress.IPv4Address(rdata) not in LINK_LOCAL:
            raise _Drop("proxy")
    elif rtype == 16:
        txt.extend(_txt_strings(rdata))
    names.append(owner)
    return at + rdlen


def _dns_name(data, at: int, walk) -> tuple[str, int]:
    """A DNS name from `at` (a compression pointer must point strictly before itself, so no loop is possible),
    and the offset just past it. Bounds: 63-byte labels, 255 bytes, 128 labels, and the packet's hop budget."""
    labels: list[bytes] = []
    end, pos, total, seen = None, at, 0, set()
    while True:
        label, pos, end = _name_step(data, pos, end, seen, walk)
        if label is None:                      # the root label: the name ends here
            break
        if label:                              # a pointer contributes no label of its own
            total += len(label) + 1
            if total > MAX_NAME or len(labels) >= MAX_LABELS:
                raise _Bad
            labels.append(label)
    return b".".join(labels).decode("latin-1"), end


def _name_step(data, pos: int, end: int | None, seen: set[int],
               walk) -> tuple[bytes | None, int, int | None]:
    """One step through a DNS name: (label bytes, None at the root, b'' for a pointer; the next offset; the offset
    just past the name once it is known). A pointer must point strictly before itself and is taken once."""
    length = _byte(data, pos)
    if length == 0:
        return None, pos + 1, pos + 1 if end is None else end
    if length & 0xC0 == 0xC0:
        target = _pointer_target(data, pos, seen, walk)
        return b"", target, pos + 2 if end is None else end
    if length & 0xC0 or length > 63:
        raise _Bad
    if len(data) < pos + 1 + length:
        raise _Bad
    return bytes(data[pos + 1:pos + 1 + length]), pos + 1 + length, end


def _pointer_target(data, pos: int, seen: set[int], walk) -> int:
    if pos + 1 >= len(data):
        raise _Bad
    target = ((data[pos] & 0x3F) << 8) | data[pos + 1]
    if target >= pos or target in seen:
        raise _Bad
    seen.add(target)
    walk.hop()                                 # NIT 1: every hop in every name spends the packet's budget
    return target


def _skip_name(data, at: int, walk) -> int:
    """Walk a name without decoding it (a query section inside a response): same bounds, nothing kept."""
    pos, total, labels = at, 0, 0
    while True:
        length = _byte(data, pos)
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:
            _pointer_target(data, pos, set(), walk)
            return pos + 2
        if length & 0xC0 or length > 63:
            raise _Bad
        if len(data) < pos + 1 + length:
            raise _Bad
        total += length + 1
        labels += 1
        if total > MAX_NAME or labels > MAX_LABELS:
            raise _Bad
        pos += 1 + length


def _txt_strings(rdata: bytes) -> list[str]:
    """A TXT record's length-prefixed strings, scrubbed; each at most 64 chars once stored."""
    out, at = [], 0
    while at < len(rdata):
        length = rdata[at]
        at += 1
        if len(rdata) < at + length:
            raise _Bad
        out.append(scrub(rdata[at:at + length].decode("latin-1"), 64))
        at += length
        if len(out) >= MAX_NAMES:
            break
    return out


# --- NetBIOS 137 and 138 ------------------------------------------------------------------------

def _nb_name(raw: bytes) -> tuple[str, int]:
    """A NetBIOS first-level-encoded name: exactly 32 bytes, each in 'A'..'P'. Returns (the scrubbed name, the
    suffix byte, the last of the 16 decoded bytes)."""
    if len(raw) != 32:
        raise _Bad
    decoded = bytearray()
    for at in range(0, 32, 2):
        high, low = raw[at], raw[at + 1]
        if not (0x41 <= high <= 0x50 and 0x41 <= low <= 0x50):
            raise _Bad
        decoded.append(((high - 0x41) << 4) | (low - 0x41))     # two nibbles make one byte
    return scrub(bytes(decoded[:15]).rstrip(b" ").decode("latin-1"), 64), decoded[15]


def _netbios137(data, src, walk) -> Fact:
    """A broadcast registration or refresh REQUEST (RFC 1002 §4.2.2): R=0, opcode 5 or 8, B set, QDCOUNT 1,
    ARCOUNT 1. The question is the encoded name, QTYPE NB and QCLASS IN; the additional record's RR_NAME is the
    0xC00C pointer or the full name, and its NB_ADDRESS must be the sender's. A query (opcode 0) is presence only."""
    if len(data) < 12:
        raise _Bad
    flags = _u16(data[2:4])
    opcode = (flags >> 11) & 0x0F
    qd, an, _ns, ar = struct.unpack("!HHHH", data[4:12])
    if opcode == 0:                            # a query: presence only, never decoded
        return Fact(ip=src, source="netbios")
    if (flags & 0x8000 or opcode not in _NB_REGISTER_OPCODES or not flags & _NB_BROADCAST
            or (qd, an, ar) != (1, 0, 1)):
        raise _Drop("third_party")
    at = 12
    if _byte(data, at) != 0x20:                # the question name is always first-level encoded
        raise _Bad
    if len(data) < at + _NB138_NAME_LEN:
        raise _Bad
    name, suffix = _nb_name(data[at + 1:at + 33])
    if _byte(data, at + 33) != 0:
        raise _Bad
    at += _NB138_NAME_LEN
    if len(data) < at + 4:
        raise _Bad
    if struct.unpack("!HH", data[at:at + 4]) != (0x0020, 1):
        raise _Bad
    at += 4
    at = _skip_name(data, at, walk)            # RR_NAME: the 0xC00C pointer or the full name
    if len(data) < at + 10:
        raise _Bad
    rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[at:at + 10])
    at += 10
    if len(data) < at + rdlen:
        raise _Bad
    if (rtype, rclass, rdlen) != (0x0020, 1, 6):
        raise _Bad
    rdata = data[at:at + rdlen]
    if _ip(rdata[2:6]) != src:                 # another device's address: not this device's announcement
        raise _Drop("third_party")
    return Fact(ip=src, source="netbios", names=(name,) if name else (),
                netbios_suffix=suffix, netbios_group=bool(_u16(rdata[:2]) & 0x8000))


def _netbios138(data, src, dport, walk) -> Fact:
    """A direct-group datagram (§8.3). The browser fields are read only when the header source is the packet source,
    DGM_LENGTH is exactly the body's length, PACKET_OFFSET is 0 (a first fragment) and the header's FIRST flag is set
    with MORE clear; the body must then parse as SOURCE_NAME, DESTINATION_NAME and an SMB Transaction whose data begins
    with the browser command (the mailslot name is not checked). Any failure is presence only."""
    if dport != 138 or len(data) < 14:
        raise _Bad
    dgm_type, flags, _tid, hdr_src, _sport, dgm_len, offset = struct.unpack("!BBH4sHHH", data[:14])
    if dgm_type != _NB138_DIRECT_GROUP:
        raise _Drop("third_party")
    body = bytes(data[14:])
    fields = None
    if (hdr_src == ipaddress.IPv4Address(src).packed and dgm_len == len(body) and offset == 0
            and flags & 0x03 == 0x02):      # FIRST set, MORE clear: the whole datagram, in one piece
        fields = _browse_fields(body, walk)
    if fields is None:
        return Fact(ip=src, source="netbios-browse")
    flags_value, major, minor = fields
    return Fact(ip=src, source="netbios-browse", browser_flags=flags_value,
                os_major=major, os_minor=minor)


def _browse_fields(body: bytes, walk) -> tuple[int, int, int] | None:
    """The HostAnnouncement's server-type flags and OS major.minor, or None when any check fails. MS-BRWS: after
    the 14-byte datagram header come SOURCE_NAME and DESTINATION_NAME (34 bytes each), then an SMB Transaction
    (``\\xffSMB``, command 0x25). MS-CIFS 2.2.4.33.1: WordCount is at least 14, and DataOffset (word 12, byte 57
    from the SMB header) points past the parameter words and the byte count, at the browser data. The transaction's
    mailslot name is not checked (the parse goes straight to DataOffset)."""
    if len(body) < 2 * _NB138_NAME_LEN:
        return None
    try:
        smb = _skip_name(body, _skip_name(body, 0, walk), walk)
    except _Bad:
        return None
    if body[smb:smb + 4] != _SMB_MAGIC or body[smb + 4:smb + 5] != bytes([_SMB_TRANSACTION]):
        return None
    if len(body) < smb + 32 + 1:
        return None
    word_count = body[smb + 32]
    if word_count < _SMB_MIN_WORDS or len(body) < smb + _SMB_DATA_OFFSET + 2:
        return None
    data_offset = int.from_bytes(body[smb + _SMB_DATA_OFFSET:smb + _SMB_DATA_OFFSET + 2], "little")
    if data_offset < 32 + 1 + 2 * word_count + 2:     # past the words and the 2-byte byte count
        return None
    host = smb + data_offset
    if len(body) < host + _NB138_HOST_MIN or body[host] != _NB138_COMMAND:
        return None
    flags_value = int.from_bytes(body[host + _NB138_FLAGS.start:host + _NB138_FLAGS.stop], "little")
    if flags_value == 0:
        return None
    return flags_value, body[host + _NB138_OS_MAJOR], body[host + _NB138_OS_MINOR]


# --- SSDP and DHCP ------------------------------------------------------------------------------

def _ssdp(data, src, dport) -> Fact:
    if dport != 1900:
        raise _Drop("third_party")
    if len(data) > SSDP_MAX_LINES * (SSDP_MAX_LINE + 2) + SSDP_MAX_LINE:
        raise _Bad
    text = data.decode("latin-1")
    lines = text.split("\r\n")
    if len(lines) == 1:
        lines = text.split("\n")
    if len(lines) > SSDP_MAX_LINES or any(len(line) > SSDP_MAX_LINE for line in lines):
        raise _Bad
    if not lines or lines[0] != "NOTIFY * HTTP/1.1":
        raise _Drop("third_party")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            raise _Bad
        headers.setdefault(name.strip().lower(), value.strip())
    if headers.get("nts", "").casefold() != "ssdp:alive":
        raise _Drop("third_party")
    device = tuple(value for value in (headers.get("nt", ""),)
                   if SSDP_DEVICE_RE.fullmatch(value))
    server = headers.get("server")
    return Fact(ip=src, source="ssdp", services=tuple(scrub(s, 64) for s in device),
                ssdp_device=tuple(scrub(s, 64) for s in device),
                server=tuple(scrub(w, 64) for w in server.split())[:16] if server else ())


_DHCP_WANT = {54: 4, 53: 1}        # the server address, then the message type: what a server's reply must carry


def _dhcp(data, src) -> Fact:
    if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":
        raise _Bad
    if data[0] != 2:                           # a BOOTREPLY, never a client's request
        raise _Drop("third_party")
    found = _dhcp_options(data[240:])
    server = _ip(found[54]) if 54 in found else None
    message_type = found[53][0] if 53 in found else None
    if server != src or message_type not in (2, 5, 6):   # OFFER, ACK, NAK: a DHCP server answering as itself
        raise _Drop("third_party")
    return Fact(ip=src, source="dhcp-server")


def _dhcp_options(data) -> dict[int, bytes]:
    """The wanted options this reply carries, first occurrence wins; padding and the end marker end the walk."""
    found: dict[int, bytes] = {}
    at = 0
    while at < len(data):
        code = data[at]
        at += 1
        if code == 0:                          # padding
            continue
        if code == 255:                        # end
            break
        value, at = _dhcp_option(data, at)
        want = _DHCP_WANT.get(code)
        if want is not None and code not in found and len(value) == want:
            found[code] = value
    return found


def _dhcp_option(data, at: int) -> tuple[bytes, int]:
    if at >= len(data):
        raise _Bad
    length = data[at]
    at += 1
    if len(data) < at + length:
        raise _Bad
    return data[at:at + length], at + length


# --- small helpers ------------------------------------------------------------------------------

def _byte(data, at: int) -> int:
    if at >= len(data):
        raise _Bad
    return data[at]


def _u16(raw: bytes) -> int:
    if len(raw) != 2:
        raise _Bad
    return struct.unpack("!H", raw)[0]


def _ip(raw: bytes) -> str:
    if len(raw) != 4:
        raise _Bad
    return str(ipaddress.IPv4Address(bytes(raw)))


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _bounded_unique(values, limit: int) -> list[str]:
    out: list[str] = []
    for value in values:
        if value and value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out
