"""NEXT 495b, spec 2026-12-06-passive-listener-design.md §11.9 test 9: the decoder, hostile input first.

Every fixture is bytes built here: RFC 5737 addresses, RFC 7042 MACs, synthetic names. No capture, no socket and no
file. The golden fixtures are the kept and each dropped case of §8.3, one by one; the fuzz is seeded and bounded, and
its one invariant is the belt behind the filter: nothing outside T is ever kept.
"""
import ast
import ipaddress
import random
import struct
from pathlib import Path

import pytest

from scanengine import listendecode as ld

PEER_MAC = "00:00:5e:00:53:a1"
OTHER_MAC = "00:00:5e:00:53:a2"
BROADCAST = "ff:ff:ff:ff:ff:ff"
T = frozenset({"192.0.2.5", "192.0.2.6", "192.0.2.7"})
LOCAL = frozenset({"192.0.2.6"})          # the scanner's own address (R3-n3)
SRC = "192.0.2.5"
SRC_MAC = PEER_MAC


def mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def eth(dst: str, src: str, ethertype: int, body: bytes) -> bytes:
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + body


def ipv4(src: str, dst: str, proto: int, payload: bytes, *, ihl: int = 0x45,
         total: int | None = None, flags_frag: int = 0) -> bytes:
    total = 20 + len(payload) if total is None else total
    return struct.pack("!BBHHHBBH4s4s", ihl, 0, total, 1, flags_frag, 64, proto, 0,
                       ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed) + payload


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def udp_frame(src: str, sport: int, dport: int, payload: bytes, *, src_mac: str = SRC_MAC,
              dst_ip: str = "224.0.0.1", dst_mac: str = "01:00:5e:00:00:01", **ip_kw) -> bytes:
    return eth(dst_mac, src_mac, 0x0800,
               ipv4(src, dst_ip, 17, udp(src, dst_ip, sport, dport, payload), **ip_kw))


def arp_frame(sender_ip: str, target_ip: str, *, sender_mac: str = SRC_MAC,
              eth_src: str | None = None, op: int = 1, dst: str = BROADCAST) -> bytes:
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac(sender_mac) \
        + ipaddress.ip_address(sender_ip).packed + b"\x00" * 6 + ipaddress.ip_address(target_ip).packed
    return eth(dst, eth_src or sender_mac, 0x0806, body)


def pcap(frames: list[bytes], *, big: bool = False, nano: bool = False, linktype: int = 1,
         magic: bytes | None = None) -> bytes:
    if magic is None:
        magic = (b"\xa1\xb2\x3c\x4d" if nano else b"\xa1\xb2\xc3\xd4") if big else \
            (b"\x4d\x3c\xb2\xa1" if nano else b"\xd4\xc3\xb2\xa1")
    end = ">" if magic[:4] in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d") else "<"
    head = magic + struct.pack(end + "HHIIII", 2, 4, 0, 0, 1600, linktype)
    return head + b"".join(struct.pack(end + "IIII", 1, 0, len(f), len(f)) + f for f in frames)


def decode(frames: list[bytes], **kw) -> ld.DecodeResult:
    return ld.decode_bytes(pcap(frames), targets=T, local_ips=LOCAL, **kw)


# --- DNS ----------------------------------------------------------------------------------------

def label(name: str) -> bytes:
    out = b""
    for part in name.split("."):
        out += bytes([len(part)]) + part.encode()
    return out + b"\x00"


def dns(qr: int, questions: list[bytes], answers: list[bytes]) -> bytes:
    head = struct.pack("!HHHHHH", 0, qr << 15, len(questions), len(answers), 0, 0)
    return head + b"".join(questions) + b"".join(answers)


def rr(owner: bytes, rtype: int, rdata: bytes, *, ttl: int = 120) -> bytes:
    return owner + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


def mdns_answer(records: list[bytes]) -> bytes:
    return dns(1, [], records)


def mdns_query(name: str) -> bytes:
    return dns(0, [label(name) + struct.pack("!HH", 12, 1)], [])


# --- NetBIOS ------------------------------------------------------------------------------------

def nb_name(name: str, suffix: int = 0x00) -> bytes:
    raw = name.encode().ljust(15, b" ")[:15] + bytes([suffix])
    return b"".join(bytes([0x41 + (b >> 4), 0x41 + (b & 0xF)]) for b in raw)


def nb137(opcode: int, records: list[tuple[bytes, int, str]]) -> bytes:
    """A 137 response: an opcode, and (encoded name, record flags, address) registrations."""
    flags = 0x8000 | (opcode << 11)
    body = b"".join(name + struct.pack("!HHIH", 0x0020, 1, 0, 6) + struct.pack("!H", rflags)
                    + ipaddress.ip_address(addr).packed for name, rflags, addr in records)
    return struct.pack("!HHHHHH", 0x1234, flags, 0, len(records), 0, 0) + body


def nb137_query(name: str) -> bytes:
    question = nb_name(name) + struct.pack("!HH", 0x0020, 1)
    return struct.pack("!HHHHHH", 0x1234, 0x0000, 1, 0, 0, 0) + question


def nb138(source_ip: str, body: bytes, *, header_source: str | None = None,
          dgm_length: int | None = None, dgm_type: int = 0x11) -> bytes:
    length = len(body) if dgm_length is None else dgm_length
    head = struct.pack("!BBH4sHHH", dgm_type, 0, 1, ipaddress.ip_address(header_source or source_ip).packed,
                       138, length, 0)
    return head + body


def host_announcement(source_ip: str, *, command: int = 1, flags: int = 0x0400, major: int = 10,
                      minor: int = 0) -> bytes:
    body = bytearray(40)
    body[0] = command
    body[6:22] = b"DESKTOP-AB12CD".ljust(16, b" ")[:16]
    body[22], body[23] = major, minor
    body[24:28] = flags.to_bytes(4, "little")
    return nb138(source_ip, bytes(body))


# --- SSDP and DHCP ------------------------------------------------------------------------------

def ssdp_notify(*, nt: str = "urn:schemas-upnp-org:device:MediaRenderer:1", nts: str = "ssdp:alive",
                server: str = "Linux/5.4 UPnP/1.0 MiniDLNA/1.0") -> bytes:
    return (f"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: {nt}\r\nNTS: {nts}\r\n"
            f"SERVER: {server}\r\n\r\n").encode()


def dhcp(*, op: int = 2, option53: int | None = 2, option54: str | None = SRC) -> bytes:
    bootp = bytearray(236)
    bootp[0] = op
    bootp[1] = 1
    options = b""
    if option53 is not None:
        options += bytes([53, 1, option53])
    if option54 is not None:
        options += bytes([54, 4]) + ipaddress.ip_address(option54).packed
    return bytes(bootp) + b"\x63\x82\x53\x63" + options + b"\xff"


# --- test 9, golden fixtures --------------------------------------------------------------------

def test_an_arp_request_is_kept_with_its_sender_and_mac():
    out = decode([arp_frame(SRC, "192.0.2.9")])
    assert out.ended_by == "eof" and out.records == 1
    assert out.counts["kept"]["arp"] == 1
    fact = out.facts[0]
    assert (fact.ip, fact.source, fact.mac, fact.arp_sender) == (SRC, "arp", SRC_MAC, True)


def test_an_arp_whose_ethernet_source_is_not_the_sender_is_dropped():
    out = decode([arp_frame(SRC, "192.0.2.9", eth_src=OTHER_MAC)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_an_arp_request_for_the_scanner_itself_credits_nothing():
    """R3-n3: a broadcast ARP request whose target is the scanner's own address may be a reply path to our own
    sweep; it alone must not make a device seen."""
    out = decode([arp_frame(SRC, "192.0.2.6")])
    assert not out.facts
    assert out.counts["dropped_third_party"] == 1 and out.counts["kept"]["arp"] == 0


def test_an_arp_from_outside_t_is_dropped():
    out = decode([arp_frame("198.51.100.5", "192.0.2.9")])
    assert not out.facts and out.counts["dropped_off_t"] == 1


def test_a_gratuitous_arp_is_kept_and_a_targeted_reply_is_not():
    assert len(decode([arp_frame(SRC, SRC, op=2)]).facts) == 1
    out = decode([arp_frame(SRC, "192.0.2.9", op=2)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_an_mdns_answer_keeps_its_service_type_and_name_in_memory():
    answer = mdns_answer([rr(label("_ipp._tcp.local"), 12, label("Printer._ipp._tcp.local"))])
    out = decode([udp_frame(SRC, 5353, 5353, answer, dst_ip="224.0.0.251")])
    fact = out.facts[0]
    assert fact.source == "mdns" and fact.services == ("_ipp._tcp.local",)
    assert any("printer" in name.casefold() for name in fact.names)


def test_an_mdns_query_is_dropped_and_its_name_is_never_decoded(monkeypatch):
    calls = spy_names(monkeypatch)
    out = decode([udp_frame(SRC, 5353, 5353, mdns_query("Alice-iPhone.local"), dst_ip="224.0.0.251")])
    assert not out.facts and out.counts["dropped_third_party"] == 1
    assert calls == []


def test_a_proxy_answer_drops_the_whole_packet():
    records = [rr(label("_ipp._tcp.local"), 12, label("Printer._ipp._tcp.local")),
               rr(label("printer.local"), 1, ipaddress.ip_address("198.51.100.5").packed)]
    out = decode([udp_frame(SRC, 5353, 5353, mdns_answer(records), dst_ip="224.0.0.251")])
    assert not out.facts and out.counts["dropped_proxy"] == 1


def test_a_link_local_a_record_is_ignored_and_the_packet_kept():
    records = [rr(label("_ipp._tcp.local"), 12, label("Printer._ipp._tcp.local")),
               rr(label("printer.local"), 1, ipaddress.ip_address("169.254.1.2").packed)]
    out = decode([udp_frame(SRC, 5353, 5353, mdns_answer(records), dst_ip="224.0.0.251")])
    assert out.counts["kept"]["mdns"] == 1 and out.facts[0].services == ("_ipp._tcp.local",)


def test_a_netbios_registration_of_another_address_is_dropped():
    packet = nb137(5, [(nb_name("OTHER", 0x00), 0, "192.0.2.7")])
    out = decode([udp_frame(SRC, 137, 137, packet, dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_netbios_registration_keeps_suffix_and_group_and_the_name_in_memory():
    packet = nb137(5, [(nb_name("ALICE-PC", 0x20), 0x8000, SRC)])
    out = decode([udp_frame(SRC, 137, 137, packet, dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert (fact.source, fact.netbios_suffix, fact.netbios_group) == ("netbios", 0x20, True)
    assert any("ALICE-PC" in name for name in fact.names)


def test_a_netbios_query_is_presence_only_and_its_name_is_never_decoded(monkeypatch):
    calls = spy_names(monkeypatch)
    out = decode([udp_frame(SRC, 137, 137, nb137_query("ALICE-PC"), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert fact.source == "netbios" and fact.names == ()
    assert calls == []


def test_a_netbios_browser_announcement_keeps_flags_and_os():
    out = decode([udp_frame(SRC, 138, 138, host_announcement(SRC), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert fact.source == "netbios-browse"
    assert (fact.browser_flags, fact.os_major, fact.os_minor) == (0x0400, 10, 0)


def test_a_netbios_datagram_whose_header_source_is_not_the_packet_source_is_presence_only():
    body = bytes(40)
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, body, header_source="192.0.2.7"),
                            dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert fact.source == "netbios-browse" and fact.browser_flags is None


def test_an_ssdp_notify_keeps_its_device_urn_and_server_words():
    out = decode([udp_frame(SRC, 1900, 1900, ssdp_notify(), dst_ip="239.255.255.250")])
    fact = out.facts[0]
    assert fact.source == "ssdp"
    assert fact.services == ("urn:schemas-upnp-org:device:MediaRenderer:1",)
    assert fact.ssdp_device == fact.services
    assert fact.server == ("Linux/5.4", "UPnP/1.0", "MiniDLNA/1.0")
    assert fact.names == ()


def test_an_m_search_is_dropped():
    m_search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n"
    out = decode([udp_frame(SRC, 40002, 1900, m_search, dst_ip="239.255.255.250")])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_an_ssdp_notify_that_is_not_alive_is_dropped():
    out = decode([udp_frame(SRC, 1900, 1900, ssdp_notify(nts="ssdp:byebye"),
                            dst_ip="239.255.255.250")])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_llmnr_is_presence_only_and_its_name_is_never_decoded(monkeypatch):
    calls = spy_names(monkeypatch)
    out = decode([udp_frame(SRC, 40003, 5355, dns(0, [label("Alice-iPhone") + struct.pack("!HH", 1, 1)], []),
                            dst_ip="224.0.0.252")])
    fact = out.facts[0]
    assert fact.source == "llmnr" and fact.names == ()
    assert calls == []


def test_a_dhcp_offer_from_the_source_is_kept():
    out = decode([udp_frame(SRC, 67, 68, dhcp(), dst_ip="255.255.255.255", dst_mac=BROADCAST)])
    assert out.counts["kept"]["dhcp-server"] == 1 and out.facts[0].source == "dhcp-server"


def test_a_dhcp_option_54_naming_another_server_is_dropped():
    out = decode([udp_frame(SRC, 67, 68, dhcp(option54="192.0.2.7"), dst_ip="255.255.255.255",
                            dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_dhcp_message_that_is_not_offer_ack_or_nak_is_dropped():
    out = decode([udp_frame(SRC, 67, 68, dhcp(option53=8), dst_ip="255.255.255.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_bad_udp_length_drops_only_that_packet():
    bad = bytearray(udp_frame(SRC, 1900, 1900, ssdp_notify(), dst_ip="239.255.255.250"))
    struct.pack_into("!H", bad, 14 + 20 + 4, 9000)       # the UDP header claims more than the IP carries
    good = udp_frame("192.0.2.7", 1900, 1900, ssdp_notify(), dst_ip="239.255.255.250")
    out = decode([bytes(bad), good])
    assert out.counts["dropped_malformed"] == 1 and out.counts["kept"]["ssdp"] == 1
    assert out.facts[0].ip == "192.0.2.7"


def test_a_wrong_linktype_or_magic_ends_the_chunk():
    assert decode([]).ended_by == "eof"
    wrong = pcap([], linktype=101)
    assert ld.decode_bytes(wrong, targets=T).ended_by == "bad_linktype"
    assert ld.decode_bytes(b"\x00" * 24, targets=T).ended_by == "bad_header"


def test_a_record_over_the_snaplen_ends_the_chunk_and_earlier_records_count():
    good = pcap([arp_frame(SRC, "192.0.2.9")])
    huge = struct.pack("<IIII", 2, 0, 1601, 1601) + b"\x00" * 1601
    out = ld.decode_bytes(good + huge, targets=T)
    assert out.ended_by == "cut" and out.records == 1 and len(out.facts) == 1


def test_a_record_cut_short_by_the_end_ends_the_chunk():
    good = pcap([arp_frame(SRC, "192.0.2.9")])
    out = ld.decode_bytes(good + struct.pack("<IIII", 2, 0, 60, 60) + b"\x00" * 10, targets=T)
    assert out.ended_by == "cut" and out.records == 1


def test_the_deadline_stops_a_long_chunk():
    frames = [arp_frame(SRC, "192.0.2.9") for _ in range(200)]
    ticks = iter(range(10_000))
    out = ld.decode_bytes(pcap(frames), targets=T, clock=lambda: float(next(ticks)), budget_s=0.0)
    assert out.ended_by == "deadline" and out.records == 64


@pytest.mark.parametrize("target", [12, 14, 200])
def test_compression_pointers_that_loop_or_go_forward_are_refused_without_raising(target):
    """Self (12), forward (14) and out-of-packet (200): each pointer must point strictly before itself; none may
    raise."""
    owner = bytes([0xC0, target & 0xFF])
    answer = owner + struct.pack("!HHIH", 12, 1, 120, 0)
    out = decode([udp_frame(SRC, 5353, 5353, dns(1, [], [answer]), dst_ip="224.0.0.251")])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_an_oversized_dns_name_is_a_clean_drop():
    labels = b"".join(bytes([63]) + b"a" * 63 for _ in range(5)) + b"\x00"     # 5 x 64 > 255
    answer = labels + struct.pack("!HHIH", 16, 1, 120, 0)
    out = decode([udp_frame(SRC, 5353, 5353, dns(1, [], [answer]), dst_ip="224.0.0.251")])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_the_fuzz_never_raises_and_keeps_nothing_outside_t():
    rng = random.Random(495)
    seeds = [
        pcap([arp_frame(SRC, "192.0.2.9")]),
        pcap([udp_frame(SRC, 5353, 5353, mdns_answer([rr(label("_ipp._tcp.local"), 12,
                                                      label("Printer._ipp._tcp.local"))]),
                        dst_ip="224.0.0.251")]),
        pcap([udp_frame(SRC, 1900, 1900, ssdp_notify(), dst_ip="239.255.255.250")]),
        pcap([udp_frame(SRC, 67, 68, dhcp(), dst_ip="255.255.255.255", dst_mac=BROADCAST)]),
    ]
    for i in range(10_000):
        base = bytearray(rng.choice(seeds))
        kind = i % 3
        if kind == 0:                                   # bit flips
            for _ in range(rng.randint(1, 8)):
                at = rng.randrange(len(base))
                base[at] ^= 1 << rng.randrange(8)
        elif kind == 1:                                 # truncation
            base = base[:rng.randrange(len(base) + 1)]
        else:                                           # a random body after a valid header
            body = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
            base = bytearray(pcap([])) + bytearray(body)
        out = ld.decode_bytes(bytes(base), targets=T, local_ips=LOCAL)
        assert isinstance(out, ld.DecodeResult)
        assert all(fact.ip in T for fact in out.facts), f"case {i} kept an off-T source"
        assert out.ended_by in {"eof", "cut", "cap", "deadline", "bad_header", "bad_linktype"}


def test_the_decoder_is_pure():
    """§8.1: no socket, no import of scope, guard or stages; it does no I/O beyond the fd the guard hands it."""
    tree = ast.parse(Path(ld.__file__).read_text(encoding="utf-8"))
    banned_roots = {"socket", "ssl", "http", "urllib", "requests"}
    banned_engine = {"scanengine.scope", "scanengine.guard", "scanengine.stages"}
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
    for name in names:
        assert name.split(".")[0] not in banned_roots, name
        assert not any(name == b or name.startswith(b + ".") for b in banned_engine), name
    owns = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert {"_dns_name", "_nb_name", "decode_bytes", "decode_fd"} <= owns


def spy_names(monkeypatch) -> list[str]:
    """Record every call of the two name decoders (test 9: NetBIOS and LLMNR query names are never decoded)."""
    calls: list[str] = []
    for attr in ("_dns_name", "_nb_name"):
        real = getattr(ld, attr)
        monkeypatch.setattr(ld, attr,
                            lambda *a, _attr=attr, _real=real, **k: calls.append(_attr) or _real(*a, **k))
    return calls
