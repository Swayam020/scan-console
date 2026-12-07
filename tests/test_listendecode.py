"""NEXT 495b, spec 2026-12-06-passive-listener-design.md §11.9 test 9: the decoder, hostile input first.

Every fixture is bytes built here: RFC 5737 addresses, RFC 7042 MACs, synthetic names. No capture, no socket and no
file. The golden fixtures are the kept and each dropped case of §8.3, one by one; the fuzz is seeded and bounded, and
its one invariant is the belt behind the filter: nothing outside T is ever kept.
"""
import ast
import ipaddress
import random
import struct
import time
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


def wire_name(name: str, suffix: int = 0x00) -> bytes:
    """A NetBIOS first-level name on the wire (RFC 1002 §4.2.2.1): a 0x20 length, 32 encoded bytes, a 0x00 end."""
    return b"\x20" + nb_name(name, suffix) + b"\x00"


def nb137(name: str = "ALICE-PC", suffix: int = 0x20, *, nb_flags: int = 0, address: str = SRC,
          opcode: int = 5, broadcast: bool = True) -> bytes:
    """A name registration/refresh REQUEST as RFC 1002 §4.2.2 sends it on the wire: R=0, opcode 5 or 8, B set,
    QDCOUNT 1 and ARCOUNT 1. The question is the name, QTYPE NB and QCLASS IN; the additional record's RR_NAME is the
    pointer 0xC00C to that question and its RDATA is NB_FLAGS and NB_ADDRESS. (Positive responses are unicast, so the
    capture filter never sees them.)"""
    flags = (opcode << 11) | (0x0100 | (0x0010 if broadcast else 0))    # RD, and B (bit 4) when broadcast
    question = wire_name(name, suffix) + struct.pack("!HH", 0x0020, 1)
    record = (b"\xc0\x0c" + struct.pack("!HHIH", 0x0020, 1, 300000, 6)
              + struct.pack("!H", nb_flags) + ipaddress.ip_address(address).packed)
    return struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 1) + question + record


def nb137_query(name: str) -> bytes:
    question = wire_name(name) + struct.pack("!HH", 0x0020, 1)
    return struct.pack("!HHHHHH", 0x1234, 0x0000, 1, 0, 0, 0) + question


def nb138(source_ip: str, body: bytes, *, header_source: str | None = None,
          dgm_length: int | None = None, dgm_type: int = 0x11, flags: int = 0x02,
          packet_offset: int = 0) -> bytes:
    """A NetBIOS datagram (RFC 1002 §4.4.1): type, FLAGS (FIRST set, MORE clear), DGM_ID, source IP, source port,
    DGM_LENGTH and PACKET_OFFSET, then the body. The first and only fragment of a direct-group announcement."""
    length = len(body) if dgm_length is None else dgm_length
    head = struct.pack("!BBH4sHHH", dgm_type, flags, 1, ipaddress.ip_address(header_source or source_ip).packed,
                       138, length, packet_offset)
    return head + body


_MAILSLOT = b"\\MAILSLOT\\BROWSE\x00"


def smb_transaction(data: bytes, *, command: int = 0x25, magic: bytes = b"\xffSMB",
                    data_offset: int | None = None) -> bytes:
    """An SMB_COM_TRANSACTION (0x25) request carrying `data`, in the MS-CIFS 2.2.4.33.1 request layout: the 32-byte
    SMB header, WordCount 17, the parameter words (a Flags word, a 4-byte Timeout, SetupCount 3 with the setup words
    1, 1, 2), the byte count, the mailslot name and then the data. DataOffset is word 12 (byte 57 from the SMB
    header) and counts bytes from the start of that header."""
    head = magic + bytes([command]) + bytes(27)                        # the 32-byte SMB header
    setup = struct.pack("<HHH", 1, 1, 2)                               # write mailslot, priority 1, class 2
    words = (struct.pack("<HHHHBBHIHHHHHBB", 0, len(data), 0, 0, 0, 0, 0, 0, 0, 0, 0,  # counts, flags, timeout
                         len(data), 0, 3, 0) + setup)                  # data count, DataOffset patched below, setup
    offset = (32 + 1 + len(words) + 2 + len(_MAILSLOT)
              if data_offset is None else data_offset)                # data follows the mailslot name
    words = words[:24] + struct.pack("<H", offset) + words[26:]
    assert len(words) == 34
    return (head + bytes([len(words) // 2]) + words
            + struct.pack("<H", len(_MAILSLOT) + len(data)) + _MAILSLOT + data)


def host_announcement(source_ip: str, *, command: int = 1, flags: int = 0x0400, major: int = 10,
                      minor: int = 0, header_source: str | None = None) -> bytes:
    """An MS-BRWS HostAnnouncement on the wire: the NetBIOS datagram header, SOURCE_NAME and DESTINATION_NAME (34
    bytes each), then an SMB Transaction whose data begins with the browser command byte. The browser fields sit at
    fixed offsets after that command byte: OS major/minor at 22/23, the server-type flags little-endian at 24-28."""
    body = bytearray(28)
    body[0] = command
    body[6:22] = b"DESKTOP-AB12CD".ljust(16, b" ")[:16]
    body[22], body[23] = major, minor
    body[24:28] = flags.to_bytes(4, "little")
    datagram = wire_name("ALICE-PC", 0x00) + wire_name("WORKGROUP", 0x1D) + smb_transaction(bytes(body))
    return nb138(source_ip, datagram, header_source=header_source)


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


def test_an_mdns_answer_keeps_its_own_a_record():
    """§8.3 drops only an A record naming ANOTHER address: a device's own announcement carries its own A."""
    records = [rr(label("_ipp._tcp.local"), 12, label("Printer._ipp._tcp.local")),
               rr(label("Printer._ipp._tcp.local"), 33,
                  b"\x00\x00\x00\x00\x00\x16" + label("printer.local")),
               rr(label("printer.local"), 1, ipaddress.ip_address(SRC).packed)]
    out = decode([udp_frame(SRC, 5353, 5353, mdns_answer(records), dst_ip="224.0.0.251")])
    assert out.counts["kept"]["mdns"] == 1 and out.counts["dropped_proxy"] == 0
    assert out.facts[0].services == ("_ipp._tcp.local",)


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


def test_an_mdns_response_with_a_question_skips_its_qtype_and_qclass():
    """RFC 1035 §4.1.2: a question is its name followed by QTYPE and QCLASS. A response echoing one is still read."""
    question = label("_ipp._tcp.local") + struct.pack("!HH", 12, 1)
    answer = mdns_answer([rr(label("_ipp._tcp.local"), 12, label("Printer._ipp._tcp.local"))])
    head = struct.pack("!HHHHHH", 0, 0x8000, 1, 1, 0, 0)
    out = decode([udp_frame(SRC, 5353, 5353, head + question + answer[12:], dst_ip="224.0.0.251")])
    assert out.counts["kept"]["mdns"] == 1 and out.facts[0].services == ("_ipp._tcp.local",)


def test_an_mdns_question_cut_before_its_qtype_is_a_clean_drop():
    question = label("_ipp._tcp.local") + struct.pack("!H", 12)          # QCLASS missing
    head = struct.pack("!HHHHHH", 0, 0x8000, 1, 0, 0, 0)
    out = decode([udp_frame(SRC, 5353, 5353, head + question, dst_ip="224.0.0.251")])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_name_through_a_compression_pointer_is_still_kept():
    """A pointer that points strictly before itself is legal, and the hop budget leaves ordinary names alone."""
    first = rr(label("_ipp._tcp.local"), 12, label("Printer._ipp._tcp.local"))
    second = b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 120, len(label("Printer._ipp._tcp.local"))) \
        + label("Printer._ipp._tcp.local")
    out = decode([udp_frame(SRC, 5353, 5353, mdns_answer([first, second]), dst_ip="224.0.0.251")])
    assert out.counts["kept"]["mdns"] == 1 and out.facts[0].services == ("_ipp._tcp.local",)


def _chain_packet(records: int = 4) -> bytes:
    """An in-T mDNS response whose records walk long, legal backward pointer chains (the cost probe's shape): each
    owner is a pointer to the same ~250-hop chain, and every PTR target is the next record's owner."""
    head = struct.pack("!HHHHHH", 0, 0x8400, 0, records, 0, 0)
    data = bytearray(head) + b"\x00" + struct.pack("!HHIH", 99, 1, 120, 500)
    prev, pos = 12, 23
    for _ in range(250):
        data += struct.pack("!H", 0xC000 | prev)
        prev, pos = pos, pos + 2
    top = prev
    for index in range(records - 1):
        last = index == records - 2
        data += struct.pack("!H", 0xC000 | top) + struct.pack("!HHIH", 12, 1, 120, 1 if last else 0)
        if last:
            data += b"\x00"                                    # the final PTR target: the root
    return bytes(data)


def test_a_packet_over_the_pointer_hop_budget_is_dropped_without_raising():
    """NIT 1: one spoofed in-T packet must not buy 64 full pointer walks past the deadline check."""
    started = time.monotonic()
    out = decode([udp_frame(SRC, 5353, 5353, _chain_packet(), dst_ip="224.0.0.251")])
    assert not out.facts and out.counts["dropped_malformed"] == 1
    assert time.monotonic() - started < 1.0


def test_a_netbios_registration_of_another_address_is_dropped():
    packet = nb137(name="OTHER", suffix=0x00, address="192.0.2.7")
    out = decode([udp_frame(SRC, 137, 137, packet, dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_netbios_registration_keeps_suffix_and_group_and_the_name_in_memory():
    """RFC 1002 §4.2.2's broadcast registration REQUEST: R=0, opcode 5, B set, QDCOUNT 1, ARCOUNT 1."""
    packet = nb137(name="ALICE-PC", suffix=0x20, nb_flags=0x8000)
    out = decode([udp_frame(SRC, 137, 137, packet, dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert (fact.source, fact.netbios_suffix, fact.netbios_group) == ("netbios", 0x20, True)
    assert any("ALICE-PC" in name for name in fact.names)


def test_a_netbios_refresh_request_is_kept_too():
    out = decode([udp_frame(SRC, 137, 137, nb137(opcode=8), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert out.counts["kept"]["netbios"] == 1 and out.facts[0].netbios_suffix == 0x20


def test_a_netbios_request_whose_broadcast_bit_is_clear_is_dropped():
    """A registration the RFC sends broadcast; a unicast one is not the kept shape (and never captured)."""
    out = decode([udp_frame(SRC, 137, 137, nb137(broadcast=False), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_netbios_registration_without_its_additional_record_is_dropped():
    """r3 carry (e): ARCOUNT 0 means no NB_ADDRESS record, so the sender cannot be confirmed: not the kept shape."""
    packet = bytearray(nb137())
    struct.pack_into("!H", packet, 10, 0)                      # ARCOUNT 0
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_netbios_response_is_never_kept():
    packet = bytearray(nb137())
    struct.pack_into("!H", packet, 2, 0x8000 | (5 << 11))      # R=1
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_netbios_registration_cut_short_is_a_clean_drop():
    packet = nb137()[:20]                                     # inside the question name
    out = decode([udp_frame(SRC, 137, 137, packet, dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_netbios_registration_with_a_bad_pointer_is_a_clean_drop():
    packet = bytearray(nb137())
    at = 12 + 34 + 4                                          # the additional record's RR_NAME
    struct.pack_into("!H", packet, at, 0xC000 | (at + 2))     # a forward pointer
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_netbios_registration_with_a_full_additional_name_is_kept():
    """The additional record's RR_NAME may be the full name rather than the 0xC00C pointer."""
    packet = nb137()
    at = 12 + 34 + 4
    full = wire_name("ALICE-PC", 0x20)
    out = decode([udp_frame(SRC, 137, 137, packet[:at] + full + packet[at + 2:], dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    assert out.counts["kept"]["netbios"] == 1 and out.facts[0].netbios_suffix == 0x20


def test_a_netbios_response_with_the_broadcast_bit_set_is_still_dropped():
    """Mb1: R=1 alone decides; a response that also sets B is never a kept registration."""
    packet = bytearray(nb137())
    struct.pack_into("!H", packet, 2, 0x8000 | (5 << 11) | 0x0110)     # R=1, RD and B set
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_netbios_registration_with_a_nonzero_answer_count_is_dropped():
    """Mb3: a registration request is 1/0/1; an answer record makes it a different message."""
    packet = bytearray(nb137())
    struct.pack_into("!H", packet, 6, 1)              # ANCOUNT 1
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_netbios_question_name_without_its_0x20_lead_is_a_clean_drop():
    """Mb4: the question name is always first-level encoded: 0x20, 32 encoded bytes, 0x00."""
    packet = bytearray(nb137())
    packet[12] = 0x1F
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_netbios_question_name_without_its_0x00_end_is_a_clean_drop():
    """Mb5: the encoded name ends with a 0x00 byte, not whatever the next field starts with."""
    packet = bytearray(nb137())
    packet[12 + 33] = 0x01
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_netbios_question_with_a_wrong_qtype_is_a_clean_drop():
    """Mb6: the question asks for QTYPE NB (0x0020) and QCLASS IN (1)."""
    packet = bytearray(nb137())
    struct.pack_into("!H", packet, 46, 0x0021)
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_netbios_answer_with_a_wrong_record_length_is_a_clean_drop():
    """Mb7: the additional record is an NB record: type 0x0020, class IN, RDLENGTH 6."""
    packet = bytearray(nb137())
    packet += b"\x00" * 6                              # enough bytes for the declared length
    struct.pack_into("!H", packet, 60, 12)             # RDLENGTH 12, not 6
    out = decode([udp_frame(SRC, 137, 137, bytes(packet), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_netbios_release_opcode_with_the_broadcast_bit_is_dropped():
    """Mb8: only a registration (5) or a refresh (8) is kept; an opcode 6 release is third party."""
    out = decode([udp_frame(SRC, 137, 137, nb137(opcode=6), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_netbios_query_is_presence_only_and_its_name_is_never_decoded(monkeypatch):
    calls = spy_names(monkeypatch)
    out = decode([udp_frame(SRC, 137, 137, nb137_query("ALICE-PC"), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert fact.source == "netbios" and fact.names == ()
    assert calls == []


def test_a_netbios_browser_announcement_keeps_flags_and_os():
    """MS-BRWS: the header, SOURCE_NAME, DESTINATION_NAME and SMB Transaction come before the browser command byte."""
    out = decode([udp_frame(SRC, 138, 138, host_announcement(SRC), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert fact.source == "netbios-browse"
    assert (fact.browser_flags, fact.os_major, fact.os_minor) == (0x0400, 10, 0)


def test_a_netbios_datagram_whose_header_source_is_not_the_packet_source_is_presence_only():
    out = decode([udp_frame(SRC, 138, 138, host_announcement(SRC, header_source="192.0.2.7"),
                            dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert fact.source == "netbios-browse" and fact.browser_flags is None


def test_a_netbios_announcement_cut_inside_its_names_is_presence_only():
    full = host_announcement(SRC)
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, full[14:14 + 50]), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    assert out.facts[0].source == "netbios-browse" and out.facts[0].browser_flags is None


def test_a_netbios_announcement_without_smb_magic_is_presence_only():
    body = bytearray(host_announcement(SRC)[14:])
    body[68:72] = b"\xffSMX"                                  # the SMB header's magic
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, bytes(body)), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


def test_a_netbios_announcement_with_a_wrong_smb_command_is_presence_only():
    body = bytearray(host_announcement(SRC)[14:])
    body[72] = 0x2E                                           # not Transaction (0x25)
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, bytes(body)), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


def test_a_netbios_announcement_whose_data_offset_points_outside_is_presence_only():
    announce = bytearray(28)
    announce[0], announce[22], announce[23] = 1, 10, 0
    announce[24:28] = (0x0400).to_bytes(4, "little")
    smb = bytearray(smb_transaction(bytes(announce)))
    struct.pack_into("<H", smb, 32 + 1 + 24, 0xFFFF)          # DataOffset, word 12 (byte 57 from the SMB header)
    body = wire_name("ALICE-PC", 0) + wire_name("WORKGROUP", 0x1D) + bytes(smb)
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, body), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


# MUST-FIX 1: the whole datagram, written out of the MS-CIFS 2.2.4.33.1 and MS-BRWS tables byte by byte, never
# built by the helpers. NetBIOS datagram header (0x11, FIRST set, source 192.0.2.5:138, length 187); SOURCE_NAME
# ALICE-PC<00> and DESTINATION_NAME WORKGROUP<1d>; an SMB Transaction (WordCount 17, Flags word, 4-byte Timeout,
# SetupCount 3 with 1/1/2, byte count 50) whose DataOffset word 12 (byte 57) is 86, past the mailslot name; then
# the HostAnnouncement data: command 0x01, update count 720000, name, OS 10.0, server type 0x00011003, browser
# protocol 15.1, signature 0xAA55.
HOST_ANNOUNCEMENT_HEX = """
11 02 49 5b c0 00 02 05 00 8a 00 bb 00 00
20 45 42 45 4d 45 4a 45 44 45 46 43 4e 46 41 45 44 43 41 43 41 43 41 43 41 43 41 43 41 43 41 41 41 00
20 46 48 45 50 46 43 45 4c 45 48 46 43 45 50 46 46 46 41 43 41 43 41 43 41 43 41 43 41 43 41 42 4e 00
ff 53 4d 42 25 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
11 00 00 21 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 21 00 56 00 03 00 01 00 01 00 02
00 32 00 5c 4d 41 49 4c 53 4c 4f 54 5c 42 52 4f 57 53
45 00 01 00 80 fc 0a 00 53 59 4e 54 48 2d 50 43 20 20 20 20 20 20 20 20 0a 00 03 10 01 00 0f 01 55 aa 00
"""


def test_a_real_ms_brws_host_announcement_literal_keeps_flags_and_os():
    """MUST-FIX 1: a real HostAnnouncement must not be presence only. The datagram is the literal above, so the
    fixture builders can never agree with the parser on a wrong word; the DataOffset is word 12, byte 57."""
    datagram = bytes.fromhex(HOST_ANNOUNCEMENT_HEX)
    out = decode([udp_frame(SRC, 138, 138, datagram, dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    fact = out.facts[0]
    assert fact.source == "netbios-browse"
    assert (fact.browser_flags, fact.os_major, fact.os_minor) == (0x00011003, 10, 0)


def test_a_netbios_datagram_whose_length_disagrees_with_its_body_is_presence_only():
    """MINOR 2: DGM_LENGTH is exactly the datagram body's length; a later fragment or a wrong count is presence only."""
    body = host_announcement(SRC)[14:]
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, body, dgm_length=len(body) + 1),
                            dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


def test_a_netbios_datagram_that_is_a_later_fragment_is_presence_only():
    """MINOR 2: PACKET_OFFSET 0 is the first fragment, whose body starts with the SMB header."""
    body = host_announcement(SRC)[14:]
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, body, packet_offset=16),
                            dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


@pytest.mark.parametrize("flags", [0x00, 0x01, 0x03], ids=["first-clear", "more-set", "first-clear-more-set"])
def test_a_netbios_datagram_without_first_set_and_more_clear_is_presence_only(flags):
    """MINOR 2: only the first and only fragment (FIRST set, MORE clear: flags & 0x03 == 0x02) is read."""
    body = host_announcement(SRC)[14:]
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, body, flags=flags),
                            dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


def test_a_netbios_announcement_whose_data_offset_is_inside_the_header_is_presence_only():
    """Mc3: DataOffset must pass the parameter words and the byte count, not point into the SMB header."""
    body = bytearray(host_announcement(SRC)[14:])
    smb = 2 * 34
    body[smb + 33] = 1                          # TotalParameterCount's low byte: what a too-low offset could hit
    struct.pack_into("<H", body, smb + 57, 33)  # DataOffset (word 12) back into the transaction's own words
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, bytes(body)), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


def test_a_netbios_announcement_with_a_too_short_word_count_is_presence_only():
    """MS-CIFS 2.2.4.33.1: a Transaction request has WordCount >= 14 before its DataOffset word can be trusted."""
    body = bytearray(host_announcement(SRC)[14:])
    body[2 * 34 + 32] = 13                     # WordCount 13: fewer words than the DataOffset field needs
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, bytes(body)), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


def test_a_netbios_announcement_at_the_data_offset_boundary_is_presence_only():
    """r3 carry (a): DataOffset = 33 + 2*WordCount + 1 (one byte past the words and the byte count) is too low. The
    byte at that offset is patched to a valid browser command, so only the boundary check can reject it."""
    body = bytearray(host_announcement(SRC)[14:])
    smb = 2 * 34
    boundary = 32 + 1 + 2 * 17 + 1             # 33 + 2*WordCount + 1 for the fixture's WordCount 17
    struct.pack_into("<H", body, smb + 57, boundary)
    body[smb + boundary] = 1                   # a valid browser command exactly at the refused boundary
    out = decode([udp_frame(SRC, 138, 138, nb138(SRC, bytes(body)), dst_ip="192.0.2.255",
                            dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


def test_a_netbios_announcement_with_a_wrong_browser_command_is_presence_only():
    """Mc4: the byte at DataOffset must be the browser command 0x01."""
    out = decode([udp_frame(SRC, 138, 138, host_announcement(SRC, command=0x0F),
                            dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


def test_a_netbios_announcement_with_zero_flags_is_presence_only():
    """Mc5: the server-type flags cannot all be zero; a zero word is not a browser announcement."""
    out = decode([udp_frame(SRC, 138, 138, host_announcement(SRC, flags=0),
                            dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert out.facts[0].browser_flags is None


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


def test_a_unicast_destination_frame_is_never_decoded():
    """D3/R2-S1: the filter keeps group-addressed frames only, and the decoder's own belt drops a unicast one even if
    a capture filter were wrong. A frame to one MAC is a reply to this scan, never an announcement."""
    frame = udp_frame(SRC, 5353, 5353, mdns_answer([rr(label("_ipp._tcp.local"), 12,
                                                      label("ALICE._ipp._tcp.local"))]),
                      dst_ip="192.0.2.5", dst_mac=PEER_MAC)
    out = decode([frame])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_bad_udp_length_drops_only_that_packet():
    bad = bytearray(udp_frame(SRC, 1900, 1900, ssdp_notify(), dst_ip="239.255.255.250"))
    struct.pack_into("!H", bad, 14 + 20 + 4, 9000)       # the UDP header claims more than the IP carries
    good = udp_frame("192.0.2.7", 1900, 1900, ssdp_notify(), dst_ip="239.255.255.250")
    out = decode([bytes(bad), good])
    assert out.counts["dropped_malformed"] == 1 and out.counts["kept"]["ssdp"] == 1
    assert out.facts[0].ip == "192.0.2.7"


def test_a_udp_length_that_disagrees_with_the_ip_length_is_dropped():
    """D15: four bytes sit after the UDP data but inside the IP length; the UDP length must equal IP total - IHL."""
    payload = udp(SRC, "239.255.255.250", 1900, 1900, ssdp_notify()) + b"\x00\x00\x00\x00"
    frame = eth("01:00:5e:7f:ff:fa", SRC_MAC, 0x0800,
                ipv4(SRC, "239.255.255.250", 17, payload))
    out = decode([frame])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_fragment_is_dropped_by_its_own_check():
    """§8.2: MF set (or a fragment offset) is never a whole datagram."""
    out = decode([udp_frame(SRC, 1900, 1900, ssdp_notify(), dst_ip="239.255.255.250",
                            flags_frag=0x2000)])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_dhcp_reply_that_is_not_broadcast_is_dropped():
    """§8.3 keeps DHCP 67->68 only to the broadcast address."""
    out = decode([udp_frame(SRC, 67, 68, dhcp(), dst_ip="192.0.2.255", dst_mac=BROADCAST)])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_an_ssdp_datagram_from_the_ssdp_port_that_is_not_a_notify_is_dropped():
    """The NOTIFY line is its own belt when the packet reaches _ssdp (sport 1900, not the M-SEARCH's 40002)."""
    m_search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n"
    out = decode([udp_frame(SRC, 1900, 1900, m_search, dst_ip="239.255.255.250")])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_an_ssdp_response_line_from_the_ssdp_port_is_dropped():
    """D8: a search response (HTTP/1.1 200 OK) carrying NT and NTS: only the NOTIFY line itself stops it."""
    response = (b"HTTP/1.1 200 OK\r\nNT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
                b"NTS: ssdp:alive\r\nSERVER: Linux/5.4 UPnP/1.0 MiniDLNA/1.0\r\n\r\n")
    out = decode([udp_frame(SRC, 1900, 1900, response, dst_ip="239.255.255.250")])
    assert not out.facts and out.counts["dropped_third_party"] == 1


def test_a_udp_header_cut_before_its_own_fields_is_dropped():
    """§8.2: a UDP length is checked against the IP length; a short header is malformed, never a crash."""
    out = decode([eth(BROADCAST, SRC_MAC, 0x0800, ipv4(SRC, "192.0.2.255", 17, b"\x00\x35\x00\x35\x00"))])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_dns_packet_over_the_record_cap_is_dropped():
    head = struct.pack("!HHHHHH", 0, 0x8000, 0, 65, 0, 0)      # 65 answers, over MAX_DNS_RECORDS
    out = decode([udp_frame(SRC, 5353, 5353, head, dst_ip="224.0.0.251")])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_a_dns_packet_over_the_record_cap_with_well_formed_records_is_dropped():
    """D10: 65 records, every one walkable, so only the record cap stops the packet (not a bad first record)."""
    first = rr(label("a"), 16, b"")                            # a TXT owner naming the compression target
    rest = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 120, 0)   # a pointer owner, a TXT class, no data
    records = [first] + [rest] * 64                            # 65 answers
    out = decode([udp_frame(SRC, 5353, 5353, dns(1, [], records), dst_ip="224.0.0.251")])
    assert not out.facts and out.counts["dropped_malformed"] == 1


def test_an_ssdp_packet_over_its_line_bounds_is_dropped():
    many = b"NOTIFY * HTTP/1.1\r\n" + b"X: y\r\n" * 40          # 41 header lines, over SSDP_MAX_LINES
    out = decode([udp_frame(SRC, 1900, 1900, many, dst_ip="239.255.255.250")])
    assert not out.facts and out.counts["dropped_malformed"] == 1
    long_line = b"NOTIFY * HTTP/1.1\r\nX: " + b"y" * 300 + b"\r\n\r\n"
    out = decode([udp_frame(SRC, 1900, 1900, long_line, dst_ip="239.255.255.250")])
    assert not out.facts and out.counts["dropped_malformed"] == 1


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
        pcap([udp_frame(SRC, 137, 137, nb137(), dst_ip="192.0.2.255", dst_mac=BROADCAST)]),
        pcap([udp_frame(SRC, 138, 138, host_announcement(SRC), dst_ip="192.0.2.255",
                        dst_mac=BROADCAST)]),
        pcap([udp_frame(SRC, 5353, 5353,
                        mdns_answer([rr(label("_ipp._tcp.local"), 12, label("Printer._ipp._tcp.local")),
                                     b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 120, 0)]),
                        dst_ip="224.0.0.251")]),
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
    banned_roots = {"socket", "ssl", "http", "urllib", "requests", "tempfile", "pathlib", "shutil"}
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
    # NIT 10: no file write hide behind an attribute call either.
    banned_attrs = {"write", "write_text", "write_bytes", "fdopen", "mkstemp", "mkdtemp", "replace",
                    "rename", "unlink", "remove", "mkdir", "touch"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id != "open", "the decoder opens no file of its own"
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in banned_attrs, node.func.attr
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
