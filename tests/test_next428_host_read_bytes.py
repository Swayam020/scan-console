"""NEXT 428 (427 hand-off; C6: external-process calls, which hosts a run may reach): this machine's own reads of
itself (`ip -4` addr / route get / neigh through hostnet, hostnet's macOS `_out`, and the environment's fixed argvs)
read the output as text in the locale's encoding, strictly: bytes that are not valid UTF-8 (a Linux interface name
may hold any byte but '/', ':' and whitespace) raised UnicodeDecodeError. That crashed `scan run`'s start (local_ips,
the route of the first target), the scope proposal (quickstart, the console's scope screen) and the free run's
authority check (read_host and route_get catch only OSError), and discover's reads.

Each read now takes BYTES and turns them into text with hostnet.host_text: printable ASCII but the backslash as
itself, TAB and LF as themselves, a backslash as two, any other byte as the four characters \\xNN. Injective, ASCII,
the same in every locale. Two failed designs are pinned here (safety r0 7e448714, SHOULD-1 and MINOR-2):
- errors="replace" maps every odd byte to the one U+FFFD: b"eth\\xff" and b"eth\\xfe" read as ONE name, and the
  authority's leak check (authority._leaks) takes the other link for the scan link and passes (fail open);
- errors="backslashreplace" over UTF-8 reads a name that is literally the text eth\\xff as b"eth\\xff" (the same
  fail open, and the gateway MAC read off the other link's neighbour entry), and lets a name holding a character
  Python splits on (U+2028, U+0085, U+3000, U+1680; the ASCII controls 0x1c-0x1f) cut the `ip` line or field, so the
  other link's address line vanishes or its route `dev` reads as the scan link's name (fail open again).
An escaped name fails closed where it would reach a tool: the guard's interface grammar refuses it (grammar.iface),
and its wireless note is "not known" without asking /sys/class/net (the escaped text may be another link's real name).

Local scripts in tmp_path only (a fake `ip`, a fake tool): no network, no interface is made, no process starts from
the guard."""
import ipaddress
import random
import subprocess
from types import SimpleNamespace

import pytest

from helpers import make_scope
from scanengine import authority, cli, guard as guardmod, hostnet, run as runmod, scopeprop
from scanengine.grammar import Ctx, Refused, iface as iface_rule
from scanengine.stages import discover

REAL_RUN = subprocess.run                    # taken once at import: a wrapper never wraps another fake
SCAN = b"eth\xff"                            # the scan link's name: not UTF-8
OTHER = b"eth\xfe"                           # another link whose name differs only in its odd byte
LITERAL = b"eth\\xff"                        # another link named with the seven ASCII characters e t h \ x f f
MAC = b"00:00:5e:00:53:01"                   # documentation MACs (RFC 7042)
MAC2 = b"00:00:5e:00:53:02"
# bytes a Linux interface name may hold (the kernel refuses only '/', ':' and its isspace: space \t \n \v \f \r, 0xa0) that
# Python's str.split / splitlines / \S treat as a separator
SEPARATORS = {"U+2028": b"\xe2\x80\xa8", "U+0085": b"\xc2\x85", "U+3000": b"\xe3\x80\x80", "U+1680": b"\xe1\x9a\x80",
              "0x1c": b"\x1c", "0x1d": b"\x1d", "0x1e": b"\x1e", "0x1f": b"\x1f"}


def esc(data: bytes) -> str:
    """The reading the tests expect, written independently of hostnet.host_text."""
    out = []
    for b in data:
        if b == 0x5C:
            out.append("\\\\")
        elif 0x20 <= b < 0x7F or b in (9, 10):
            out.append(chr(b))
        else:
            out.append("\\x%02x" % b)
    return "".join(out)


def unesc(text: str) -> bytes:
    """esc's inverse: if it gives the bytes back from every reading, two different outputs never read the same."""
    out, i = bytearray(), 0
    while i < len(text):
        if text[i] == "\\":
            if text[i + 1] == "\\":
                out.append(0x5C)
                i += 2
            else:
                assert text[i + 1] == "x"
                out.append(int(text[i + 2:i + 4], 16))
                i += 4
        else:
            out.append(ord(text[i]))
            i += 1
    return bytes(out)


def addr_line(n: int, name: bytes, cidr: bytes) -> bytes:
    brd = str(ipaddress.IPv4Interface(cidr.decode()).network.broadcast_address).encode()
    return (b"%d: " % n + name + b"    inet " + cidr + b" brd " + brd + b" scope global " + name
            + b"\\       valid_lft forever preferred_lft forever\n")


def route_line(ip: bytes, dev: bytes, via: bytes | None = None) -> bytes:
    return ip + (b" via " + via if via else b"") + b" dev " + dev + b" src 192.0.2.10 uid 0\n    cache\n"


def octal(data: bytes) -> bytes:
    return b"".join(b"\\%03o" % c for c in data)


def fake_ip(tmp_path, answers: dict[str, bytes], name="ip"):
    """A stand-in `ip`: `answers` maps the argv after `ip` (joined by spaces) to the bytes it prints."""
    body = b'#!/bin/sh\ncase "$*" in\n'
    for argv, out in answers.items():
        body += b"'" + argv.encode() + b"') printf '" + octal(out) + b"';;\n"
    body += b"esac\n"
    path = tmp_path / name
    path.write_bytes(body)
    path.chmod(0o755)
    return path


def runner(script, seen=None):
    """A `run=` for the hostnet callers: the real subprocess.run of the fake, with every keyword the caller passes."""
    def run(argv, **kwargs):
        assert hostnet._allowed(argv), argv             # the callers still ask only hostnet's own reads
        if seen is not None:
            seen.append(kwargs)
        return REAL_RUN([str(script), *argv[1:]], **kwargs)
    return run


def reads_bytes(kwargs) -> bool:
    """The read asks for bytes: no text mode, so no locale or codec decides what a name reads as."""
    return not {"text", "encoding", "errors", "universal_newlines"} & set(kwargs)


def host(tmp_path, *, scan=SCAN, extra=b"", ends: dict[str, bytes] | None = None, neigh=b""):
    """This machine on 192.0.2.0/24 through `scan`, its gateway 192.0.2.1 in the neighbour table (after `neigh`, more
    neighbour lines); `extra` more addr lines; `ends` the route-get answers of the addresses whose route differs
    (default: every usable address on the scan link's own link). NEXT 66b asks every usable address, so the fake
    answers every one."""
    ends = ends or {}
    answers = {
        "-4 -o addr show": addr_line(2, scan, b"192.0.2.10/24") + extra,
        "-4 -o addr": addr_line(2, scan, b"192.0.2.10/24") + extra,
        f"-4 route get {scopeprop.ROUTE_PROBE}": route_line(scopeprop.ROUTE_PROBE.encode(), scan, b"192.0.2.1"),
        "-4 neigh": neigh + b"192.0.2.1 dev " + scan + b" lladdr " + MAC + b" REACHABLE\n",
    }
    for i in range(1, 255):                       # every usable address of the /24 (own .10 is never asked)
        ip = f"192.0.2.{i}"
        answers[f"-4 route get {ip}"] = ends[ip] if ip in ends else route_line(ip.encode(), scan)
    return fake_ip(tmp_path, answers)


def attached(script):
    run = runner(script)
    return authority.attached_network(make_scope(["192.0.2.0/24"]), SimpleNamespace(name="lab"),
                                      read_host=lambda: scopeprop.read_host(run=run),
                                      ask_route=lambda ip: authority.route_get(ip, run=run))


# --- the reading itself ------------------------------------------------------------------------------------------------

def test_host_text_is_ascii_injective_and_the_same_as_the_reference():
    rng = random.Random(428)
    samples = [bytes(range(256)), b"", b"\\", b"\\\\x", LITERAL, SCAN]
    samples += [bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40))) for _ in range(20000)]
    for data in samples:
        text = hostnet.host_text(data)
        assert text == esc(data) and text.isascii() and unesc(text) == data
    assert hostnet.host_text(LITERAL) != hostnet.host_text(SCAN)
    assert hostnet.host_text(None) == "" and hostnet.host_text("en0 as macOS answered") == "en0 as macOS answered"


# --- each read: bytes in, no raise, the odd byte as \xff -----------------------------------------------------------------

def test_the_scope_proposal_reads_an_odd_interface_name(tmp_path):
    seen = []
    addr, route, neigh = scopeprop.read_host(run=runner(host(tmp_path), seen))
    assert "eth\\xff" in addr and "dev eth\\xff" in route and "dev eth\\xff" in neigh
    assert len(seen) == 3 and all(reads_bytes(k) for k in seen)
    (net,) = scopeprop.propose(addr, route, neigh).networks
    assert (net.cidr, net.iface, net.gateway_ip, net.gateway_mac) == ("192.0.2.0/24", "eth\\xff", "192.0.2.1",
                                                                      MAC.decode())


def test_route_get_reads_an_odd_interface_name(tmp_path):
    seen = []
    assert authority.route_get("192.0.2.254", run=runner(host(tmp_path), seen)) == \
        "192.0.2.254 dev eth\\xff src 192.0.2.10 uid 0\n    cache\n"
    assert reads_bytes(seen[0])


def test_the_runs_own_route_and_addresses_read_an_odd_interface_name(tmp_path):
    seen, script = [], host(tmp_path)
    assert runmod.scanner_route_for("192.0.2.254", run=runner(script, seen)) == ("192.0.2.10", "eth\\xff")
    assert runmod.local_ips(run=runner(script, seen)) == {"192.0.2.10"}
    assert len(seen) == 2 and all(reads_bytes(k) for k in seen)


def test_discover_reads_an_odd_interface_name(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(discover.hostnet, "run", runner(host(tmp_path), seen))
    assert "dev eth\\xff" in discover.read_neigh() and "eth\\xff" in discover.read_addrs()
    assert len(seen) == 2 and all(reads_bytes(k) for k in seen)


def test_hostnets_macos_reads_never_raise(tmp_path, monkeypatch):
    seen = []
    script = fake_ip(tmp_path, {"": b"en\xff: flags=8863<UP> mtu 1500\n\tinet 192.0.2.10 netmask 0xffffff00\n"},
                     name="ifconfig")

    def run(argv, **kwargs):
        seen.append(kwargs)
        return REAL_RUN(argv, **kwargs)
    monkeypatch.setattr(hostnet.subprocess, "run", run)
    out = hostnet._out([str(script)])
    assert out.startswith("en\\xff: flags=") and reads_bytes(seen[0])
    assert hostnet.ifconfig_to_ip_addr(out).startswith("1: en\\xff    inet 192.0.2.10/24")


def test_the_environments_host_argv_never_raises(tmp_path, monkeypatch):
    seen = []
    script = fake_ip(tmp_path, {"": b"kvm\xff \xe2\x82\xac\n"}, name="detect-virt")

    def run(argv, **kwargs):
        seen.append(kwargs)
        return REAL_RUN(argv, **kwargs)
    monkeypatch.setattr(cli.subprocess, "run", run)
    assert cli._run_host_argv([str(script)]) == "kvm\\xff \\xe2\\x82\\xac\n" and reads_bytes(seen[0])


# --- the authority's leak check still tells the links apart ------------------------------------------------------------

def test_a_link_with_an_odd_name_is_still_attached(tmp_path):
    network, problems = attached(host(tmp_path))
    assert problems == [] and network.iface == "eth\\xff" and network.cidr == "192.0.2.0/24"


@pytest.mark.parametrize("other", [OTHER, LITERAL], ids=["odd-byte", "literal-backslash"])
def test_another_link_on_part_of_the_range_still_refuses(tmp_path, other):
    network, problems = attached(host(tmp_path, extra=addr_line(9, other, b"192.0.2.130/25")))
    assert network is None
    assert problems == [f"part of 192.0.2.0/24 is on {esc(other)} (192.0.2.130/25), not only on eth\\xff: "
                        f"{authority.NARROW}"]


@pytest.mark.parametrize("other", [OTHER, LITERAL], ids=["odd-byte", "literal-backslash"])
def test_the_same_network_on_another_link_still_refuses(tmp_path, other):
    network, problems = attached(host(tmp_path, extra=addr_line(9, other, b"192.0.2.30/24")))
    assert network is None and problems == [scopeprop.TWICE.format(net="192.0.2.0/24", ifaces=f"eth\\xff, {esc(other)}")]


@pytest.mark.parametrize("other", [OTHER, LITERAL], ids=["odd-byte", "literal-backslash"])
def test_an_end_routed_out_of_another_link_still_refuses(tmp_path, other):
    network, problems = attached(host(tmp_path, ends={"192.0.2.254": route_line(b"192.0.2.254", other)}))
    assert network is None
    assert problems == [f"part of 192.0.2.0/24 is routed through {esc(other)}, not eth\\xff: {authority.NARROW}"
                        f"; first offending address: 192.0.2.254"]


def test_the_literal_name_as_the_scan_link_and_the_odd_byte_as_the_other_still_refuses(tmp_path):
    network, problems = attached(host(tmp_path, scan=LITERAL, extra=addr_line(9, SCAN, b"192.0.2.130/25")))
    assert network is None
    assert problems == [f"part of 192.0.2.0/24 is on eth\\xff (192.0.2.130/25), not only on eth\\\\xff: "
                        f"{authority.NARROW}"]


@pytest.mark.parametrize("sep", SEPARATORS.values(), ids=SEPARATORS.keys())
def test_a_separator_in_another_links_name_never_hides_its_address(tmp_path, sep):
    other = b"x" + sep + b"y"
    network, problems = attached(host(tmp_path, scan=b"eth0", extra=addr_line(9, other, b"192.0.2.64/26")))
    assert network is None
    assert problems == [f"part of 192.0.2.0/24 is on {esc(other)} (192.0.2.64/26), not only on eth0: "
                        f"{authority.NARROW}"]


@pytest.mark.parametrize("sep", SEPARATORS.values(), ids=SEPARATORS.keys())
def test_a_separator_in_another_links_name_never_routes_as_the_scan_link(tmp_path, sep):
    other = b"lan" + sep + b"x"
    network, problems = attached(host(tmp_path, scan=b"lan", ends={"192.0.2.254": route_line(b"192.0.2.254", other)}))
    assert network is None
    assert problems == [f"part of 192.0.2.0/24 is routed through {esc(other)}, not lan: {authority.NARROW}"
                        f"; first offending address: 192.0.2.254"]


def test_the_gateway_mac_is_read_off_the_scan_links_own_entry(tmp_path):
    """The literal-backslash link holds a neighbour entry for the same gateway address, listed first: under
    backslashreplace its `dev` read as the scan link's and its MAC was recorded (safety r0 P2b)."""
    script = host(tmp_path, neigh=b"192.0.2.1 dev " + LITERAL + b" lladdr " + MAC2 + b" REACHABLE\n")
    (net,) = scopeprop.propose(*scopeprop.read_host(run=runner(script))).networks
    assert (net.iface, net.gateway_mac) == ("eth\\xff", MAC.decode())


def test_the_scope_screens_own_twice_note_names_both_links(tmp_path):
    """propose's own note (the scope screen), beside the authority's refusal (safety r0 NIT-3)."""
    script = host(tmp_path, extra=addr_line(9, OTHER, b"192.0.2.30/24"))
    proposal = scopeprop.propose(*scopeprop.read_host(run=runner(script)))
    assert scopeprop.TWICE.format(net="192.0.2.0/24", ifaces="eth\\xff, eth\\xfe") in proposal.notes


# --- where a name would reach a tool: fail closed ----------------------------------------------------------------------

def test_an_escaped_name_never_reaches_a_tool(tmp_path, monkeypatch):
    """The real guard vets discover's arp-scan argv with an escaped name: refused, audited, and no process starts
    (safety r0 NIT-4)."""
    def no_process(*a, **k):
        raise AssertionError(f"a process was started: {a[0]!r}")
    monkeypatch.setattr(guardmod.subprocess, "Popen", no_process)
    (tmp_path / "run").mkdir()
    guard = guardmod.Guard(Ctx(make_scope(["192.0.2.0/24"]), tmp_path / "run", tmp_path / "tpl"),
                           tmp_path / "audit.jsonl", {"arp-scan": "/nonexistent/arp-scan"})
    for name in ("eth\\xff", "eth\\\\xff", esc(b"x\xe2\x80\xa8y")):
        with pytest.raises(Refused):
            iface_rule(name, None)
        with pytest.raises(Refused):
            guard.vet("arp-scan", ["--plain", "--quiet", "-I", name, "192.0.2.5"])
    lines = (tmp_path / "audit.jsonl").read_text(encoding="ascii").splitlines()
    assert len(lines) == 3 and all('"REFUSED"' in line for line in lines)


def test_an_excluded_prefix_stays_a_prefix(tmp_path):
    """The interface rule is judged before the address (scopeprop.propose), so a documentation range shows it."""
    script = fake_ip(tmp_path, {"-4 -o addr show": addr_line(5, b"wg\xff", b"198.51.100.2/24"),
                                f"-4 route get {scopeprop.ROUTE_PROBE}": b"", "-4 neigh": b""})
    proposal = scopeprop.propose(*scopeprop.read_host(run=runner(script)))
    assert proposal.networks == () and proposal.excluded == (("wg\\xff 198.51.100.2/24", scopeprop.R_IFACE),)


def test_hostnet_run_passes_the_callers_keywords_unchanged(tmp_path, monkeypatch):
    """Critical r1 N1: the callers' own default run= (hostnet.run) must hand subprocess.run their bytes mode untouched;
    text mode injected there would give host_text a str it keeps as it is."""
    script, seen = host(tmp_path), []

    def fake(argv, **kw):
        seen.append(kw)
        return REAL_RUN([str(script), *argv[1:]], **kw)
    monkeypatch.setattr(hostnet.sys, "platform", "linux")
    monkeypatch.setattr(hostnet.subprocess, "run", fake)
    addr, route, neigh = scopeprop.read_host()        # default run=hostnet.run
    assert "dev eth\\xff" in neigh and len(seen) == 3 and all(reads_bytes(k) for k in seen)


def test_the_host_escapes_cannot_be_changed():
    """Critical r1 N2: a table no importer can change (a 0x1c let through would split the ip text again)."""
    with pytest.raises(TypeError):
        hostnet._HOST_ESCAPES[0x1C] = "\x1c"


def test_an_escaped_name_is_never_looked_up_in_sysfs():
    """Critical r1 N3: the escaped text of b"eth\\xff" is the real name of a link literally called eth\\xff; its
    wireless note must not describe that other link."""
    from scanengine import environment
    asked = []

    def read(path):
        asked.append(path)
        return "DEVTYPE=wlan\n"
    probes = environment.Probes(read, lambda argv: "", {})
    assert environment.link_is_wireless(probes, "eth\\xff") is None and asked == []
    assert environment.link_is_wireless(probes, "wlan0") is True
