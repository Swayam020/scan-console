"""NEXT 428 (427 hand-off; C6: external-process calls, which hosts a run may reach): this machine's own reads of
itself (`ip -4` addr / route get / neigh through hostnet, hostnet's macOS `_out`, and the environment's fixed argvs)
read the output as text in the locale's encoding, strictly: bytes that are not valid UTF-8 (a Linux interface name
may hold any byte but '/', ':' and whitespace) raised UnicodeDecodeError. That crashed `scan run`'s start (local_ips,
the route of the first target), the scope proposal (quickstart, the console's scope screen) and the free run's
authority check (read_host and route_get catch only OSError), and discover's reads.

Each read now decodes as UTF-8 whatever the locale with errors="backslashreplace": an odd byte becomes the four ASCII
characters `\\xff`. NOT errors="replace": that maps every odd byte to the one U+FFFD, so two interfaces whose names
differ only in odd bytes (b"eth\\xff", b"eth\\xfe") would read as ONE name, and the authority's leak check
(authority._leaks: "another interface is on part of scope.allow", "the kernel routes an end of it out of another
interface") would take the other link for the scan link itself and pass: fail open. backslashreplace keeps such names
apart, stays plain ASCII (nothing later raises writing or printing it), and keeps an excluded prefix (wg, tun, docker)
a prefix. An odd name then fails closed where it would reach a tool: the guard's interface grammar refuses it
(grammar.iface), and /sys/class/net/<name> is not found (scan_link wireless: not known). Known limit: a name that is
literally the text `eth\\xff` (backslash, x, f, f: root may name an interface so) reads the same as b"eth\\xff".

Local scripts in tmp_path only (a fake `ip`, a fake tool): no network, no interface is made."""
import subprocess
from types import SimpleNamespace

import pytest

from helpers import make_scope
from scanengine import authority, cli, hostnet, run as runmod, scopeprop
from scanengine.grammar import Refused, iface as iface_rule
from scanengine.stages import discover

REAL_RUN = subprocess.run                    # taken once at import: a wrapper never wraps another fake
SCAN = b"eth\xff"                            # the scan link's name: not UTF-8
OTHER = b"eth\xfe"                           # another link whose name differs only in its odd byte
MAC = b"00:00:5e:00:53:01"                   # documentation MAC (RFC 7042)


def addr_line(n: int, name: bytes, cidr: bytes) -> bytes:
    return (b"%d: " % n + name + b"    inet " + cidr + b" brd 255.255.255.255 scope global " + name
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


def utf8_backslash(kwargs) -> bool:
    return (kwargs.get("text"), kwargs.get("encoding"), kwargs.get("errors")) == (True, "utf-8", "backslashreplace")


def host(tmp_path, *, extra=b"", ends: dict[str, bytes] | None = None):
    """This machine on 192.0.2.0/24 through SCAN, its gateway 192.0.2.1 in the neighbour table; `extra` more addr
    lines; `ends` the route-get answers of the two ends of scope.allow (default: both on SCAN's own link)."""
    ends = ends or {}
    return fake_ip(tmp_path, {
        "-4 -o addr show": addr_line(2, SCAN, b"192.0.2.10/24") + extra,
        "-4 -o addr": addr_line(2, SCAN, b"192.0.2.10/24") + extra,
        f"-4 route get {scopeprop.ROUTE_PROBE}": route_line(scopeprop.ROUTE_PROBE.encode(), SCAN, b"192.0.2.1"),
        "-4 neigh": b"192.0.2.1 dev " + SCAN + b" lladdr " + MAC + b" REACHABLE\n",
        "-4 route get 192.0.2.1": ends.get("192.0.2.1", route_line(b"192.0.2.1", SCAN)),
        "-4 route get 192.0.2.254": ends.get("192.0.2.254", route_line(b"192.0.2.254", SCAN)),
    })


def attached(script):
    run = runner(script)
    return authority.attached_network(make_scope(["192.0.2.0/24"]), SimpleNamespace(name="lab"),
                                      read_host=lambda: scopeprop.read_host(run=run),
                                      ask_route=lambda ip: authority.route_get(ip, run=run))


# --- each read: no raise, the odd byte as \xff, UTF-8 whatever the locale ---------------------------------------------

def test_the_scope_proposal_reads_an_odd_interface_name(tmp_path):
    seen = []
    addr, route, neigh = scopeprop.read_host(run=runner(host(tmp_path), seen))
    assert "eth\\xff" in addr and "dev eth\\xff" in route and "dev eth\\xff" in neigh
    assert len(seen) == 3 and all(utf8_backslash(k) for k in seen)
    (net,) = scopeprop.propose(addr, route, neigh).networks
    assert (net.cidr, net.iface, net.gateway_ip, net.gateway_mac) == ("192.0.2.0/24", "eth\\xff", "192.0.2.1",
                                                                      MAC.decode())


def test_route_get_reads_an_odd_interface_name(tmp_path):
    seen = []
    assert authority.route_get("192.0.2.254", run=runner(host(tmp_path), seen)) == \
        "192.0.2.254 dev eth\\xff src 192.0.2.10 uid 0\n    cache\n"
    assert utf8_backslash(seen[0])


def test_the_runs_own_route_and_addresses_read_an_odd_interface_name(tmp_path):
    seen, script = [], host(tmp_path)
    assert runmod.scanner_route_for("192.0.2.254", run=runner(script, seen)) == ("192.0.2.10", "eth\\xff")
    assert runmod.local_ips(run=runner(script, seen)) == {"192.0.2.10"}
    assert len(seen) == 2 and all(utf8_backslash(k) for k in seen)


def test_discover_reads_an_odd_interface_name(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(discover.hostnet, "run", runner(host(tmp_path), seen))
    assert "dev eth\\xff" in discover.read_neigh() and "eth\\xff" in discover.read_addrs()
    assert len(seen) == 2 and all(utf8_backslash(k) for k in seen)


def test_hostnets_macos_reads_never_raise(tmp_path, monkeypatch):
    seen = []
    script = fake_ip(tmp_path, {"": b"en\xff: flags=8863<UP> mtu 1500\n\tinet 192.0.2.10 netmask 0xffffff00\n"},
                     name="ifconfig")

    def run(argv, **kwargs):
        seen.append(kwargs)
        return REAL_RUN(argv, **kwargs)
    monkeypatch.setattr(hostnet.subprocess, "run", run)
    out = hostnet._out([str(script)])
    assert out.startswith("en\\xff: flags=") and utf8_backslash(seen[0])
    assert hostnet.ifconfig_to_ip_addr(out).startswith("1: en\\xff    inet 192.0.2.10/24")


def test_the_environments_host_argv_never_raises(tmp_path, monkeypatch):
    seen = []
    script = fake_ip(tmp_path, {"": b"kvm\xff\n"}, name="detect-virt")

    def run(argv, **kwargs):
        seen.append(kwargs)
        return REAL_RUN(argv, **kwargs)
    monkeypatch.setattr(cli.subprocess, "run", run)
    assert cli._run_host_argv([str(script)]) == "kvm\\xff\n" and utf8_backslash(seen[0])


# --- the authority's leak check still tells two odd names apart (errors="replace" would fail open here) ---------------

def test_a_link_with_an_odd_name_is_still_attached(tmp_path):
    network, problems = attached(host(tmp_path))
    assert problems == [] and network.iface == "eth\\xff" and network.cidr == "192.0.2.0/24"


def test_another_odd_named_link_on_part_of_the_range_still_refuses(tmp_path):
    network, problems = attached(host(tmp_path, extra=addr_line(9, OTHER, b"192.0.2.130/25")))
    assert network is None
    assert problems == [f"part of 192.0.2.0/24 is on eth\\xfe (192.0.2.130/25), not only on eth\\xff: "
                        f"{authority.NARROW}"]


def test_the_same_network_on_another_odd_named_link_still_refuses(tmp_path):
    network, problems = attached(host(tmp_path, extra=addr_line(9, OTHER, b"192.0.2.30/24")))
    assert network is None and problems == [scopeprop.TWICE.format(net="192.0.2.0/24", ifaces="eth\\xff, eth\\xfe")]


def test_an_end_routed_out_of_another_odd_named_link_still_refuses(tmp_path):
    script = host(tmp_path, ends={"192.0.2.254": route_line(b"192.0.2.254", OTHER)})
    network, problems = attached(script)
    assert network is None
    assert problems == [f"part of 192.0.2.0/24 is routed through eth\\xfe, not eth\\xff: {authority.NARROW}"]


def test_an_odd_name_never_reaches_a_tool():
    """Where a name would reach a tool's argv (arp-scan -I), the guard's grammar refuses it: fail closed."""
    with pytest.raises(Refused):
        iface_rule("eth\\xff", None)


def test_an_excluded_prefix_stays_a_prefix(tmp_path):
    """The interface rule is judged before the address (scopeprop.propose), so a documentation range shows it."""
    script = fake_ip(tmp_path, {"-4 -o addr show": addr_line(5, b"wg\xff", b"198.51.100.2/24"),
                                f"-4 route get {scopeprop.ROUTE_PROBE}": b"", "-4 neigh": b""})
    proposal = scopeprop.propose(*scopeprop.read_host(run=runner(script)))
    assert proposal.networks == () and proposal.excluded == (("wg\\xff 198.51.100.2/24", scopeprop.R_IFACE),)
