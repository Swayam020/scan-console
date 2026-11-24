"""Propose one scan network from this host's own interfaces and gateway (Z0.1).

`propose` is pure: it takes the texts of three read-only `ip -4` questions and returns what could be
scanned and why anything else was left out. `read_host` asks them, through `hostnet.run`, which
refuses every argv but the engine's own `ip -4` reads. Nothing here sends a packet."""
import hashlib
import ipaddress
import re
from dataclasses import dataclass

from . import hostnet
from .parsers import NEIGH_LIVE, parse_ip_addr

# A documentation address: the kernel answers with the default route; nothing is sent.
ROUTE_PROBE = "203.0.113.1"
MAX_PROPOSED_PREFIX = 22     # an attached subnet larger than /22 is narrowed (ONECLICK-1)
FALLBACK_PREFIX = 24
EXCLUDED_IFACE_PREFIXES = ("lo", "tailscale", "wg", "tun", "tap", "utun", "ppp", "ipsec", "gpd", "cscotun",
                           "nordlynx", "zt", "docker", "br-", "bridge", "virbr", "vmnet", "vboxnet", "veth",
                           "cni", "podman", "lxc", "cali", "flannel", "awdl", "llw", "lxdbr", "incusbr", "mpqemubr",
                           "cilium", "weave", "kube-", "vxlan", "nerdctl", "vnet", "ham", "wt", "proton")

R_IFACE = "vpn, container or virtual-machine interface"
R_SINGLE = "single address"
R_LOCAL = "loopback or link-local address"
R_PUBLIC = "public address: external scans use their own path"

# The gateway's MAC also counts when the entry is static (PERMANENT: anti-spoofing hardening,
# ONECLICK-3). Host discovery keeps `parsers.NEIGH_LIVE` as it is.
GATEWAY_NEIGH_STATES = frozenset(NEIGH_LIVE) | {"PERMANENT"}
# ONECLICK-3 (DQ2): a network with no gateway is allowed; every note that says so says what it costs.
NO_GATEWAY_COST = "a move is detected by the address range only"
_VIA_RE = re.compile(r"\bvia (\d+\.\d+\.\d+\.\d+)")
_DEV_RE = re.compile(r"\bdev (\S+)")
_SRC_RE = re.compile(r"\bsrc (\d+\.\d+\.\d+\.\d+)")


@dataclass(frozen=True)
class Network:
    cidr: str
    iface: str
    scanner_ip: str
    gateway_ip: str | None
    gateway_mac: str | None
    address_count: int      # usable hosts minus the scanner's own address


@dataclass(frozen=True)
class Proposal:
    networks: tuple[Network, ...]
    excluded: tuple[tuple[str, str], ...]     # (interface and address, reason)
    notes: tuple[str, ...]


def _is_private(net) -> bool:
    return net.is_private and not net.is_loopback and not net.is_link_local


def scope_token(network: Network) -> str:
    """A changed gateway is a changed token."""
    text = network.cidr + "\n" + (network.gateway_mac or "")
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def read_host(run=hostnet.run) -> tuple[str, str, str]:
    """(addr, route, neigh) texts; a host without `ip` answers empty, which proposes nothing."""
    def ask(argv):
        try:
            return run(argv, capture_output=True, text=True).stdout or ""
        except OSError:
            return ""
    return (ask(["ip", "-4", "-o", "addr", "show"]),
            ask(["ip", "-4", "route", "get", ROUTE_PROBE]),
            ask(["ip", "-4", "neigh"]))


def _gateway_mac(neigh_text: str, gateway: str, iface: str) -> str | None:
    """The gateway's MAC as the entry on its own interface holds it: the same address can sit
    behind another interface too (a second network that reuses the range)."""
    for line in neigh_text.splitlines():
        f = line.split()
        if (f and f[0] == gateway and "lladdr" in f and f[-1] in GATEWAY_NEIGH_STATES
                and "dev" in f and f[f.index("dev") + 1] == iface):
            return f[f.index("lladdr") + 1].lower()     # one case, so scope_token is stable
    return None


def _route_via(route_text: str) -> tuple[str | None, str | None]:
    via, dev = _VIA_RE.search(route_text), _DEV_RE.search(route_text)
    return (via.group(1) if via else None, dev.group(1) if dev else None)


def propose(addr_text: str, route_text: str, neigh_text: str) -> Proposal:
    via, via_dev = _route_via(route_text)
    networks: dict[str, Network] = {}
    excluded: list[tuple[str, str]] = []
    notes: list[str] = []
    src = _SRC_RE.search(route_text)
    src = src.group(1) if src else None
    # two addresses on one network (wired + Wi-Fi, or an alias) keep the one the kernel routes through:
    # the default route's interface first, then its source address, then the listed order
    ordered = sorted(parse_ip_addr(addr_text).items(),
                     key=lambda kv: (kv[1][0] != via_dev, kv[0] != src))
    for ip, (iface, subnet) in ordered:
        label = f"{iface} {ip}/{subnet.prefixlen}"
        if iface.startswith("lo"):
            excluded.append((label, R_LOCAL))
        elif iface.startswith(EXCLUDED_IFACE_PREFIXES):
            excluded.append((label, R_IFACE))
        elif subnet.prefixlen >= 31:
            excluded.append((label, R_SINGLE))
        elif subnet.is_loopback or subnet.is_link_local:
            excluded.append((label, R_LOCAL))
        elif not _is_private(subnet):
            excluded.append((label, R_PUBLIC))
        else:
            net = subnet
            if net.prefixlen < MAX_PROPOSED_PREFIX:
                net = ipaddress.ip_network(f"{ip}/{FALLBACK_PREFIX}", strict=False)
            if str(net) in networks:
                continue
            if net != subnet:
                notes.append(f"{iface} is on {subnet}, larger than /{MAX_PROPOSED_PREFIX}: "
                             f"narrowed to this machine's own {net} (/{FALLBACK_PREFIX})")
            gw_ip = gw_mac = None
            if via_dev is None:
                why = "no default route"
            elif via_dev != iface:
                why = f"the default route ({f'{via} ' if via else ''}on {via_dev}) does not lead through {iface}"
            elif via is None:
                why = f"the default route on {iface} names no gateway"
            elif ipaddress.ip_address(via) not in subnet:
                why = f"the default gateway {via} is not on {subnet}"
            else:
                why, gw_ip = None, via
                gw_mac = _gateway_mac(neigh_text, via, iface)
                if gw_mac is None:
                    notes.append(f"the gateway {via} is not in the neighbour table yet: retry in a moment")
            if why:
                notes.append(f"{why}: no gateway recorded for {net} ({NO_GATEWAY_COST})")
            networks[str(net)] = Network(str(net), iface, ip, gw_ip, gw_mac, net.num_addresses - 3)
    return Proposal(tuple(networks.values()), tuple(excluded), tuple(notes))
