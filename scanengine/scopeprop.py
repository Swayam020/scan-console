"""Propose one scan network from this host's own interfaces and gateway (Z0.1).

`propose` is pure: it takes the texts of three read-only `ip -4` questions and returns what could be
scanned and why anything else was left out. `read_host` asks them, through `hostnet.run`, which
refuses every argv but the engine's own `ip -4` reads. Nothing here sends a packet."""
import ipaddress
from dataclasses import dataclass

from . import hostnet
from .parsers import NEIGH_LIVE, neigh_entry, parse_ip_addr, parse_route_get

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
# ONECLICK-4 (c): why a network has no gateway recorded. An acknowledgement binds it, so a range-only
# entry matches only a read with the same reason: a full-tunnel VPN (the default route on another
# interface) never matches an isolated lab acknowledged with no default route, and the reverse.
NG_NO_ROUTE = "no-default-route"
NG_OTHER_IFACE = "route-on-other-interface"
NG_NO_VIA = "route-without-gateway"         # a default route on this interface that names no `via`
NG_OFF_SUBNET = "gateway-off-subnet"
NG_SHARED = "shared-router-mac"
NO_GATEWAY_REASONS = (NG_NO_ROUTE, NG_OTHER_IFACE, NG_NO_VIA, NG_OFF_SUBNET, NG_SHARED)
# NEXT 433 safety r0 MINOR-1: a default-route answer the reader cannot place (a word it does not know before `dev`) is
# NOT "no default route": the reason is kept OUT of NO_GATEWAY_REASONS, so `acknowledge` refuses it and no
# acknowledged range-only entry matches it (authorisation.matching_entries compares the reason)
NG_UNREAD = "route-unread"
# ONECLICK-4 (a), R8 Tier A only (research/notes/R8-shared-router-macs.md): protocol virtual-router
# MACs, reserved by the protocol for its virtual router (R8 rates the Cisco ranges PARTIAL: Cisco does not
# state they never appear on hardware). Behind one, the "gateway" is any site's VRRP group 1,
# so it identifies no network: the gateway is not recorded. Tier B (vendor HA OUIs, also on physical
# ports) and Tier C (locally administered) are NOT matched: they would turn real gateways range-only.
SHARED_ROUTER_MAC_PREFIXES = (
    "00:00:5e:00:01:",      # VRRP IPv4 (RFC 5798 7.3), and CARP, which uses the same block
    "00:00:5e:00:02:",      # VRRP IPv6
    "00:00:0c:07:ac:",      # HSRP v1 (0000.0c07.acXX)
    "00:00:0c:9f:f",        # HSRP v2 (0000.0c9f.f000-0c9f.ffff)
    "00:07:b4:0",           # GLBP (0007.b40X.XXYY: group and forwarder; R8's prefix)
)
SHARED_ROUTER_NOTE = "answers with a shared router address (VRRP/HSRP/GLBP)"
# Two up interfaces on one network (a docked laptop: wired and Wi-Fi): a free run cannot tell which link a
# packet leaves by, and narrowing scope.allow cannot fix that, so the one fix named is the real one.
TWICE = "this machine is on {net} twice ({ifaces}): disconnect one, then run again"


@dataclass(frozen=True)
class Network:
    cidr: str
    iface: str
    scanner_ip: str
    gateway_ip: str | None
    gateway_mac: str | None
    address_count: int      # usable hosts minus the scanner's own address
    # why no gateway is recorded (NO_GATEWAY_REASONS) when gateway_ip is None; None when it is known
    no_gateway_reason: str | None = None


@dataclass(frozen=True)
class Proposal:
    networks: tuple[Network, ...]
    excluded: tuple[tuple[str, str], ...]     # (interface and address, reason)
    notes: tuple[str, ...]


def shared_router_mac(mac: str | None) -> bool:
    """A protocol virtual-router MAC (R8 Tier A): VRRP v4/v6, CARP, HSRP v1/v2, GLBP."""
    return mac is not None and mac.lower().startswith(SHARED_ROUTER_MAC_PREFIXES)


def _ipv4(text) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _is_private(net) -> bool:
    return net.is_private and not net.is_loopback and not net.is_link_local


def read_host(run=hostnet.run) -> tuple[str, str, str]:
    """(addr, route, neigh) texts; a host without `ip` answers empty, which proposes nothing."""
    def ask(argv):
        try:
            return hostnet.host_text(run(argv, capture_output=True).stdout)
        except OSError:
            return ""
    return (ask(["ip", "-4", "-o", "addr", "show"]),
            ask(["ip", "-4", "route", "get", ROUTE_PROBE]),
            ask(["ip", "-4", "neigh"]))


def _gateway_mac(neigh_text: str, gateway: str, iface: str) -> str | None:
    """The gateway's MAC as the entry on its own interface holds it: the same address can sit
    behind another interface too (a second network that reuses the range). Read by field position (NEXT 431: an
    interface named `lladdr` was recorded as the gateway's MAC)."""
    for line in neigh_text.splitlines():
        entry = neigh_entry(line)
        if (entry and entry[0] == gateway and entry[1] == iface and entry[2] is not None
                and entry[3] in GATEWAY_NEIGH_STATES):
            return entry[2].lower()     # one case, so the token is stable
    return None


def _route_via(route_text: str) -> tuple[str | None, str | None]:
    """(via, dev) of an `ip route get` answer, read by position (parsers.parse_route_get): ANY next hop is a via,
    an IPv6 one included (NEXT 433), so the leak check refuses a range routed through it."""
    route = parse_route_get(route_text)
    return (route.via, route.dev) if route else (None, None)


def same_network_links(addr_text: str, subnet, iface: str) -> list[str]:
    """The other interfaces whose own address line is on exactly `subnet`, read from the raw `ip -4 -o
    addr` lines: `parse_ip_addr` keeps one interface per address, so one address on two links
    (wired and Wi-Fi given the same lease) would otherwise show only the first."""
    others = []
    for line in addr_text.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[2] == "inet" and fields[1] != iface:
            try:
                net = ipaddress.IPv4Interface(fields[3]).network
            except ValueError:
                continue
            if net == subnet and fields[1] not in others:
                others.append(fields[1])
    return others


def propose(addr_text: str, route_text: str, neigh_text: str) -> Proposal:
    via, via_dev = _route_via(route_text)
    networks: dict[str, Network] = {}
    excluded: list[tuple[str, str]] = []
    notes: list[str] = []
    route = parse_route_get(route_text)
    src = route.src if route and _ipv4(route.src) else None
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
                kept = networks[str(net)].iface
                if kept != iface:                 # the same network on a second interface
                    note = TWICE.format(net=net, ifaces=f"{kept}, {iface}")
                    if note not in notes:
                        notes.append(note)
                continue
            for twin in same_network_links(addr_text, subnet, iface):   # one address on two links
                note = TWICE.format(net=net, ifaces=f"{iface}, {twin}")
                if note not in notes:
                    notes.append(note)
            if net != subnet:
                notes.append(f"{iface} is on {subnet}, larger than /{MAX_PROPOSED_PREFIX}: "
                             f"narrowed to this machine's own {net} (/{FALLBACK_PREFIX})")
            gw_ip = gw_mac = None
            if via_dev is None and route_text.strip():
                why, reason = "this machine's default route could not be read", NG_UNREAD
            elif via_dev is None:
                why, reason = "no default route", NG_NO_ROUTE
            elif via_dev != iface:
                why = f"the default route ({f'{via} ' if via else ''}on {via_dev}) does not lead through {iface}"
                reason = NG_OTHER_IFACE
            elif via is None:
                why, reason = f"the default route on {iface} names no gateway", NG_NO_VIA
            elif not _ipv4(via) or ipaddress.IPv4Address(via) not in subnet:     # an IPv6 next hop: off it (NEXT 433)
                why, reason = f"the default gateway {via} is not on {subnet}", NG_OFF_SUBNET
            else:
                why, reason, gw_ip = None, None, via
                gw_mac = _gateway_mac(neigh_text, via, iface)
                if gw_mac is None:
                    notes.append(f"the gateway {via} is not in the neighbour table yet: retry in a moment")
                elif shared_router_mac(gw_mac):      # ONECLICK-4 (a): no identity, range only
                    why, reason = f"the gateway {via} {SHARED_ROUTER_NOTE}", NG_SHARED
                    gw_ip = gw_mac = None
            if reason == NG_UNREAD:
                notes.append(f"{why}: {net} cannot be acknowledged until it can")
            elif why:
                notes.append(f"{why}: no gateway recorded for {net} ({NO_GATEWAY_COST})")
            networks[str(net)] = Network(str(net), iface, ip, gw_ip, gw_mac, net.num_addresses - 3,
                                         reason)
    return Proposal(tuple(networks.values()), tuple(excluded), tuple(notes))
