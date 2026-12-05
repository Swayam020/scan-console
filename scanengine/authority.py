"""What a run is authorised by: an engagement, or the site's acknowledgement (D-24a). One shape.

`scan run --engagement ID` is gated as it always was (`engagement.check`) and its approval becomes an
`Authority` with `from_engagement`. `scan run` with no engagement is a free run: `free_authority`
judges the site's acknowledgement against the network this machine is on now (ONECLICK-1/2/3) and,
only when nothing stops it, gives an `Authority` from `from_acknowledgement`. Either way `cmd_run`
reads one value for the ranges the guard's scope is narrowed to, the end of the window the guard
holds, the intensity cap, and what run.json and every audit line record.

The judged CIDR is the run's own Scope's (`ranges = (str(scope.allow[0]),)`): the one object
`cmd_run` loads, `check_ack` judges and the guard is handed, so nothing between the check and the
run can widen what is scanned [R:S2]. Fragile and deny are that Scope's too: a free run goes through
the same narrowing and the same guard as an engagement run.
"""
import ipaddress
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from scanengine import authorisation, hostnet, scopeprop
from scanengine.authorisation import Acknowledgement, AuthorisationError
from scanengine.intensity import Intensity
from scanengine.parsers import parse_ip_addr, parse_route_get
from scanengine.scope import Scope
from scanengine.scopeprop import Network, same_network_links
from scanengine.site import Site

FREE_RUN_MAX = timedelta(hours=8)          # ONECLICK-1: the guard stops a free run after this
NARROW = "one network per scan; narrow scope.allow"
# NEXT 434 (r2 NIT-C): an address that reaches every host on the link is taken out, not narrowed to
TAKE_OUT = "it is not one host on the link: take it out of scope.allow"
# NEXT 66b: the widest range a free run can reach _leaks with is a /22 (1022 usable addresses: propose
# narrows anything wider, scopeprop.MAX_PROPOSED_PREFIX). Above this a direct caller is refused, never sampled.
MAX_ROUTE_ASKS = 1024
NO_AUTHORITY = ("no engagement and no acknowledgement: run scan quickstart --site {site} "
                "(free/internal) or pass --engagement ID")


@dataclass(frozen=True)
class Authority:
    kind: Literal["engagement", "acknowledgement"]
    id: str
    checksum: str
    ranges: tuple[str, ...]           # what the run's scope is narrowed to
    not_after: datetime               # the guard starts no tool after this (aware)
    intensity: Intensity | None       # the approval's cap; None = the site's own
    record: dict                      # run.json `authorisation` for an acknowledgement
    time_budget_s: int | None = None  # NEXT 277 RED 3: the engagement's budget (lowers the site's only); None = the site's own


def effective_time_budget(site_s: int | None, approval_s: int | None) -> int | None:
    """NEXT 277 RED 3 (pen 30 Nov): the run's time budget. An engagement can only lower the site's (the smaller of the two),
    never raise it; one with no budget leaves the site's; with neither, None (no budget, today's run)."""
    given = [s for s in (site_s, approval_s) if s is not None]
    return min(given) if given else None


def from_engagement(eng, checksum: str) -> Authority:
    """An approval that `engagement.check` has passed, as the run reads it."""
    return Authority(kind="engagement", id=eng.id, checksum=checksum, ranges=tuple(eng.ranges),
                     not_after=eng.end, intensity=eng.intensity,
                     record={"id": eng.id, "checksum": checksum}, time_budget_s=eng.time_budget_s)


def from_acknowledgement(ack: Acknowledgement, network: Network, scope: Scope,
                         now: datetime) -> Authority:
    """The acknowledgement `check_ack(ack, site, network, scope)` has passed, as the run reads it:
    the ranges are `scope`'s one allow CIDR, the one that was judged. Refuses (AuthorisationError)
    whatever the check could not have passed, so a caller that skipped it still gets no Authority."""
    if now.tzinfo is None:
        raise AuthorisationError("a free run's start time needs a UTC offset")
    if len(scope.allow) != 1:
        raise AuthorisationError(f"scope.allow holds {len(scope.allow)} networks: not judged")
    (allowed,) = scope.allow
    matched = authorisation.matching_entries(ack, allowed, network)
    if len(matched) != 1:
        raise AuthorisationError(f"{allowed} behind {network.gateway_mac or 'no gateway'} is not "
                                 "one acknowledged network: not judged")
    (entry,) = matched
    aid = "ack-" + ack.checksum[:12]
    return Authority(kind="acknowledgement", id=aid, checksum=ack.checksum,
                     ranges=(str(allowed),), not_after=now + FREE_RUN_MAX, intensity=None,
                     record={"id": aid, "checksum": ack.checksum, "cidr": entry.cidr,
                             "gateway_mac": entry.gateway_mac,
                             "no_gateway_reason": entry.no_gateway_reason, "by_user": entry.by_user,
                             "on_host": entry.on_host, "at": entry.at.isoformat()})


def route_get(ip: str, run=hostnet.run) -> str:
    """The kernel's answer to `ip -4 route get IP` (already on hostnet's allow-list); "" when it
    cannot be asked, which `_route_via` reads as no interface: a refusal, never a pass."""
    try:
        return hostnet.host_text(run(["ip", "-4", "route", "get", ip], capture_output=True).stdout)
    except OSError:
        return ""


def _usable_ips(allowed: ipaddress.IPv4Network, own: set[str]) -> Iterator[str]:
    """Every usable address of `allowed` that is not this machine's own (an own address answers
    `local … dev lo`), in ascending order: NEXT 66b asks the route of every one, so a more-specific
    route covering only a middle slice (neither end) is seen too."""
    if allowed.num_addresses > 2:
        lo, hi = allowed.network_address + 1, allowed.broadcast_address - 1
    else:                                             # a /31 or /32: every address is usable
        lo, hi = allowed.network_address, allowed.broadcast_address
    ip = lo
    while ip <= hi:
        if str(ip) not in own:
            yield str(ip)
        ip += 1


def _leaks(allowed: ipaddress.IPv4Network, network: Network, addr_text: str,
           ask_route: Callable[[str], str]) -> list[str]:
    """Why part of `allowed` would not leave by `network`'s own link, or []:

    - another interface of this machine is on the very same network (a docked laptop: wired and
      Wi-Fi), which narrowing cannot fix: `scopeprop.TWICE` says to disconnect one;
    - another interface of this machine (an excluded one too: wg0, docker0) is on a subnet that
      overlaps `allowed`, so some of its addresses are that interface's;
    - the kernel routes any usable address of `allowed` out of another interface, through a gateway
      (`via`) rather than on the link itself, or answers it as a typed route (blackhole, prohibit...).

    NEXT 66b: the route of EVERY usable address is asked, in ascending order, this machine's own
    skipped (they answer `local`), and the first offending address stops the sweep. Before, only the
    first and last usable address were asked, so a more-specific route over a middle slice passed.
    Cost, once per free run (and per `scan doctor --site`): 253 `ip -4 route get` calls for a /24
    (1.1-1.5 s measured on the VM) and 1022 for the widest /22 (4.5-6.3 s); a range above
    MAX_ROUTE_ASKS usable addresses is refused without asking any (never a sample). The gate is a
    per-address answer at one moment: a route changed between the gate and the probes is not
    re-read (TOCTOU)."""
    attached = parse_ip_addr(addr_text)
    own = attached.get(network.scanner_ip, (None, None))[1]
    twins = same_network_links(addr_text, own, network.iface) if own is not None else []
    if twins:       # the same network on a second link, even with the very same address on both
        return [scopeprop.TWICE.format(net=own, ifaces=f"{network.iface}, {twins[0]}")]
    for ip, (iface, subnet) in sorted(attached.items(), key=lambda kv: (kv[1][0], kv[0])):
        if iface != network.iface and subnet == own:
            # the same network on a second link (a docked laptop): narrowing scope.allow cannot help
            return [scopeprop.TWICE.format(net=own, ifaces=f"{network.iface}, {iface}")]
        if iface != network.iface and subnet.overlaps(allowed):
            return [f"part of {allowed} is on {iface} ({ip}/{subnet.prefixlen}), not only on "
                    f"{network.iface}: {NARROW}"]
    if own is not None and own.prefixlen <= 30 and allowed.prefixlen >= 31:
        # NEXT 433 critical r1 NIT-1: a /31 or /32 scans every address it holds, so one holding the link's broadcast
        # (or its network address) would reach every host on the link, denied and fragile included; by arithmetic,
        # so a host that prints no route type (macOS) is refused too
        for edge, what in ((own.broadcast_address, "broadcast"), (own.network_address, "network")):
            if edge in allowed:
                return [f"{edge} in {allowed} is {network.iface}'s {what} address ({own}), not one host: {TAKE_OUT}"]
    usable = allowed.num_addresses - 2 if allowed.num_addresses > 2 else allowed.num_addresses
    if usable > MAX_ROUTE_ASKS:                        # never ask thousands: refuse, do not sample
        return [f"{allowed} has {usable} usable addresses, more than the {MAX_ROUTE_ASKS} this "
                f"check asks: {NARROW}"]
    for ip in _usable_ips(allowed, set(attached)):     # never this machine's own address (they answer `local`)
        route = parse_route_get(ask_route(ip))
        if route is None:
            return [f"the kernel gave no route for {ip} in {allowed}: {NARROW}"]
        if route.kind not in (None, "unicast"):
            # NEXT 433 OD-2: a typed answer (broadcast, local, multicast...) is not a host on the link: a /32 or
            # /31 holding the link's broadcast address would probe every host on it, denied and fragile included.
            # NEXT 66b: inside a wider range (a blackhole/prohibit over a middle slice) the fix is narrowing, not
            # "take it out"; a typed answer with no dev is still a typed answer (checked before the dev read).
            advice = NARROW if allowed.num_addresses > 2 else TAKE_OUT
            return [f"{ip} in {allowed} is answered as {route.kind}, not as one host on {network.iface}: {advice}"]
        if route.dev is None:
            return [f"the kernel gave no route for {ip} in {allowed}: {NARROW}"]
        if route.via == "?":
            return [f"part of {allowed} is routed through a gateway this check could not read on "
                    f"{route.dev}, not on {network.iface}'s own link: {NARROW}; first offending "
                    f"address: {ip}"]
        if route.via is not None:
            return [f"part of {allowed} is routed through the gateway {route.via} on {route.dev}, not on "
                    f"{network.iface}'s own link: {NARROW}; first offending address: {ip}"]
        if route.dev != network.iface:
            return [f"part of {allowed} is routed through {route.dev}, not {network.iface}: "
                    f"{NARROW}; first offending address: {ip}"]
    return []


def attached_network(scope: Scope, site: Site,
                     read_host: Callable[[], tuple[str, str, str]] | None = None,
                     ask_route: Callable[[str], str] | None = None
                     ) -> tuple[Network | None, list[str]]:
    """The network this machine is on now that holds scope.allow's one CIDR [R:M8], and through
    whose own link every part of it leaves (review S1), or why none."""
    if len(scope.allow) != 1:
        return None, [authorisation.one_network_line(site, len(scope.allow))]
    (allowed,) = scope.allow
    addr_text, route_text, neigh_text = (read_host or scopeprop.read_host)()
    proposal = scopeprop.propose(addr_text, route_text, neigh_text)
    holding = [n for n in proposal.networks if allowed.subnet_of(ipaddress.IPv4Network(n.cidr))]
    if not holding:
        on = ", ".join(n.cidr for n in proposal.networks) or "no network it could scan"
        return None, [f"scope.allow's {allowed} is not on a network this machine is on now ({on}): "
                      f"run scan quickstart --site {site.name}"]
    if len(holding) > 1:                              # nested subnets on two interfaces: fail closed
        return None, [f"scope.allow's {allowed} is on more than one of this machine's networks "
                      f"({', '.join(n.cidr for n in holding)}): one network per scan for now"]
    (network,) = holding
    # route_get is looked up now, so a test's patch of `authority.route_get` is the one asked
    leaks = _leaks(allowed, network, addr_text, ask_route or route_get)
    if leaks:
        return None, leaks
    return network, []


def free_authority(site: Site, scope: Scope, now: datetime,
                   read_host: Callable[[], tuple[str, str, str]] | None = None,
                   ask_route: Callable[[str], str] | None = None
                   ) -> tuple[Authority | None, list[str]]:
    """A free run's authority, or every line that stops it (None, problems). `scope` is the run's
    own Scope; `read_host` the three `ip -4` texts (default `scopeprop.read_host`, looked up now);
    `ask_route` one `ip -4 route get IP` answer (default `route_get`, looked up now)."""
    refusal = authorisation.site_refusal(site)
    if refusal:
        return None, [refusal]                       # the template, or a managed site [R:M6]
    try:
        ack = authorisation.load_acknowledgement(site)
    except AuthorisationError as exc:                 # edited, unreadable, copied, other version
        return None, [str(exc)]
    if ack is None:
        return None, [NO_AUTHORITY.format(site=site.name)]
    network, problems = attached_network(scope, site, read_host, ask_route)
    if network is None:
        return None, problems
    problems = authorisation.check_ack(ack, site, network, scope)
    if problems:
        return None, problems
    return from_acknowledgement(ack, network, scope, now), []
