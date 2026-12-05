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
import subprocess
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from scanengine import authorisation, hostnet, scopeprop
from scanengine.authorisation import Acknowledgement, AuthorisationError
from scanengine.intensity import Intensity
from scanengine.parsers import RouteGet, parse_ip_addr, parse_route_get
from scanengine.scope import Scope
from scanengine.scopeprop import Network, same_network_links
from scanengine.site import Site

FREE_RUN_MAX = timedelta(hours=8)          # ONECLICK-1: the guard stops a free run after this
NARROW = "one network per scan; narrow scope.allow"
# NEXT 434 (r2 NIT-C): an address that reaches every host on the link is taken out, not narrowed to
TAKE_OUT = "it is not one host on the link: take it out of scope.allow"
# NEXT 66b: the widest range a free run can reach _leaks with is a /22 (1024 addresses: propose narrows
# anything wider, scopeprop.MAX_PROPOSED_PREFIX). Above this a direct caller is refused, never sampled.
MAX_ROUTE_ASKS = 1024
# NEXT 66b r2 (66B-R2): the r1 per-ask 2 s bound measured how fast a loaded host starts the `ip`
# process, not the route, and refused a good run on a busy box (suite d90640cc). There is ONE bound
# now, on the whole sweep; each ask gets the time left in it, so a slow start does not refuse while a
# hung ask still does (fail closed, with its own line, never a pass).
ROUTE_SWEEP_DEADLINE_S = 60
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


class RouteTimeout(Exception):
    """`ip -4 route get` did not answer within the time it was given: the time left in the sweep's
    ROUTE_SWEEP_DEADLINE_S budget, which `_leaks` refuses the run at that address for (NEXT 66b r1;
    bounded by the one sweep budget since r2). An exception, not a pass and not a "no route" answer:
    a timeout says nothing about the route, so it can only close the gate."""


def route_get(ip: str, timeout: float = ROUTE_SWEEP_DEADLINE_S, run=hostnet.run) -> str:
    """The kernel's answer to `ip -4 route get IP` (already on hostnet's allow-list); "" when it
    cannot be asked, which `_leaks` reads as no interface: a refusal, never a pass. The sweep hands
    it the time left in its one ROUTE_SWEEP_DEADLINE_S budget (NEXT 66b r2; the default is the whole
    budget, for a direct caller); an answer that does not come back within `timeout` raises
    RouteTimeout: subprocess.TimeoutExpired is not an OSError, so it is caught by its own name
    (NEXT 66b r1, safety review MINOR 2)."""
    try:
        return hostnet.host_text(run(["ip", "-4", "route", "get", ip], capture_output=True,
                                     timeout=timeout).stdout)
    except subprocess.TimeoutExpired:
        raise RouteTimeout(ip) from None
    except OSError:
        return ""


def _usable_ips(allowed: ipaddress.IPv4Network, own: set[str],
                link: ipaddress.IPv4Network | None = None) -> Iterator[str]:
    """Every address of `allowed` a run can target, except this machine's own (`own`: those answer
    `local … dev lo`) and the LINK's own network and broadcast addresses (`link`: the subnet of this
    machine's address on the scan link, not `allowed`'s edges), in ascending order:
    NEXT 66b asks the route of every one, so a more-specific route covering only a middle slice
    (neither end) is seen too. When `allowed` is narrower than the link, its own first and last
    address ARE ordinary hosts on the link and are asked (r1 must-fix 1: a /32 or /31 --range, or a
    resolved name, can target them). A /31 or /32 has no usable-only bounds, and with no link known
    (`link` None) `allowed`'s own first and last address are skipped, as before."""
    edges = ({link.network_address, link.broadcast_address}
             if link is not None and link.prefixlen <= 30 else set())
    for n in range(int(allowed.network_address), int(allowed.broadcast_address) + 1):
        ip = ipaddress.IPv4Address(n)
        if link is None and allowed.num_addresses > 2 and ip in (allowed.network_address,
                                                                 allowed.broadcast_address):
            continue
        if str(ip) not in own and ip not in edges:
            yield str(ip)


def _twice_link_line(addr_text: str, own: ipaddress.IPv4Network | None,
                     network: Network) -> str | None:
    """scopeprop.TWICE when a second link of this machine is on the very same network as the judged
    one (a docked laptop: wired and Wi-Fi), even with the very same address on both; None otherwise."""
    if own is None:
        return None
    twins = same_network_links(addr_text, own, network.iface)
    if twins:
        return scopeprop.TWICE.format(net=own, ifaces=f"{network.iface}, {twins[0]}")
    return None


def _second_link_line(attached: dict[str, tuple[str, ipaddress.IPv4Network]], network: Network,
                      allowed: ipaddress.IPv4Network,
                      own: ipaddress.IPv4Network | None) -> str | None:
    """The first line the attached interfaces give, or None: the judged network on a second link
    (TWICE: narrowing scope.allow cannot help), then an excluded interface (wg0, docker0) whose
    subnet overlaps `allowed` (NARROW). Interface/address order, as the sweep has always read it."""
    for ip, (iface, subnet) in sorted(attached.items(), key=lambda kv: (kv[1][0], kv[0])):
        if iface != network.iface and subnet == own:
            # the same network on a second link (a docked laptop): narrowing scope.allow cannot help
            return scopeprop.TWICE.format(net=own, ifaces=f"{network.iface}, {iface}")
        if iface != network.iface and subnet.overlaps(allowed):
            return (f"part of {allowed} is on {iface} ({ip}/{subnet.prefixlen}), not only on "
                    f"{network.iface}: {NARROW}")
    return None


def _link_edge_line(allowed: ipaddress.IPv4Network, network: Network,
                    own: ipaddress.IPv4Network | None) -> str | None:
    """NEXT 433 critical r1 NIT-1: a /31 or /32 scans every address it holds, so one holding the
    link's broadcast (or its network address) would reach every host on the link, denied and fragile
    included; by arithmetic, so a host that prints no route type (macOS) is refused too. None when
    `allowed` is wider than a /32 or this machine's own network is a /31 or narrower."""
    if own is None or own.prefixlen > 30 or allowed.prefixlen < 31:
        return None
    for edge, what in ((own.broadcast_address, "broadcast"), (own.network_address, "network")):
        if edge in allowed:
            return (f"{edge} in {allowed} is {network.iface}'s {what} address ({own}), "
                    f"not one host: {TAKE_OUT}")
    return None


def _cap_line(allowed: ipaddress.IPv4Network) -> str | None:
    """Every address of `allowed` may be asked (r1); above MAX_ROUTE_ASKS it is refused without
    asking any: never ask thousands, never sample."""
    usable = allowed.num_addresses
    if usable > MAX_ROUTE_ASKS:
        return (f"{allowed} has {usable} addresses, more than the {MAX_ROUTE_ASKS} this "
                f"check asks: {NARROW}")
    return None


def _route_line(allowed: ipaddress.IPv4Network, network: Network, ip: str,
                route: RouteGet | None) -> str | None:
    """Why the kernel's answer for `ip` is not one host on `network.iface`'s own link, or None when
    it is: an unreadable answer, a typed answer, or a route through a gateway/another dev. None route
    and no dev read as "no route"; a typed answer with no dev is still a typed answer (NEXT 433 OD-2;
    checked before the dev read). Inside a range wider than /31 the fix is narrowing, not "take it
    out" (a blackhole/prohibit over a middle slice)."""
    if route is None:
        return f"the kernel gave no route for {ip} in {allowed}: {NARROW}"
    if route.kind not in (None, "unicast"):
        advice = NARROW if allowed.num_addresses > 2 else TAKE_OUT
        return (f"{ip} in {allowed} is answered as {route.kind}, not as one host on "
                f"{network.iface}: {advice}")
    if route.dev is None:
        return f"the kernel gave no route for {ip} in {allowed}: {NARROW}"
    if route.via == "?":
        return (f"part of {allowed} is routed through a gateway this check could not read on "
                f"{route.dev}, not on {network.iface}'s own link: {NARROW}; first offending "
                f"address: {ip}")
    if route.via is not None:
        return (f"part of {allowed} is routed through the gateway {route.via} on {route.dev}, not on "
                f"{network.iface}'s own link: {NARROW}; first offending address: {ip}")
    if route.dev != network.iface:
        return (f"part of {allowed} is routed through {route.dev}, not {network.iface}: "
                f"{NARROW}; first offending address: {ip}")
    return None


def _sweep(allowed: ipaddress.IPv4Network, network: Network,
           own: ipaddress.IPv4Network | None, attached: dict[str, tuple[str, ipaddress.IPv4Network]],
           ask_route: Callable[[str], str] | None) -> list[str]:
    """Ask the route of every usable address of `allowed` in ascending order, with ONE budget for
    the whole sweep (ROUTE_SWEEP_DEADLINE_S; each ask gets the time left in it): the first offending
    address stops it. Empty when every answer is on the link; no time left or a hung ask refuses."""
    started = time.monotonic()
    for ip in _usable_ips(allowed, set(attached), own):     # never this machine's own address (they answer `local`)
        remaining = ROUTE_SWEEP_DEADLINE_S - (time.monotonic() - started)
        if remaining <= 0:                             # no time left: refuse before asking (r2)
            return [f"route check took longer than {ROUTE_SWEEP_DEADLINE_S:g} s: {NARROW}"]
        try:
            # the default ask gets the time left in the one budget (a slow start on a loaded host
            # is not a refusal); a test's stand-in answers 1-arg, as it always has
            route = parse_route_get(route_get(ip, remaining) if ask_route is None else ask_route(ip))
        except RouteTimeout:                           # a hung `ip`: never a pass (r1 minor 2, r2 budget)
            return [f"route check timed out at {ip}: {NARROW}"]
        line = _route_line(allowed, network, ip, route)
        if line is not None:
            return [line]
    return []


def _leaks(allowed: ipaddress.IPv4Network, network: Network, addr_text: str,
           ask_route: Callable[[str], str] | None = None) -> list[str]:
    """Why part of `allowed` would not leave by `network`'s own link, or []:

    - another interface of this machine is on the very same network (a docked laptop: wired and
      Wi-Fi), which narrowing cannot fix: `scopeprop.TWICE` says to disconnect one;
    - another interface of this machine (an excluded one too: wg0, docker0) is on a subnet that
      overlaps `allowed`, so some of its addresses are that interface's;
    - the kernel routes any address a run can target in `allowed` out of another interface, through
      a gateway (`via`) rather than on the link itself, or answers it as a typed route (blackhole,
      prohibit...).

    NEXT 66b: the route of EVERY address a run can target in `allowed` is asked, in ascending order:
    this machine's own addresses are skipped (they answer `local`), and so are the scan LINK's own
    network and broadcast addresses (never hosts); when `allowed` is narrower than the link its own
    first and last address are ordinary hosts and are asked (r1 must-fix 1). The first offending
    address stops the sweep. Before, only the first and last usable address were asked, so a
    more-specific route over a middle slice passed.
    Cost, once per free run (and per `scan doctor --site`): 253 `ip -4 route get` calls for a /24
    that is the link itself, 1.1-1.5 s measured on the VM, and up to 1024 for the widest /22
    narrowed inside a wider link (4.5-6.3 s); a range above MAX_ROUTE_ASKS addresses is refused
    without asking any (never a sample). The whole sweep has ONE budget, ROUTE_SWEEP_DEADLINE_S:
    each ask gets the time left in it (on Linux the ask is one `ip`; on macOS two, `route -n get`
    and a full `ifconfig`), with no time left the run is refused before asking, and an ask that
    does not answer in its time refuses the run with its own line, never a pass (r1 minor 2; r2:
    the r1 per-ask 2 s bound measured process start, not the route, and refused a good run on a
    loaded host). An injected `ask_route` (a test's stand-in) is answered without a budget; the
    default `route_get` is the ask the sweep budgets. The macOS path is unmeasured on a laptop
    (r1 minor 3). The
    gate is a per-address answer at one moment: a route changed between the gate and the probes is
    not re-read (TOCTOU).
    Residuals (r1 nit 7, pre-existing): `ip -4 route get X` is asked without `from <scanner_ip>`, so
    a policy rule or a multipath route keyed on the scanner's source address can answer differently
    for real traffic (a 7-argument route get is not on hostnet's allow-list: a separate ruling); and
    a deny-listed address that is routed away refuses the run although it is never probed
    (conservative)."""
    attached = parse_ip_addr(addr_text)
    own = attached.get(network.scanner_ip, (None, None))[1]
    line = _twice_link_line(addr_text, own, network)
    if line is not None:
        return [line]
    line = _second_link_line(attached, network, allowed, own)
    if line is not None:
        return [line]
    line = _link_edge_line(allowed, network, own)
    if line is not None:
        return [line]
    line = _cap_line(allowed)
    if line is not None:
        return [line]
    return _sweep(allowed, network, own, attached, ask_route)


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
    # None: `_leaks` asks the default route_get, looked up on every ask, so a test's patch of
    # `authority.route_get` is the one asked, and each ask is handed the time left in the budget
    leaks = _leaks(allowed, network, addr_text, ask_route)
    if leaks:
        return None, leaks
    return network, []


def free_authority(site: Site, scope: Scope, now: datetime,
                   read_host: Callable[[], tuple[str, str, str]] | None = None,
                   ask_route: Callable[[str], str] | None = None
                   ) -> tuple[Authority | None, list[str]]:
    """A free run's authority, or every line that stops it (None, problems). `scope` is the run's
    own Scope; `read_host` the three `ip -4` texts (default `scopeprop.read_host`, looked up now);
    `ask_route` one `ip -4 route get IP` answer (default `route_get`, looked up on every ask and
    handed the time left in the sweep's budget)."""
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
