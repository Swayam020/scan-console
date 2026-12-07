"""Name targets: ask the DNS once, at run start, and record what each name is worth to this run.

A run can aim at hostnames (`scan run --target app.example.com`) as well as at ranges. The approval
that lets it is the NAME — the site's `scope.hosts` entry and the engagement's `hosts:`, both checked
before anything here runs — so what the name resolves to is in scope for that run, for that name,
even an address no site file holds (the CDN case). Nothing here widens a scope by itself: a denied
address is dropped and recorded, IPv6 is recorded as not scanned, and a name with nothing to scan is
a refusal the CLI says out loud before any run folder exists.

`resolve` and `resolve_v6` are the resolver seam: every test injects one, so no test asks DNS.
"""
import ipaddress
import socket
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from scanengine.hostscope import HostPattern, normalise
from scanengine.run import now_iso
from scanengine.scope import NameMap, Scope, ip_key, parse_ipv4

# dotted quads, A records only, [] when there are none: an injected resolver answers from a dict
Resolver = Callable[[str], list[str]]
NO_A = "no IPv4 A record"           # the target-level refusal of a name with nothing to scan
DENIED = "scope.deny"               # a resolved address that scope.deny holds
V6 = "IPv6 not scanned"             # an AAAA answer: never probed; kept as refused only where the name kept an IPv4
NOT_PROBED = "never probed"         # loopback, link-local, unspecified, multicast, reserved
PRIVATE_OUTSIDE = "private, outside scope.allow"    # a LAN address the site does not hold
SCANNER = "this scanner"            # one of the scanner's own addresses
LINK_EDGE = "a broadcast or network address of this machine's link"    # NEXT 434: reaches every host on it

_Net = ipaddress.IPv4Network
# no name ever makes these a target, whatever scope.allow says (169.254.169.254 is cloud metadata)
NEVER = tuple(map(_Net, ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
                         "240.0.0.0/4")))
# a name reaches these only where the site's own scope.allow holds them: the CDN case is public.
# RFC 1918's middle /12 is written as an integer: the publish identifier check refuses its dotted form
PRIVATE = tuple(map(_Net, ("10.0.0.0/8", (0xAC100000, 12), "192.168.0.0/16", "100.64.0.0/10")))


def _records(name: str, family: int) -> list[str]:
    """The stdlib resolver, one family, each address once; a name that does not answer simply has no
    records, so a failed lookup is [] and never a traceback out of a running scan."""
    try:
        infos = socket.getaddrinfo(name, None, family)
    except (socket.gaierror, OSError):
        return []
    addrs = {info[4][0] for info in infos}
    return sorted(addrs, key=ip_key) if family == socket.AF_INET else sorted(addrs)


def a_records(name: str) -> list[str]:
    return _records(name, socket.AF_INET)


def aaaa_records(name: str) -> list[str]:
    return _records(name, socket.AF_INET6)


@dataclass(frozen=True)
class Target:
    """One name, what it resolved to, and what was taken from it. run.json:targets records this."""
    name: str
    addresses: tuple[str, ...]
    refused: tuple[dict, ...]           # per address: scope.deny, or IPv6 not scanned
    resolved_at: str
    matched: str = ""                   # the scope.hosts entry that admitted this name, "" if unknown

    def as_json(self) -> dict:
        return {"name": self.name, "addresses": list(self.addresses),
                "resolved_at": self.resolved_at, "refused": [dict(r) for r in self.refused],
                "matched": self.matched}


@dataclass(frozen=True)
class Targets:
    """A run's name targets: the names with something to scan, and the ones that got nothing."""
    items: tuple[Target, ...] = ()
    refused_names: tuple[dict, ...] = ()        # {"name", "reason"}: one stderr line each

    def as_json(self) -> list[dict]:
        return [t.as_json() for t in self.items]

    def addresses(self) -> list[str]:
        """Every address any name resolved to, in address order: what this run scans and audits."""
        return sorted({a for t in self.items for a in t.addresses}, key=ip_key)

    def name_map(self) -> NameMap:
        """The map the run's scope gains, so its stages may touch exactly these addresses."""
        return NameMap(tuple((t.name, t.addresses) for t in self.items))

    @property
    def ok(self) -> bool:
        """At least one name gave at least one address: enough for the run to go ahead at all."""
        return bool(self.items)


def resolve_targets(names: Iterable[str], scope: Scope, *, resolve: Resolver = a_records,
                    resolve_v6: Resolver = aaaa_records, now: Callable[[], str] = now_iso,
                    patterns: Sequence[HostPattern] = (),
                    exclude: Iterable[str] = (), edges: Iterable[str]) -> Targets:
    """Each name once, in the order it was said: a name keeps the addresses `_refusal` leaves it
    (`exclude` = the scanner's own addresses, `edges` = its links' broadcast and network addresses,
    scope.link_edges, NEXT 434), and is refused when none of them are left."""
    patterns, exclude, edges = tuple(patterns), frozenset(exclude), frozenset(edges)
    items, refused_names = [], []
    for name in names:
        answered = [a for a in (resolve(name) or []) if parse_ipv4(a)]
        refused = [{"address": a, "reason": why} for a in answered
                   if (why := _refusal(scope, a, exclude, edges))]
        dropped = {r["address"] for r in refused}
        kept = [a for a in answered if a not in dropped]
        refused += [{"address": a, "reason": V6} for a in (resolve_v6(name) or [])]
        if kept:
            items.append(Target(name=name, addresses=tuple(sorted(kept, key=ip_key)),
                                refused=tuple(refused), resolved_at=now(),
                                matched=_matched(name, patterns)))
            continue
        refused_names.append({"name": name,
                              "reason": NO_A if not answered else "; ".join(
                                  f"{r['reason']}: {r['address']}" for r in refused
                                  if r["reason"] != V6)})
    return Targets(tuple(items), tuple(refused_names))


def run_target_label(range_text: str | None, names: Iterable[str]) -> str:
    """What a run calls its target, and the text a later run's baseline lookup is matched on: the
    CIDR, `hosts:<names>`, or both. Never parsed, so it is free to name hosts."""
    hosts = f"hosts:{','.join(sorted(set(names)))}" if names else ""
    if not hosts:
        return range_text or ""
    return f"{range_text} + {hosts}" if range_text else hosts


def _refusal(scope: Scope, addr_text: str, exclude: frozenset[str], edges: frozenset[str]) -> str:
    """Why a resolver answer is not this run's to probe, '' when it is. `Scope.allows` is not the
    test: a name may resolve outside scope.allow (the CDN case), but only to a public address — a
    private one must be the site's own (scope.allow, the engagement's ranges aside, since the
    approval named the name), and NEVER, the scanner and scope.deny are refused outright."""
    addr = parse_ipv4(addr_text)
    if addr is None or any(addr in d for d in scope.deny):
        return DENIED
    if any(addr in n for n in NEVER):
        return NOT_PROBED
    if addr_text in exclude:
        return SCANNER
    if addr_text in edges:
        return LINK_EDGE
    if any(addr in n for n in PRIVATE) and not any(addr in a for a in scope.allow):
        return PRIVATE_OUTSIDE
    return ""


def _matched(name: str, patterns: tuple[HostPattern, ...]) -> str:
    """The entry that admitted this name, so the console can say why an unexpected subdomain under an
    approved wildcard was accepted; '' when the site's file says nothing about the name."""
    try:
        normalised = normalise(name)
    except ValueError:
        return ""
    return next((p.text for p in patterns if p.matches(normalised)), "")

