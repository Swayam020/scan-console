"""Scope files: which addresses may be scanned, never scanned, or only listed (fragile).

Same format as the harness: one CIDR per line, '#' comments. Deny beats allow. Each line is a
network address or it is a refusal naming the file, the line and the two spellings that were meant
(`host_bits_refusal`): a line never quietly becomes a bigger block than the one someone typed.

`limit` is not read from a file: it is the engagement's approved ranges, applied to a copy of the
site scope before a run starts (spec §8b). An address is allowed only when it is inside allow,
outside deny and, when a limit exists, inside one of the approved ranges: `limit=None` is "no range
limit" (a site scope, or an import) and `limit=()` is "no site address at all", which is what an
engagement approving names and no range approves.

`name_addresses` is the other non-file part: the addresses this run's name targets resolved to
(scanengine.resolve). One is in scope for that run, for that name, wherever it lives — outside allow
too, since the bound a name draws is the name, not the address. `deny` still wins.

`auto_fragile` is the third: the addresses this run's scanner judged fragile itself, after port
listing (Z0.2). `fragile` stays the site's file; `fragile_nets()` is the one set every fragile check
reads — the file's networks and each auto address as a /32 — so a host the scanner judged fragile
is refused a deep probe exactly like one the site listed (the guard's ONE-LIST #10 check reads
`is_fragile` and `overlaps_fragile`). The auto set only grows: `with_auto_fragile` is a union, and
every other copy (`narrowed`, `with_names`) keeps it. Each entry is a strict dotted quad.
"""
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

Net = ipaddress.IPv4Network
DOTTED_QUAD = re.compile(r"([0-9]{1,3}\.){3}[0-9]{1,3}")


def parse_ipv4(text: str) -> ipaddress.IPv4Address | None:
    """Strict dotted quad only: rejects integers, hex, leading zeros, CIDRs and hostnames."""
    if not DOTTED_QUAD.fullmatch(text or ""):
        return None
    try:
        return ipaddress.IPv4Address(text)
    except ValueError:
        return None


def ip_key(ip: str) -> tuple[int, ...]:
    return tuple(int(part) for part in ip.split("."))


def host_bits_refusal(text: str, where: str) -> str | None:
    """`where: TEXT has host bits set; write NET (the network) or HOST (one host)`, or None.

    None means `text` is a network address — a bare address included, which is a /32 and so its own
    network address — or is not an IPv4 CIDR at all, which is the caller's own parse error to
    report, and why this returns a line instead of raising.

    An address that is not where its own prefix starts is the classic typo for a network: read
    loosely, `198.51.100.7/24` is `198.51.100.0/24`, 254 addresses the file never named, so every
    reader of a range refuses it and names both spellings that were meant. One wording for every
    place a range is read: a scope file line (`load_cidrs`), a `--range` (`scanengine/cli.py`), and
    a stage's own defence (`scanengine/stages/discover.py`)."""
    try:
        widened = ipaddress.IPv4Network(text, strict=False)
        written = ipaddress.IPv4Address(str(text).split("/")[0])
    except (TypeError, ValueError):
        return None                       # not a CIDR: the caller's own parse says why
    if written == widened.network_address:
        return None                       # a network address, or one host written as one host
    return (f"{where}: {text} has host bits set; write {widened} (the network) "
            f"or {written}/{widened.max_prefixlen} (one host)")


def load_cidrs(path: Path) -> list[Net]:
    if not path.exists():
        return []
    return parse_cidrs(path.read_text(), str(path))


def parse_cidrs(text: str, where: str) -> list[Net]:
    """A scope file's text read exactly as `load_cidrs` reads the file: `where` (the file's path there)
    names the place a refusal points to. Also how the console checks the text it is about to write
    (scanengine/scopelists.py) before the file exists."""
    nets = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        refusal = host_bits_refusal(entry, f"{where}:{lineno}")
        if refusal:
            raise ValueError(refusal)     # never widened: 254 addresses nobody wrote (ONE-LIST #12)
        try:
            nets.append(ipaddress.IPv4Network(entry, strict=True))
        except ValueError as exc:
            raise ValueError(f"{where}:{lineno}: {exc}") from exc
    return nets


def link_edges(links: Iterable[ipaddress.IPv4Network]) -> frozenset[str]:
    """The broadcast and network address of every link of four or more addresses (/30 and wider; a /31 or /32 link
    has none, RFC 3021): never a run's target (NEXT 434). Arithmetic, so a host that prints no route type (macOS)
    is covered too. Only this machine's own links: a narrowed scope.allow's ends are ordinary hosts on the link."""
    return frozenset(str(a) for n in links if n.prefixlen <= 30 for a in (n.network_address, n.broadcast_address))


@dataclass(frozen=True)
class NameMap:
    """What the run's name targets resolved to: each name with its addresses, in the order the run
    asked for them. Built once, at run start (scanengine.resolve), and rebuilt from run.json:targets
    by `scan rebuild` rather than resolved a second time."""
    pairs: tuple[tuple[str, tuple[str, ...]], ...] = ()

    @classmethod
    def from_json(cls, targets) -> "NameMap":
        """run.json:targets back into a map: one malformed record is that entry missing from the
        rebuild's view, not a rebuild that refuses to judge the rest of the run."""
        pairs = []
        for record in targets or []:
            if (isinstance(record, dict) and isinstance(record.get("name"), str)
                    and isinstance(record.get("addresses"), (list, tuple))):
                pairs.append((record["name"], tuple(str(a) for a in record["addresses"])))
        return cls(tuple(pairs))

    def addresses(self, name: str) -> tuple[str, ...]:
        """The addresses this run resolved this name to; () for a name the run did not target."""
        return next((addrs for n, addrs in self.pairs if n == name), ())

    def names_for(self, ip: str) -> tuple[str, ...]:
        """Which of the run's names this address answers to — the hostnames to probe it under."""
        return tuple(n for n, addrs in self.pairs if ip in addrs)

    def known(self, name: str) -> bool:
        return any(n == name for n, _ in self.pairs)


@dataclass(frozen=True)
class Scope:
    allow: tuple[Net, ...]
    deny: tuple[Net, ...]
    fragile: tuple[Net, ...]
    limit: tuple[Net, ...] | None = None    # engagement ranges; None = the whole site, () = nothing
    name_addresses: NameMap = NameMap()     # what this run's name targets resolved to
    auto_fragile: frozenset[str] = frozenset()   # judged fragile by this run's scanner (Z0.2)

    def __post_init__(self) -> None:
        # frozen, so a set handed in cannot be emptied from outside after the check; and every entry
        # a strict dotted quad, so no spelling slips past `is_fragile` as a host it never matches.
        if type(self.auto_fragile) is not frozenset:
            raise TypeError(f"auto_fragile must be a frozenset of IPv4 addresses, "
                            f"not {type(self.auto_fragile).__name__}")
        bad = [ip for ip in self.auto_fragile if not isinstance(ip, str) or parse_ipv4(ip) is None]
        if bad:
            raise ValueError(f"auto_fragile entry {bad[0]!r} is not an IPv4 address")
        auto = tuple(Net(f"{ip}/32") for ip in sorted(self.auto_fragile, key=ip_key))
        # derived once, not fields, not compared: the nets every fragile check reads, and the auto
        # addresses as ints for an O(1) test (Z1 review minor 1: under the classifier-failed fallback
        # every open-port host is auto, so a scan per call would be O(N) per filter pass). Only
        # __post_init__ sets them; `replace` re-runs it, so they never fall out of step except
        # through a deliberate object.__setattr__ (Z1 review minor 2).
        object.__setattr__(self, "_fragile_nets", self.fragile + auto)
        object.__setattr__(self, "_auto_ints", frozenset(int(n.network_address) for n in auto))

    @classmethod
    def load(cls, config_dir: Path) -> "Scope":
        return cls(tuple(load_cidrs(config_dir / "scope.allow")),
                   tuple(load_cidrs(config_dir / "scope.deny")),
                   tuple(load_cidrs(config_dir / "scope.fragile")))

    def _denied(self, addr) -> bool:
        return any(addr in d for d in self.deny)

    def in_site(self, ip: str) -> bool:
        """The site's own answer, name targets aside: inside allow, outside deny and, when the
        engagement limited the run, inside one of the ranges it approved."""
        addr = parse_ipv4(ip)
        if addr is None or self._denied(addr):
            return False
        if self.limit is not None and not any(addr in r for r in self.limit):
            return False
        return any(addr in a for a in self.allow)

    def allows(self, ip: str) -> bool:
        """What this run may probe: what the site allows, plus whatever one of its names resolved
        to — deny is the bound on both paths."""
        addr = parse_ipv4(ip)
        if addr is None or self._denied(addr):
            return False
        return self.in_site(ip) or bool(self.name_addresses.names_for(ip))

    def via_name_only(self, ip: str) -> bool:
        """In scope for this run only because a name resolved to it: how a stage tells an address
        the site's files and the approval say nothing about from one it owns outright."""
        return self.allows(ip) and not self.in_site(ip)

    def narrowed(self, ranges: Iterable[str]) -> "Scope":
        """This scope, only over an engagement's ranges: it can shrink what a run may touch, to
        nothing at all when the approval names hosts rather than ranges. A scope that already has
        a limit is intersected with the new ranges, never replaced by them, so narrowing twice can
        only shrink (D-24b): two CIDRs are nested or disjoint, so each pair keeps its smaller side
        or nothing."""
        new = [ipaddress.IPv4Network(r) for r in ranges]
        if self.limit is None:
            return replace(self, limit=tuple(new))
        kept = []
        for old in self.limit:
            for net in new:
                smaller = old if old.subnet_of(net) else net if net.subnet_of(old) else None
                if smaller is not None and smaller not in kept:
                    kept.append(smaller)
        return replace(self, limit=tuple(kept))

    def with_names(self, names: NameMap) -> "Scope":
        """This scope, plus the addresses the run's name targets resolved to: a copy, as narrowed."""
        return replace(self, name_addresses=names)

    def with_auto_fragile(self, ips: Iterable[str]) -> "Scope":
        """This scope, plus addresses the scanner judged fragile: a copy whose auto set is the old
        one and these, so it can only grow. A non-IPv4 entry is refused (ValueError)."""
        if isinstance(ips, (str, bytes)):
            raise ValueError(f"auto_fragile takes a list of addresses, not one string {ips!r}")
        return replace(self, auto_fragile=self.auto_fragile | frozenset(ips))   # checked on init

    def fragile_nets(self) -> tuple[Net, ...]:
        """Every network a deep probe may not touch: the site's `scope.fragile`, then each address
        the scanner judged fragile as a /32: the one set `is_fragile` and `overlaps_fragile`
        read."""
        return self._fragile_nets

    def is_fragile(self, ip: str) -> bool:
        addr = parse_ipv4(ip)
        return addr is not None and (int(addr) in self._auto_ints
                                     or any(addr in f for f in self.fragile))

    def overlaps_fragile(self, net: Net) -> bool:
        """Whether a range holds any fragile address: the guard's check for a range target on a
        probe a fragile host may not get (ONE-LIST #10). It reads `fragile_nets()`, as
        `is_fragile` does, so an auto-fragile host (Z0.2) is refused on both paths."""
        return any(net.overlaps(f) for f in self.fragile_nets())

    def hosts(self, cidr: str, exclude: set[str] = frozenset(), *,
              links: Iterable[ipaddress.IPv4Network]) -> list[str]:
        """The run's targets in `cidr`: allowed, not in `exclude` (this machine's own addresses), and never the
        broadcast or network address of one of this machine's links (`links`, `run.attached_links`; NEXT 434):
        a /31 or /32 range, or a range wider than the link, would otherwise put one in the list, and a probe
        of it reaches every host on the link, denied and fragile included. Required, so no caller forgets it."""
        net = ipaddress.IPv4Network(cidr)
        if not any(net.subnet_of(a) for a in self.allow):
            raise ValueError(f"{cidr} is not inside scope.allow")
        edges = link_edges(links)
        return [str(ip) for ip in net.hosts()
                if self.allows(str(ip)) and str(ip) not in exclude and str(ip) not in edges]

    def edges_said(self, cidr: str, exclude: set[str] = frozenset(), *,
                   links: Iterable[ipaddress.IPv4Network]) -> str:
        """Why `cidr` has no target when the links' edges are the reason (it would have one without them), else ''
        (NEXT 434 safety r0 nit 1: a range empty for another reason never blames its own ends)."""
        held = self.hosts(cidr, exclude, links=())          # what the range would target without the links
        if not held or self.hosts(cidr, exclude, links=links):
            return ""
        verb = "is a broadcast or network address" if len(held) == 1 else "are broadcast or network addresses"
        return (f": {', '.join(held)} {verb} of this machine's link, which reaches every host on it: never a target; "
                "take it out of the range")
