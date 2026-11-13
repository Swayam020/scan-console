"""Scope files: which addresses may be scanned, never scanned, or only listed (fragile).

Same format as the harness: one CIDR per line, '#' comments. Deny beats allow.

`limit` is not read from a file: it is the engagement's approved ranges, applied to a copy of the
site scope before a run starts (spec §8b). An address is allowed only when it is inside allow,
outside deny and, when a limit exists, inside one of the approved ranges.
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


def load_cidrs(path: Path) -> list[Net]:
    if not path.exists():
        return []
    nets = []
    for lineno, line in enumerate(path.read_text().splitlines(), start=1):
        line = line.split("#", 1)[0].strip()
        if line:
            try:
                nets.append(ipaddress.IPv4Network(line, strict=False))
            except ValueError as exc:
                raise ValueError(f"{path}:{lineno}: {exc}") from exc
    return nets


@dataclass(frozen=True)
class Scope:
    allow: tuple[Net, ...]
    deny: tuple[Net, ...]
    fragile: tuple[Net, ...]
    limit: tuple[Net, ...] = ()        # engagement ranges; () = the whole site scope is approved

    @classmethod
    def load(cls, config_dir: Path) -> "Scope":
        return cls(tuple(load_cidrs(config_dir / "scope.allow")),
                   tuple(load_cidrs(config_dir / "scope.deny")),
                   tuple(load_cidrs(config_dir / "scope.fragile")))

    def allows(self, ip: str) -> bool:
        addr = parse_ipv4(ip)
        if addr is None or any(addr in d for d in self.deny):
            return False
        if self.limit and not any(addr in r for r in self.limit):
            return False
        return any(addr in a for a in self.allow)

    def narrowed(self, ranges: Iterable[str]) -> "Scope":
        """This scope, only over an engagement's ranges: it can shrink what a run may touch."""
        return replace(self, limit=tuple(ipaddress.IPv4Network(r) for r in ranges))

    def is_fragile(self, ip: str) -> bool:
        addr = parse_ipv4(ip)
        return addr is not None and any(addr in f for f in self.fragile)

    def hosts(self, cidr: str, exclude: set[str] = frozenset()) -> list[str]:
        net = ipaddress.IPv4Network(cidr)
        if not any(net.subnet_of(a) for a in self.allow):
            raise ValueError(f"{cidr} is not inside scope.allow")
        return [str(ip) for ip in net.hosts() if self.allows(str(ip)) and str(ip) not in exclude]
