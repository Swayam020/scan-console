"""Test helpers: synthetic scope, a fake guard, and nmap XML builders. No real network."""
import ipaddress

from scanengine.scope import Scope


def make_scope(allow, deny=(), fragile=()) -> Scope:
    nets = lambda xs: tuple(ipaddress.IPv4Network(x) for x in xs)  # noqa: E731
    return Scope(nets(allow), nets(deny), nets(fragile))
