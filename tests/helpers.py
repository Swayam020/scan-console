"""Test helpers: synthetic scope, a fake guard, and nmap XML builders. No real network."""
import ipaddress
from xml.sax.saxutils import quoteattr

from scanengine.scope import Scope


def make_scope(allow, deny=(), fragile=()) -> Scope:
    nets = lambda xs: tuple(ipaddress.IPv4Network(x) for x in xs)  # noqa: E731
    return Scope(nets(allow), nets(deny), nets(fragile))


def xscript(id, output, elems=""):
    return f'<script id="{id}" output={quoteattr(output)}>{elems}</script>'


def xport(n, service="", product="", scripts="", state="open", proto="tcp"):
    return (f'<port protocol="{proto}" portid="{n}"><state state="{state}"/>'
            f'<service name="{service}" product="{product}"/>{scripts}</port>')


def xhost(ip, state="up", ports="", hostscripts=""):
    hs = f"<hostscript>{hostscripts}</hostscript>" if hostscripts else ""
    return (f'<host><status state="{state}"/><address addr="{ip}" addrtype="ipv4"/>'
            f"<ports>{ports}</ports>{hs}</host>")


def nmap_xml(*hosts):
    return "<?xml version='1.0'?><nmaprun>" + "".join(hosts) + "</nmaprun>"
