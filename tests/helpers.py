"""Test helpers: synthetic scope, a fake guard, and nmap XML builders. No real network."""
import ipaddress
from pathlib import Path
from xml.sax.saxutils import quoteattr

from scanengine.scope import Scope
from scanengine.stages import StageContext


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


class FakeGuard:
    """Records calls and writes canned output files instead of running tools."""

    def __init__(self, run_dir: Path, outputs: dict[str, str] | None = None, rc: int = 0):
        self.run_dir, self.outputs, self.rc = run_dir, outputs or {}, rc
        self.calls: list[tuple[str, list[str]]] = []
        self.stopped = False

    def call(self, tool, args, log_name, timeout=None):
        self.calls.append((tool, list(args)))
        for name, content in self.outputs.items():
            (self.run_dir / name).write_text(content)
        return self.rc


def make_ctx(run_dir, guard=None, profile=None, neigh="", scope=None, siem=None, site_rules=None):
    return StageContext(run_dir=run_dir, target_range="192.0.2.0/29",
                        scope=scope or make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]),
                        guard=guard or FakeGuard(run_dir), profile=profile or {},
                        local_ips={"192.0.2.6"}, read_neigh=lambda: neigh,
                        started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6",
                        config_dir=run_dir, siem=siem, site_rules=site_rules)
