"""Test helpers: synthetic scope, a fake guard, and nmap XML builders. No real network."""
import ipaddress
from pathlib import Path
from xml.sax.saxutils import quoteattr

from scanengine.scope import Scope
from scanengine.stages import StageContext
from scanengine.tools import ToolInfo

FIXTURES = Path(__file__).parent / "fixtures"


def make_scope(allow, deny=(), fragile=()) -> Scope:
    nets = lambda xs: tuple(ipaddress.IPv4Network(x) for x in xs)  # noqa: E731
    return Scope(nets(allow), nets(deny), nets(fragile))


def xscript(id, output, elems=""):
    return f'<script id="{id}" output={quoteattr(output)}>{elems}</script>'


def xport(n, service="", product="", scripts="", state="open", proto="tcp", version=None,
          cpes=()):
    ver = f' version="{version}"' if version is not None else ""
    if cpes:
        svc = (f'<service name="{service}" product="{product}"{ver}>'
               + "".join(f"<cpe>{c}</cpe>" for c in cpes) + "</service>")
    else:
        svc = f'<service name="{service}" product="{product}"{ver}/>'
    return f'<port protocol="{proto}" portid="{n}"><state state="{state}"/>{svc}{scripts}</port>'


def xhost(ip, state="up", ports="", hostscripts=""):
    hs = f"<hostscript>{hostscripts}</hostscript>" if hostscripts else ""
    return (f'<host><status state="{state}"/><address addr="{ip}" addrtype="ipv4"/>'
            f"<ports>{ports}</ports>{hs}</host>")


def nmap_xml(*hosts):
    return "<?xml version='1.0'?><nmaprun>" + "".join(hosts) + "</nmaprun>"


class FakeGuard:
    """Records calls and writes canned output files instead of running tools. `handler`, when
    given, plays the tool instead: handler(tool, args, log_name) writes what that one call would
    and returns its exit code (stages that call several tools, or one tool per target)."""

    def __init__(self, run_dir: Path, outputs: dict[str, str] | None = None, rc: int = 0,
                 handler=None):
        self.run_dir, self.outputs, self.rc, self.handler = run_dir, outputs or {}, rc, handler
        self.calls: list[tuple[str, list[str]]] = []
        self.logs: list[str] = []
        self.timeouts: list[float | None] = []
        self.stopped = False
        self.intensity = None        # like Guard.intensity; None = the product default

    def mass_parallel(self) -> int:
        """What the real Guard injects as testssl-mass MAX_PARALLEL for self.intensity."""
        from scanengine.intensity import DEFAULT_INTENSITY, tls_parallel_of
        return tls_parallel_of(self.intensity or DEFAULT_INTENSITY)

    def call(self, tool, args, log_name, timeout=None):
        self.calls.append((tool, list(args)))
        self.logs.append(log_name)
        self.timeouts.append(timeout)
        if self.handler is not None:
            return self.handler(tool, list(args), log_name)
        for name, content in self.outputs.items():
            (self.run_dir / name).write_text(content)
        return self.rc


def tool_infos(*found: str, privileged=(), rejected=()) -> dict[str, ToolInfo]:
    """A stage context's tool inventory: the named tools found, some with raw-socket caps, some
    found but rejected by the identity check."""
    return {n: ToolInfo(n, f"/opt/{n}", n in privileged, None,
                        f"not {n}: identity check failed" if n in rejected else None)
            for n in (*found, *rejected)}


def make_ctx(run_dir, guard=None, profile=None, neigh="", scope=None, siem=None, site_rules=None,
             tools=None, addrs="", intensity=None, report_counts=None, templates_dir=None,
             tls_parallel_source=None):
    kw = {}
    if tls_parallel_source is not None:
        kw["tls_parallel_source"] = tls_parallel_source
    if intensity is not None:
        kw["intensity"] = intensity
        # the cli hands the same resolved Intensity to the Guard and the context: mirror that
        if guard is not None and getattr(guard, "intensity", "absent") is None:
            guard.intensity = intensity
    if report_counts is not None:
        kw["report_counts"] = report_counts
    if templates_dir is not None:
        kw["templates_dir"] = templates_dir
    return StageContext(run_dir=run_dir, target_range="192.0.2.0/29",
                        scope=scope or make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]),
                        guard=guard or FakeGuard(run_dir), profile=profile or {},
                        local_ips={"192.0.2.6"}, read_neigh=lambda: neigh,
                        started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6",
                        config_dir=run_dir, siem=siem, site_rules=site_rules,
                        tools=tools or {}, read_addrs=lambda: addrs, **kw)


def vet_calls(guard: "FakeGuard", scope=None, run_dir: Path | None = None) -> None:
    """Every call a stage made must pass the real allow-only grammar: a fake guard proves the
    argv, this proves the guard would have let it run."""
    from scanengine.grammar import GRAMMARS, Ctx
    ctx = Ctx(scope or make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]),
              run_dir or guard.run_dir, (run_dir or guard.run_dir) / "tpl")
    for tool, args in guard.calls:
        GRAMMARS[tool].vet(args, ctx)
