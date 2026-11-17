"""Test helpers: synthetic scope, a fake guard, nmap XML builders, and a planted site run folder
(what a purge or a run listing reads). No real network."""
import ipaddress
import json
import shutil
from pathlib import Path
from xml.sax.saxutils import quoteattr

from scanengine.run import RunState, StageState
from scanengine.scope import NameMap, Scope
from scanengine.stages import StageContext
from scanengine.tools import ToolInfo

# a real binary a Guard can run as a stand-in tool: /usr/bin/echo on Linux, /bin/echo on macOS
ECHO = shutil.which("echo") or "/usr/bin/echo"

FIXTURES = Path(__file__).parent / "fixtures"


def make_scope(allow, deny=(), fragile=()) -> Scope:
    nets = lambda xs: tuple(ipaddress.IPv4Network(x) for x in xs)  # noqa: E731
    return Scope(nets(allow), nets(deny), nets(fragile))


def as_name_map(names) -> NameMap:
    """A `names=` helper argument: the run's NameMap, or the pairs to build one from; () = none."""
    return names if isinstance(names, NameMap) else NameMap(tuple(names))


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
             tls_parallel_source=None, names=(), target_range="192.0.2.0/29", targets=(),
             ports_extra=()):
    """`names=` puts the run's name targets on the context's scope (the way cli.py does), so a
    stage's guard would let a probe naming them through; `target_range=""` is a name-only run.
    `targets=` are that run's resolved scanengine.resolve.Target objects and `ports_extra=` the
    ports its site asked for beyond the profile's, both as cli.py hands them to the stages."""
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
    scope = scope or make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"])
    names = as_name_map(names)
    if names.pairs:
        scope = scope.with_names(names)
    return StageContext(run_dir=run_dir, target_range=target_range, scope=scope,
                        targets=targets, ports_extra=ports_extra,
                        guard=guard or FakeGuard(run_dir), profile=profile or {},
                        local_ips={"192.0.2.6"}, read_neigh=lambda: neigh,
                        started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6",
                        config_dir=run_dir, siem=siem, site_rules=site_rules,
                        tools=tools or {}, read_addrs=lambda: addrs, **kw)


def vet_calls(guard: "FakeGuard", scope=None, run_dir: Path | None = None,
              names=()) -> None:
    """Every call a stage made must pass the real allow-only grammar: a fake guard proves the
    argv, this proves the guard would have let it run. `names=` is the run's name→address map, so
    a call that names a host and pins it vets the way the real guard's context would let it."""
    from scanengine.grammar import GRAMMARS, Ctx
    names = as_name_map(names)
    scope = scope or make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"])
    if names.pairs:      # as cli.py builds the real one: the map is on the scope too, which is
        scope = scope.with_names(names)    # what puts a name's address in scope for this run
    ctx = Ctx(scope, run_dir or guard.run_dir, (run_dir or guard.run_dir) / "tpl", names=names)
    for tool, args in guard.calls:
        GRAMMARS[tool].vet(args, ctx)


PLANT_RANGE = "192.0.2.0/29"        # a synthetic range for a planted run, RFC 5737


def plant_run(site_dir: Path, run_id: str, *, files: dict[str, bytes | str] | None = None,
              state="done", profile="quick", started=None, finished=None, engagement=None,
              extra: dict | None = None) -> Path:
    """One site's run folder: `<site_dir>/<run_id>/` with a `run.json` written through
    `RunState.save` and the given files, so a purge or a listing test has a tree to enumerate.
    `files` keys are run-relative POSIX paths and bodies text or bytes — a `tls/…` key makes the
    subdirectory, and a file the save itself makes (`run.json.tmp`) survives, because the files go
    in after the save. `started` and `finished` are written as given: `None` plants a run with no
    such stamp and a non-date plants one whose stamp will not parse. `extra` keys are merged into
    the run.json after the save, so a test can plant a key `RunState` has no field for."""
    site_dir, run_dir = Path(site_dir), Path(site_dir) / run_id
    run_dir.mkdir(parents=True)
    RunState(id=run_id, range=PLANT_RANGE, profile=profile, started=started,
             scanner_ip="192.0.2.6", privileged=False,
             stages={"discover": StageState(state="done")}, state=state, finished=finished,
             site=site_dir.name, engagement=engagement).save(run_dir)
    if extra:
        path = run_dir / "run.json"
        raw = json.loads(path.read_text())
        raw.update(extra)
        path.write_text(json.dumps(raw, indent=1))
    for rel, body in (files or {}).items():
        path = run_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body if isinstance(body, bytes) else body.encode())
    return run_dir
