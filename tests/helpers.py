"""Test helpers: synthetic scope, a fake guard, nmap XML builders, and a planted site run folder
(what a purge or a run listing reads). No real network."""
import ipaddress
import json
import os
import shutil
import threading
import time
from pathlib import Path
from xml.sax.saxutils import quoteattr

from scanengine.intensity import TODAY
from scanengine.run import RunState, StageState
from scanengine.scope import NameMap, Scope
from scanengine.stages import StageContext
from scanengine.tools import ToolInfo

def carries_env(pid: int, name: str, value: str) -> bool:
    """Is `pid` a live process whose environment holds `name`=`value`? (/proc only; with no /proc it
    is False.) The identity check before a test or the render kit kills a recorded process group: a
    recycled pid is someone else's, so a group is killed only while its leader carries the tag its
    starter gave it."""
    needle = f"{name}={value}".encode()
    if Path("/proc").is_dir():
        try:
            return needle in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
        except OSError:
            return False
    return False


def env_carriers(name: str, value: str) -> list[int]:
    """The live processes, this one aside, whose environment holds `name`=`value` (carries_env): the
    one /proc marker scan the tests share (NEXT 631 nit 4). A pid it returns is only a candidate —
    the scans cost tens of ms and a kill comes later, so read carries_env again right before a
    signal (a pid the kernel has reused is a stranger's)."""
    if not Path("/proc").is_dir():
        return []
    me = os.getpid()
    return [pid for pid in (int(d.name) for d in Path("/proc").iterdir() if d.name.isdigit())
            if pid != me and carries_env(pid, name, value)]


# a real binary a Guard can run as a stand-in tool: /usr/bin/echo on Linux, /bin/echo on macOS
ECHO = shutil.which("echo") or "/usr/bin/echo"

FIXTURES = Path(__file__).parent / "fixtures"


def budget_waiters(budget) -> set[int]:
    """The threads that entered `budget`'s Condition wait (idents), recorded from now on (NEXT 551). The ident is
    added while the waiter still holds the Condition's lock, and wait() gives that lock up only once the thread
    waits, so a cancel_all or release that takes the lock after the test has seen the ident is sure to reach a
    waiting thread: a gate, where a settle sleep was a guess (a no-notify cancel_all passed when the sleep was short)."""
    cond, waiting = budget._cond, set()
    real = cond.wait

    def wait(timeout=None):
        waiting.add(threading.get_ident())
        return real(timeout)

    cond.wait = wait
    return waiting


def await_waiters(waiting: set[int], threads, wait_s: float) -> None:
    """Return once every thread in `threads` is in `waiting` (see budget_waiters); fails fast when one of them ended
    first, and after `wait_s` at most."""
    assert threads, "no threads to wait for"
    end = time.monotonic() + wait_s
    idents = lambda: {t.ident for t in threads}  # noqa: E731
    while not idents() <= waiting and all(t.is_alive() for t in threads) and time.monotonic() < end:
        time.sleep(0.01)
    assert idents() <= waiting, "a thread never waited in the budget"


def join_all(threads, wait_s: float) -> None:
    """Join every thread against one shared deadline (`wait_s` for the lot, not per thread), then fail if any is
    still alive: a stuck acquire is a failure, never a hang (the threads are daemons)."""
    assert threads, "no threads to join"
    end = time.monotonic() + wait_s
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))
    assert not [t for t in threads if t.is_alive()], "a thread never finished"


def make_scope(allow, deny=(), fragile=(), limit=None) -> Scope:
    nets = lambda xs: tuple(ipaddress.IPv4Network(x) for x in xs)  # noqa: E731
    return Scope(nets(allow), nets(deny), nets(fragile), None if limit is None else nets(limit))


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


DEFAULT_TEST_SCOPE = (["192.0.2.0/24"], ["192.0.2.1/32"])   # make_ctx's and vet_calls' default

# Every vetting FakeGuard made since the last drain; conftest.py drains it around each test and
# fails the test on any refusal (fake_guard_refusals). A plain list, not weak references: a test
# that drops its guard before it returns must still answer for the calls that guard saw.
_VETTING_GUARDS: list["FakeGuard"] = []


class FakeGuard:
    """Records calls and writes canned output files instead of running tools. `handler`, when
    given, plays the tool instead: handler(tool, args, log_name) writes what that one call would
    and returns its exit code (stages that call several tools, or one tool per target). A call's
    `env_extra` is recorded as a copy, so a test sees what the stage would have handed the tool.

    Every call is also vetted, as it is recorded, by the real allow-only grammar (TEST1, architect
    review 20 Nov): a fake that took any argv proved only that the stage built *an* argv, not one
    the real guard would have let run, and the opt-in `vet_calls()` was easy to forget. The vet
    uses the scope, names and templates root of the StageContext the guard was last handed to by
    `make_ctx` (or the helpers' default scope when it never was), and a refusal is *recorded* in
    `grammar_refusals`, never raised into the stage: a stage that catches Refused would turn the
    finding into a quiet "refused" branch and the test might still pass. The conftest.py hook
    fails the test instead, listing every refused call with the grammar's reason.

    `vet=False` is the explicit opt-out for a test that records an invalid argv on purpose (a
    stage handed a hostile value, a fake tool the grammar does not know); each such construction
    says why in a comment next to it."""

    def __init__(self, run_dir: Path, outputs: dict[str, str] | None = None, rc: int = 0,
                 handler=None, vet: bool = True):
        self.run_dir, self.outputs, self.rc, self.handler = run_dir, outputs or {}, rc, handler
        self.calls: list[tuple[str, list[str]]] = []
        self.logs: list[str] = []
        self.timeouts: list[float | None] = []
        self.exclusive: list[bool] = []        # each call's `exclusive=` (NMAP-1, ruling R17)
        # what each call passed by environment (a copy), in step with the three lists above
        self.env_extras: list[dict[str, str | None] | None] = []
        self.stopped = False
        self.intensity = None        # like Guard.intensity; None = the product default
        self.vet = vet
        # what the grammar is vetted against; make_ctx sets these from the context it builds
        self.vet_scope: Scope | None = None
        self.vet_names: NameMap = NameMap()
        self.vet_templates: Path | None = None
        # the hosts the engagement's credentialed clause approved (winreg-inv's grammar reads
        # them): a stage test's make_ctx(cred_hosts=…) puts them here, so its calls are vetted
        # as the run's real guard vets them (M6b-win Task 7)
        self.vet_cred_hosts: frozenset[str] = frozenset()
        self.grammar_refusals: list[str] = []      # "tool argv: reason", one per refused call
        if vet:
            _VETTING_GUARDS.append(self)

    def _vet(self, tool: str, args: list[str]) -> None:
        """Put one recorded call through the real grammar; record (not raise) a refusal."""
        from scanengine.grammar import GRAMMARS, Ctx, Refused
        scope = self.vet_scope or make_scope(*DEFAULT_TEST_SCOPE)
        if self.vet_names.pairs and self.vet_scope is None:
            scope = scope.with_names(self.vet_names)
        ctx = Ctx(scope, self.run_dir, self.vet_templates or self.run_dir / "tpl",
                  names=self.vet_names, cred_hosts=self.vet_cred_hosts)
        try:
            grammar = GRAMMARS.get(tool)
            if grammar is None:
                raise Refused(f"tool {tool!r} is not on the allow-list")
            grammar.vet(list(args), ctx)
        except Refused as exc:
            self.grammar_refusals.append(f"{tool} {args!r}: {exc}")

    def _vet_log(self, tool: str, log_name: str) -> None:
        """The real guard vets a call's log name too (`Guard.log_path`: relative, no symlink step, inside the run folder);
        the fake runs that very method on its own run folder and records (not raises) a refusal (NEXT 129)."""
        from types import SimpleNamespace
        from scanengine.grammar import Refused
        from scanengine.guard import Guard
        try:
            Guard.log_path(SimpleNamespace(ctx=SimpleNamespace(run_dir=self.run_dir)), log_name)
        except Refused as exc:
            self.grammar_refusals.append(f"{tool} log {log_name!r}: {exc}")

    def widen_scope(self, scope: Scope) -> None:
        """Guard.widen_scope (the Z0.2 hand-off) for the fake: what the grammar is vetted against
        becomes `scope`, refused (Refused raised, nothing changed) by the real guard's own superset
        check (`guard.widen_refusal`) against the scope it vets with now."""
        from scanengine.grammar import Refused
        from scanengine.guard import widen_refusal
        current = self.vet_scope or make_scope(*DEFAULT_TEST_SCOPE)
        if self.vet_names.pairs and self.vet_scope is None:
            current = current.with_names(self.vet_names)
        problem = widen_refusal(current, scope)
        if problem is not None:
            raise Refused(problem)
        self.vet_scope = scope

    def hold_handoff(self) -> None:
        """Guard.hold_handoff (HYPERVISOR-CHECK-30N) for the fake: recorded, nothing refused."""
        self.handoff_held = getattr(self, "handoff_held", 0) + 1

    def hv_plan(self, exclude=frozenset()) -> list:
        """Guard.hv_plan for the fake: no hypervisor read is ever planned."""
        return []

    def quiet_set(self) -> frozenset:
        """Guard.quiet_set for the fake: empty unless a test seeds one (the real Guard is the one that marks an
        address quiet, NEXT 624b)."""
        return frozenset()

    def mass_parallel(self) -> int:
        """What the real Guard injects as testssl-mass MAX_PARALLEL for self.intensity."""
        from scanengine.intensity import DEFAULT_INTENSITY, tls_parallel_of
        return tls_parallel_of(self.intensity or DEFAULT_INTENSITY)

    def call(self, tool, args, log_name, timeout=None, *, exclusive=False, env_extra=None):
        # The real guard's caller-side env_extra gates, mirrored so a stage test cannot pass a call
        # the real guard refuses on every host (NEXT 623a minor 3, minor 4). The later check on the
        # vetted argv (NEXT 637) has no fake counterpart: a fake has no tool or resolved paths.
        # NEXT 637-carry: the real gate functions themselves (nit2), in the real order: an extra only
        # for a tool whose production grammar is exactly a CredGrammar, and no value too short to redact.
        from scanengine.guard import (ENV_EXTRA_CRED_ONLY, ENV_EXTRA_MATCHES_FIXED_RESULT,
                                      ENV_EXTRA_REFUSAL, ENV_EXTRA_TOO_SHORT, SECRET_IN_ARGV,
                                      env_extra_bad_names, env_extra_matches_fixed, env_extra_too_short,
                                      secret_leaks, takes_env_extra)
        from scanengine.grammar import GRAMMARS, Refused
        if env_extra_bad_names(env_extra):
            raise Refused(ENV_EXTRA_REFUSAL)
        if any(secret_leaks(args, env_extra, log_name)):
            raise Refused(SECRET_IN_ARGV)
        if env_extra and not takes_env_extra(GRAMMARS.get(tool)):
            raise Refused(ENV_EXTRA_CRED_ONLY)
        if env_extra_too_short(env_extra):
            raise Refused(ENV_EXTRA_TOO_SHORT)
        if env_extra_matches_fixed(env_extra):
            raise Refused(ENV_EXTRA_MATCHES_FIXED_RESULT)
        self.calls.append((tool, list(args)))
        self.exclusive.append(exclusive)
        if self.vet:
            self._vet(tool, list(args))
            self._vet_log(tool, log_name)
        self.logs.append(log_name)
        self.timeouts.append(timeout)
        self.env_extras.append(dict(env_extra) if env_extra else None)
        if self.handler is not None:
            return self.handler(tool, list(args), log_name)
        for name, content in self.outputs.items():
            (self.run_dir / name).write_text(content)
        return self.rc


def fake_guard_refusals() -> list[str]:
    """Every grammar refusal any vetting FakeGuard recorded since the last call, and forget those
    guards: conftest.py calls it before a test (to start clean) and after (to fail on any)."""
    out = [msg for g in _VETTING_GUARDS for msg in g.grammar_refusals]
    _VETTING_GUARDS.clear()
    return out


def tool_infos(*found: str, privileged=(), rejected=()) -> dict[str, ToolInfo]:
    """A stage context's tool inventory: the named tools found, some with raw-socket caps, some
    found but rejected by the identity check."""
    return {n: ToolInfo(n, f"/opt/{n}", n in privileged, None,
                        f"not {n}: identity check failed" if n in rejected else None)
            for n in (*found, *rejected)}


def make_ctx(run_dir, guard=None, profile=None, neigh="", scope=None, siem=None, site_rules=None,
             tools=None, addrs="", intensity=None, report_counts=None, templates_dir=None,
             tls_parallel_source=None, names=(), target_range="192.0.2.0/29", targets=(),
             ports_extra=(), creds=None, engagement=None, cred_hosts=()):
    """`names=` puts the run's name targets on the context's scope (the way cli.py does), so a
    stage's guard would let a probe naming them through; `target_range=""` is a name-only run.
    `targets=` are that run's resolved scanengine.resolve.Target objects and `ports_extra=` the
    ports its site asked for beyond the profile's, both as cli.py hands them to the stages.
    `creds=` and `engagement=` are the site's credential block and the approving engagement, as
    cli.py hands them to the winreg stage; `cred_hosts=` is what the engagement's clause approved,
    so the fake guard vets a `winreg-inv` call the way the run's real guard would."""
    kw = {}
    if tls_parallel_source is not None:
        kw["tls_parallel_source"] = tls_parallel_source
    if intensity is None:
        intensity = TODAY      # stage tests pin today's calls; scale is the product default
    if intensity is not None:
        kw["intensity"] = intensity
        # the cli hands the same resolved Intensity to the Guard and the context: mirror that
        if guard is not None and getattr(guard, "intensity", "absent") is None:
            guard.intensity = intensity
    if report_counts is not None:
        kw["report_counts"] = report_counts
    if templates_dir is not None:
        kw["templates_dir"] = templates_dir
    scope = scope or make_scope(*DEFAULT_TEST_SCOPE)
    names = as_name_map(names)
    if names.pairs:
        scope = scope.with_names(names)
    guard = guard or FakeGuard(run_dir)
    if isinstance(guard, FakeGuard):
        # the fake vets each call against this context, the way cli.py builds the real guard's
        # Ctx from the same scope (names on it), the same map and the site's templates root
        guard.vet_scope, guard.vet_names = scope, names
        guard.vet_templates = templates_dir
        guard.vet_cred_hosts = frozenset(cred_hosts)
    return StageContext(run_dir=run_dir, target_range=target_range, scope=scope,
                        targets=targets, ports_extra=ports_extra,
                        guard=guard, profile=profile or {},
                        local_ips={"192.0.2.6"}, read_neigh=lambda: neigh,
                        started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6",
                        config_dir=run_dir, siem=siem, site_rules=site_rules,
                        tools=tools or {}, read_addrs=lambda: addrs,
                        creds=creds, engagement=engagement, **kw)


def vet_calls(guard: "FakeGuard", scope=None, run_dir: Path | None = None,
              names=()) -> None:
    """Every call a stage made must pass the real allow-only grammar: a fake guard proves the
    argv, this proves the guard would have let it run. `names=` is the run's name→address map, so
    a call that names a host and pins it vets the way the real guard's context would let it."""
    from scanengine.grammar import GRAMMARS, Ctx
    names = as_name_map(names)
    scope = scope or make_scope(*DEFAULT_TEST_SCOPE)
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


NGINX_TEMPLATE = "http/technologies/nginx-detect.yaml"


def pass_tree(root, nginx_templates=(NGINX_TEMPLATE,), files=True):
    """A fixture templates tree holding every Pass A path (dirs made, files minimal) and the given
    nginx-tagged templates, so a web run's Pass A -t list is the full one and Pass B has templates
    for httpx's "Nginx" tech (the web stage tests' default httpx row)."""
    from scanengine.nuclei_pass_a import pass_a_template_paths
    root = Path(root)
    for rel in pass_a_template_paths():
        if rel.endswith(".yaml"):
            if not files:       # dirs only: Pass A selects 0 templates, as the carry tests pin
                continue
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("id: x\ninfo:\n  name: x\n  severity: info\n  tags: misconfig\n")
        else:
            (root / rel).mkdir(parents=True, exist_ok=True)
    if files:           # TECHWAF-1: the split adds these two to every call (not in the full list)
        from scanengine.nuclei_pass_a import PASS_A_DETECT
        for rel in PASS_A_DETECT:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("id: x\ninfo:\n  name: x\n  severity: info\n  tags: tech,discovery\n")
    for rel in nginx_templates:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("id: nginx-detect\ninfo:\n  name: x\n  severity: info\n"
                                "  tags: tech,nginx\n")
    return root


def nuclei_pass_b(args) -> bool:
    """A nuclei call's pass, from the file it writes (`-jle`): nuclei-pass-b*.jsonl, or a device
    call's nuclei/<ip>[-<name>]-b.jsonl. Not from -stats: a B1 -t call asks for it too (NEXT 58 e)."""
    jle = args[args.index("-jle") + 1]
    name = jle.rsplit("/", 1)[-1]
    return name.startswith("nuclei-pass-b") or (jle.startswith("nuclei/") and name.endswith("-b.jsonl"))
