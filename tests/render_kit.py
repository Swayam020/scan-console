"""tests/render_kit.py: the console the P3 rendered checks run on (P3 Task 5, pinned 13, C2). Not a test
(pytest collects test_*.py only) and not shipped: the wheel packages `scanengine` and `app` only.

    source /data/agentic/tools/env.sh
    UV_PROJECT_ENVIRONMENT=/data/agentic/venvs/scan-console-p3 uv run python tests/render_kit.py --port 8774
    /data/agentic/tools/kit-stop.sh 8774      # stop it: by its port alone (SIGINT, so kit.close() runs; refuses non-kits)
    ... tests/render_kit.py --port 8774 --keep-root   # keep its temp folder after the stop (to read requests.log; NEXT 239)

It builds the console with `create_app(..., launcher=<fake classic>, quickstart_launcher=<fake quickstart>)`:
the classic launcher starts tests/fake_engine.py, the quickstart launcher tests/fake_quickstart.py, and
nothing else is ever started (tests/conftest.py's fakes-only guard is installed first, as in the suite,
so even a bug here cannot launch the real engine). At boot it checks, by identity, that each console's
manager holds exactly these two launchers, and exits 2 otherwise. It listens on 127.0.0.1 only; port
8771 is refused (LAN-8771-EXC: the office address's standing exception, never reused).

The runs and sites roots are a fresh folder from `tempfile.mkdtemp` (printed at boot), never the
checkout's: the fake's `net-…` sites and run folders land there, and both launchers point the fake's
SCAN_RUNS_DIR and SCAN_SITES_DIR at it. It is removed at the kit's stop (NEXT 239; `--keep-root` keeps it, to
read requests.log afterwards). Fixture data (`--fixture`, default `full`) is
tests/ui_fixture.py's `lab` site and run; `lab` is a managed site over 192.0.2.0/24 and
198.51.100.0/28, so the kit's detected network defaults to 203.0.113.0/24. Synthetic data only.

The fake's knobs (tests/fake_quickstart.py's docstring) start from the flags and live in
`<root>/knobs.json`, a JSON object of FAKE_* strings read again on every call, so a state can be
changed between clicks without a restart; the detected network is `<root>/net.json` (FAKE_QS_NET),
read by the fake on every call. Every request is one line in `<root>/requests.log`
(`time method path status`), so the POSTs a page sends can be counted.

`--lan-port P` also serves the LAN shape (read-only, a shared password printed at boot) on
127.0.0.1:P: the same `create_app(..., lan_addr=, lan_password=)` the `--lan` instance runs, its host
check set to the loopback address so it can be opened here. `--elsewhere` plants a running run on the
`lab` site over a live held fake (`-m scanengine.cli` in its argv, so the console sees an engine it
did not start): the Scanning card's "elsewhere" case.

The stop knobs (P2 Task 5, for the renders of every stop state; fakes only): `--ignore-sigint`
(FAKE_IGNORE_SIGINT=1 for both fakes: only the console's forced kill stops a scan), `--late-handler
SEC` (FAKE_LATE_HANDLER: run.json `running` with no stage started for SEC, so Stop reads "not yet"),
`--post-stage SEC` (FAKE_POST_STAGE `vulns:SEC,between:1,analyse:SEC`, or a STAGE:SEC list as given:
after the stop the local post-scan stages run on, "finishing the report"), `--estimate SEC`
(FAKE_ESTIMATE_S: the running step carries an estimate, so the card and the run page show a
percent) and `--stop-fails`: at a Stop the loopback console's manager has its slot's child swapped
for tests/test_manager_stop_own.py's StubProc (stuck: poll() stays None, what it is sent is recorded
and dropped) over a `sleep` the kit started, so the stop cannot confirm and the page shows
`not_stopped` and then `stop_failed` (M-8). The real fake it replaced is kept and reaped by the kit.
The first four are knobs.json entries too (re-read on every call); `--stop-fails` is set at boot.

Every child the kit starts carries the kit's own tag in its env (RENDER_KIT_TAG, a fresh random value per
kit), and a fake's tools inherit it; on the way out the kit kills a recorded tool group only while its
leader carries that tag, so a pid recycled to someone else's group leader is left alone (T6 X NIT-1)."""
import argparse
import asyncio
import atexit
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent                   # tests/
CHECKOUT = HERE.parent                                   # the engine's cwd, as the real launchers use
for p in (str(CHECKOUT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import uvicorn                                          # noqa: E402

import ui_fixture                                       # noqa: E402
from app.main import create_app                         # noqa: E402
from helpers import carries_env, plant_run              # noqa: E402
from parent_watch import die_with_parent                # noqa: E402
from scanengine.run import now_iso, private_mkdir      # noqa: E402

HOST = "127.0.0.1"
DEFAULT_PORT = 8774
REFUSED_PORT = 8771                                      # LAN-8771-EXC
FAKE_QUICKSTART = HERE / "fake_quickstart.py"
FAKE_ENGINE = HERE / "fake_engine.py"
QUICKSTART_ARGV = ["-m", "scanengine.cli", "quickstart"]
CLASSIC_ARGV = ["-m", "scanengine.cli", "run"]
KIT_TAG_VAR = "RENDER_KIT_TAG"                           # the kit's own tag in every child's env
KIT_OWNED = ("FAKE_QS_NET", "FAKE_RUNS")                 # set by the kit, never by knobs.json
ELSEWHERE_ID = "20261125_090000"
# not the fixture lab site's 192.0.2.0/24 or 198.51.100.0/28: that site is managed (it has an engagement),
# so the fake refuses a scan of those (`--net 192.0.2.0/24` is the refused state)
DEFAULT_NET = {"cidr": "203.0.113.0/24", "gateway": "203.0.113.1", "mac": "02:00:5e:00:00:03"}


def make_roots() -> tuple[Path, Path, Path]:
    """A fresh folder from tempfile.mkdtemp, with its runs and sites roots."""
    root = Path(tempfile.mkdtemp(prefix="p3-render-kit-"))
    runs, sites = root / "runs", root / "sites"
    runs.mkdir()
    sites.mkdir()
    return root, runs, sites


ROOT_PREFIX = "p3-render-kit-"


def remove_root(root: Path) -> bool:
    """NEXT 239: the kit's own root goes at its stop. Only a `p3-render-kit-*` folder directly inside the temp dir (as
    make_roots makes it), never a symlink; True if it was removed. Idempotent (the stop path and atexit both call it)."""
    root = Path(root)
    if (not root.name.startswith(ROOT_PREFIX) or root.is_symlink() or not root.is_dir()
            or root.parent.resolve() != Path(tempfile.gettempdir()).resolve()):
        return False
    shutil.rmtree(root, ignore_errors=True)
    return not root.exists()


def _kill_group(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)       # every child is started in its own session
        except (ProcessLookupError, PermissionError):
            proc.kill()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()


class Knobs:
    """The fake's FAKE_* switches from `<root>/knobs.json`, read on every call; the kit's own
    (FAKE_QS_NET, FAKE_RUNS) are never taken from it."""

    def __init__(self, path: Path):
        self.path = path

    def read(self) -> dict:
        try:
            raw = json.loads(self.path.read_text())
        except (OSError, ValueError) as exc:
            print(f"render kit: {self.path} unreadable ({exc}): no knobs this call", file=sys.stderr)
            return {}
        if not isinstance(raw, dict):
            return {}
        return {k: v if isinstance(v, str) else json.dumps(v) for k, v in raw.items()
                if isinstance(k, str) and k.startswith("FAKE_") and k not in KIT_OWNED and v is not None}


@dataclass
class FakeQuickstart:
    """The quickstart seam on tests/fake_quickstart.py: the manager's own engine argv, checked, with
    the fake put in as argv[1]; stdout to the answer file, stderr to the log, its own session."""
    runs: Path
    sites: Path
    net: Path
    knobs: Knobs
    tag: str
    procs: list = field(default_factory=list)

    def __call__(self, argv, out_path, log_path, env) -> subprocess.Popen:
        if argv[:1] != [sys.executable] or argv[1:4] != QUICKSTART_ARGV:
            raise RuntimeError(f"render kit: not the quickstart argv: {argv}")
        out_path, log_path = Path(out_path), Path(log_path)
        private_mkdir(out_path.parent, exist_ok=True)
        child_env = {**env, **self.knobs.read(), "FAKE_QS_NET": str(self.net),
                     "SCAN_RUNS_DIR": str(self.runs), "SCAN_SITES_DIR": str(self.sites), KIT_TAG_VAR: self.tag}
        with open(out_path, "wb") as out, open(log_path, "ab") as log:
            proc = subprocess.Popen([argv[0], str(FAKE_QUICKSTART), *argv[1:]], stdout=out, stderr=log,
                                    stdin=subprocess.DEVNULL, start_new_session=True, cwd=CHECKOUT,
                                    env=child_env)
        self.procs.append(proc)
        return proc


@dataclass
class FakeClassic:
    """The classic seam on tests/fake_engine.py (the /scans form): the manager's `scan run` argv,
    checked, run as the fake with FAKE_RUNS at the kit's runs root."""
    runs: Path
    sites: Path
    knobs: Knobs
    tag: str
    procs: list = field(default_factory=list)

    def __call__(self, argv, log_path, env) -> subprocess.Popen:
        if argv[:1] != [sys.executable] or argv[1:4] != CLASSIC_ARGV:
            raise RuntimeError(f"render kit: not the classic argv: {argv}")
        log_path = Path(log_path)
        private_mkdir(log_path.parent, exist_ok=True)
        child_env = {**env, **self.knobs.read(), "FAKE_RUNS": str(self.runs),
                     "SCAN_RUNS_DIR": str(self.runs), "SCAN_SITES_DIR": str(self.sites), KIT_TAG_VAR: self.tag}
        with open(log_path, "ab") as log:
            proc = subprocess.Popen([argv[0], str(FAKE_ENGINE), *argv[3:]], stdout=log,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    start_new_session=True, cwd=CHECKOUT, env=child_env)
        self.procs.append(proc)
        return proc


@dataclass
class Kit:
    root: Path
    runs: Path
    sites: Path
    classic: FakeClassic
    quickstart: FakeQuickstart
    apps: list
    ports: list
    lan_password: str | None = None
    tag: str = ""                                      # KIT_TAG_VAR's value in every child the kit starts
    extra: list = field(default_factory=list)          # the --elsewhere plant
    extra_close: list = field(default_factory=list)    # --stop-fails: its swapped-out engines and sleeps

    def close(self) -> None:
        """No child outlives the kit: every tool group a run folder names whose leader carries the
        kit's tag (a recycled pid is someone else's: left alone), then every child."""
        for pgids in self.root.rglob("tool-pgids"):
            for line in pgids.read_text().split():
                if line.isdigit() and self.tag and carries_env(int(line), KIT_TAG_VAR, self.tag):
                    try:
                        os.killpg(int(line), signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
        for proc in [*self.classic.procs, *self.quickstart.procs, *self.extra]:
            _kill_group(proc)
        for held in self.extra_close:
            held.close()


def check_fakes(app, classic, quickstart) -> None:
    """The boot check: this console's manager holds exactly the kit's two fakes, else exit 2."""
    m = app.state.manager
    if m is None or m.launcher is not classic or m.quickstart_launcher is not quickstart:
        print("render kit: a console's launcher is not the kit's fake; not starting", file=sys.stderr)
        sys.exit(2)


def build(root: Path, runs: Path, sites: Path, *, port: int = DEFAULT_PORT, lan_port: int | None = None,
          fixture: str | None = "full", knobs: dict | None = None, net: dict | None = None) -> Kit:
    """The kit's consoles over `root` (from make_roots): the loopback console, and the LAN shape
    when `lan_port` is given. Plants the fixture, writes knobs.json and net.json."""
    if fixture is not None:
        ui_fixture.plant(root, fixture)
    (root / "knobs.json").write_text(json.dumps(knobs or {}, indent=1) + "\n")
    (root / "net.json").write_text(json.dumps(net or DEFAULT_NET, indent=1) + "\n")
    k = Knobs(root / "knobs.json")
    tag = secrets.token_hex(8)
    classic = FakeClassic(runs, sites, k, tag)
    quickstart = FakeQuickstart(runs, sites, root / "net.json", k, tag)
    apps = [create_app(runs, sites, launcher=classic, quickstart_launcher=quickstart, port=port)]
    ports = [port]
    password = None
    if lan_port is not None:
        password = secrets.token_urlsafe(12)
        apps.append(create_app(runs, sites, launcher=classic, quickstart_launcher=quickstart, port=lan_port,
                               lan_addr=HOST, lan_password=password))
        ports.append(lan_port)
    return Kit(root, runs, sites, classic, quickstart, apps, ports, password, tag)


class StopFails:
    """`--stop-fails` on one manager: its `stop_own` first swaps the slot's child for a stuck StubProc
    over a `sleep` this kit starts (its own session, the kit's tag), then stops as it always does, so
    the sequence signals only the stub (recorded in `self.sent`, never delivered) and the kit's sleep
    (the forced kill), never the fake engine. `engines` keeps each real child swapped out; `close()`
    kills those and the sleeps."""

    def __init__(self, manager, tag: str = ""):
        from test_manager_stop_own import StubProc          # the suite's stub: reused, not copied
        self.manager, self.tag, self.stub = manager, tag, StubProc
        self.engines: list = []
        self.sleeps: list = []
        self.sent: list = []
        self._stop_own = manager.stop_own
        manager.stop_own = self.stop_own

    def stop_own(self, run_id: str):
        m = self.manager
        with m._lock:
            slot = m._active
            if slot is not None and slot.get("run_id") == run_id and not isinstance(slot["proc"], self.stub):
                sleep = subprocess.Popen(["sleep", "600"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL, start_new_session=True,
                                         env={**os.environ, KIT_TAG_VAR: self.tag})
                self.sleeps.append(sleep)
                self.engines.append(slot["proc"])
                slot["proc"] = self.stub(sleep.pid, self.sent, stuck=True)
        return self._stop_own(run_id)

    def close(self) -> None:
        for proc in [*self.engines, *self.sleeps]:
            _kill_group(proc)


def install_stop_fails(manager, tag: str = "") -> StopFails:
    return StopFails(manager, tag)


def plant_elsewhere(kit: Kit) -> None:
    """A run reading `running` on the lab site over a live engine this console did not start: the
    fake quickstart, held for good on a file that never appears, with its own empty roots."""
    scratch = kit.root / "elsewhere"
    (scratch / "runs").mkdir(parents=True)
    (scratch / "sites").mkdir()
    argv = [sys.executable, str(FAKE_QUICKSTART), *QUICKSTART_ARGV, "--json", "--site-per-network",
            "--run-id", ELSEWHERE_ID]
    proc = subprocess.Popen(argv, cwd=CHECKOUT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True,
                            preexec_fn=die_with_parent(),      # NEXT 482: set at fork; the plant can still be
                            # importing when the kit dies, so its own watch_parent would never fire
                            env={"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(scratch / "runs"),
                                 "SCAN_SITES_DIR": str(scratch / "sites"),
                                 "FAKE_QS_HOLD": str(scratch / "never"), KIT_TAG_VAR: kit.tag})
    kit.extra.append(proc)
    run_dir = plant_run(kit.runs / ui_fixture.SITE, ELSEWHERE_ID, state="running", profile="standard",
                        started=now_iso())
    (run_dir / "engine.pid").write_text(f"{proc.pid}\n")


class RequestLog:
    """ASGI: one line per HTTP request in `path` (time, method, path, status), flushed at once."""

    def __init__(self, app, path: Path, label: str):
        self.app, self.path, self.label = app, path, label

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        status = {}

        async def logged(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)
        try:
            await self.app(scope, receive, logged)
        finally:
            with open(self.path, "a") as log:
                log.write(f"{time.strftime('%H:%M:%S')} {self.label} {scope['method']} {scope['path']} "
                          f"{status.get('code', '-')}\n")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="render_kit", description="the P3 console on the fakes, 127.0.0.1 only")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help="default %(default)s")
    p.add_argument("--lan-port", type=int, default=None, help="also serve the LAN shape on 127.0.0.1:PORT")
    p.add_argument("--fixture", default="full", help=f"ui_fixture kind ({', '.join(ui_fixture.KINDS)}) or none")
    p.add_argument("--elsewhere", action="store_true", help="plant a running run this console did not start")
    p.add_argument("--net", default=DEFAULT_NET["cidr"], help="the detected network (default %(default)s; a /22: 192.0.4.0/22, inside ONECLICK-FINAL-1's 192.0.0.0/16 and outside the lab site's 192.0.2.0/24)")
    p.add_argument("--gateway", default=None, help="its gateway (default: the network's first address)")
    p.add_argument("--mac", default=DEFAULT_NET["mac"], help="the gateway's MAC")
    p.add_argument("--no-gateway", action="store_true", help="no gateway: a CIDR-only key")
    p.add_argument("--mode", default=None, help="FAKE_QS: ask | choose | managed | refused | none | garbled | crash")
    p.add_argument("--covered", default=None, help="FAKE_QS_COVERED JSON")
    p.add_argument("--cap", action="store_true", help="FAKE_QS_CAP=1")
    p.add_argument("--onestop", action="store_true", help="FAKE_QS_ONESTOP=1")
    p.add_argument("--widened", default=None, help="FAKE_QS_WIDENED=CIDR[,CIDR]")
    p.add_argument("--finish", action="store_true", help="FAKE_FINISH=1: a confirmed scan is done at once")
    p.add_argument("--ignore-sigint", action="store_true", help="FAKE_IGNORE_SIGINT=1: only the forced kill stops a scan")
    p.add_argument("--late-handler", default=None, metavar="SEC", help="FAKE_LATE_HANDLER: no stage started for SEC")
    p.add_argument("--post-stage", default=None, metavar="SEC",
                   help="FAKE_POST_STAGE: vulns:SEC,between:1,analyse:SEC after the stop (or a STAGE:SEC list)")
    p.add_argument("--estimate", default=None, metavar="SEC", help="FAKE_ESTIMATE_S: the running step's estimate")
    p.add_argument("--keep-root", action="store_true",
                   help="keep the kit's temp folder after the stop (to read requests.log); by default it is removed")
    p.add_argument("--stop-fails", action="store_true",
                   help="a Stop cannot confirm: the slot's child is swapped for a stuck stub (not_stopped, stop_failed)")
    return p


def _seconds(value: str, flag: str, *, positive: bool = False) -> str:
    """A finite number of seconds the fakes can read (float(...)), >= 0, or > 0 with `positive`;
    else exit 2 (an `inf` would hold a fake for good)."""
    import math
    try:
        number = float(value)
    except ValueError:
        number = None
    if number is None or not math.isfinite(number) or number < 0 or (positive and number == 0):
        print(f"render kit: {flag} {value!r}: not a number of seconds", file=sys.stderr)
        raise SystemExit(2)
    return value


def _post_stage(value: str) -> str:
    """--post-stage: a bare SEC is the two post-scan stages and the save gap between them; a
    STAGE:SEC list is passed on as it is, each step checked."""
    if ":" not in value:
        sec = _seconds(value, "--post-stage")
        return f"vulns:{sec},between:1,analyse:{sec}"
    for step in value.split(","):
        name, _, sec = step.rpartition(":")
        if not name:
            print(f"render kit: --post-stage step {step!r}: not STAGE:SEC", file=sys.stderr)
            raise SystemExit(2)
        _seconds(sec, "--post-stage")
    return value


def _knobs(args) -> dict:
    knobs = {"FAKE_QS": args.mode, "FAKE_QS_COVERED": args.covered, "FAKE_QS_WIDENED": args.widened,
             "FAKE_QS_CAP": "1" if args.cap else None, "FAKE_QS_ONESTOP": "1" if args.onestop else None,
             "FAKE_FINISH": "1" if args.finish else None,
             "FAKE_IGNORE_SIGINT": "1" if args.ignore_sigint else None,
             "FAKE_LATE_HANDLER": None if args.late_handler is None else _seconds(args.late_handler, "--late-handler"),
             "FAKE_POST_STAGE": None if args.post_stage is None else _post_stage(args.post_stage),
             "FAKE_ESTIMATE_S": None if args.estimate is None else _seconds(args.estimate, "--estimate", positive=True)}
    return {k: v for k, v in knobs.items() if v is not None}


def _net(args) -> dict:
    import ipaddress
    cidr = str(ipaddress.IPv4Network(args.net))
    if args.no_gateway:
        return {"cidr": cidr, "gateway": None, "mac": ""}
    gateway = args.gateway or str(ipaddress.IPv4Network(cidr).network_address + 1)
    return {"cidr": cidr, "gateway": gateway, "mac": args.mac}


def _term_as_ctrl_c(signum, frame):
    raise KeyboardInterrupt


def _install_fault_dump() -> None:
    """Test hook only (NEXT 573k): RENDER_KIT_FAULTHANDLER=1 makes SIGUSR1 dump every thread's stack to stderr
    (the test's kit.out), so a kit that never reaches its finally says where it is. Off by default."""
    if os.environ.get("RENDER_KIT_FAULTHANDLER"):
        import faulthandler
        faulthandler.register(signal.SIGUSR1, all_threads=True, chain=False)


def main(argv=None) -> int:
    _install_fault_dump()
    args = _parser().parse_args(argv)
    for port in (args.port, args.lan_port):
        if port == REFUSED_PORT:
            print(f"render kit: port {REFUSED_PORT} is the office address's standing exception "
                  "(LAN-8771-EXC): never reused", file=sys.stderr)
            return 2
    if args.lan_port == args.port:
        print("render kit: --lan-port must differ from --port", file=sys.stderr)
        return 2
    import pytest
    from conftest import _fakes_only_install
    _fakes_only_install(pytest.MonkeyPatch())             # the suite's guard: only the fakes may start
    root, runs, sites = make_roots()
    if not args.keep_root:
        atexit.register(remove_root, root)                # NEXT 239: an exit the finally below does not reach
    os.environ["SCAN_RUNS_DIR"], os.environ["SCAN_SITES_DIR"] = str(runs), str(sites)
    kit = build(root, runs, sites, port=args.port, lan_port=args.lan_port,
                fixture=None if args.fixture == "none" else args.fixture, knobs=_knobs(args), net=_net(args))
    # NEXT 265: a plain `kill` (SIGTERM) stops the kit as Ctrl-C does, so the finally below closes its fakes (uvicorn catches
    # TERM, then re-raises it into this handler; the default one would end the process before kit.close()). Set before the
    # try, so a TERM while the kit plants its fakes closes them too (review 2b).
    signal.signal(signal.SIGTERM, _term_as_ctrl_c)
    try:
        for app in kit.apps:
            check_fakes(app, kit.classic, kit.quickstart)
        if args.elsewhere:
            plant_elsewhere(kit)
        if args.stop_fails:
            kit.extra_close.append(install_stop_fails(kit.apps[0].state.manager, kit.tag))
        log = root / "requests.log"
        log.touch()
        servers = []
        for app, port, label in zip(kit.apps, kit.ports, ("loopback", "lan")):
            config = uvicorn.Config(RequestLog(app, log, label), host=HOST, port=port, log_level="warning")
            servers.append(uvicorn.Server(config))
        print(f"render kit: root {root}")
        print(f"render kit: knobs {root / 'knobs.json'} (re-read on every call), network {root / 'net.json'}")
        print(f"render kit: request log {log}")
        print(f"render kit: console http://{HOST}:{args.port}/ui#/scan")
        if args.lan_port is not None:
            print(f"render kit: LAN shape http://{HOST}:{args.lan_port}/ui (any user, password {kit.lan_password})")
        sys.stdout.flush()

        async def serve():
            await asyncio.gather(*(s.serve() for s in servers))
        try:
            asyncio.run(serve())
        except KeyboardInterrupt:                         # Ctrl-C: uvicorn re-raises it once it has stopped
            pass
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.signal(signal.SIGINT, signal.SIG_IGN)   # a second stop never cuts close() short
        print("render kit: closing", flush=True)
        if os.environ.get("RENDER_KIT_CLOSE_GATE"):      # test hook only (tests/test_next265_kit_term.py, NEXT 573k): the
            sys.stdout.flush()                           # close window is an event, never a pause: the kit holds here
            gate = os.environ["RENDER_KIT_CLOSE_GATE"]   # until the test has sent a 2nd stop inside it and opened the gate,
            give_up = time.monotonic() + 120             # however loaded the box is; a test that never opens it cannot hang
            while not os.path.exists(gate) and time.monotonic() < give_up:   # a suite (the exit gate's 120 s give-up)
                time.sleep(0.01)
            if not os.path.exists(gate):                 # one named line, so a stalled test says why close() ran early
                print("render kit: RENDER_KIT_CLOSE_GATE was never opened within 120 s; closing anyway", flush=True)
        kit.close()
        if args.keep_root:
            print(f"render kit: stopped; its folder stays (--keep-root): {root}")
        else:                                             # NEXT 239: no p3-render-kit-* root left behind
            print(f"render kit: stopped; its folder {'removed' if remove_root(root) else 'NOT removed'}: {root}")
        if os.environ.get("RENDER_KIT_EXIT_GATE"):       # test hook only (tests/test_next265_kit_term.py, NEXT 384a MUST-2,
            sys.stdout.flush()                           # NEXT 573): the kit lives on after close() until the test has seen
            gate = os.environ["RENDER_KIT_EXIT_GATE"]    # "stopped" with it alive and the plant dead, so that death is
            give_up = time.monotonic() + 120             # close()'s, never the plant's orphan watch; a test that never
            while not os.path.exists(gate) and time.monotonic() < give_up:   # opens it must not hang a suite, as the
                time.sleep(0.01)                         # fake engine's FAKE_POST_GATE (its 120 s give-up)
            if not os.path.exists(gate):                 # NEXT 573 r1: one named line, so a stalled test says why the kit left
                print("render kit: RENDER_KIT_EXIT_GATE was never opened within 120 s; exiting anyway", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
