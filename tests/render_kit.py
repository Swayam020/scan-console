"""tests/render_kit.py: the console the P3 rendered checks run on (P3 Task 5, pinned 13, C2). Not a test
(pytest collects test_*.py only) and not shipped: the wheel packages `scanengine` and `app` only.

    source /data/agentic/tools/env.sh
    UV_PROJECT_ENVIRONMENT=/data/agentic/venvs/scan-console-p3 uv run python tests/render_kit.py --port 8774

It builds the console with `create_app(..., launcher=<fake classic>, quickstart_launcher=<fake quickstart>)`:
the classic launcher starts tests/fake_engine.py, the quickstart launcher tests/fake_quickstart.py, and
nothing else is ever started (tests/conftest.py's fakes-only guard is installed first, as in the suite,
so even a bug here cannot launch the real engine). At boot it checks, by identity, that each console's
manager holds exactly these two launchers, and exits 2 otherwise. It listens on 127.0.0.1 only; port
8771 is refused (LAN-8771-EXC: the office address's standing exception, never reused).

The runs and sites roots are a fresh folder from `tempfile.mkdtemp` (printed at boot), never the
checkout's: the fake's `net-…` sites and run folders land there, and both launchers point the fake's
SCAN_RUNS_DIR and SCAN_SITES_DIR at it. Fixture data (`--fixture`, default `full`) is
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

Every child the kit starts carries the kit's own tag in its env (RENDER_KIT_TAG, a fresh random value per
kit), and a fake's tools inherit it; on the way out the kit kills a recorded tool group only while its
leader carries that tag, so a pid recycled to someone else's group leader is left alone (T6 X NIT-1)."""
import argparse
import asyncio
import json
import os
import secrets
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
    return p


def _knobs(args) -> dict:
    knobs = {"FAKE_QS": args.mode, "FAKE_QS_COVERED": args.covered, "FAKE_QS_WIDENED": args.widened,
             "FAKE_QS_CAP": "1" if args.cap else None, "FAKE_QS_ONESTOP": "1" if args.onestop else None,
             "FAKE_FINISH": "1" if args.finish else None}
    return {k: v for k, v in knobs.items() if v is not None}


def _net(args) -> dict:
    import ipaddress
    cidr = str(ipaddress.IPv4Network(args.net))
    if args.no_gateway:
        return {"cidr": cidr, "gateway": None, "mac": ""}
    gateway = args.gateway or str(ipaddress.IPv4Network(cidr).network_address + 1)
    return {"cidr": cidr, "gateway": gateway, "mac": args.mac}


def main(argv=None) -> int:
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
    os.environ["SCAN_RUNS_DIR"], os.environ["SCAN_SITES_DIR"] = str(runs), str(sites)
    kit = build(root, runs, sites, port=args.port, lan_port=args.lan_port,
                fixture=None if args.fixture == "none" else args.fixture, knobs=_knobs(args), net=_net(args))
    try:
        for app in kit.apps:
            check_fakes(app, kit.classic, kit.quickstart)
        if args.elsewhere:
            plant_elsewhere(kit)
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
        kit.close()
        print(f"render kit: stopped; its folder stays for the request log: {root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
