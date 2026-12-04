"""`scan-console`: run the console in the foreground on this machine.

    uv run scan-console --port 8765            # then open http://127.0.0.1:8765/
    uv run scan-console --lan 192.0.2.83       # a second, read-only instance on the LAN IP

Without `--lan` the host is not configurable: a console that can start a scan listens on the
loopback address only, or anyone on the network could point a scanner at the client's range
(spec §7). `--lan ADDR` starts a *second* process bound to ADDR (the laptop's LAN IP, given on
the command line — never hard-coded) that can only watch; write routes are refused, and a
shared password is required. The loopback instance keeps full control.

The LAN password travels in HTTP Basic over plain http, so it crosses the LAN in cleartext: anyone
on the same network segment can read it. Use a unique password that is used nowhere else, and keep
this mode for internal, temporary viewing; put HTTPS or a tunnel in front for anything more.
A LAN instance never writes at start-up either: the run and analyst recovery belongs to the
loopback console, which owns the engine and analyst threads.
"""
import argparse
import sys
from pathlib import Path

import uvicorn

from app.main import DEFAULT_PORT, create_app
from app.security import load_lan_password, lan_password_path, validate_lan_addr
from app.web_analyst import recover_analyst
from scanengine import report, site as site_module

REPO_ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"
NO_PRINT_AT_CONSOLE = (f"{report.NO_CHROME}. Every scan started from this console will end with its report stage "
                       "failed and no PDF report; fix this before you start one")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scan-console", allow_abbrev=False,
                                     description="Scan console (loopback by default; "
                                                 "--lan ADDR starts a read-only instance)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="default %(default)s")
    parser.add_argument("--host", default=LOOPBACK,
                        help=f"only {LOOPBACK} is accepted without --lan; default %(default)s")
    parser.add_argument("--lan", metavar="ADDR", default=None,
                        help="bind a second, read-only instance to this IPv4 address")
    parser.add_argument("--runs", type=Path, default=REPO_ROOT / "runs",
                        help="run folders, default <repo>/runs")
    parser.add_argument("--sites", type=Path, default=None,
                        help="site folders, default sites/ or $SCAN_SITES_DIR")
    return parser


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    lan_addr = None
    lan_password = None
    if args.lan is not None:
        try:
            lan_addr = validate_lan_addr(args.lan)
        except ValueError as exc:
            print(f"scan-console: {exc}", file=sys.stderr)
            sys.exit(2)
        if args.host != LOOPBACK:
            print(f"scan-console listens on --lan ADDR or on {LOOPBACK}, not on {args.host}",
                  file=sys.stderr)
            sys.exit(2)
        lan_password = load_lan_password()
        if lan_password is None:
            print(f"scan-console: LAN password missing or unusable at {lan_password_path()} "
                  "(a non-empty file, chmod 600, not a symlink); not starting", file=sys.stderr)
            sys.exit(2)
        bind_host = lan_addr
    elif args.host != LOOPBACK:
        print(f"scan-console listens on {LOOPBACK} only, not on {args.host}: the console starts "
              "scans, so it must not be reachable from the network", file=sys.stderr)
        sys.exit(2)
    else:
        bind_host = LOOPBACK
    sites_root = args.sites if args.sites is not None else site_module.sites_dir()
    app = create_app(Path(args.runs), Path(sites_root), port=args.port,
                     lan_addr=lan_addr, lan_password=lan_password)
    # Recovery rewrites run.json and analyst.status. A read-only LAN instance must not: it does not
    # own the loopback console's engine or analyst threads (_STARTED is per process), so it would
    # mark a live run's analyst failed.
    if lan_addr is None:
        if app.state.manager is not None:   # Task 3: a run whose engine died is not "running"
            for run_id in app.state.manager.recover():
                print(f"marked run {run_id} interrupted: its engine process is gone")
        for run in recover_analyst(args.runs):  # an analyst a dead console left `running` forever
            print(f"marked the analyst of run {run} failed: the console restarted while it worked")
        print(f"Scan console on http://{bind_host}:{args.port}/ (sites: {sites_root})")
        if report.find_chrome() is None:            # NEXT 438: before the first scan, not 13 minutes into it
            print(f"scan-console: WARNING: {NO_PRINT_AT_CONSOLE}", file=sys.stderr)
    else:
        print(f"Scan console on http://{bind_host}:{args.port}/ "
              f"(read-only LAN, sites: {sites_root})")
        print("scan-console: the LAN password is sent in cleartext (HTTP Basic over plain http); "
              "use a unique password used nowhere else, and HTTPS or a tunnel for anything more")
    uvicorn.run(app, host=bind_host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
