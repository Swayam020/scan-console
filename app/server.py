"""`scan-console`: run the console in the foreground on this machine.

    uv run scan-console --port 8765            # then open http://127.0.0.1:8765/
    uv run scan-console --lan 192.0.2.83       # a second, read-only instance on the LAN IP

Without `--lan` the host is not configurable: a console that can start a scan listens on the
loopback address only, or anyone on the network could point a scanner at the client's range
(spec §7). `--lan ADDR` starts a *second* process bound to ADDR (the laptop's LAN IP, given on
the command line — never hard-coded) that can only watch; write routes are refused, and a
shared password is required. The loopback instance keeps full control.
"""
import argparse
import sys
from pathlib import Path

import uvicorn

from app.main import DEFAULT_PORT, create_app
from app.security import load_lan_password, lan_password_path, validate_lan_addr
from app.web_analyst import recover_analyst
from scanengine import site as site_module

REPO_ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scan-console",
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
            print(f"scan-console: LAN password missing or unreadable at {lan_password_path()} "
                  "(chmod 600); every request will be 401", file=sys.stderr)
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
    if app.state.manager is not None:       # Task 3: a run whose engine died is not "running"
        for run_id in app.state.manager.recover():
            print(f"marked run {run_id} interrupted: its engine process is gone")
    for run in recover_analyst(args.runs):  # an analyst a dead console left `running` forever
        print(f"marked the analyst of run {run} failed: the console restarted while it worked")
    kind = "read-only LAN " if lan_addr else ""
    print(f"Scan console on http://{bind_host}:{args.port}/ ({kind}sites: {sites_root})")
    uvicorn.run(app, host=bind_host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
