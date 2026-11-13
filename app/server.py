"""`scan-console`: run the console in the foreground on this machine.

    uv run scan-console --port 8765            # then open http://127.0.0.1:8765/

The host is not configurable: a console that can start a scan listens on the loopback address
only, or anyone on the network could point a scanner at the client's range (spec §7)."""
import argparse
import sys
from pathlib import Path

import uvicorn

from app.main import DEFAULT_PORT, create_app
from app.web_analyst import recover_analyst
from scanengine import site as site_module

REPO_ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scan-console",
                                     description="Scan console (listens on 127.0.0.1 only)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="default %(default)s")
    parser.add_argument("--host", default=LOOPBACK,
                        help=f"only {LOOPBACK} is accepted; default %(default)s")
    parser.add_argument("--runs", type=Path, default=REPO_ROOT / "runs",
                        help="run folders, default <repo>/runs")
    parser.add_argument("--sites", type=Path, default=None,
                        help="site folders, default sites/ or $SCAN_SITES_DIR")
    return parser


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    if args.host != LOOPBACK:
        print(f"scan-console listens on {LOOPBACK} only, not on {args.host}: the console starts "
              "scans, so it must not be reachable from the network", file=sys.stderr)
        sys.exit(2)
    sites_root = args.sites if args.sites is not None else site_module.sites_dir()
    app = create_app(Path(args.runs), Path(sites_root), port=args.port)
    if app.state.manager is not None:       # Task 3: a run whose engine died is not "running"
        for run_id in app.state.manager.recover():
            print(f"marked run {run_id} interrupted: its engine process is gone")
    for run in recover_analyst(args.runs):  # an analyst a dead console left `running` forever
        print(f"marked the analyst of run {run} failed: the console restarted while it worked")
    print(f"Scan console on http://{args.host}:{args.port}/ (sites: {sites_root})")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
