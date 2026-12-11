#!/usr/bin/env python3
"""Stage children of tools/bench_scale.py: each subcommand is one measured stage that needs code of
its own (the stages that are a plain `scan` command run as that command). Each prints one JSON line.

  analysis RUN SITE SITES_ROOT   scanengine.cli._analyse alone, on a run the rebuild already did
  cve      RUN SITE SITES_ROOT   the inventory the vulns step sees, then vulns.run_vulns alone (timed apart)
  report   RUN SITE SITES_ROOT   scanengine.report.generate (what `scan report` calls): HTML, annex, PDFs; with no Chrome the
                                 HTML and annex are done when the print refuses, and that is "html-only"
  console  RUNS_ROOT SITES_ROOT SITE RUN_ID   GET the run's feed and report page through TestClient

Exit 0 only when the stage did what it names.
"""
import json
import sys
import time
from pathlib import Path


def _prepare(run_dir: Path, site_name: str, sites_root: Path):
    from scanengine import cli
    from scanengine.run import RunState
    from scanengine.site import load_site
    site = load_site(site_name, sites_root)
    state = RunState.load(run_dir)
    scope, error = cli.run_scope(site, state)
    if error:
        raise SystemExit(f"scope: {error}")
    return cli, site, state, scope, cli._oui_table()


def analysis(run_dir: Path, site_name: str, sites_root: Path) -> int:
    cli, site, state, scope, table = _prepare(run_dir, site_name, sites_root)
    start = time.perf_counter()
    done = cli._analyse(run_dir, site, scope, table, state.range, state.profile)
    print(json.dumps({"call_seconds": time.perf_counter() - start, "done": done}))
    return 0 if done else 1


def cve(run_dir: Path, site_name: str, sites_root: Path) -> int:
    from scanengine import cdn, inventory, samehost, vulns
    cli, _site, _state, scope, table = _prepare(run_dir, site_name, sites_root)
    devices = samehost.merge(inventory.build(run_dir, table, scope, cdn.load(cli.CONFIG / "cdn.yml")))
    start = time.perf_counter()
    res = vulns.run_vulns(run_dir, devices)
    seconds = time.perf_counter() - start
    print(json.dumps({"call_seconds": seconds, "devices": len(devices), "state": res.state,
                      "reason": res.reason, "counts": res.counts}))
    return 0 if res.state in ("done", "skipped") else 1      # skipped = no knowledge base on this machine; said in the table


def report(run_dir: Path, site_name: str, sites_root: Path) -> int:
    from datetime import datetime
    from scanengine import report as rep
    from scanengine.site import load_site
    site = load_site(site_name, sites_root)
    start = time.perf_counter()
    mode = "html+pdf"
    try:
        rep.generate(run_dir, site, datetime.now().astimezone())
    except rep.PrintError as exc:
        if str(exc) != rep.NO_CHROME:          # a Chrome that failed, hung or left no PDF is a failure, not a missing browser
            raise
        mode = "html-only"
    print(json.dumps({"call_seconds": time.perf_counter() - start, "mode": mode}))
    return 0


def _inventory_ids(run_dir: Path) -> list[str]:
    return [d["id"] for d in json.loads((run_dir / "inventory.json").read_text())]


def console(runs_root: Path, sites_root: Path, site: str, run_id: str) -> int:
    from fastapi.testclient import TestClient
    from app.main import create_app
    ids = _inventory_ids(runs_root / site / run_id)
    if not ids:
        raise SystemExit("inventory.json lists no host: nothing for a page to name")
    client = TestClient(create_app(runs_root, sites_root), base_url="http://127.0.0.1:8765")
    pages = {"run": f"/api/runs/{site}/{run_id}/feed", "report": f"/runs/{site}/{run_id}/report"}
    out, bad = {}, []
    for name, path in pages.items():
        start = time.perf_counter()
        resp = client.get(path)
        seconds = time.perf_counter() - start
        body = resp.text
        named = sum(1 for ip in ids if ip in body)
        out[name] = {"status": resp.status_code, "seconds": seconds, "bytes": len(resp.content),
                     "hosts_named": named}
        if resp.status_code != 200 or named == 0:
            bad.append(name)
    print(json.dumps({"pages": out, "inventory_hosts": len(ids), "seconds": sum(p["seconds"] for p in out.values())}))
    return 1 if bad else 0


def main(argv: list[str]) -> int:
    cmd, args = argv[1], argv[2:]
    if cmd == "console":
        return console(Path(args[0]), Path(args[1]), args[2], args[3])
    return {"analysis": analysis, "cve": cve, "report": report}[cmd](Path(args[0]), args[1], Path(args[2]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
