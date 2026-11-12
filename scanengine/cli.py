"""scan: command line for the engine.

  scan run --range CIDR --profile quick|standard|full [--stages a,b] [--no-baseline]
  scan rebuild RUN_DIR                re-run inventory/rules/diff on existing raw files
  scan import-harness DIR --range CIDR --scanner-ip IP --started ISO [--oui CSV]
  scan tools                          which tools are installed / privileged
  scan update-oui                     download the IEEE OUI registry

Exit codes: 0 the run finished, 1 a stage failed or the run stopped, 2 the request was refused.
"""
import argparse
import json
import os
import shutil
import signal
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

import yaml

from scanengine import baseline, oui, tools
from scanengine.analyse import analyse
from scanengine.grammar import Ctx
from scanengine.guard import Guard
from scanengine.pipeline import STAGE_ORDER, run_pipeline
from scanengine.run import RunState, StageState, local_ips, new_run_dir, now_iso, scanner_ip_for
from scanengine.scope import Scope
from scanengine.stages import StageContext, discover, ports, versions
from scanengine.wazuh import SshRunner

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config"
RUNS = ROOT / "runs"
TEMPLATES = Path.home() / "nuclei-templates"
HARNESS_FILES = ("discover.xml", "ports.xml", "versions.xml", "nuclei.jsonl", "wazuh_agents.txt")


def summary(run_dir: Path) -> str:
    inv, fin = run_dir / "inventory.json", run_dir / "findings.json"
    if not inv.exists() or not fin.exists():
        return f"run {run_dir.name}: analysis produced no inventory (see run.json)"
    devices = json.loads(inv.read_text())
    findings = json.loads(fin.read_text())
    agented = [d for d in devices if d["wazuh"]]
    coverage = (" · Wazuh agents not checked" if any(not d.get("wazuh_checked", True) for d in devices)
                else f" · with Wazuh agent {len(agented)} devices"
                     f" / {sum(len(d['ips']) for d in agented)} addresses")
    lines = [f"run {run_dir.name}: addresses {sum(len(d['ips']) for d in devices)} · devices {len(devices)}"
             + coverage]
    for f in findings["findings"]:
        lines.append(f"  [{f['severity']:<6}] {f['title']}: "
                     + ", ".join(d["id"] + (f" ({d['name']})" if d["name"] else "") for d in f["devices"]))
    lines += [f"  rule error: {e}" for e in findings["rule_errors"]]
    return "\n".join(lines)


def exit_code(state: RunState) -> int:
    """A stopped run, or one with any failed stage, is a failure for the caller."""
    if state.state == "stopped" or any(s.state == "failed" for s in state.stages.values()):
        return 1
    return 0


def cmd_run(args) -> int:
    scope = Scope.load(CONFIG)
    profiles = yaml.safe_load((CONFIG / "profiles.yml").read_text())
    profile = profiles[args.profile]
    selected = args.stages.split(",") if args.stages else profile["stages"]
    unknown = sorted(set(selected) - set(STAGE_ORDER))
    if unknown:
        print(f"unknown stage {unknown[0]!r}; choose from {', '.join(STAGE_ORDER)}", file=sys.stderr)
        return 2
    mine = local_ips()
    try:
        targets = scope.hosts(args.range, exclude=mine)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if not targets:
        print("no in-scope addresses in that range", file=sys.stderr)
        return 2
    window = baseline.path()
    if not args.no_baseline and (not window.parent.is_dir() or not os.access(window.parent, os.W_OK)):
        # a scan without its baseline window looks like an incident, so refuse before starting
        print(f"baseline file {window} is not writable; fix it or pass --no-baseline", file=sys.stderr)
        return 2
    infos = tools.inventory()
    run_dir = new_run_dir(RUNS, datetime.now())
    state = RunState(id=run_dir.name, range=args.range, profile=args.profile, started=now_iso(),
                     scanner_ip=scanner_ip_for(targets[0]), privileged=infos["nmap"].privileged,
                     stages={s: StageState() for s in STAGE_ORDER if s in selected} | {"analyse": StageState()})
    state.save(run_dir)
    guard = Guard(Ctx(scope, run_dir, TEMPLATES), RUNS / "audit.jsonl", tools.paths(infos))
    ctx = StageContext(run_dir=run_dir, target_range=args.range, scope=scope, guard=guard,
                       profile=profile, local_ips=mine, read_neigh=discover.read_neigh,
                       started=state.started, scanner_ip=state.scanner_ip, config_dir=CONFIG,
                       wazuh=SshRunner() if "wazuh" in selected else None)
    if not args.no_baseline:
        baseline.append_start(state.id, state.scanner_ip, args.range, args.profile, state.started)
    signal.signal(signal.SIGINT, lambda *_: guard.stop())
    state = run_pipeline(state, ctx, oui.load_oui())
    if not args.no_baseline:
        baseline.mark_end(state.id, state.finished)
    for name, s in state.stages.items():
        print(f"{name:<9} {s.state:<8} {s.reason or ''} {s.counts or ''}")
    print(summary(run_dir))
    return exit_code(state)


def cmd_rebuild(args) -> int:
    run_dir = Path(args.run_dir)
    state = RunState.load(run_dir)
    analyse(run_dir, CONFIG, Scope.load(CONFIG), oui.load_oui(), state.range, state.profile)
    print(summary(run_dir))
    return 0 if (run_dir / "inventory.json").exists() else 1


def cmd_import(args) -> int:
    src = Path(args.harness_run)
    run_dir = new_run_dir(RUNS, datetime.now())
    for name in HARNESS_FILES:
        if (src / name).exists():
            shutil.copy(src / name, run_dir / name)
    hosts = [{"ip": h["ip"], "mac": h.get("mac", ""), "seen_by": h.get("seen_by", "")}
             for h in json.loads((src / "hosts.json").read_text())]
    (run_dir / "hosts.json").write_text(json.dumps(hosts, indent=1))
    if (run_dir / "ports.xml").exists():
        ports.derive(run_dir)
    if (run_dir / "versions.xml").exists():
        versions.derive(run_dir)
    RunState(id=run_dir.name, range=args.range, profile="imported", started=args.started,
             scanner_ip=args.scanner_ip, privileged=False, stages={}, state="done",
             finished=args.started).save(run_dir)
    table = oui.load_oui(Path(args.oui)) if args.oui else oui.load_oui()
    analyse(run_dir, CONFIG, Scope.load(CONFIG), table, args.range, "imported")
    print(summary(run_dir))
    return 0 if (run_dir / "inventory.json").exists() else 1


def cmd_tools(args) -> int:
    for name, info in tools.inventory().items():
        print(f"{name:<10} {'yes' if info.path else 'MISSING':<8} "
              f"{'privileged' if info.privileged else '':<11} {info.path or ''}")
    return 0


def cmd_update_oui(args) -> int:
    oui.DEFAULT_OUI.parent.mkdir(parents=True, exist_ok=True)
    tmp = oui.DEFAULT_OUI.with_suffix(".tmp")
    with urllib.request.urlopen(oui.OUI_URL, timeout=60) as resp:
        tmp.write_bytes(resp.read())
    if not tmp.read_text(encoding="utf-8", errors="replace").startswith("Registry,Assignment"):
        tmp.unlink()
        print("download did not look like the IEEE OUI csv; kept the old file", file=sys.stderr)
        return 1
    os.replace(tmp, oui.DEFAULT_OUI)
    print(f"{len(oui.load_oui())} vendors -> {oui.DEFAULT_OUI}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scan", description="Deterministic, scope-guarded network scan engine")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--range", required=True)
    r.add_argument("--profile", choices=("quick", "standard", "full"), default="quick")
    r.add_argument("--stages")
    r.add_argument("--no-baseline", action="store_true")
    r.set_defaults(func=cmd_run)
    b = sub.add_parser("rebuild")
    b.add_argument("run_dir")
    b.set_defaults(func=cmd_rebuild)
    i = sub.add_parser("import-harness")
    i.add_argument("harness_run")
    i.add_argument("--range", required=True)
    i.add_argument("--scanner-ip", required=True)
    i.add_argument("--started", required=True)
    i.add_argument("--oui")
    i.set_defaults(func=cmd_import)
    sub.add_parser("tools").set_defaults(func=cmd_tools)
    sub.add_parser("update-oui").set_defaults(func=cmd_update_oui)
    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:        # bad scope line, unreadable run folder, failed download
        print(f"scan: {exc}", file=sys.stderr)  # a message and exit 2, never a traceback
        return 2


if __name__ == "__main__":
    sys.exit(main())
