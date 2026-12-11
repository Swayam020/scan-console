#!/usr/bin/env python3
"""Scale bench: a REAL post-scan pipeline on synthetic data at N hosts, each stage in its own child.

Stages (each a child process; wall time = spawn to reap, peak RSS = os.wait4 ru_maxrss of that child):
  synth     tools.synth_run: the run folder (hosts.json, ports.json, versions.xml, httpx, testssl ...)
  rebuild   `scan rebuild`: versions.json re-derived, CVE lookup, analysis (so it CONTAINS the next two)
  analysis  scanengine.cli._analyse alone, re-run on the rebuilt folder
  cve       vulns.run_vulns alone (the knowledge base on this machine, or "skipped" and said so)
  report    scanengine.report.generate (what `scan report` calls): report.html + annex, then the PDFs. With no
            Chrome the print is refused after the HTML: recorded as "html-only" (the HTML is what was timed);
            any other failure fails the bench
  console   run feed + report page GETs through FastAPI TestClient (status 200 and a host named, or it fails)

Total = synth + rebuild + report + console (analysis and cve re-run parts of rebuild, so are not added).
RSS note: Linux's ru_maxrss for a child includes the parent's size at spawn, so this parent imports only
the stdlib and the table prints the floor (an empty python child). No psutil.
Never touches runs/, sites/ or the network; all work is under --output.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RUN_ID = "20261113_100000"
STAGES = ("synth", "rebuild", "analysis", "cve", "report", "console")
TOTALLED = ("synth", "rebuild", "report", "console")


def run_child(cmd: list[str], cwd: Path, env: dict | None = None) -> dict:
    """Run one child to its end: {rc, seconds, rss_kb, stdout, stderr}. rss_kb is the child's own
    ru_maxrss from os.wait4 (its high-water mark, so the peak, not a sample)."""
    full_env = {**os.environ, **(env or {})}
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = time.perf_counter()
        proc = subprocess.Popen(cmd, cwd=cwd, env=full_env, stdout=out, stderr=err)
        _pid, status, usage = os.wait4(proc.pid, 0)
        seconds = time.perf_counter() - start
        proc.returncode = os.waitstatus_to_exitcode(status)      # reaped here, not by Popen
        out.seek(0)
        err.seek(0)
        return {"rc": proc.returncode, "seconds": seconds, "rss_kb": usage.ru_maxrss,
                "stdout": out.read().decode(errors="replace"), "stderr": err.read().decode(errors="replace")}


def _json_tail(text: str) -> dict:
    """The last JSON object line a stage child printed, or {}."""
    for line in reversed(text.strip().splitlines()):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    return {}


def dir_bytes(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) if path.exists() else 0


def write_site(sites_root: Path, name: str) -> None:
    """A throw-away site that allows all of 10.0.0.0/8 (made-up hosts only), no SIEM, nothing fragile."""
    site = sites_root / name
    site.mkdir(parents=True, exist_ok=True)
    templates = sites_root.parent / "nuclei-templates"       # required key; this bench never runs nuclei
    templates.mkdir(exist_ok=True)
    (site / "site.yml").write_text(f"name: {name}\ndisplay_name: Scale Test\ntimezone: UTC\n"
                                   f"nuclei_templates: {templates}\nreport:\n  org: Test Org\n  footer: Test Footer\n"
                                   f"siem:\n  type: none\n")
    (site / "scope.allow").write_text("10.0.0.0/8\n")
    (site / "scope.deny").write_text("# none\n")
    (site / "scope.fragile").write_text("# none\n")


def write_run_json(run_dir: Path, site: str) -> None:
    (run_dir / "run.json").write_text(json.dumps({
        "schema_version": "1.10", "id": run_dir.name, "range": "10.0.0.0/8", "profile": "standard",
        "started": "2026-11-13T10:00:00+05:30", "scanner_ip": None, "stages": {}, "state": "done", "site": site,
        "tools": {}, "privileged": False, "finished": "2026-11-13T10:10:00+05:30"}, indent=1))


def inventory_hosts(run_dir: Path) -> int:
    """Hosts in the run's inventory.json (what analysis saw); -1 when it is missing or unreadable."""
    try:
        return len(json.loads((run_dir / "inventory.json").read_text()))
    except (OSError, ValueError):
        return -1


def _stage(name: str, child: dict, note: str = "", ok: bool | None = None) -> dict:
    ok = child["rc"] == 0 if ok is None else ok
    return {"stage": name, "ok": ok, "rc": child["rc"], "seconds": child["seconds"], "rss_kb": child["rss_kb"],
            "note": note, "stderr": "" if ok else child["stderr"][-400:]}


def report_stage(child: dict, run_dir: Path) -> dict:
    """The report child's rc 0 says HTML + PDFs (mode html+pdf) or, with no Chrome, HTML + annex only (html-only:
    the print was refused). Either needs report.html on disk; any other child failure is a failed stage."""
    mode = _json_tail(child["stdout"]).get("mode")
    html_made = (run_dir / "report.html").is_file()
    if child["rc"] == 0 and mode == "html+pdf":
        return _stage("report", child, "html+pdf", ok=html_made)
    if child["rc"] == 0 and mode == "html-only":
        return _stage("report", child, "html-only (no Chrome: PDF not made)", ok=html_made)
    return _stage("report", child, "failed", ok=False)


def _note_tail(stage: dict, name: str, info: dict) -> None:
    if name == "console":
        stage["note"] = ", ".join(f"{n} {p['status']} ({p['hosts_named']} hosts named)" for n, p in info.get("pages", {}).items())
        return
    stage["note"] = f"call {info['call_seconds']:.2f}s" if "call_seconds" in info else "no result"
    if name == "cve":
        stage["note"] += f"; {info.get('state', '?')}, {info.get('devices', '?')} devices, {(info.get('counts') or {}).get('matches', '-')} matches, {(info.get('counts') or {}).get('possible', '-')} possible"
        if info.get("reason"):
            stage["note"] += f" ({str(info['reason'])[:60]})"


def run_size(size: int, mix: Path, output: Path, worktree: Path, seed: int) -> dict:
    root = output / str(size)
    shutil.rmtree(root, ignore_errors=True)
    site = f"scale-{size}"
    runs_root, sites_root = root / "runs", root / "sites"
    run_dir = runs_root / site / RUN_ID
    run_dir.mkdir(parents=True)
    write_site(sites_root, site)
    py = sys.executable
    env = {"SCAN_SITES_DIR": str(sites_root), "PATH": f"{Path(py).parent}:{os.environ['PATH']}"}
    stages: list[dict] = []
    result = {"size": size, "stages": stages, "inventory_hosts": None, "report_kb": None}

    def go(name, cmd, note="") -> dict:
        child = run_child(cmd, worktree, env)
        stages.append(report_stage(child, run_dir) if name == "report" else _stage(name, child, note))
        if name in ("analysis", "cve", "console"):
            _note_tail(stages[-1], name, _json_tail(child["stdout"]))
        return child

    go("synth", [py, "-m", "tools.synth_run", "--addresses", str(size), "--mix", str(mix), "--output", str(run_dir),
                 "--seed", str(seed)])
    if not stages[-1]["ok"]:
        return result
    write_run_json(run_dir, site)
    go("rebuild", [py, "-m", "scanengine.cli", "rebuild", str(run_dir), "--site", site], "includes cve + analysis")
    if not stages[-1]["ok"]:
        return result
    result["inventory_hosts"] = inventory_hosts(run_dir)
    if result["inventory_hosts"] != size:        # analysis must have seen every host, or nothing after is a scale number
        stages[-1].update(ok=False, note=f"inventory.json lists {result['inventory_hosts']} hosts, not {size}")
        return result
    args = [str(run_dir), site, str(sites_root)]
    go("analysis", [py, "-m", "tools.bench_stages", "analysis", *args])
    go("cve", [py, "-m", "tools.bench_stages", "cve", *args])
    go("report", [py, "-m", "tools.bench_stages", "report", *args])
    report = run_dir / "report.html"
    result["report_kb"] = round(report.stat().st_size / 1024, 1) if report.is_file() else None
    child = go("console", [py, "-m", "tools.bench_stages", "console", str(runs_root), str(sites_root), site, RUN_ID])
    result.update(raw_mb=round(dir_bytes(run_dir) / 2**20, 2), console=_json_tail(child["stdout"]),
                  seconds_total=sum(s["seconds"] for s in stages if s["stage"] in TOTALLED))
    return result


def stage_of(result: dict, name: str) -> dict | None:
    return next((s for s in result["stages"] if s["stage"] == name), None)


def tables(results: list[dict], floor_kb: int) -> str:
    def cell(r, name, key, fmt):
        s = stage_of(r, name)
        return "-" if s is None else fmt(s[key])
    cols = " | ".join(STAGES)
    secs = [f"| Size | Hosts in inventory | {cols} | Total |", "|" + "---|" * (len(STAGES) + 3)]
    rss = [f"| Size | {cols} |", "|" + "---|" * (len(STAGES) + 1)]
    info = ["| Size | Raw (MB) | report.html (KB) | Notes |", "|---|---|---|---|"]
    for r in results:
        secs.append(f"| {r['size']} | {r['inventory_hosts']} | " + " | ".join(
            cell(r, n, "seconds", lambda v: f"{v:.2f}") for n in STAGES) + f" | {r.get('seconds_total', 0):.2f} |")
        rss.append(f"| {r['size']} | " + " | ".join(cell(r, n, "rss_kb", lambda v: f"{v / 1024:.1f}") for n in STAGES) + " |")
        info.append(f"| {r['size']} | {r.get('raw_mb', '-')} | {r.get('report_kb', '-')} | "
                    + "; ".join(f"{s['stage']}: {s['note']}" for s in r["stages"] if s["note"]) + " |")
    return "\n".join([
        "Wall time (s). Total = synth + rebuild + report + console (analysis and cve re-run parts of rebuild):", *secs, "",
        f"Peak RSS (MB), each child's own ru_maxrss. Floor (an empty python child) = {floor_kb / 1024:.1f} MB:", *rss, "", *info])


def failures(results: list[dict]) -> list[str]:
    return [f"size {r['size']} stage {s['stage']} rc={s['rc']} {s['note']} {s['stderr']}".strip()
            for r in results for s in r["stages"] if not s["ok"]]


def main(argv: list[str] | None = None) -> int:
    worktree = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Run the scale bench")
    parser.add_argument("--sizes", default="100,1000", help="Comma-separated host counts")
    parser.add_argument("--mix", type=Path, default=worktree / "config" / "scale_mix.yml")
    parser.add_argument("--output", type=Path, default=Path("/data/tmp/p11"), help="Work folder (made if missing)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--json", type=Path, help="Also write the raw results here")
    args = parser.parse_args(argv)
    args.output.mkdir(parents=True, exist_ok=True)
    floor = run_child([sys.executable, "-c", "pass"], worktree)["rss_kb"]
    results = []
    for size in (int(s) for s in args.sizes.split(",")):
        print(f"benchmarking {size} hosts ...", file=sys.stderr, flush=True)
        results.append(run_size(size, args.mix, args.output, worktree, args.seed))
    print(tables(results, floor))
    if args.json:
        args.json.write_text(json.dumps({"floor_kb": floor, "results": results}, indent=1))
    bad = failures(results)
    for line in bad:
        print(f"FAILED: {line}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
