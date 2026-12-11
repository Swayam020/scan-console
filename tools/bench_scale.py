#!/usr/bin/env python3
"""Run scale benchmarks and produce markdown table."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import resource
from pathlib import Path
from datetime import datetime


def get_rusage_maxrss() -> int:
    """Get peak RSS of children in KB via resource module."""
    # Get the max RSS from children processes (cumulative max, not delta)
    return resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss


def measure_stage_rss(func) -> tuple:
    """Measure RSS before and after a function, return delta in KB."""
    # Reset children stats by getting current value
    start_rss = get_rusage_maxrss()
    result = func()
    end_rss = get_rusage_maxrss()
    # Delta may be negative if peak was earlier, take max of 0 and delta
    delta = max(0, end_rss - start_rss)
    return result, delta


def get_dir_size(path: Path) -> int:
    """Get total size of directory in bytes."""
    total = 0
    if not path.exists():
        return 0
    for entry in path.rglob("*"):
        if entry.is_file():
            total += entry.stat().st_size
    return total


def run_benchmark(size: int, mix_path: Path, output_base: Path, worktree: Path) -> dict:
    """Run one benchmark at given size."""
    site_name = f"scale-{size}"
    run_dir = output_base / f"{size}"
    run_dir.mkdir(parents=True, exist_ok=True)

    # Reset RSS counter before measurement
    resource.setrlimit(resource.RLIMIT_AS, (2**40, 2**40))  # No limit

    # Capture baseline RSS before any work
    baseline_rss_kb = get_rusage_maxrss()

    # Generate synthetic data (flat files in run_dir)
    synth_start = time.time()
    synth_result = subprocess.run([
        sys.executable, "-m", "tools.synth_run",
        "--addresses", str(size),
        "--mix", str(mix_path),
        "--output", str(run_dir)
    ], capture_output=True, cwd=str(worktree))
    synth_time = time.time() - synth_start

    if synth_result.returncode != 0:
        return {"size": size, "error": synth_result.stderr.decode()}

    # Create run.json (RunState.load expects this file in run_dir)
    run_json = run_dir / "run.json"
    run_json.write_text(json.dumps({
        "schema_version": "1.10",
        "id": f"scale-{size}",
        "range": "10.0.0.0/8",
        "profile": "standard",
        "started": "2026-11-13T10:00:00+05:30",
        "scanner_ip": None,
        "stages": {},
        "state": "done",
        "site": site_name,
        "tools": {},
        "privileged": False,
        "finished": "2026-11-13T10:10:00+05:30"
    }, indent=1))

    # RSS after synth (total, not delta)
    synth_rss_kb = max(0, get_rusage_maxrss() - baseline_rss_kb)

    # Stage 1: rebuild with analysis
    rebuild_start = time.time()
    rebuild_result = subprocess.run([
        "scan", "rebuild", str(run_dir),
        "--site", site_name
    ], capture_output=True, cwd=str(worktree))
    rebuild_time = time.time() - rebuild_start
    rebuild_rc = rebuild_result.returncode

    # RSS after rebuild (total peak since start - represents rebuild's contribution)
    rebuild_rss_kb = max(0, get_rusage_maxrss() - baseline_rss_kb)

    # Stage 2: CVE match
    cve_start = time.time()
    cve_result = subprocess.run([
        "scan", "cve-match", str(run_dir)
    ], capture_output=True, cwd=str(worktree))
    cve_time = time.time() - cve_start

    # RSS after CVE
    cve_rss_kb = max(0, get_rusage_maxrss() - baseline_rss_kb)

    # Stage 3: report
    report_start = time.time()
    report_result = subprocess.run([
        "scan", "report", str(run_dir)
    ], capture_output=True, cwd=str(worktree))
    report_time = time.time() - report_start

    # RSS after report
    report_rss_kb = max(0, get_rusage_maxrss() - baseline_rss_kb)

    # Get output sizes
    raw_size = get_dir_size(run_dir)
    analysis_dir = run_dir / "analysis"
    analysis_size = get_dir_size(analysis_dir) if analysis_dir.exists() else 0
    report_file = run_dir / "report.html"
    report_size = report_file.stat().st_size if report_file.exists() else 0

    return {
        "size": size,
        "synth_time": round(synth_time, 1),
        "rebuild_time": round(rebuild_time, 1),
        "cve_time": round(cve_time, 1),
        "report_time": round(report_time, 1),
        "total_time": round(synth_time + rebuild_time + cve_time + report_time, 1),
        "synth_rss_kb": synth_rss_kb,
        "rebuild_rss_kb": rebuild_rss_kb,
        "cve_rss_kb": cve_rss_kb,
        "report_rss_kb": report_rss_kb,
        "raw_mb": round(raw_size / 1024 / 1024, 2),
        "analysis_mb": round(analysis_size / 1024 / 1024, 2),
        "report_kb": round(report_size / 1024, 1),
        "rebuild_rc": rebuild_rc,
        "cve_rc": cve_result.returncode,
        "report_rc": report_result.returncode,
        "rebuild_stderr": rebuild_result.stderr.decode()[:500] if rebuild_rc != 0 else ""
    }


def generate_markdown_table(results: list[dict]) -> str:
    """Generate markdown table from results."""
    header = "| Size | Synth (s) | Rebuild (s) | CVE (s) | Report (s) | Total | Raw (MB) | Analysis (MB) | Report (KB) |"
    sep    = "|------|-----------|-------------|---------|------------|-------|----------|---------------|-------------|"

    rows = []
    for r in results:
        if "error" in r:
            rows.append(f"| {r['size']} | ERROR | - | - | - | - | - | - | - |")
        else:
            rows.append(f"| {r['size']} | {r.get('synth_time', '-')} | {r['rebuild_time']} | {r['cve_time']} | "
                       f"{r['report_time']} | {r['total_time']} | {r['raw_mb']} | {r['analysis_mb']} | {r['report_kb']} |")

    return "\n".join([header, sep] + rows)


def generate_rss_table(results: list[dict]) -> str:
    """Generate RSS breakdown table."""
    header = "| Size | Synth RSS (MB) | Rebuild RSS (MB) | CVE RSS (MB) | Report RSS (MB) |"
    sep    = "|------|----------------|------------------|--------------|-----------------|"

    rows = []
    for r in results:
        if "error" in r:
            rows.append(f"| {r['size']} | ERROR | - | - | - |")
        else:
            rows.append(f"| {r['size']} | {round(r.get('synth_rss_kb', 0)/1024, 1)} | "
                       f"{round(r.get('rebuild_rss_kb', 0)/1024, 1)} | "
                       f"{round(r.get('cve_rss_kb', 0)/1024, 1)} | "
                       f"{round(r.get('report_rss_kb', 0)/1024, 1)} |")

    return "\n".join([header, sep] + rows)


def main():
    parser = argparse.ArgumentParser(description="Run scale benchmarks")
    parser.add_argument("--sizes", default="1000,2500,5000,10000", help="Comma-separated sizes")
    parser.add_argument("--mix", type=Path, default=Path("config/scale_mix.yml"), help="Mix file")
    parser.add_argument("--output", type=Path, default=Path("/data/tmp/p11"), help="Output base")
    parser.add_argument("--worktree", type=Path, default=Path("/data/agentic/worktrees/p11-scale-test"), help="Worktree path")
    args = parser.parse_args()

    sizes = [int(s) for s in args.sizes.split(",")]
    results = []

    for size in sizes:
        print(f"Benchmarking {size} addresses...")
        result = run_benchmark(size, args.mix, args.output, args.worktree)
        results.append(result)
        print(f"  {size}: {result.get('total_time', 'ERROR')}s (synth={result.get('synth_time')}, rebuild={result.get('rebuild_time')}, cve={result.get('cve_time')}, report={result.get('report_time')})")
        print(f"       RSS: synth={round(result.get('synth_rss_kb', 0)/1024, 1)}MB, rebuild={round(result.get('rebuild_rss_kb', 0)/1024, 1)}MB, cve={round(result.get('cve_rss_kb', 0)/1024, 1)}MB")

    print("\n" + "="*60)
    print("TIMING TABLE")
    print("="*60)
    table = generate_markdown_table(results)
    print(table)

    print("\n" + "="*60)
    print("RSS TABLE")
    print("="*60)
    rss_table = generate_rss_table(results)
    print(rss_table)

    # Write tables to benchmark file
    bench_file = args.output / "benchmark.md"
    bench_file.write_text(f"""# Scale Benchmark Results

Generated: {datetime.now()}

## Timing

{table}

## RSS (via resource RUSAGE_CHILDREN)

{rss_table}
""")
    print(f"\nSaved to: {bench_file}")


if __name__ == "__main__":
    main()