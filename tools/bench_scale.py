#!/usr/bin/env python3
"""Run scale benchmarks and produce markdown table."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from datetime import datetime

try:
    import psutil
except ImportError:
    psutil = None  # fallback to resource.getrusage


def get_peak_rss() -> int:
    """Get peak RSS in bytes."""
    if psutil:
        return psutil.Process().memory_info().rss
    else:
        import resource
        return resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024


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
    run_dir = output_base / f"{size}"
    run_dir.mkdir(parents=True, exist_ok=True)

    # Generate synthetic data
    synth_result = subprocess.run([
        sys.executable, "-m", "tools.synth_run",
        "--addresses", str(size),
        "--mix", str(mix_path),
        "--output", str(run_dir / "raw")
    ], capture_output=True, cwd=str(worktree))

    if synth_result.returncode != 0:
        return {"size": size, "error": synth_result.stderr.decode()}

    # Create minimal site.yml and run state for rebuild
    site_yml = run_dir / "site.yml"
    site_yml.write_text(f"""name: scale-{size}
scope:
  addresses:
    - 10.0.0.0/24
profile: standard
""")

    state_json = run_dir / "state.json"
    state_json.write_text(json.dumps({
        "site": f"scale-{size}",
        "profile": "standard",
        "range": "10.0.0.0/24",
        "start": datetime.now().isoformat()
    }))

    # Run scan rebuild
    start_time = time.time()
    rebuild_result = subprocess.run([
        "scan", "rebuild", str(run_dir),
        "--site", f"scale-{size}"
    ], capture_output=True)
    wall_time = time.time() - start_time

    peak_rss = get_peak_rss()

    # Get output sizes
    raw_size = get_dir_size(run_dir / "raw") if (run_dir / "raw").exists() else 0

    analysis_dir = run_dir / "analysis"
    analysis_size = get_dir_size(analysis_dir) if analysis_dir.exists() else 0

    report_file = run_dir / "report.html"
    report_size = report_file.stat().st_size if report_file.exists() else 0

    return {
        "size": size,
        "wall_time": round(wall_time, 1),
        "peak_rss_mb": round(peak_rss / 1024 / 1024, 1),
        "raw_mb": round(raw_size / 1024 / 1024, 2),
        "analysis_mb": round(analysis_size / 1024 / 1024, 2),
        "report_kb": round(report_size / 1024, 1),
        "rebuild_rc": rebuild_result.returncode
    }


def generate_markdown_table(results: list[dict]) -> str:
    """Generate markdown table from results."""
    header = "| Size | Wall Time (s) | Peak RSS (MB) | Raw Stage (MB) | Analysis (MB) | Report (KB) |"
    sep    = "|------|---------------|---------------|----------------|---------------|-------------|"

    rows = []
    for r in results:
        if "error" in r:
            rows.append(f"| {r['size']} | ERROR | - | - | - | - |")
        else:
            rows.append(f"| {r['size']} | {r['wall_time']} | {r['peak_rss_mb']} | "
                       f"{r['raw_mb']} | {r['analysis_mb']} | {r['report_kb']} |")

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
        print(f"  {size}: {result.get('wall_time', 'ERROR')}s")

    table = generate_markdown_table(results)
    print("\n" + table)

    # Write table to benchmark file
    bench_file = args.output / "benchmark.md"
    bench_file.write_text(f"# Scale Benchmark Results\n\nGenerated: {datetime.now()}\n\n{table}\n")
    print(f"\nSaved to: {bench_file}")


if __name__ == "__main__":
    main()