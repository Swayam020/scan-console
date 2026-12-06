"""Summarise a coverage JSON report (dev tool; NEXT 605).

Reads the report written by `coverage json` / `pytest --cov-report=json:<path>` and prints
the overall percentage plus the product files (scanengine/ and app/) with the most
uncovered lines: path, statements, missed lines and percent. Stdlib only; never imported by
scanengine or app.

Coverage is off by default (no --cov in pytest addopts), and pyproject sets no data file:
config cannot fall back to a temp dir, and an unset TMPDIR would put the file at / where
two runs would share it. Measure with COVERAGE_FILE under a fresh mktemp -d, then summarise
the JSON written there (pytest-cov honours COVERAGE_FILE, xdist included):

  d=$(mktemp -d) && COVERAGE_FILE="$d/.coverage" python -m pytest --cov \\
      --cov-report=json:"$d/c.json" tests/test_guard.py tests/test_scope.py \\
      && python tools/coverage_summary.py "$d/c.json"

Usage: python tools/coverage_summary.py <coverage.json> [--limit N]
"""
from __future__ import annotations

import argparse
import json
import sys

PRODUCT_ROOTS = ("scanengine", "app")
DEFAULT_LIMIT = 25


def _normalise(path: str) -> str:
    """JSON report paths are relative and forward-slashed; normalise defensively."""
    return path.replace("\\", "/")


def _is_product(path: str) -> bool:
    root = path.split("/", 1)[0]
    return root in PRODUCT_ROOTS


def _rows(files: dict) -> list[tuple[str, int, int, float]]:
    """(path, statements, missed lines, percent) for every product file in the report."""
    rows = []
    for path, entry in files.items():
        norm = _normalise(path)
        if not _is_product(norm):
            continue
        summary = entry.get("summary", {})
        rows.append((
            norm,
            int(summary.get("num_statements", 0)),
            int(summary.get("missing_lines", 0)),
            float(summary.get("percent_covered", 0.0)),
        ))
    return rows


def summarize(report: dict, limit: int = DEFAULT_LIMIT) -> str:
    """The total line, then up to `limit` product files ranked by uncovered lines."""
    totals = report.get("totals", {})
    total_percent = float(totals.get("percent_covered", 0.0))
    statements = int(totals.get("num_statements", 0))
    missed = int(totals.get("missing_lines", 0))
    lines = [f"total: {total_percent:.1f}% ({statements} statements, {missed} missed)"]

    rows = _rows(report.get("files", {}))
    # Most uncovered first; equal counts in path order so the output is deterministic.
    rows.sort(key=lambda row: (-row[2], row[0]))
    shown = rows[:max(0, limit)]
    lines.append(
        f"product files with the most uncovered lines ({len(shown)} of {len(rows)}):"
    )
    if shown:
        lines.extend(
            f"  {path}: {file_statements} statements, {file_missed} missed, {percent:.1f}%"
            for path, file_statements, file_missed, percent in shown
        )
    else:
        lines.append("  (none)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Print total coverage and the product files with the most uncovered lines."
    )
    parser.add_argument("report", help="coverage JSON report (pytest --cov-report=json:PATH)")
    parser.add_argument(
        "--limit", type=int, default=DEFAULT_LIMIT,
        help=f"how many files to list (default {DEFAULT_LIMIT})",
    )
    args = parser.parse_args(argv)

    try:
        with open(args.report, encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"coverage_summary: cannot read {args.report}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(report, dict):
        print(
            f"coverage_summary: {args.report} is not a coverage JSON report "
            "(expected a JSON object)",
            file=sys.stderr,
        )
        return 2

    print(summarize(report, limit=args.limit))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
