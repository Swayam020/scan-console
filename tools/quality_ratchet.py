"""Code-quality ratchet (dev tool; never imported by scanengine or app).

Counts, per file under scanengine/ and app/: ruff E9,F,B findings by rule code, ruff C901
(mccabe complexity: each function above MAX_COMPLEXITY adds one; the gate's COVERAGE text
names the same number) and functions longer than 100 lines (the crude LONG-FUNC gate: an
already-long function can grow without the count changing, and nested functions are counted
separately). `check` (default) exits 1 if any count rises against quality-baseline.json or a
new file has any finding; `--update` only ever lowers the baseline; `--init` writes it fresh.
Runs the venv's ruff binary by subprocess (a dev tool, outside the scan guard). The ratchet
passes ruff --isolated, so the complexity limit is set here as an inline --config and the
repo's own ruff config never changes the counts.
"""
from __future__ import annotations

import argparse
import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

LONG = "LONG-FUNC"
MAX_LINES = 100
SELECT = "E9,F,B"
COMPLEXITY = "C901"
MAX_COMPLEXITY = 15  # mccabe limit; the gate's COVERAGE text must name the same number
DEFAULT_PATHS = ["scanengine", "app"]
BASELINE_NAME = "quality-baseline.json"


def _ruff_bin() -> str:
    beside = Path(sys.executable).parent / "ruff"
    if beside.exists():
        return str(beside)
    found = shutil.which("ruff")
    if not found:
        raise SystemExit("ratchet: ruff not found (uv sync --group dev)")
    return found


def _ruff_counts(root: Path, paths: list[str], select: str = SELECT,
                 config: str | None = None) -> dict[str, dict[str, int]]:
    cmd = [_ruff_bin(), "check", "--isolated", "--select", select,
           "--output-format", "json", "--no-cache"]
    if config:
        # --isolated ignores config files; an explicit --config still applies.
        cmd += ["--config", config]
    proc = subprocess.run(
        [*cmd, *paths],
        cwd=root, capture_output=True, text=True, check=False,
    )
    if proc.returncode not in (0, 1):
        raise SystemExit(f"ratchet: ruff failed (rc {proc.returncode}): {proc.stderr.strip()}")
    out: dict[str, dict[str, int]] = {}
    for item in json.loads(proc.stdout or "[]"):
        rel = Path(item["filename"]).resolve().relative_to(root.resolve()).as_posix()
        rule = item.get("code") or "SYNTAX"
        out.setdefault(rel, {})
        out[rel][rule] = out[rel].get(rule, 0) + 1
    return out


def _long_functions(root: Path, paths: list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for base in paths:
        for py in sorted((root / base).rglob("*.py")):
            try:
                tree = ast.parse(py.read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                continue  # ruff reports E9 for these
            n = sum(
                1 for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.end_lineno - node.lineno + 1 > MAX_LINES
            )
            if n:
                out[py.relative_to(root).as_posix()] = n
    return out


def measure(root: Path, paths: list[str]) -> dict[str, dict[str, int]]:
    result = _ruff_counts(Path(root), paths)
    complexity = _ruff_counts(
        Path(root), paths, COMPLEXITY,
        config=f"lint.mccabe.max-complexity = {MAX_COMPLEXITY}",
    )
    for rel, counts in complexity.items():
        result.setdefault(rel, {}).update(counts)
    for rel, n in _long_functions(Path(root), paths).items():
        result.setdefault(rel, {})[LONG] = n
    return {k: dict(sorted(v.items())) for k, v in sorted(result.items())}


def compare(base: dict, now: dict) -> tuple[list[str], list[str]]:
    """Return (errors, notes). Errors: a count rose or a new file/rule appeared."""
    errors: list[str] = []
    notes: list[str] = []
    for rel in sorted(set(base) | set(now)):
        old, cur = base.get(rel, {}), now.get(rel, {})
        for rule in sorted(set(old) | set(cur)):
            a, b = old.get(rule, 0), cur.get(rule, 0)
            if b > a:
                what = "new file" if rel not in base else "rose"
                errors.append(f"ratchet: FAIL {rel} {rule} {a} -> {b} ({what}; fix it, do not raise the baseline)")
            elif b < a:
                notes.append(f"ratchet: may lower baseline: {rel} {rule} {a} -> {b}")
    return errors, notes


def _lowered(base: dict, now: dict) -> dict:
    out: dict[str, dict[str, int]] = {}
    for rel, rules in base.items():
        kept = {r: min(n, now.get(rel, {}).get(r, 0)) for r, n in rules.items()}
        kept = {r: n for r, n in kept.items() if n > 0}
        if kept:
            out[rel] = kept
    return out


def _write(path: Path, files: dict, paths: list[str]) -> None:
    doc = {"ruff_select": SELECT, "max_function_lines": MAX_LINES, "paths": paths, "files": files}
    path.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")


def _read_baseline(path: Path) -> dict | None:
    """The baseline document, or None after one line naming --init (never raises)."""
    try:
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        print(f"ratchet: no baseline at {path}; run --init")
        return None
    except (OSError, ValueError):
        print(f"ratchet: cannot read baseline {path}; run --init")
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("files"), dict):
        print(f'ratchet: baseline {path} has no "files"; run --init')
        return None
    return doc


def _baseline_paths(doc: dict) -> list[str] | None:
    """The baseline's own "paths" (None when absent or malformed: older baselines)."""
    paths = doc.get("paths")
    if isinstance(paths, list) and all(isinstance(p, str) for p in paths):
        return paths
    return None


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=here)
    ap.add_argument("--baseline", type=Path, default=None)
    ap.add_argument("--paths", nargs="+", default=None)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--update", action="store_true", help="lower the baseline (never raises)")
    mode.add_argument("--init", action="store_true", help="write a fresh baseline from the tree")
    a = ap.parse_args(argv)
    baseline = a.baseline or a.root / BASELINE_NAME
    paths = a.paths if a.paths is not None else DEFAULT_PATHS
    if a.init:
        now = measure(a.root, paths)
        _write(baseline, now, paths)
        print(f"ratchet: baseline written, {sum(map(len, now.values()))} file/rule entries")
        return 0
    doc = _read_baseline(baseline)
    if doc is None:
        return 1
    base_paths = _baseline_paths(doc)
    if a.paths is not None and base_paths is not None and set(a.paths) != set(base_paths):
        print(f"ratchet: --paths {' '.join(a.paths)} differs from the baseline's paths "
              f"{' '.join(base_paths)}; run --init to change paths")
        return 1
    now = measure(a.root, paths)
    base = doc["files"]
    errors, notes = compare(base, now)
    for line in errors + notes:
        print(line)
    if errors:
        return 1
    if a.update:
        _write(baseline, _lowered(base, now), paths)
        print("ratchet: baseline lowered" if notes else "ratchet: baseline unchanged")
    else:
        print("ratchet: ok" + (" (baseline can be lowered: run --update)" if notes else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
