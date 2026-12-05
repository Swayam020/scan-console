"""Type-check ratchet for the four safety-critical files (dev tool; never imported by scanengine or app).

Counts mypy errors per file and per error code. `check` (default) exits 1 if any count rises against
mypy-baseline.json, or a file or code not in the baseline appears; `--update` only ever lowers the
baseline; `--init` writes it fresh. The settings come from [tool.mypy] in the root's pyproject.toml
when it has one (top-level `files`, `python_version`, `follow_imports`), else the constants below; the
same values are passed to mypy on the command line, so a tree with no pyproject.toml (the tests'
synthetic trees) is measured the same way and a config edit cannot silently change what is counted
without the baseline check noticing. Runs the venv's mypy binary by subprocess (a dev tool, outside
the scan guard). Text output is parsed: `path:line[:col]: error: message [code]`; notes and the
summary are ignored, and an error with no code is counted as NO-CODE.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

BASELINE_NAME = "mypy-baseline.json"
DEFAULT_TARGETS = [
    "scanengine/guard.py",
    "scanengine/pipeline.py",
    "scanengine/cli.py",
    "app/manager.py",
]
DEFAULT_PYTHON_VERSION = "3.13"
DEFAULT_FOLLOW_IMPORTS = "silent"
NO_CODE = "NO-CODE"
ERROR_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?:(?P<col>\d+):)? error: (?P<msg>.*?)"
    r"(?:\s+\[(?P<code>[a-z0-9-]+)\])?\s*$"
)


def _mypy_bin() -> str:
    beside = Path(sys.executable).parent / "mypy"
    if beside.exists():
        return str(beside)
    found = shutil.which("mypy")
    if not found:
        raise SystemExit("mypy_check: mypy not found (uv sync --group dev)")
    return found


def _settings(root: Path) -> tuple[list[str], str, str]:
    """(targets, python_version, follow_imports) from [tool.mypy] in <root>/pyproject.toml, or the
    defaults for a tree without one. Values of the wrong shape fall back to the default."""
    try:
        doc = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        doc = {}
    section = doc.get("tool", {}).get("mypy", {}) if isinstance(doc, dict) else {}
    if not isinstance(section, dict):
        section = {}
    targets = section.get("files")
    if not (isinstance(targets, list) and targets and all(isinstance(t, str) for t in targets)):
        targets = DEFAULT_TARGETS
    python_version = section.get("python_version")
    follow_imports = section.get("follow_imports")
    return (
        list(targets),
        python_version if isinstance(python_version, str) else DEFAULT_PYTHON_VERSION,
        follow_imports if isinstance(follow_imports, str) else DEFAULT_FOLLOW_IMPORTS,
    )


def _relative(root: Path, name: str) -> str:
    """`name` as a repo-relative posix path; an absolute path outside the root is kept as given."""
    try:
        return Path(name).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return Path(name).as_posix()


def measure(root: Path, targets: list[str], *, python_version: str = DEFAULT_PYTHON_VERSION,
            follow_imports: str = DEFAULT_FOLLOW_IMPORTS) -> dict[str, dict[str, int]]:
    root = Path(root)
    argv = [
        _mypy_bin(), "--python-version", python_version, "--follow-imports", follow_imports,
        "--no-error-summary", "--show-error-codes", "--no-color-output", "--hide-error-context",
        "--no-pretty", "--cache-dir", str(root / ".mypy_cache"),
    ]
    config = root / "pyproject.toml"
    if config.is_file():
        argv += ["--config-file", str(config)]
    argv += list(targets)
    proc = subprocess.run(argv, cwd=root, capture_output=True, text=True, check=False)
    # 0 = clean, 1 = errors found (what is measured); 2 = a usage or internal error: never a count
    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout).strip()
        raise SystemExit(f"mypy_check: mypy failed (rc {proc.returncode}): {detail}")
    out: dict[str, dict[str, int]] = {}
    for line in proc.stdout.splitlines():
        m = ERROR_RE.match(line)
        if not m:
            continue
        rel = _relative(root, m.group("file"))
        code = m.group("code") or NO_CODE
        out.setdefault(rel, {})
        out[rel][code] = out[rel].get(code, 0) + 1
    return {k: dict(sorted(v.items())) for k, v in sorted(out.items())}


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
                errors.append(f"mypy_check: FAIL {rel} {rule} {a} -> {b} ({what}; fix it, do not raise the baseline)")
            elif b < a:
                notes.append(f"mypy_check: may lower baseline: {rel} {rule} {a} -> {b}")
    return errors, notes


def _lowered(base: dict, now: dict) -> dict:
    out: dict[str, dict[str, int]] = {}
    for rel, rules in base.items():
        kept = {r: min(n, now.get(rel, {}).get(r, 0)) for r, n in rules.items()}
        kept = {r: n for r, n in kept.items() if n > 0}
        if kept:
            out[rel] = kept
    return out


def _write(path: Path, files: dict, targets: list[str], python_version: str, follow_imports: str) -> None:
    doc = {"python_version": python_version, "follow_imports": follow_imports,
           "targets": targets, "files": files}
    path.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")


def _read_baseline(path: Path) -> dict | None:
    """The baseline document, or None after one line naming --init (never raises)."""
    try:
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        print(f"mypy_check: no baseline at {path}; run --init")
        return None
    except (OSError, ValueError):
        print(f"mypy_check: cannot read baseline {path}; run --init")
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("files"), dict):
        print(f'mypy_check: baseline {path} has no "files"; run --init')
        return None
    return doc


def _baseline_targets(doc: dict) -> list[str] | None:
    """The baseline's own "targets" (None when absent or malformed: older baselines)."""
    targets = doc.get("targets")
    if isinstance(targets, list) and all(isinstance(t, str) for t in targets):
        return targets
    return None


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=here)
    ap.add_argument("--baseline", type=Path, default=None)
    ap.add_argument("--targets", nargs="+", default=None)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--update", action="store_true", help="lower the baseline (never raises)")
    mode.add_argument("--init", action="store_true", help="write a fresh baseline from the tree")
    a = ap.parse_args(argv)
    baseline = a.baseline or a.root / BASELINE_NAME
    cfg_targets, python_version, follow_imports = _settings(a.root)
    targets = a.targets if a.targets is not None else cfg_targets
    if a.init:
        now = measure(a.root, targets, python_version=python_version, follow_imports=follow_imports)
        _write(baseline, now, targets, python_version, follow_imports)
        print(f"mypy_check: baseline written, {sum(map(len, now.values()))} file/rule entries")
        return 0
    doc = _read_baseline(baseline)
    if doc is None:
        return 1
    base_targets = _baseline_targets(doc)
    if base_targets is not None and set(targets) != set(base_targets):
        print(f"mypy_check: --targets {' '.join(targets)} differs from the baseline's targets "
              f"{' '.join(base_targets)}; run --init to change targets")
        return 1
    now = measure(a.root, targets, python_version=python_version, follow_imports=follow_imports)
    base = doc["files"]
    errors, notes = compare(base, now)
    for line in errors + notes:
        print(line)
    if errors:
        return 1
    if a.update:
        _write(baseline, _lowered(base, now), targets, python_version, follow_imports)
        print("mypy_check: baseline lowered" if notes else "mypy_check: baseline unchanged")
    else:
        print("mypy_check: ok" + (" (baseline can be lowered: run --update)" if notes else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
