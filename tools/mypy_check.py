"""Type-check ratchet for the four safety-critical files (dev tool; never imported by scanengine or app).

Counts mypy errors per file and per error code. `check` (default) exits 1 if any count rises against
mypy-baseline.json, or a file or code not in the baseline appears; `--update` only ever lowers the
baseline; `--init` writes it fresh. The settings come from [tool.mypy] in the root's pyproject.toml
when it has one (top-level `files`, `python_version`, `follow_imports`), else the constants below; the
same values are passed to mypy on the command line, so a tree with no pyproject.toml (the tests'
synthetic trees) is measured the same way. A config edit cannot suppress or drop what is counted:
the tool refuses (rc 1, a named reason) when [tool.mypy] or a matching [[tool.mypy.overrides]]
sets `disable_error_code`, `ignore_errors` or `ignore_missing_imports`, when the effective targets
differ from the baseline's `targets`, or when the baseline has no `targets`. Each run measures with
a fresh temporary mypy cache that it removes afterwards, so a stale or planted cache cannot change
the result. Runs the venv's mypy binary by subprocess (a dev tool, outside the scan guard) in its
own session; on timeout the whole process group is killed. Text output is parsed:
`path:line[:col]: error: message [code]`; notes and the summary are ignored, and an error with no
code is counted as NO-CODE.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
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
SUPPRESSING_KEYS = ("disable_error_code", "ignore_errors", "ignore_missing_imports")
TIMEOUT_S = 300.0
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


def _module_name(target: str) -> str:
    """A target path as the dotted module name an overrides block matches."""
    name = target[:-3] if target.endswith(".py") else target
    return name.replace("\\", ".").replace("/", ".")


def _config_suppressions(root: Path, targets: list[str]) -> list[str]:
    """Named reasons to refuse when [tool.mypy] or a matching [[tool.mypy.overrides]] can hide
    errors for the measured targets. An edit to these keys would otherwise make the gate pass
    vacuously (mypy would report fewer errors without the baseline or the diff saying why)."""
    try:
        doc = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return []
    section = doc.get("tool", {}).get("mypy", {}) if isinstance(doc, dict) else {}
    if not isinstance(section, dict):
        return []
    reasons: list[str] = []
    for key in SUPPRESSING_KEYS:
        if key in section:
            reasons.append(
                f"mypy_check: [tool.mypy] sets {key}, which can hide errors; refusing")
    overrides = section.get("overrides")
    if not isinstance(overrides, list):
        return reasons
    names = [_module_name(t) for t in targets]
    for override in overrides:
        if not isinstance(override, dict):
            continue
        keys = [key for key in SUPPRESSING_KEYS if key in override]
        if not keys:
            continue
        patterns = override.get("module")
        if isinstance(patterns, str):
            patterns = [patterns]
        elif not (isinstance(patterns, list) and all(isinstance(p, str) for p in patterns)):
            patterns = None  # no usable module pattern: fail closed, treat as every target
        if patterns is not None and not any(
                fnmatch.fnmatchcase(name, pat) for name in names for pat in patterns):
            continue
        where = "all targets" if patterns is None else ", ".join(patterns)
        for key in keys:
            reasons.append(
                f"mypy_check: [[tool.mypy.overrides]] ({where}) sets {key}, "
                "which can hide errors; refusing")
    return reasons


def _kill_group(proc: subprocess.Popen) -> None:
    """Kill the process group `proc` leads, then reap it."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        proc.kill()
    try:
        proc.communicate(timeout=5)
    except (subprocess.TimeoutExpired, ValueError):
        pass


def _run_mypy(argv: list[str], root: Path, timeout: float) -> tuple[int, str, str]:
    """Run mypy in its own session; on timeout kill its whole process group (never orphan it)."""
    proc = subprocess.Popen(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        raise SystemExit(
            f"mypy_check: mypy timed out after {timeout:g}s; killed its process group") from None
    return proc.returncode, stdout or "", stderr or ""


def measure(root: Path, targets: list[str], *, python_version: str = DEFAULT_PYTHON_VERSION,
            follow_imports: str = DEFAULT_FOLLOW_IMPORTS,
            timeout: float = TIMEOUT_S) -> dict[str, dict[str, int]]:
    root = Path(root)
    # A fresh cache per run, outside the repo and removed by the tool: an old cache (stale or
    # planted, keyed by path+size+mtime) can never change what check mode measures.
    with tempfile.TemporaryDirectory(prefix="mypy-check-cache-") as cache_dir:
        argv = [
            _mypy_bin(), "--python-version", python_version, "--follow-imports", follow_imports,
            "--no-error-summary", "--show-error-codes", "--no-color-output",
            "--hide-error-context", "--no-pretty", "--cache-dir", cache_dir,
        ]
        config = root / "pyproject.toml"
        if config.is_file():
            argv += ["--config-file", str(config)]
        argv += list(targets)
        returncode, stdout, stderr = _run_mypy(argv, root, timeout)
    # 0 = clean, 1 = errors found (what is measured); 2 = a usage or internal error: never a count
    if returncode not in (0, 1):
        detail = (stderr or stdout).strip()
        raise SystemExit(f"mypy_check: mypy failed (rc {returncode}): {detail}")
    out: dict[str, dict[str, int]] = {}
    for line in stdout.splitlines():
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
    """The baseline's own "targets" (None when absent or malformed: refused by the caller)."""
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
    suppressions = _config_suppressions(a.root, targets)
    if suppressions:
        for line in suppressions:
            print(line)
        return 1
    if a.init:
        now = measure(a.root, targets, python_version=python_version, follow_imports=follow_imports)
        _write(baseline, now, targets, python_version, follow_imports)
        print(f"mypy_check: baseline written, {sum(map(len, now.values()))} file/rule entries")
        return 0
    doc = _read_baseline(baseline)
    if doc is None:
        return 1
    base_targets = _baseline_targets(doc)
    if base_targets is None:
        print(f'mypy_check: baseline {baseline} has no "targets"; run --init')
        return 1
    if set(targets) != set(base_targets):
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
