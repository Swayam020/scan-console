"""Type-check ratchet for the four safety-critical files (dev tool; never imported by scanengine or app).

Counts mypy errors per file and per error code. `check` (default) exits 1 if any count rises against
mypy-baseline.json, or a file or code not in the baseline appears; `--update` only ever lowers the
baseline; `--init` writes it fresh.

mypy reads no config file. The tool runs it with `--config-file=` and passes the targets,
python_version and follow_imports on the command line, so those three are the only [tool.mypy] keys
it honours. Before measuring, check mode refuses (rc 2, a named reason) when the tree could make
mypy report fewer errors than the baseline:
- [tool.mypy] holds any other key, or any [[tool.mypy.overrides]] block exists;
- mypy.ini, .mypy.ini or a [mypy] section in setup.cfg exists at the root;
- python_version or follow_imports differs from the baseline's recorded values;
- a target is not an existing .py file or package directory inside the root (a leading '-', an
  absolute path, './' or a '..' component is refused), or a target file carries a `# mypy:` comment
  or a `# type: ignore` before its first statement (any spelling: mypy then drops the whole module);
- a .pyi stub file exists anywhere in the tree (mypy prefers the stub over its .py module and
  reports none of that module's errors), except under a dot-directory (an in-repo .venv),
  node_modules or __pycache__, where mypy does not resolve stubs.

The targets go to mypy after `--`, so a target cannot become a mypy option. Each run measures with a
fresh temporary mypy cache that it removes afterwards, so a stale or planted cache cannot change the
result. Runs the venv's mypy binary by subprocess (a dev tool, outside the scan guard) in its own
session; on timeout, SIGINT or SIGTERM the whole mypy process group is killed and the temp cache
removed. Text output is parsed: `path:line[:col]: error: message [code]`; notes and the summary are
ignored, and an error with no code is counted as NO-CODE.
"""
from __future__ import annotations

import argparse
import ast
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
ALLOWED_SECTION_KEYS = frozenset({"files", "python_version", "follow_imports"})
CONFIG_FILES = ("mypy.ini", ".mypy.ini")
SIGNALS = (signal.SIGINT, signal.SIGTERM)
TIMEOUT_S = 300.0
NO_CODE = "NO-CODE"
ERROR_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?:(?P<col>\d+):)? error: (?P<msg>.*?)"
    r"(?:\s+\[(?P<code>[a-z0-9-]+)\])?\s*$"
)
SETUP_CFG_MYPY_RE = re.compile(r"(?m)^\s*\[mypy")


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


def _config_reasons(root: Path) -> list[str]:
    """Named reasons to refuse when the tree carries mypy configuration the tool does not pass on
    the command line: a config file, a [tool.mypy] key other than files/python_version/
    follow_imports, or any [[tool.mypy.overrides]] block. Each can hide errors the baseline counted."""
    reasons: list[str] = []
    for name in CONFIG_FILES:
        if (root / name).is_file():
            reasons.append(
                f"mypy_check: {name} configures mypy; the tool passes every setting on the "
                "command line, so remove it; refusing")
    try:
        setup_text = (root / "setup.cfg").read_text(encoding="utf-8", errors="replace")
    except OSError:
        setup_text = ""
    if SETUP_CFG_MYPY_RE.search(setup_text):
        reasons.append(
            "mypy_check: setup.cfg has a [mypy] section; the tool passes every setting on the "
            "command line, so remove it; refusing")
    try:
        doc = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return reasons
    section = doc.get("tool", {}).get("mypy", {}) if isinstance(doc, dict) else {}
    if not isinstance(section, dict):
        return reasons
    for key in section:
        if key == "overrides":
            reasons.append(
                "mypy_check: [tool.mypy] has an [[tool.mypy.overrides]] block (key: overrides), "
                "which can hide errors; refusing")
        elif key not in ALLOWED_SECTION_KEYS:
            reasons.append(
                f"mypy_check: [tool.mypy] sets {key}; only files, python_version and "
                "follow_imports are passed to mypy, so this could hide errors; refusing")
    return reasons


def _module_ignore_line(source: bytes | str) -> int | None:
    """The line of a `# type: ignore` before the module's first statement, or None. mypy drops the
    whole module for one there, in any spelling CPython's tokenizer accepts (mypy/fastparse.py
    translate_stmt_list compares the type-ignore line with the first statement's). A file that does
    not parse is left to mypy, which then fails closed.

    `source` is the file's bytes, so ast.parse strips a UTF-8 BOM and honours a coding cookie
    exactly as mypy's own decode does (a str with a BOM would not parse, hiding the ignore)."""
    try:
        tree = ast.parse(source, type_comments=True)
    except (SyntaxError, ValueError):
        return None
    if not tree.body or not tree.type_ignores:
        return None
    line = min(ignore.lineno for ignore in tree.type_ignores)
    return line if line < tree.body[0].lineno else None


def _inline_reasons(root: Path, target: str, files: list[Path]) -> list[str]:
    """Named reasons to refuse a target file with an inline mypy config comment (anywhere) or a
    `# type: ignore` before its first statement; both make mypy drop errors the baseline counted."""
    reasons: list[str] = []
    for path in files:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        text = raw.decode("utf-8", errors="replace")
        rel = _relative(root, str(path))
        if "# mypy:" in text:
            reasons.append(
                f"mypy_check: target {target!r} file {rel} carries a '# mypy:' config comment, "
                "which can hide errors; refusing")
            continue
        line = _module_ignore_line(raw)
        if line is not None:
            reasons.append(
                f"mypy_check: target {target!r} file {rel} has a '# type: ignore' on line {line}, "
                "before its first statement, which hides every error in it; refusing")
    return reasons


STUB_SKIP_DIRS = frozenset({"node_modules", "__pycache__"})


def _iter_stub_files(root: Path):
    """Every .pyi under `root`, pruning the directories mypy cannot resolve a stub from: any
    dot-directory (an in-repo .venv, .git) and node_modules or __pycache__."""
    def _fail(exc: OSError) -> None:
        raise exc

    for dirpath, dirnames, filenames in os.walk(root, onerror=_fail):
        dirnames[:] = [d for d in dirnames
                       if not d.startswith(".") and d not in STUB_SKIP_DIRS]
        for name in filenames:
            if name.endswith(".pyi"):
                yield Path(dirpath) / name


def _stub_reasons(root: Path) -> list[str]:
    """Named reasons when the tree carries a .pyi stub: mypy prefers the stub over its .py module
    and then reports none of that module's errors. The rule covers every .pyi under the repo root
    (intended broad: any stub can shadow a module later), except those in dot-directories (an
    in-repo .venv) and node_modules or __pycache__, where mypy does not resolve stubs."""
    try:
        stubs = sorted(path for path in _iter_stub_files(root) if path.is_file())
    except OSError as exc:
        return [f"mypy_check: cannot scan {root} for .pyi stubs ({exc}); refusing"]
    return [
        f"mypy_check: stub {_relative(root, str(path))} stands in for its .py module and hides "
        "its errors; remove it; refusing"
        for path in stubs
    ]


def _target_reasons(root: Path, targets: list[str]) -> list[str]:
    """Named reasons to refuse a target: not a repo-relative existing .py file or package
    directory, starting with '-', or an unsafe inline config comment (see _inline_reasons)."""
    root_resolved = root.resolve()
    reasons: list[str] = []
    for target in targets:
        if target.startswith("-"):
            reasons.append(f"mypy_check: target {target!r} starts with '-'; refusing")
            continue
        if Path(target).is_absolute() or target.startswith("./") or ".." in Path(target).parts:
            reasons.append(f"mypy_check: target {target!r} is not a repo-relative path; refusing")
            continue
        try:
            resolved = (root / target).resolve()
            resolved.relative_to(root_resolved)
        except (OSError, ValueError):
            reasons.append(f"mypy_check: target {target!r} is outside the repo; refusing")
            continue
        if not resolved.exists():
            reasons.append(f"mypy_check: target {target!r} does not exist; refusing")
            continue
        if resolved.is_dir():
            if not (resolved / "__init__.py").is_file():
                reasons.append(
                    f"mypy_check: target {target!r} is a directory but not a package "
                    "(no __init__.py); refusing")
                continue
            files = sorted(resolved.rglob("*.py"))
        elif resolved.is_file() and resolved.suffix == ".py":
            files = [resolved]
        else:
            reasons.append(
                f"mypy_check: target {target!r} is not a .py file or package directory; refusing")
            continue
        reasons.extend(_inline_reasons(root, target, files))
    return reasons


def _settings_vs_baseline(doc: dict, python_version: str, follow_imports: str) -> list[str]:
    """Named reasons when the run's settings differ from the baseline's recorded values."""
    reasons: list[str] = []
    for key, value in (("python_version", python_version), ("follow_imports", follow_imports)):
        recorded = doc.get(key)
        if recorded != value:
            reasons.append(
                f"mypy_check: {key} {value!r} differs from the baseline's {recorded!r}; "
                "run --init to record it, or restore the setting; refusing")
    return reasons


def _relative(root: Path, name: str) -> str:
    """`name` as a repo-relative posix path; an absolute path outside the root is kept as given."""
    try:
        return Path(name).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return Path(name).as_posix()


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


def _install_signal_guard(state: dict) -> dict:
    """Kill the mypy group recorded in `state` on SIGINT/SIGTERM and exit through the caller's
    `finally` (which removes the temp cache). Returns the handlers to restore."""
    old: dict = {}

    def _handler(signum, frame):
        proc = state.get("proc")
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                proc.kill()
        raise SystemExit(128 + signum)

    for sig in SIGNALS:
        old[sig] = signal.signal(sig, _handler)
    return old


def _run_mypy(argv: list[str], root: Path, timeout: float, state: dict) -> tuple[int, str, str]:
    """Run mypy in its own session; on timeout kill its whole process group (never orphan it)."""
    proc = subprocess.Popen(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)
    state["proc"] = proc
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        raise SystemExit(
            f"mypy_check: mypy timed out after {timeout:g}s; killed its process group") from None
    finally:
        state["proc"] = None
    return proc.returncode, stdout or "", stderr or ""


def measure(root: Path, targets: list[str], *, python_version: str = DEFAULT_PYTHON_VERSION,
            follow_imports: str = DEFAULT_FOLLOW_IMPORTS,
            timeout: float = TIMEOUT_S) -> dict[str, dict[str, int]]:
    root = Path(root)
    state: dict = {"proc": None}
    old = _install_signal_guard(state)
    try:
        # A fresh cache per run, outside the repo and removed by the tool: an old cache (stale or
        # planted, keyed by path+size+mtime) can never change what check mode measures.
        with tempfile.TemporaryDirectory(prefix="mypy-check-cache-") as cache_dir:
            argv = [
                _mypy_bin(), "--config-file=", "--python-version", python_version,
                "--follow-imports", follow_imports, "--no-error-summary", "--show-error-codes",
                "--no-color-output", "--hide-error-context", "--no-pretty",
                "--cache-dir", cache_dir, "--",
            ]
            argv += list(targets)
            returncode, stdout, stderr = _run_mypy(argv, root, timeout, state)
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)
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
    ap.add_argument("--timeout", type=float, default=TIMEOUT_S,
                    help="seconds before mypy is killed (the gate keeps a larger hang guard)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--update", action="store_true", help="lower the baseline (never raises)")
    mode.add_argument("--init", action="store_true", help="write a fresh baseline from the tree")
    a = ap.parse_args(argv)
    baseline = a.baseline or a.root / BASELINE_NAME
    cfg_targets, python_version, follow_imports = _settings(a.root)
    targets = a.targets if a.targets is not None else cfg_targets
    reasons = _config_reasons(a.root) + _target_reasons(a.root, targets) + _stub_reasons(a.root)
    if reasons:
        for line in reasons:
            print(line)
        return 2
    if a.init:
        now = measure(a.root, targets, python_version=python_version,
                      follow_imports=follow_imports, timeout=a.timeout)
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
    settings = _settings_vs_baseline(doc, python_version, follow_imports)
    if settings:
        for line in settings:
            print(line)
        return 2
    now = measure(a.root, targets, python_version=python_version,
                  follow_imports=follow_imports, timeout=a.timeout)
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
