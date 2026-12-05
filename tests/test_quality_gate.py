"""Gate: the tree must pass the code-quality ratchet (tools/quality_ratchet.py, check mode).

The gate covers scanengine/ and app/ only: ruff E9/F/B findings and LONG-FUNC (any function
longer than 100 lines). tests/ and every other folder are NOT covered. The ratchet compares
against quality-baseline.json: a new file/rule or a risen count fails the suite; a fall only
prints "may lower baseline", which this gate reports as a pytest warning naming every
lowerable entry. The warning is never a failure: two branches lowering different entries
must not turn each other red.
"""
import json
import re
import subprocess
import sys
import warnings
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RATCHET = REPO_ROOT / "tools" / "quality_ratchet.py"
TIMEOUT_S = 60
LOWERABLE = "ratchet: may lower baseline:"
COVERAGE = (
    "the gate covers scanengine/ and app/ only: ruff E9/F/B findings, ruff C901 "
    "(functions with mccabe complexity above 15) and LONG-FUNC "
    "(any function longer than 100 lines); tests/ and every other folder are NOT covered"
)


def _lowerable_entries(stdout):
    """The entries named by the ratchet's "may lower baseline" lines (prefix dropped)."""
    entries = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith(LOWERABLE):
            entry = line[len(LOWERABLE):].strip()
            if entry:
                entries.append(entry)
    return entries


def _warn_if_lowerable(stdout):
    """Name every lowerable baseline entry in a pytest warning; never fails the gate."""
    entries = _lowerable_entries(stdout)
    if entries:
        warnings.warn(
            "quality gate: the baseline can be lowered "
            "(run tools/quality_ratchet.py --update): " + "; ".join(entries),
            stacklevel=2,
        )
    return entries


def test_lowerable_entries_become_a_warning():
    stdout = (
        "ratchet: may lower baseline: app/a.py LONG-FUNC 2 -> 1\n"
        "ratchet: may lower baseline: scanengine/b.py B904 3 -> 2\n"
        "ratchet: ok (baseline can be lowered: run --update)\n"
    )
    with pytest.warns(UserWarning) as caught:
        entries = _warn_if_lowerable(stdout)
    assert entries == [
        "app/a.py LONG-FUNC 2 -> 1",
        "scanengine/b.py B904 3 -> 2",
    ]
    message = "\n".join(str(w.message) for w in caught)
    assert "app/a.py LONG-FUNC 2 -> 1" in message
    assert "scanengine/b.py B904 3 -> 2" in message


def test_ok_without_lowerable_entries_does_not_warn():
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert _warn_if_lowerable("") == []
        assert _warn_if_lowerable("ratchet: ok\n") == []
    assert caught == []


def test_gate_failure_names_the_nonzero_exit(tmp_path, monkeypatch):
    """A missing baseline exits 1: the failure must say the ratchet exited nonzero, not why."""
    (tmp_path / "scanengine").mkdir()
    (tmp_path / "app").mkdir()
    (tmp_path / "scanengine" / "a.py").write_text("x = 1\n")
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", tmp_path)
    with pytest.raises(AssertionError) as caught:
        test_quality_ratchet_gate(tmp_path)
    assert ("the ratchet exited nonzero "
            "(a finding, missing ruff or baseline, or bad arguments)") in str(caught.value)


def test_quality_ratchet_gate(tmp_path):
    """Run the ratchet in check mode and fail the suite on a nonzero exit.

    Check mode is the tool's default (it takes no positional "check" argument). The explicit
    --paths pin the coverage above: the ratchet refuses when they differ from the baseline's
    paths. The subprocess runs in tmp_path, never the caller's cwd, so the gate cannot depend
    on where pytest was started; it makes no network call.
    """
    argv = [sys.executable, str(RATCHET), "--root", str(REPO_ROOT),
            "--paths", "scanengine", "app"]
    try:
        proc = subprocess.run(argv, cwd=tmp_path, capture_output=True, text=True,
                              timeout=TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"quality gate: {' '.join(argv)} did not finish within {TIMEOUT_S}s; {COVERAGE}. "
            "A hang means the gate cannot run; nothing was asserted."
        )
    except OSError as exc:
        pytest.fail(f"quality gate: could not start {' '.join(argv)}: {exc!r}; {COVERAGE}.")
    assert proc.returncode == 0, (
        f"quality gate failed (rc {proc.returncode}): the ratchet exited nonzero "
        f"(a finding, missing ruff or baseline, or bad arguments); {COVERAGE}.\n"
        f"command: {' '.join(argv)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
    _warn_if_lowerable(proc.stdout)


# --- broad-except ratchet ---------------------------------------------------------------------------------------------
# A catch-all (`except Exception:` or a bare `except:`) that does not carry a `# broad: <reason>` on its
# line is unexamined. This ratchet freezes their count per file at tests/except_baseline.json: a rise
# fails with the file and the offending line numbers; a fall only prints "lower the baseline" (a warning,
# never a failure, so two branches lowering different entries cannot redden each other).

EXCEPT_BASELINE = REPO_ROOT / "tests" / "except_baseline.json"
EXCEPT_PATHS = ("scanengine", "app")
EXCEPT_LINE = re.compile(r"^\s*except\s*(?:Exception\b|:)")
BROAD_MARK = re.compile(r"#.*\bbroad:\s*\S")  # `# broad: reason`, or `...; broad: reason` after a noqa


def _unannotated_broad_excepts(root, paths):
    """path -> sorted line numbers of catch-all excepts with no `# broad: <reason>` on the line."""
    found = {}
    for base in paths:
        for py in sorted((Path(root) / base).rglob("*.py")):
            try:
                text = py.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if EXCEPT_LINE.match(line) and not BROAD_MARK.search(line):
                    found.setdefault(py.relative_to(root).as_posix(), []).append(n)
    return found


def _except_ratchet_errors(base, now):
    """(errors, notes): a rise names the file and its current unannotated lines; a fall is lowerable."""
    errors, notes = [], []
    for rel in sorted(set(base) | set(now)):
        old, cur = base.get(rel, 0), len(now.get(rel, []))
        if cur > old:
            where = ", ".join(str(n) for n in now[rel])
            errors.append(
                f"except ratchet: FAIL {rel} {old} -> {cur}: an unexamined catch-all at line(s) "
                f"{where}; narrow it or add `# broad: <reason>`")
        elif cur < old:
            notes.append(f"except ratchet: lower the baseline: {rel} {old} -> {cur}")
    return errors, notes


def test_except_ratchet_unit(tmp_path):
    """The counter sees only unannotated `except Exception` / bare `except:`; a rise names line numbers."""
    (tmp_path / "scanengine").mkdir()
    (tmp_path / "scanengine" / "a.py").write_text(
        "try:\n    x()\nexcept Exception:\n    pass\n"                       # line 3: counted
        "try:\n    y()\nexcept Exception:  # broad: this fallback is deliberate\n    pass\n"
        "try:\n    z()\nexcept:\n    pass\n"                                 # line 11: counted
        "try:\n    w()\nexcept (OSError, ValueError):\n    pass\n"           # named: not counted
        "try:\n    v()\nexcept ExceptionGroup:\n    pass\n"                  # not a catch-all
        "try:\n    u()\nexcept Exception as exc:  # noqa: BLE001 — broad: logged then raised\n"
        "    raise\n",
        encoding="utf-8",
    )
    found = _unannotated_broad_excepts(tmp_path, ("scanengine",))
    assert found == {"scanengine/a.py": [3, 11]}

    errors, notes = _except_ratchet_errors({"scanengine/a.py": 1}, found)
    assert not notes
    assert any("scanengine/a.py" in e and "3, 11" in e for e in errors)

    errors, notes = _except_ratchet_errors({"scanengine/a.py": 5}, found)
    assert not errors
    assert any("lower the baseline" in n and "scanengine/a.py" in n for n in notes)


def test_except_ratchet_gate():
    """No unannotated catch-all may rise above tests/except_baseline.json (a fall warns, never fails)."""
    assert EXCEPT_BASELINE.is_file(), (
        f"except ratchet: no baseline at {EXCEPT_BASELINE}; "
        "write it from the counts at the base sha")
    try:
        doc = json.loads(EXCEPT_BASELINE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        pytest.fail(f"except ratchet: cannot read {EXCEPT_BASELINE}: {exc!r}")
    assert isinstance(doc.get("files"), dict), (
        f'except ratchet: {EXCEPT_BASELINE} has no "files" mapping')
    base = doc["files"]
    now = _unannotated_broad_excepts(REPO_ROOT, tuple(doc.get("paths", EXCEPT_PATHS)))
    errors, notes = _except_ratchet_errors(base, now)
    if notes:
        warnings.warn("except ratchet: " + "; ".join(notes), stacklevel=2)
    assert not errors, "\n".join(errors)
