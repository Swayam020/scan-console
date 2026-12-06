"""Gate: the tree must pass the code-quality ratchet (tools/quality_ratchet.py, check mode).

The gate covers scanengine/ and app/ only: ruff E9/F/B findings and LONG-FUNC (any function
longer than 100 lines). tests/ and every other folder are NOT covered. The ratchet compares
against quality-baseline.json: a new file/rule or a risen count fails the suite; a fall only
prints "may lower baseline", which this gate reports as a pytest warning naming every
lowerable entry. The warning is never a failure: two branches lowering different entries
must not turn each other red.

The second gate runs the mypy ratchet (tools/mypy_check.py, check mode) on the real tree: a
mypy error count that rises in scanengine/guard.py, pipeline.py, cli.py or app/manager.py, or
a new file/code, fails the suite against mypy-baseline.json.
"""
import ast
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import time
import warnings
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RATCHET = REPO_ROOT / "tools" / "quality_ratchet.py"
MYPY_CHECK = REPO_ROOT / "tools" / "mypy_check.py"
_MC_SPEC = importlib.util.spec_from_file_location("mypy_check_for_gate", MYPY_CHECK)
mc_gate = importlib.util.module_from_spec(_MC_SPEC)
_MC_SPEC.loader.exec_module(mc_gate)
MYPY_TIMEOUT_S = mc_gate.TIMEOUT_S
# A hang guard, not a speed assert: the ruff ratchet was the gate that timed out at 60 s under
# load (NEXT 600). For the mypy gate the tool's own timeout must fire first, so the gate keeps a
# 60 s margin above the tool's timeout (a cold run measured ~13 s; the cache is always fresh now).
TIMEOUT_S = MYPY_TIMEOUT_S + 60
LOWERABLE = "ratchet: may lower baseline:"
MYPY_LOWERABLE = "mypy_check: may lower baseline:"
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


def _mypy_lowerable_entries(stdout):
    """The entries named by the mypy ratchet's "may lower baseline" lines."""
    entries = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith(MYPY_LOWERABLE):
            entry = line[len(MYPY_LOWERABLE):].strip()
            if entry:
                entries.append(entry)
    return entries


def _warn_if_mypy_lowerable(stdout):
    """Name every lowerable mypy baseline entry in a pytest warning; never fails the gate."""
    entries = _mypy_lowerable_entries(stdout)
    if entries:
        warnings.warn(
            "mypy gate: the baseline can be lowered "
            "(run python tools/mypy_check.py --update): " + "; ".join(entries),
            stacklevel=2,
        )
    return entries


def _kill_group(proc):
    """Kill the process group `proc` leads, then reap it (SIGKILL is not signalable through the
    group on some platforms; fall back to the leader)."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        proc.kill()
    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        pass


# When the gate itself is interrupted (Ctrl-C on pytest), SIGTERM the tool's group and give its
# handler this long to kill mypy's own session and remove the temp cache before SIGKILL.
GRACE_S = 5.0


def _terminate_group(proc, grace_s=GRACE_S):
    """SIGTERM the group `proc` leads, let the tool clean up, then SIGKILL whatever is left.

    The SIGKILL is unconditional (never gated on the leader being alive): a same-group descendant
    can outlive a tool that exits on SIGTERM, and a descendant that ignores SIGTERM must still die.
    A live member keeps the group id reserved, so the id cannot be reused while the group exists.
    The finally also covers a second Ctrl-C during the grace wait: the group is killed before the
    interrupt propagates, so nothing is left running."""
    if proc.returncode is None:                  # communicate may already have reaped the leader
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            proc.kill()
    try:
        proc.communicate(timeout=grace_s)
    except subprocess.TimeoutExpired:
        pass
    finally:
        _kill_group(proc)


def _run_gate(argv, cwd, timeout_s):
    """Run a gate command in its own session; on a timeout or any other escape stop its group.

    A timeout SIGKILLs the group (the tool's own timeout fires first by a margin). Any other
    escape, Ctrl-C above all, SIGTERMs first: the tool's mypy session lives in its own process
    group, so only the tool's handler can kill it and remove its temp cache."""
    proc = subprocess.Popen(argv, cwd=str(cwd), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        raise
    except BaseException:
        _terminate_group(proc, GRACE_S)
        raise
    return proc.returncode, stdout, stderr


def _wait_pid_gone(pid, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def _wait_file(path, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if path.exists():
            return True
        time.sleep(0.05)
    return False


def test_mypy_lowerable_entries_become_a_warning():
    stdout = (
        "mypy_check: may lower baseline: app/a.py union-attr 4 -> 3\n"
        "mypy_check: ok (baseline can be lowered: run --update)\n"
    )
    with pytest.warns(UserWarning) as caught:
        entries = _warn_if_mypy_lowerable(stdout)
    assert entries == ["app/a.py union-attr 4 -> 3"]
    assert "app/a.py union-attr 4 -> 3" in "\n".join(str(w.message) for w in caught)


def test_gate_timeout_kills_the_process_group(tmp_path):
    """A gate that hangs is killed with its children: no mypy is left running."""
    pids = tmp_path / "pids"
    pids.mkdir()
    script = tmp_path / "hang.py"
    script.write_text(
        "import os, pathlib, subprocess, sys, time\n"
        f"d = pathlib.Path({str(pids)!r})\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "(d / 'child.pid').write_text(str(child.pid))\n"
        "(d / 'parent.pid').write_text(str(os.getpid()))\n"
        "time.sleep(60)\n")
    with pytest.raises(subprocess.TimeoutExpired):
        _run_gate([sys.executable, str(script)], tmp_path, 2.0)
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)


def test_interrupting_the_gate_terminates_the_tool_then_kills(tmp_path):
    """Ctrl-C on pytest (SIGINT to the process running the gate) must leave no mypy process and
    no temp cache: the gate SIGTERMs the tool's group first, so the tool's own handler kills
    mypy's session and its finally removes the cache; SIGKILL is only the fallback. The fake tool
    is the real mypy_check.py with a hanging fake mypy, so nothing here depends on real load."""
    pids = tmp_path / "pids"
    pids.mkdir()
    fakebin = _fake_mypy_bin(tmp_path, pids)
    root = tmp_path / "root"
    (root / "app").mkdir(parents=True)
    (root / "app" / "a.py").write_text("x = 1\n")
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py"]\n')
    (root / "mypy-baseline.json").write_text(json.dumps(
        {"python_version": "3.13", "follow_imports": "silent",
         "targets": ["app/a.py"], "files": {}}))
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    here = Path(__file__).resolve()
    driver = tmp_path / "driver.py"
    driver.write_text(
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('qg', " + repr(str(here)) + ")\n"
        "m = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(m)\n"
        "m._run_gate([sys.argv[1], sys.argv[2], '--root', sys.argv[3], '--timeout', '60'],\n"
        "            sys.argv[4], 120)\n")
    argv = [sys.executable, str(driver), str(fakebin / "python"), str(MYPY_CHECK),
            str(root), str(tmp_path)]
    proc = subprocess.Popen(argv, cwd=str(tmp_path), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            env={**os.environ, "TMPDIR": str(tmpdir)})
    try:
        assert _wait_file(pids / "child.pid"), "the fake mypy never started"
        time.sleep(0.3)
        proc.send_signal(signal.SIGINT)          # what Ctrl-C does to the pytest process
        proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode != 0                  # KeyboardInterrupt ended the driver
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)
    assert not list(tmpdir.glob("mypy-check-cache-*"))


def test_interrupting_the_gate_kills_a_tool_that_ignores_sigterm(tmp_path):
    """The grace is bounded: a tool that ignores SIGTERM (and its same-group child, which also
    ignores SIGTERM) is SIGKILLed once GRACE_S passes. GRACE_S is patched to 1 s in the driver so
    the test is quick."""
    pids = tmp_path / "pids"
    pids.mkdir()
    stubborn = tmp_path / "stubborn.py"
    stubborn.write_text(
        "import os, pathlib, signal, subprocess, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"d = pathlib.Path({str(pids)!r})\n"
        "child = subprocess.Popen([sys.executable, '-c', "
        "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
        "(d / 'child.pid').write_text(str(child.pid))\n"
        "(d / 'parent.pid').write_text(str(os.getpid()))\n"
        "time.sleep(60)\n")
    here = Path(__file__).resolve()
    driver = tmp_path / "driver.py"
    driver.write_text(
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('qg', " + repr(str(here)) + ")\n"
        "m = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(m)\n"
        "m.GRACE_S = 1.0\n"
        "m._run_gate([sys.argv[1], sys.argv[2]], sys.argv[3], 120)\n")
    proc = subprocess.Popen([sys.executable, str(driver), sys.executable, str(stubborn),
                             str(tmp_path)], cwd=str(tmp_path), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        assert _wait_file(pids / "child.pid"), "the stubborn tool never started"
        time.sleep(0.3)
        proc.send_signal(signal.SIGINT)
        proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode != 0
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)


def test_a_tool_that_exits_on_sigterm_leaves_no_stubborn_descendant(tmp_path):
    """Finding 4 (review of 41c84109): the tool's leader can exit on SIGTERM while a same-group
    descendant ignores it. The finally must SIGKILL the whole group unconditionally (never gated on
    the leader being alive), or the descendant survives. The child holds the tool's pipe open, so
    the grace wait times out even after the leader dies; the descendant is then SIGKILLed."""
    pids = tmp_path / "pids"
    pids.mkdir()
    tool = tmp_path / "exiting.py"
    tool.write_text(
        "import os, pathlib, subprocess, sys, time\n"
        f"d = pathlib.Path({str(pids)!r})\n"
        "child = subprocess.Popen([sys.executable, '-c', "
        "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
        "(d / 'child.pid').write_text(str(child.pid))\n"
        "(d / 'parent.pid').write_text(str(os.getpid()))\n"
        "time.sleep(60)\n")
    here = Path(__file__).resolve()
    driver = tmp_path / "driver.py"
    driver.write_text(
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('qg', " + repr(str(here)) + ")\n"
        "m = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(m)\n"
        "m.GRACE_S = 1.0\n"
        "m._run_gate([sys.argv[1], sys.argv[2]], sys.argv[3], 120)\n")
    proc = subprocess.Popen([sys.executable, str(driver), sys.executable, str(tool),
                             str(tmp_path)], cwd=str(tmp_path), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        assert _wait_file(pids / "child.pid"), "the exiting tool never started"
        time.sleep(0.3)
        proc.send_signal(signal.SIGINT)
        proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)


def test_kill_group_falls_back_to_the_leader_when_the_group_cannot_be_signalled(monkeypatch):
    """Finding 5: a killpg OSError that is not ProcessLookupError falls back to proc.kill()."""
    calls = []

    class FakeProc:
        pid = 4242

        def kill(self):
            calls.append("kill")

        def communicate(self, timeout):
            calls.append(("communicate", timeout))

    def _raise(pid, sig):
        raise OSError("EPERM")

    monkeypatch.setattr(os, "killpg", _raise)
    _kill_group(FakeProc())
    assert calls[0] == "kill"


def test_terminate_group_skips_sigterm_for_a_reaped_leader_but_still_kills_the_group(monkeypatch):
    """Findings 4+5: never SIGTERM a pid communicate may have reaped, but always SIGKILL the group
    afterwards (a reaped leader can still have a live same-group descendant)."""
    sent = []

    class FakeProc:
        pid = 4243
        returncode = 0

        def kill(self):
            sent.append(("kill",))

        def communicate(self, timeout):
            return ("", "")

    monkeypatch.setattr(os, "killpg", lambda pid, sig: sent.append((pid, sig)))
    _terminate_group(FakeProc(), grace_s=0.01)
    assert (4243, signal.SIGTERM) not in sent
    assert (4243, signal.SIGKILL) in sent
    assert ("kill",) not in sent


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
# A catch-all handler is unexamined unless it carries a reason: bare `except:`, `except Exception`,
# `except BaseException`, or a tuple holding either (in any spelling or parentheses). The annotation
# is `# broad: <reason>` (or `; broad: <reason>` after a noqa), and the reason needs at least three
# words. The count per file must EQUAL tests/except_baseline.json: a rise fails naming the file and
# lines; a fall fails too, so a lowered count is a reviewed JSON edit, never silent. The scanned
# folders are fixed here (EXCEPT_PATHS) and never read from the baseline; a baseline naming others fails.

EXCEPT_BASELINE = REPO_ROOT / "tests" / "except_baseline.json"
EXCEPT_PATHS = ("scanengine", "app")
BROAD_TYPES = {"Exception", "BaseException"}
# `# broad: reason`, or `...; broad: reason` after a noqa: the mark needs a separator so that
# "# not broad: ..." is not one.
BROAD_MARK = re.compile(r"[#;—]\s*broad:\s*(?P<reason>[^\n]*)")


def _type_is_broad(node):
    """Exception/BaseException by name, or a tuple holding either (parentheses are not nodes)."""
    if isinstance(node, ast.Name):
        return node.id in BROAD_TYPES
    if isinstance(node, ast.Attribute):
        return node.attr in BROAD_TYPES          # builtins.Exception and the like
    if isinstance(node, ast.Tuple):
        return any(_type_is_broad(elt) for elt in node.elts)
    return False


def _handler_is_broad(handler):
    return handler.type is None or _type_is_broad(handler.type)


def _handler_header(lines, handler):
    """The except clause's source lines (a multi-line header kept whole; full-line body comments dropped)."""
    first_body = handler.body[0].lineno if handler.body else handler.lineno + 1
    end = first_body if first_body <= handler.lineno else first_body - 1   # a one-line `except X: pass` body
    return "\n".join(line for line in lines[handler.lineno - 1:max(handler.lineno - 1, end)]
                     if not line.lstrip().startswith("#"))


def _annotated(lines, handler):
    """True when the header carries `# broad: <reason>` and the reason is at least three words."""
    match = BROAD_MARK.search(_handler_header(lines, handler))
    return bool(match) and len(match.group("reason").split()) >= 3


def _unannotated_broad_excepts(root, paths):
    """path -> sorted line numbers of broad handlers with no `# broad: <reason of 3+ words>`."""
    found = {}
    for base in paths:
        for py in sorted((Path(root) / base).rglob("*.py")):
            try:
                text = py.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            lines = text.splitlines()
            for handler in ast.walk(ast.parse(text, filename=str(py))):
                if isinstance(handler, ast.ExceptHandler) and _handler_is_broad(handler) \
                        and not _annotated(lines, handler):
                    found.setdefault(py.relative_to(root).as_posix(), []).append(handler.lineno)
    return {rel: sorted(nums) for rel, nums in found.items()}


def _except_ratchet_errors(base, now):
    """Errors in both directions: the baseline must EQUAL the current unexamined count per file."""
    errors = []
    for rel in sorted(set(base) | set(now)):
        old, cur = base.get(rel, 0), len(now.get(rel, []))
        if cur > old:
            where = ", ".join(str(n) for n in now[rel])
            errors.append(
                f"except ratchet: FAIL {rel} {old} -> {cur}: an unexamined catch-all at line(s) "
                f"{where}; narrow it or add `# broad: <reason>`")
        elif cur < old:
            errors.append(
                f"except ratchet: FAIL {rel} {old} -> {cur}: the baseline is above the real count; "
                f"lower it with a reviewed edit, never leave it higher")
    return errors


def _baseline_paths(doc):
    """The scanned folders are fixed in this test; a baseline that names different ones fails."""
    paths = doc.get("paths")
    assert isinstance(paths, list) and sorted(paths) == sorted(EXCEPT_PATHS), (
        f"except ratchet: the baseline's paths {paths!r} must cover exactly {sorted(EXCEPT_PATHS)!r}; "
        "the scanned folders are fixed in this test, never read from the baseline")
    return EXCEPT_PATHS


def test_except_ratchet_counts_ast_broad_forms(tmp_path):
    """m2: the AST counts bare, Exception/BaseException, and a tuple holding either; the mark needs 3 words."""
    (tmp_path / "scanengine").mkdir()
    (tmp_path / "scanengine" / "a.py").write_text("\n".join([
        "try:", "    a()", "except:", "    pass",                                   # 3: bare
        "try:", "    b()", "except BaseException:", "    pass",                     # 7: BaseException
        "try:", "    c()", "except (Exception, OSError):", "    pass",              # 11: tuple
        "try:", "    d()", "except(Exception):", "    pass",                        # 15: parentheses
        "try:", "    e()", "except ((BaseException,),):", "    pass",               # 19: nested tuple
        "try:", "    f()", "except Exception as exc:  # broad: three words here", "    pass",  # 23: annotated
        "try:", "    g()", "except Exception:  # not broad: this is narrow", "    pass",  # 27: counted
        "try:", "    h()", "except Exception:  # broad: .", "    pass",             # 31: too few words
        "try:", "    i()", "except ValueError:", "    pass",                        # 35: narrow
        "try:", "    j()", "except ExceptionGroup:", "    pass",                    # 39: not a catch-all
        "try:", "    k()", "except (OSError, ValueError):", "    pass",             # 43: named tuple
        "try:", "    l()", "except Exception as exc:  # noqa: BLE001; broad: logged then raised",
        "    raise",                                                                # 47: annotated
        "try:", "    m()", "except Exception: pass",                                # 51: one-line body
        "try:", "    n()", "except Exception: pass  # broad: three words here",      # 54: annotated one-line
    ]) + "\n", encoding="utf-8")
    found = _unannotated_broad_excepts(tmp_path, ("scanengine",))
    assert found == {"scanengine/a.py": [3, 7, 11, 15, 19, 27, 31, 51]}


def test_except_ratchet_requires_the_baseline_to_equal_the_count():
    """n3: a fall fails too; the baseline must equal the real count (a change is a reviewed JSON edit)."""
    now = {"scanengine/a.py": [3, 7, 11]}
    rise = _except_ratchet_errors({"scanengine/a.py": 1}, now)
    assert len(rise) == 1 and "3, 7, 11" in rise[0]
    assert _except_ratchet_errors({"scanengine/a.py": 3}, now) == []
    above = _except_ratchet_errors({"scanengine/a.py": 5}, now)
    assert len(above) == 1 and "above the real count" in above[0]


def test_except_ratchet_paths_are_fixed_in_the_test():
    """m1: the scan folders come from EXCEPT_PATHS, never the baseline; a baseline that differs fails."""
    assert _baseline_paths({"paths": list(EXCEPT_PATHS)}) == EXCEPT_PATHS
    assert _baseline_paths({"paths": ["app", "scanengine"]}) == EXCEPT_PATHS     # order is not a difference
    for bad in ([], ["app"], ["scanengine", "app", "tests"], None):
        with pytest.raises(AssertionError):
            _baseline_paths({"paths": bad})
    with pytest.raises(AssertionError):
        _baseline_paths({})                                                    # a missing paths field fails too


def test_except_ratchet_gate():
    """Unexamined catch-alls must EQUAL tests/except_baseline.json per file; the scan paths are fixed here."""
    assert EXCEPT_BASELINE.is_file(), (
        f"except ratchet: no baseline at {EXCEPT_BASELINE}; "
        "write it from the counts at the base sha")
    try:
        doc = json.loads(EXCEPT_BASELINE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        pytest.fail(f"except ratchet: cannot read {EXCEPT_BASELINE}: {exc!r}")
    assert isinstance(doc.get("files"), dict), (
        f'except ratchet: {EXCEPT_BASELINE} has no "files" mapping')
    paths = _baseline_paths(doc)                     # fixed in this test, never taken from the file
    now = _unannotated_broad_excepts(REPO_ROOT, paths)
    errors = _except_ratchet_errors(doc["files"], now)
    assert not errors, "\n".join(errors)


def _check_mypy_gate(argv, cwd, timeout_s):
    """Run a mypy-gate command, fail on a nonzero exit or a hang, and warn on lowerable entries."""
    try:
        returncode, stdout, stderr = _run_gate(argv, cwd, timeout_s)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"mypy gate: {' '.join(argv)} did not finish within {timeout_s}s; a hang means "
            "the gate cannot run; nothing was asserted."
        )
    except OSError as exc:
        pytest.fail(f"mypy gate: could not start {' '.join(argv)}: {exc!r}.")
    assert returncode == 0, (
        f"mypy gate failed (rc {returncode}): exited nonzero (a rise, missing mypy or "
        "baseline, a mypy failure, a targets mismatch); the tool's output below names the "
        f"cause; do not raise the baseline.\ncommand: {' '.join(argv)}\n"
        f"stdout:\n{stdout}\nstderr:\n{stderr}"
    )
    _warn_if_mypy_lowerable(stdout)
    return returncode


def test_mypy_ratchet_gate(tmp_path):
    """Run the mypy ratchet in check mode on the real tree and fail on a nonzero exit.

    The tool counts mypy errors per file and code for the four safety-critical files
    (scanengine/guard.py, pipeline.py, cli.py, app/manager.py) and compares them with
    mypy-baseline.json: a count that rises, or a new file/code, exits 1. The subprocess runs
    in tmp_path, never the caller's cwd, so the gate cannot depend on where pytest was
    started; it makes no network call. The tool measures with a fresh temp cache it removes
    itself, so a stale or planted cache cannot change the result. TIMEOUT_S keeps 60 s above the
    tool's own timeout, so the tool kills its mypy group and removes its cache before the gate's
    hang guard fires.
    """
    argv = [sys.executable, str(MYPY_CHECK), "--root", str(REPO_ROOT)]
    _check_mypy_gate(argv, tmp_path, TIMEOUT_S)


def test_mypy_gate_timeout_keeps_a_margin_over_the_tool_timeout():
    """The gate must not fire before the tool's own timeout (MF3: an equal gate timeout orphaned
    mypy and leaked the temp cache)."""
    assert TIMEOUT_S == MYPY_TIMEOUT_S + 60


def test_mypy_gate_warns_on_lowerable_output(tmp_path):
    """The gate calls _warn_if_mypy_lowerable on the tool's output (M10)."""
    script = tmp_path / "emit.py"
    script.write_text("print('mypy_check: may lower baseline: app/a.py union-attr 4 -> 3')\n")
    with pytest.warns(UserWarning, match="app/a.py union-attr 4 -> 3"):
        _check_mypy_gate([sys.executable, str(script)], tmp_path, 60)


def test_mypy_gate_failure_names_a_rise(tmp_path):
    """A nonzero exit fails the suite with the current header text (M11)."""
    script = tmp_path / "fail.py"
    script.write_text("import sys\nsys.exit(1)\n")
    with pytest.raises(AssertionError) as caught:
        _check_mypy_gate([sys.executable, str(script)], tmp_path, 60)
    assert ("exited nonzero (a rise, missing mypy or baseline, a mypy failure, a targets mismatch)"
            in str(caught.value))


_HANGING_MYPY = (
    "import os, pathlib, subprocess, sys, time\n"
    "d = pathlib.Path(%r)\n"
    "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
    "(d / 'child.pid').write_text(str(child.pid))\n"
    "(d / 'parent.pid').write_text(str(os.getpid()))\n"
    "time.sleep(60)\n"
)


def _fake_mypy_bin(tmp_path, pids):
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    os.symlink(getattr(sys, "_base_executable", sys.executable), fakebin / "python")
    fake = fakebin / "mypy"
    fake.write_text(f"#!{sys.executable}\n" + _HANGING_MYPY % str(pids))
    fake.chmod(0o755)
    return fakebin


def test_mypy_gate_lets_the_tool_timeout_fire_and_leaves_nothing(tmp_path, monkeypatch):
    """The real tool under the gate with a hanging fake mypy (its own session, with a child): the
    tool's own timeout fires first, kills the whole mypy group and removes the temp cache."""
    pids = tmp_path / "pids"
    pids.mkdir()
    fakebin = _fake_mypy_bin(tmp_path, pids)
    root = tmp_path / "root"
    (root / "app").mkdir(parents=True)
    (root / "app" / "a.py").write_text("x = 1\n")
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py"]\n')
    (root / "mypy-baseline.json").write_text(json.dumps(
        {"python_version": "3.13", "follow_imports": "silent",
         "targets": ["app/a.py"], "files": {}}))
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    monkeypatch.setenv("TMPDIR", str(tmpdir))
    argv = [str(fakebin / "python"), str(MYPY_CHECK), "--root", str(root), "--timeout", "2"]
    returncode, stdout, stderr = _run_gate(argv, tmp_path, 2 + 60)   # the gate's 2 s + 60 s margin
    assert returncode != 0
    assert "timed out after 2s; killed its process group" in (stdout + stderr)
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)
    assert not list(tmpdir.glob("mypy-check-cache-*"))
