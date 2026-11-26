"""NEXT 98 (the test lint): no test may start the engine past the suite's fakes-only guard.

conftest.py's `_fakes_only_install` refuses a child process whose argv names the engine, at
Popen._execute_child and at the os module's own starters. Four ways round it run the engine anyway, and none of
them is a child the guard sees, so each is refused here by reading the source of every Python file under tests/:

- runpy: `runpy.run_module("scanengine.cli")` runs the engine in the test process itself, no child at all;
- multiprocessing (and concurrent.futures' ProcessPoolExecutor, built on it): it starts its children through
  `_posixsubprocess`/fork, below Popen and below the wrapped os functions;
- `scanengine.cli` inside `python -c` text: the argv is `python -c <code>`, which names no engine module or script,
  so `is_engine_argv` passes it, and the code runs the engine;
- a Popen subclass: one that overrides `_execute_child` replaces the guarded method for its own calls.

ALLOWED is the list of legitimate uses: (the file's path from the repo, the rule) -> (how many uses, why). The count
is exact, so a new use in an allowed file still fails. Checked 26 Nov on main 24f3159: two uses, both argv DATA that
tests/test_quickstart_launch.py hands to the identity check and to the fakes-only guard to prove they are refused.
"""
import ast
import re
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent

ALLOWED: dict[tuple[str, str], tuple[int, str]] = {
    ("tests/test_quickstart_launch.py", "dash-c-engine"): (
        2, "test_is_engine_argv (`bash -lc '<python> -m scanengine.cli quickstart'` must read as the engine) and "
           "REFUSED_FORMS (the same argv, which the fakes-only guard must refuse): data for the guard, never run"),
}

PROCESS_POOLS = {"ProcessPoolExecutor"}
# a `-c` short-option cluster python takes: -c, -Ic, -IEc, -Sc …
DASH_C = re.compile(r"-[A-Za-z]*c")
# code text that reaches the engine CLI
ENGINE_TEXT = re.compile(r"scanengine\s*\.\s*cli\b|scanengine/cli\.py"
                         r"|from\s+scanengine\s+import\s+[^\n;]*\bcli\b")


def _text(node, consts: dict[str, str]) -> str | None:
    """The string a node evaluates to, where it can be read without running anything: a constant, an f-string's
    constant parts, a `+` of readable parts, a module-level name bound to one of those. None otherwise."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values
                       if isinstance(v, ast.Constant) and isinstance(v.value, str))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _text(node.left, consts), _text(node.right, consts)
        return None if left is None and right is None else (left or "") + (right or "")
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    return None


def _module_constants(tree: ast.Module) -> dict[str, str]:
    consts: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            value = _text(node.value, consts)
            if value is not None:
                consts[node.targets[0].id] = value
    return consts


def _is_popen(node) -> bool:
    return ((isinstance(node, ast.Name) and node.id == "Popen")
            or (isinstance(node, ast.Attribute) and node.attr == "Popen"))


def lint_uses(source: str, rel: str) -> list[str]:
    """Each use in one file's source of runpy, multiprocessing (or a process pool), engine code in `-c` text, or a
    Popen subclass, as `rel:line rule: what`, less the ALLOWED ones."""
    tree = ast.parse(source)
    consts = _module_constants(tree)
    found: list[tuple[int, str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in ("runpy", "multiprocessing"):
                    found.append((node.lineno, root, f"import {alias.name}"))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            root = module.split(".")[0]
            if root in ("runpy", "multiprocessing"):
                found.append((node.lineno, root, f"from {module} import …"))
            for alias in node.names:
                if alias.name in ("runpy", "multiprocessing"):
                    found.append((node.lineno, alias.name, f"from {module} import {alias.name}"))
                if alias.name in PROCESS_POOLS:
                    found.append((node.lineno, "multiprocessing", f"from {module} import {alias.name}"))
        elif isinstance(node, ast.Attribute):
            if node.attr in ("runpy", "multiprocessing"):
                found.append((node.lineno, node.attr, f"….{node.attr}"))
            if node.attr in PROCESS_POOLS:
                found.append((node.lineno, "multiprocessing", f"….{node.attr}"))
        elif isinstance(node, ast.Call):
            func = node.func
            dynamic = ((isinstance(func, ast.Name) and func.id in ("__import__", "import_module"))
                       or (isinstance(func, ast.Attribute) and func.attr == "import_module"))
            if dynamic and node.args:
                name = (_text(node.args[0], consts) or "").split(".")[0]
                if name in ("runpy", "multiprocessing"):
                    found.append((node.lineno, name, f"dynamic import of {name}"))
            # type("P", (subprocess.Popen,), {...}): a subclass built at run time
            if (isinstance(func, ast.Name) and func.id == "type" and len(node.args) == 3
                    and isinstance(node.args[1], ast.Tuple) and any(_is_popen(b) for b in node.args[1].elts)):
                found.append((node.lineno, "popen-subclass", "type(…, (Popen,), …)"))
        if isinstance(node, ast.ClassDef) and any(_is_popen(b) for b in node.bases):
            found.append((node.lineno, "popen-subclass", f"class {node.name}(…Popen)"))
        # `-c` then code naming the engine CLI, inside any one argv-shaped sequence or call
        seqs = []
        if isinstance(node, (ast.List, ast.Tuple)):
            seqs.append(node.elts)
        if isinstance(node, ast.Call):
            seqs.append(node.args)
        for elts in seqs:
            for flag, code in zip(elts, elts[1:]):
                flag_text = _text(flag, consts)
                if flag_text is not None and DASH_C.fullmatch(flag_text):
                    code_text = _text(code, consts) or ""
                    if ENGINE_TEXT.search(code_text):
                        found.append((code.lineno, "dash-c-engine", f"{flag_text} <code naming scanengine.cli>"))
    uses = [(line, rule, what) for line, rule, what in sorted(set(found))]
    kept = []
    for rule in sorted({r for _, r, _ in uses}):
        mine = [u for u in uses if u[1] == rule]
        allowed = ALLOWED.get((rel, rule))
        if allowed is not None and allowed[0] == len(mine):
            continue
        extra = f" (ALLOWED says {allowed[0]}, found {len(mine)})" if allowed is not None else ""
        kept += [f"{rel}:{line} {r}: {what}{extra}" for line, r, what in mine]
    return sorted(kept, key=lambda u: int(u.split(":")[1].split()[0]))


def test_no_test_starts_the_engine_past_the_fakes_only_guard():
    """Every Python file under tests/ (helpers, fakes, conftest and this file included) is read; any of the four
    bypass forms is a failure naming file:line, unless ALLOWED holds it with a reason."""
    found = [use for path in sorted(TESTS.rglob("*.py"))
             for use in lint_uses(path.read_text(encoding="utf-8"), path.relative_to(REPO).as_posix())]
    assert found == []


def test_every_allowed_entry_still_names_a_use():
    """An ALLOWED entry whose file no longer trips its rule is stale: drop it, so the list says what is true."""
    stale = []
    for (rel, rule), (_count, reason) in list(ALLOWED.items()):
        assert reason.strip(), f"{rel} {rule}: an allowed use needs its reason"
        path = REPO / rel
        source = path.read_text(encoding="utf-8") if path.is_file() else ""
        saved = ALLOWED.pop((rel, rule))
        try:
            if not any(f" {rule}: " in use for use in lint_uses(source, rel)):
                stale.append((rel, rule))
        finally:
            ALLOWED[(rel, rule)] = saved
    assert stale == []


@pytest.mark.parametrize("code", [
    "import runpy\nrunpy.run_module('scanengine.cli', run_name='__main__')\n",
    "from runpy import run_module\nrun_module('scanengine.cli')\n",
    "__import__('runpy').run_path('scanengine/cli.py')\n",
    "import importlib\nimportlib.import_module('runpy')\n",
    "import multiprocessing\nmultiprocessing.Process(target=print).start()\n",
    "import multiprocessing as mp\nmp.get_context('spawn')\n",
    "from multiprocessing import Process\n",
    "from multiprocessing.pool import Pool\n",
    "from concurrent.futures import ProcessPoolExecutor\n",
    "import concurrent.futures\nconcurrent.futures.ProcessPoolExecutor()\n",
    "import subprocess, sys\nsubprocess.run([sys.executable, '-c', 'from scanengine.cli import main; main()'])\n",
    "import subprocess, sys\nsubprocess.run([sys.executable, '-Ic', 'import scanengine.cli'])\n",
    "import subprocess, sys\nCODE = 'from scanengine import cli; cli.main()'\n"
    "subprocess.Popen([sys.executable, '-c', CODE])\n",
    "import subprocess, sys\nsubprocess.run((sys.executable, '-c', 'import runner; ' + 'scanengine.cli.main()'))\n",
    "import subprocess, sys\nsubprocess.run([sys.executable, '-c', f'exec(open(\"scanengine/cli.py\").read())'])\n",
    "import subprocess\nclass Quiet(subprocess.Popen):\n    pass\n",
    "from subprocess import Popen\nclass Quiet(Popen):\n    def _execute_child(self, *a):\n        pass\n",
    "import subprocess\nQuiet = type('Quiet', (subprocess.Popen,), {})\n",
])
def test_the_lint_catches_each_bypass_form(code):
    assert lint_uses(code, "tests/test_planted.py") != []


def test_the_lint_passes_what_the_suite_really_does():
    """Tool flags named -c (naabu, nuclei), python -c code that does not reach the engine CLI, a FakePopen class that
    is not a Popen subclass, monkeypatching Popen, and a monkeypatch target string naming a cli attribute."""
    ok = ("import subprocess, sys\n"
          "argv = ['-host', '192.0.2.5', '-c', '25']\n"
          "subprocess.run([sys.executable, '-c', 'import scanengine.report, scanengine.roles'])\n"
          "subprocess.Popen([sys.executable, '-c', 'pass'])\n"
          "class FakePopen:\n    pass\n"
          "def f(monkeypatch):\n    monkeypatch.setattr(subprocess, 'Popen', FakePopen)\n"
          "    monkeypatch.setattr('scanengine.cli.RUNS', None)\n"
          "multiprocessing_count = 'multiprocessing'\n")
    assert lint_uses(ok, "tests/test_ok.py") == []


def test_an_allowed_use_is_passed_and_only_for_its_own_file_and_rule(monkeypatch):
    code = "import runpy\n"
    monkeypatch.setitem(ALLOWED, ("tests/test_x.py", "runpy"), (1, "a reason"))
    assert lint_uses(code, "tests/test_x.py") == []
    assert lint_uses(code, "tests/test_y.py") != []                              # another file
    assert lint_uses("import multiprocessing\n", "tests/test_x.py") != []       # another rule
    assert lint_uses("import runpy\nfrom runpy import run_path\n", "tests/test_x.py") != []   # one use more
