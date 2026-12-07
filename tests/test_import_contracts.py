"""Import contracts between the engine and the console (NEXT 577, from 528's import-linter idea).

Four rules hold on today's tree and are enforced here with the standard library's `ast`, so the
suite gains no dependency. A violation is reported as `file:line: <rule>: imports <target>`.

1. `scanengine/` never imports `app/`. The engine is packaged and run without the console
   (tests/test_engine_imports.py pins four modules at run time); this rule sees every engine file,
   module level and function level, so no engine module can start to depend on a page.
2. The scope/authority chain - scanengine/guard.py, scope.py, hostscope.py, publicsuffix.py,
   authority.py, authorisation.py - imports only the standard library and the engine modules
   pinned for it below.
   The pinned set is today's measured surface: a new dependency of the code that decides what may
   be scanned is a deliberate change, so it has to edit this test. The one exception is listed
   with its reason: authorisation reads the site's YAML acknowledgement.
3. In the console, `subprocess` is imported only by the two launcher seams: app/manager.py (runs a
   scan) and app/quickstart_launch.py (launches the quickstart probe). "Nothing outside the runner
   imports subprocess" is not true of the engine today (13 engine modules import it), so the rule
   is the console side, where it is true and where a request handler would otherwise grow its own
   process.
4. `scanengine/` never imports the console's web stack (fastapi, starlette, uvicorn). jinja2 and
   markupsafe stay allowed: scanengine/report.py renders the HTML report with them.

The real tree is checked by the four "on today's tree" tests. The self-tests at the bottom feed
synthetic trees to the same checkers, one violating file per rule, and assert the exact message -
so a checker that stops reporting is red even while the real tree is clean, and each failure names
the rule and the file:line. A negative-control test keeps the rules from firing on the allowed
imports (the manager seam, the YAML exception, jinja2 in the report, a clean tree).

Scope: syntax-level imports (`import`, `from ... import`), relative ones resolved to their package,
function-level ones included. A dynamic `importlib.import_module("app.x")` is out of reach of an
AST and is not claimed here.
"""
import ast
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
STDLIB = frozenset(sys.stdlib_module_names)

# The engine modules each protected file may import (measured on main c26d41f6; hostscope +
# publicsuffix: NEXT 90b); everything else it imports must be the standard library. A new entry
# is a deliberate change to a safety module.
PROTECTED: dict[str, frozenset[str]] = {
    "scanengine/guard.py": frozenset({
        "scanengine.auditlog", "scanengine.autofragile", "scanengine.budget", "scanengine.grammar",
        "scanengine.healthjudge", "scanengine.hvread", "scanengine.hvwire", "scanengine.intensity",
        "scanengine.lightjudge", "scanengine.lightwire", "scanengine.loginread",
        "scanengine.loginwire", "scanengine.oui", "scanengine.outside_fetch", "scanengine.rules",
        "scanengine.run", "scanengine.scope", "scanengine.stages", "scanengine.tierfilter",
        "scanengine.tiers", "scanengine.tools", "scanengine.webcarry",
    }),
    "scanengine/scope.py": frozenset(),
    "scanengine/hostscope.py": frozenset({"scanengine.publicsuffix"}),
    "scanengine/publicsuffix.py": frozenset(),
    "scanengine/authority.py": frozenset({
        "scanengine.authorisation", "scanengine.hostnet", "scanengine.intensity",
        "scanengine.parsers", "scanengine.scope", "scanengine.scopeprop", "scanengine.site",
    }),
    "scanengine/authorisation.py": frozenset({
        "scanengine.auditlog", "scanengine.cli", "scanengine.estimate", "scanengine.intensity",
        "scanengine.onboarding", "scanengine.scope", "scanengine.scopeprop", "scanengine.site",
    }),
    # NEXT 624c2 MINOR-8: the self-fix classifier decides which hosts a probe touches, so its import
    # surface is pinned like the authority's: the guard, its intensity, the grammar, the give-up
    # parser and the one read parser it classifies with. No stage module, no process starter, no app/.
    "scanengine/selffix.py": frozenset({
        "scanengine.giveups", "scanengine.grammar", "scanengine.guard", "scanengine.intensity",
        "scanengine.parsers",
    }),
}

# (file, top-level package) -> one-line reason the protected file may import it.
PROTECTED_EXCEPTIONS = {
    ("scanengine/authorisation.py", "yaml"):
        "reads sites/<site>/authorisation.yml, the D-24a acknowledgement",
}

# The console's only two launcher seams: a scan (manager.py) and the quickstart probe.
PROCESS_SEAMS = frozenset({"app/manager.py", "app/quickstart_launch.py"})
WEB_STACK = frozenset({"fastapi", "starlette", "uvicorn"})

ENGINE_NO_APP = "the engine must not import the console"
PROTECTED_IMPORTS = ("a protected scope/authority module imports only stdlib and its pinned "
                     "engine modules")
CONSOLE_SUBPROCESS = "the console imports subprocess only in its two launcher seams"
ENGINE_NO_WEB = "the engine must not import the console's web stack"


@dataclass(frozen=True, order=True)
class Imported:
    """One import target in one file, at the line of its statement."""
    file: str
    line: int
    target: str
    nested: bool = False


def _module_name(file: str) -> str:
    """scanengine/stages/login.py -> scanengine.stages.login; an __init__.py -> its package."""
    parts = file[:-3].split("/")
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _is_package_init(file: str) -> bool:
    return file == "__init__.py" or file.endswith("/__init__.py")


def _from_targets(file: str, node: ast.ImportFrom) -> list[str]:
    """Every module a from-import names: its base, and base.name for each imported name (a name
    may be a submodule, as in `from scanengine import guard`, or an attribute, as in
    `from scanengine.scope import Scope`; the rules below match the base prefix either way)."""
    module = node.module or ""
    if node.level == 0:
        base = module
    else:
        full = _module_name(file)
        package = full if _is_package_init(file) else full.rpartition(".")[0]
        parts = package.split(".") if package else []
        up = node.level - 1
        if up > len(parts):
            return []          # beyond the top-level package: ImportError at run time, no target
        base_parts = parts[: len(parts) - up]
        if module:
            base_parts += module.split(".")
        base = ".".join(base_parts)
    targets = [base] if base else []
    targets += [f"{base}.{alias.name}" if base else alias.name for alias in node.names]
    return targets


def _nested(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    """True when the import sits inside a function, lambda or class body, not at module top."""
    parent = parents.get(node)
    while parent is not None:
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            return True
        parent = parents.get(parent)
    return False


def imports_of(file: str, source: str) -> list[Imported]:
    """Every import target in one file's source: `import a.b`, and both sides of a from-import."""
    tree = ast.parse(source, filename=file)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    found: list[Imported] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [Imported(file, node.lineno, alias.name, _nested(node, parents))
                      for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            found += [Imported(file, node.lineno, target, _nested(node, parents))
                      for target in _from_targets(file, node)]
    return found


def imports_in(tree: dict[str, str]) -> list[Imported]:
    return [imp for file in sorted(tree) for imp in imports_of(file, tree[file])]


def read_tree(root: Path) -> dict[str, str]:
    """Every .py file of the engine and the console, keyed by its path from the repo root."""
    tree: dict[str, str] = {}
    for package in ("scanengine", "app"):
        for path in sorted((root / package).rglob("*.py")):
            tree[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
    return tree


def _top(target: str) -> str:
    return target.split(".")[0]


def _message(rule: str, imp: Imported) -> str:
    where = " (nested)" if imp.nested else ""
    return f"{imp.file}:{imp.line}: {rule}: imports {imp.target}{where}"


def engine_imports_app(imports: list[Imported]) -> list[str]:
    return [_message(ENGINE_NO_APP, imp) for imp in imports
            if imp.file.startswith("scanengine/") and _top(imp.target) == "app"]


def _allowed_in_protected(file: str, target: str) -> bool:
    top = _top(target)
    if top in STDLIB:
        return True
    if top == "scanengine":
        return target == "scanengine" or any(
            target == module or target.startswith(module + ".") for module in PROTECTED[file])
    return False


def protected_imports(imports: list[Imported]) -> list[str]:
    found: list[str] = []
    for imp in imports:
        if imp.file not in PROTECTED:
            continue
        if _allowed_in_protected(imp.file, imp.target):
            continue
        if (imp.file, _top(imp.target)) in PROTECTED_EXCEPTIONS:
            continue
        found.append(_message(PROTECTED_IMPORTS, imp))
    return found


def console_subprocess(imports: list[Imported]) -> list[str]:
    return [_message(CONSOLE_SUBPROCESS, imp) for imp in imports
            if imp.file.startswith("app/") and _top(imp.target) == "subprocess"
            and imp.file not in PROCESS_SEAMS]


def engine_web_stack(imports: list[Imported]) -> list[str]:
    return [_message(ENGINE_NO_WEB, imp) for imp in imports
            if imp.file.startswith("scanengine/") and _top(imp.target) in WEB_STACK]


RULES = (engine_imports_app, protected_imports, console_subprocess, engine_web_stack)


def check(tree: dict[str, str]) -> list[str]:
    """Every rule's messages for a tree, so a caller sees the whole picture in one failure."""
    imports = imports_in(tree)
    return [message for rule in RULES for message in rule(imports)]


@cache
def real_imports() -> list[Imported]:
    """Today's tree's imports, read and parsed on first use and then once per worker process.

    The work used to run at module import, so every xdist worker paid the parse of every engine and
    console file during collection, before a test ran (NEXT 603). The five tests below that check the
    real tree still get the same result: same read_tree(REPO) + imports_in() pair, same order."""
    return imports_in(read_tree(REPO))


def test_the_engine_never_imports_the_console():
    assert engine_imports_app(real_imports()) == []


def test_protected_modules_keep_their_pinned_import_surface():
    assert protected_imports(real_imports()) == []


# NEXT 624c2 MINOR-8: besides the import pin, the classifier must not name the scope/authority
# machinery or any self-fix door. Doors are guard methods, so the attribute form (`guard.quiet`)
# is where they are reachable; `.scope` is checked the same way. A bare name is checked for
# everything but `quiet`: selffix.py's own record calls the word `quiet` a local (site.py's why
# word), and a door can never be a bare name the pinned imports allow.
SELF_FIX_DOORS = frozenset({"slow_family", "slow_host", "quiet", "quiet_set", "audit_self_fix"})
SELF_FIX_NAMES = frozenset({"widen_scope", "auto_fragile", "slow_family", "slow_host",
                            "quiet_set", "audit_self_fix"})


def self_fix_machinery(path: Path) -> list[str]:
    """Every place a file names the scope machinery (attribute `.scope`) or a self-fix door."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr in SELF_FIX_DOORS or node.attr in SELF_FIX_NAMES or node.attr == "scope":
                found.append(f"{path.name}:{node.lineno}: attribute .{node.attr}")
        elif isinstance(node, ast.Name) and node.id in SELF_FIX_NAMES:
            found.append(f"{path.name}:{node.lineno}: name {node.id}")
    return found


def test_the_classifier_touches_no_scope_or_door_machinery():
    assert self_fix_machinery(REPO / "scanengine/selffix.py") == []


def test_the_classifier_machinery_check_fires_on_a_violating_file(tmp_path):
    """A negative control: the walk really sees a door, a scope attribute and an auto_fragile name."""
    bad = tmp_path / "selffix.py"
    bad.write_text(
        "def f(guard):\n"
        "    guard.widen_scope(1)\n"
        "    guard.scope = auto_fragile\n"
        "    guard.quiet('192.0.2.1', 'x')\n"
        "    guard.slow_family('web', 'y')\n", encoding="utf-8")
    found = self_fix_machinery(bad)
    assert len(found) == 5, found
    assert any("widen_scope" in f for f in found)
    assert any("auto_fragile" in f for f in found)


def test_the_console_imports_subprocess_only_in_its_two_seams():
    assert console_subprocess(real_imports()) == []


def test_the_engine_never_imports_the_web_stack():
    assert engine_web_stack(real_imports()) == []


def test_every_named_module_exists():
    """A renamed protected module or seam would otherwise drop out of the contract silently."""
    for path in (*PROTECTED, *PROCESS_SEAMS):
        assert (REPO / path).is_file(), path


def test_the_scan_reads_todays_graph():
    """The rules above pass only if the scan really sees the tree: the edges below cross module
    level, a function body, a relative import, the console's seam and the engine's one template
    import. If the parser or the resolver breaks, this fails before a rule can pass vacuously."""
    edges = {(imp.file, imp.target) for imp in real_imports()}
    assert ("scanengine/guard.py", "scanengine.scope") in edges            # absolute, module level
    assert ("scanengine/scopeprop.py", "scanengine.hostnet") in edges      # relative: from . import
    assert ("app/manager.py", "subprocess") in edges                       # the console's seam
    assert ("scanengine/report.py", "jinja2") in edges                     # third-party, allowed
    assert any(imp.file == "scanengine/authorisation.py" and imp.target == "scanengine.cli"
               and imp.nested for imp in real_imports())                     # function-level import


@pytest.mark.parametrize("files, messages", [
    ({"scanengine/pipeline.py": "import app.manager\n"}, [
        f"scanengine/pipeline.py:1: {ENGINE_NO_APP}: imports app.manager"]),
    ({"scanengine/pipeline.py": "import app.manager as m\n"}, [
        f"scanengine/pipeline.py:1: {ENGINE_NO_APP}: imports app.manager"]),
    ({"scanengine/stages/tls.py": "def probe():\n    import app.rundata\n"}, [
        f"scanengine/stages/tls.py:2: {ENGINE_NO_APP}: imports app.rundata (nested)"]),
    ({"scanengine/bad.py": "from app import *\n"}, [
        f"scanengine/bad.py:1: {ENGINE_NO_APP}: imports app",
        f"scanengine/bad.py:1: {ENGINE_NO_APP}: imports app.*"]),
])
def test_the_engine_app_rule_fails_on_a_violating_file(files, messages):
    assert engine_imports_app(imports_in(files)) == messages


@pytest.mark.parametrize("files, messages", [
    # a third-party package the pinned set does not name
    ({"scanengine/guard.py": "import requests\n"}, [
        f"scanengine/guard.py:1: {PROTECTED_IMPORTS}: imports requests"]),
    # an engine module this protected file does not pin
    ({"scanengine/guard.py": "from scanengine import pipeline\n"}, [
        f"scanengine/guard.py:1: {PROTECTED_IMPORTS}: imports scanengine.pipeline"]),
    # an empty pinned set: the module imports nothing from the engine
    ({"scanengine/scope.py": "from scanengine import pipeline\n"}, [
        f"scanengine/scope.py:1: {PROTECTED_IMPORTS}: imports scanengine.pipeline"]),
    # the console itself is not on any pinned set
    ({"scanengine/authority.py": "from app import web_hosts\n"}, [
        f"scanengine/authority.py:1: {PROTECTED_IMPORTS}: imports app",
        f"scanengine/authority.py:1: {PROTECTED_IMPORTS}: imports app.web_hosts"]),
])
def test_the_protected_rule_fails_on_a_violating_file(files, messages):
    assert protected_imports(imports_in(files)) == messages


@pytest.mark.parametrize("files", [
    {"scanengine/guard.py": "import os\nfrom scanengine.scope import Scope\n"},
    {"scanengine/scope.py": "import ipaddress\n"},
    {"scanengine/guard.py": "from scanengine.stages import confirmed_only\n"},
    {"scanengine/authorisation.py": "import yaml\n"},          # the listed exception
])
def test_the_protected_rule_passes_the_allowed_imports(files):
    assert protected_imports(imports_in(files)) == []


def test_the_yaml_exception_is_only_for_authorisation():
    assert protected_imports(imports_in({"scanengine/guard.py": "import yaml\n"})) == [
        f"scanengine/guard.py:1: {PROTECTED_IMPORTS}: imports yaml"]


@pytest.mark.parametrize("files, messages", [
    ({"app/server.py": "import subprocess\n"}, [
        f"app/server.py:1: {CONSOLE_SUBPROCESS}: imports subprocess"]),
    ({"app/feedview.py": "def f():\n    from subprocess import Popen\n"}, [
        f"app/feedview.py:2: {CONSOLE_SUBPROCESS}: imports subprocess (nested)",
        f"app/feedview.py:2: {CONSOLE_SUBPROCESS}: imports subprocess.Popen (nested)"]),
])
def test_the_subprocess_rule_fails_on_a_violating_file(files, messages):
    assert console_subprocess(imports_in(files)) == messages


def test_the_subprocess_rule_passes_the_two_seams():
    tree = {"app/manager.py": "import subprocess\n",
            "app/quickstart_launch.py": "import subprocess\n"}
    assert console_subprocess(imports_in(tree)) == []


def test_the_web_stack_rule_fails_on_a_violating_file():
    assert engine_web_stack(imports_in({"scanengine/run.py": "from fastapi import FastAPI\n"})) == [
        f"scanengine/run.py:1: {ENGINE_NO_WEB}: imports fastapi",
        f"scanengine/run.py:1: {ENGINE_NO_WEB}: imports fastapi.FastAPI"]


def test_the_web_stack_rule_passes_jinja2_which_renders_the_report():
    tree = {"scanengine/report.py": "import jinja2\nimport markupsafe\n"}
    assert engine_web_stack(imports_in(tree)) == []


@pytest.mark.parametrize("files, edges", [
    ({"scanengine/stages/bad.py": "from . import tls\n"},
     {"scanengine.stages.tls"}),
    ({"scanengine/stages/bad.py": "from .. import guard\nfrom ..parsers import parse_ip_addr\n"},
     {"scanengine.guard", "scanengine.parsers"}),
    ({"scanengine/__init__.py": "from . import guard\n"},
     {"scanengine.guard"}),
])
def test_relative_imports_resolve_to_their_package(files, edges):
    targets = {imp.target for imp in imports_in(files)}
    assert edges <= targets


def test_a_relative_import_beyond_the_top_level_names_no_target():
    """Still an ImportError at run time; the checker does not invent an out-of-package target."""
    assert imports_in({"scanengine/x.py": "from ... import app\n"}) == []


def test_a_file_with_no_imports_adds_no_edges():
    assert imports_in({"scanengine/empty.py": "X = 1\n"}) == []


def test_a_syntax_error_is_a_hard_failure_not_a_silent_pass():
    with pytest.raises(SyntaxError):
        imports_in({"scanengine/broken.py": "def f(:\n"})


def test_a_clean_tree_breaks_no_rule():
    tree = {
        "scanengine/guard.py": "import os\nfrom scanengine.scope import Scope\n",
        "scanengine/scope.py": "import ipaddress\n",
        "scanengine/report.py": "import jinja2\n",
        "scanengine/run.py": "import yaml\n",              # third-party is fine outside the chain
        "app/manager.py": "import subprocess\n",
        "app/server.py": "import fastapi\n",               # the console may import its web stack
    }
    assert check(tree) == []


def test_all_four_rules_report_together():
    tree = {
        "scanengine/pipeline.py": "import app.manager\n",   # 1: engine -> console
        "scanengine/guard.py": "import requests\n",         # 2: a protected module's unpinned import
        "app/server.py": "import subprocess\n",             # 3: a console file that is not a seam
        "scanengine/run.py": "import fastapi\n",            # 4: the console's web stack
    }
    assert len(check(tree)) == 4
