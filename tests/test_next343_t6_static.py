"""NEXT 343 T6 (v6.1 §D; r1 pen rulings 2 Dec): scanengine/tierselect.py is pure (no file, socket, process, clock or
randomness) and imports scanengine.tiers alone: the tables and the one per-entry rule (entry_allowed) live there, so
tierselect holds no matching rule of its own (it never reads a vendor, product or severity). tiers.py never imports
tierselect. Only the guard or the fragile stage (stages/fragile.py, T8; neither imports it yet) may import tierselect.
It never imports tierfilter (T12's module): it reads any object of the §D TierTemplate shape."""
import ast
from pathlib import Path

from scanengine import tiers, tierselect
from scanengine.lightjudge import EMBED, INFRA

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "scanengine" / "tierselect.py"
ALLOWED_IMPORTS = {"scanengine.tiers"}
ALLOWED_IMPORTERS = {"scanengine/guard.py", "scanengine/stages/fragile.py"}
BANNED_NAMES = {"socket", "ssl", "subprocess", "os", "sys", "importlib", "builtins", "__import__", "exec", "eval",
                "compile", "open", "Path", "globals", "locals", "vars", "print", "input", "breakpoint", "time", "random",
                "datetime", "setattr", "delattr", "tierfilter", "hashlib", "re"}
BANNED_ATTRS = {"today", "now", "utcnow", "monotonic", "time", "sleep", "system", "popen", "connect", "read_text",
                "read_bytes", "open", "import_module", "__import__", "socket", "subprocess", "random", "choice",
                "shuffle", "search", "match", "fullmatch", "startswith", "endswith", "find", "index", "__dict__",
                # r1: no second matching rule in tierselect: membership is tiers.entry_allowed's alone
                "vendor", "product", "severity", "pairs", "vendors", "cls", "by_vendor", "tier", "get"}
TIERS_SOURCE = REPO / "scanengine" / "tiers.py"


def _module_imports(path: Path, root: Path = REPO) -> set[str]:
    tree = ast.parse(path.read_text())
    package = list(path.relative_to(root).parent.parts)
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = package[:len(package) - (node.level - 1)] if node.level else []
            module = ".".join([*base, *(node.module.split(".") if node.module else [])])
            out |= {f"scanengine.{a.name}" for a in node.names} if module == "scanengine" else {module}
    return out


def _mentions_tierselect(path: Path, root: Path = REPO) -> bool:
    """An import of tierselect in any form, an attribute named tierselect, or any string naming it (importlib,
    sys.modules, getattr): counted as an import. A docstring that names it is not."""
    tree = ast.parse(path.read_text())
    if any(m == "scanengine.tierselect" or m.endswith(".tierselect") for m in _module_imports(path, root)):
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "tierselect" for a in node.names):
            return True
        if isinstance(node, ast.Attribute) and node.attr == "tierselect":
            return True
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str) and "tierselect" in child.value \
                    and not isinstance(node, ast.Expr):
                return True
    return False


def test_tierselect_imports_only_tiers():
    assert _module_imports(SOURCE) <= ALLOWED_IMPORTS, _module_imports(SOURCE)


def test_tiers_never_imports_tierselect():
    """r1 ruling 1: the guard-side module never reaches the stage-side one."""
    assert not _mentions_tierselect(TIERS_SOURCE)


def test_tierselect_names_no_table_or_rule_of_its_own():
    """Every name tierselect binds at module level from tiers is one of these; it defines no table (r0 S3) and no rule."""
    tree = ast.parse(SOURCE.read_text())
    imported = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert {"entry_allowed", "MAKER_VENDORS", "PRODUCTS"} <= imported
    assigned = {t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    assert not assigned & {"MAKER_VENDORS", "PRODUCTS", "CLASS_TIER", "_MAKERS", "_PRODUCTS"}, assigned
    assert not any(isinstance(n, ast.Dict) for n in ast.walk(tree))


def test_tierselect_names_no_io_clock_randomness_or_pattern_matching():
    tree = ast.parse(SOURCE.read_text())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & BANNED_NAMES, names & BANNED_NAMES
    assert not attrs & BANNED_ATTRS, attrs & BANNED_ATTRS


def test_the_import_pin_sees_a_banned_import(tmp_path):
    for source, module in (("import socket\n", "socket"), ("from scanengine import tierfilter\n", "scanengine.tierfilter"),
                           ("from . import tierfilter\n", "scanengine.tierfilter"), ("import os.path\n", "os.path"),
                           ("import re\n", "re"), ("from random import choice\n", "random")):
        where = tmp_path / "scanengine" / "probe.py"
        where.parent.mkdir(exist_ok=True)
        where.write_text(source)
        assert module in _module_imports(where, root=tmp_path), source
        assert module not in ALLOWED_IMPORTS


def test_the_importer_pin_sees_every_way_in(tmp_path):
    for source in ("from scanengine import tierselect\n", "from scanengine.tierselect import select\n",
                   "import scanengine.tierselect\n", "from . import tierselect\n", "from .tierselect import select\n",
                   "import importlib\nimportlib.import_module('scanengine.tierselect')\n",
                   "import scanengine\nscanengine.tierselect.select\n", "import sys\nsys.modules['scanengine.tierselect']\n"):
        where = tmp_path / "scanengine" / "stages" / "probe.py"
        where.parent.mkdir(parents=True, exist_ok=True)
        where.write_text(source)
        assert _mentions_tierselect(where, root=tmp_path), source
    where.write_text('"""Mentions tierselect in a docstring only."""\n')
    assert not _mentions_tierselect(where, root=tmp_path)


def test_only_the_guard_or_the_fragile_stage_may_import_tierselect():
    importers = []
    for root in ("scanengine", "app"):
        for path in sorted((REPO / root).rglob("*.py")):
            if path == SOURCE:
                continue
            if _mentions_tierselect(path):
                importers.append(path.relative_to(REPO).as_posix())
    assert set(importers) <= ALLOWED_IMPORTERS, importers


def test_the_tier_names_are_the_tier_modules():
    assert tierselect.EMBEDDED == tiers.EMBEDDED == EMBED
    assert tierselect.INFRASTRUCTURE == tiers.INFRASTRUCTURE == INFRA
    assert tierselect.BATCH == 10
    assert tierselect.DEEP_SEVERITIES == frozenset({"high", "critical"})
    assert tierselect.SEVERITIES == frozenset({"info", "low", "medium", "high", "critical", "unknown"})
    assert tierselect.SEVERITIES is tiers.SEVERITIES and tierselect.DEEP_SEVERITIES is tiers.DEEP_SEVERITIES
    assert tierselect.TIERS == tiers.TEMPLATE_TIERS == frozenset({EMBED, INFRA})
