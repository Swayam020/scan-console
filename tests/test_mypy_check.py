"""mypy ratchet: counts may stay or fall, never rise (tools/mypy_check.py)."""
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "mypy_check", Path(__file__).resolve().parents[1] / "tools" / "mypy_check.py"
)
mc = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mc)

RETURN_VALUE = "def f(x: int) -> str:\n    return x\n"
TWO_RETURN_VALUES = RETURN_VALUE + "def g(y: str) -> int:\n    return y\n"
ASSIGNMENT = "x = 1\nx = 's'\n"
NOTE_ONLY = "reveal_type(1)\n"
# `implicit_optional = true` accepts this; the default (strict) rejects it, so setting it hides
# the error.
IMPLICIT_OPTIONAL = "def f(x: int = None) -> None:\n    return None\n"


def _tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def _write_baseline(root, targets, files=None):
    """Write a baseline directly (the refusal tests never need a real mypy measurement)."""
    doc = {"python_version": mc.DEFAULT_PYTHON_VERSION,
           "follow_imports": mc.DEFAULT_FOLLOW_IMPORTS,
           "targets": list(targets), "files": files or {}}
    (root / "mypy-baseline.json").write_text(json.dumps(doc))


def test_measure_counts_errors_per_file_and_code(tmp_path):
    _tree(tmp_path, {"app/a.py": RETURN_VALUE, "app/b.py": ASSIGNMENT})
    got = mc.measure(tmp_path, ["app/a.py", "app/b.py"])
    assert got == {"app/a.py": {"return-value": 1}, "app/b.py": {"assignment": 1}}


def test_notes_and_clean_files_are_not_counted(tmp_path):
    _tree(tmp_path, {"app/c.py": NOTE_ONLY, "app/clean.py": "x = 1\n"})
    assert mc.measure(tmp_path, ["app/c.py", "app/clean.py"]) == {}


def test_compare_equal_and_fall_pass_rise_and_new_entries_fail():
    base = {"app/a.py": {"return-value": 2}}
    assert mc.compare(base, base) == ([], [])
    errors, notes = mc.compare(base, {"app/a.py": {"return-value": 1}})
    assert errors == []
    assert notes == ["mypy_check: may lower baseline: app/a.py return-value 2 -> 1"]
    errors, _ = mc.compare(base, {"app/a.py": {"return-value": 3}})
    assert errors and "app/a.py" in errors[0] and "return-value" in errors[0] and "2 -> 3" in errors[0]
    # a new file or a new code in a known file is a rise, even at 1
    errors, _ = mc.compare({}, {"app/new.py": {"assignment": 1}})
    assert errors and "app/new.py" in errors[0] and "new file" in errors[0]
    errors, _ = mc.compare(base, {"app/a.py": {"return-value": 2, "assignment": 1}})
    assert errors and "assignment" in errors[0]
    # one code rising fails even when another falls
    errors, notes = mc.compare({"app/a.py": {"return-value": 2, "assignment": 1}},
                               {"app/a.py": {"return-value": 3, "assignment": 0}})
    assert errors and "return-value" in errors[0]
    assert notes == ["mypy_check: may lower baseline: app/a.py assignment 1 -> 0"]


def test_main_check_init_and_update_cycle(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": TWO_RETURN_VALUES})
    baseline = root / "mypy-baseline.json"
    args = ["--root", str(root), "--baseline", str(baseline), "--targets", "app/a.py"]
    # no baseline file yet: --init writes it, with the settings it measured under
    assert mc.main(args + ["--init"]) == 0
    doc = json.loads(baseline.read_text())
    assert doc["files"] == {"app/a.py": {"return-value": 2}}
    assert doc["targets"] == ["app/a.py"] and doc["python_version"] == "3.13"
    assert doc["follow_imports"] == "silent"
    assert mc.main(args) == 0
    # fix one: check passes with a note, update lowers
    (root / "app/a.py").write_text(RETURN_VALUE)
    assert mc.main(args) == 0
    assert "mypy_check: may lower baseline" in capsys.readouterr().out
    assert mc.main(args + ["--update"]) == 0
    assert json.loads(baseline.read_text())["files"] == {"app/a.py": {"return-value": 1}}
    assert mc.main(args) == 0
    # rise: check fails, update refuses and leaves the file alone
    (root / "app/a.py").write_text(TWO_RETURN_VALUES)
    assert mc.main(args) == 1
    before = baseline.read_text()
    assert mc.main(args + ["--update"]) == 1
    assert baseline.read_text() == before


def test_missing_or_unreadable_baseline_prints_init_hint(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE})
    baseline = root / "mypy-baseline.json"
    args = ["--root", str(root), "--baseline", str(baseline), "--targets", "app/a.py"]
    for extra in ([], ["--update"]):
        assert mc.main(args + extra) == 1
        out = capsys.readouterr()
        assert out.out.count("\n") == 1 and "--init" in out.out
    baseline.write_text("{not json")
    assert mc.main(args) == 1
    assert "--init" in capsys.readouterr().out
    baseline.write_text("{}")  # valid JSON, no "files" key
    assert mc.main(args) == 1
    assert "--init" in capsys.readouterr().out


def test_explicit_targets_must_match_baseline_targets(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE, "app/b.py": ASSIGNMENT})
    baseline = root / "mypy-baseline.json"
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py", "--init"]) == 0
    capsys.readouterr()
    before = baseline.read_text()
    for extra in ([], ["--update"]):
        assert mc.main(["--root", str(root), "--baseline", str(baseline),
                        "--targets", "app/b.py"] + extra) == 1
        out = capsys.readouterr().out
        assert out.count("\n") == 1 and "--targets" in out and "--init" in out
        assert baseline.read_text() == before


def test_settings_come_from_pyproject_and_fall_back_when_malformed(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[tool.mypy]\n"
        'files = ["app/a.py"]\n'
        'python_version = "3.13"\n'
        'follow_imports = "silent"\n'
    )
    assert mc._settings(tmp_path) == (["app/a.py"], "3.13", "silent")
    (tmp_path / "pyproject.toml").write_text("[tool.mypy]\nfiles = 7\n")
    assert mc._settings(tmp_path) == (mc.DEFAULT_TARGETS, mc.DEFAULT_PYTHON_VERSION,
                                      mc.DEFAULT_FOLLOW_IMPORTS)
    (tmp_path / "pyproject.toml").write_text("[tool.mypy\n")
    assert mc._settings(tmp_path) == (mc.DEFAULT_TARGETS, mc.DEFAULT_PYTHON_VERSION,
                                      mc.DEFAULT_FOLLOW_IMPORTS)


def test_missing_target_is_a_named_failure_not_a_count(tmp_path):
    with pytest.raises(SystemExit) as exc:
        mc.measure(tmp_path, ["app/nope.py"])
    assert "mypy failed (rc 2)" in str(exc.value) and "Cannot read file" in str(exc.value)


def test_baseline_without_targets_is_refused(tmp_path, capsys):
    """A baseline with no "targets" cannot pin what was measured: refuse, never measure."""
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"], files={"app/a.py": {"return-value": 1}})
    doc = json.loads(baseline.read_text())
    del doc["targets"]                          # an older baseline: no targets recorded
    baseline.write_text(json.dumps(doc))
    capsys.readouterr()
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 1
    out = capsys.readouterr().out
    assert 'has no "targets"' in out and "--init" in out


def test_measure_writes_no_mypy_cache_into_the_repo(tmp_path):
    """Each run caches in a temp directory it removes: the repo is never written."""
    _tree(tmp_path, {"app/a.py": ASSIGNMENT})
    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    assert mc.measure(tmp_path, ["app/a.py"]) == {"app/a.py": {"assignment": 1}}
    after = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    assert after == before
    assert not (tmp_path / ".mypy_cache").exists()


def test_measure_uses_a_temp_cache_outside_the_root_and_removes_it(tmp_path, monkeypatch):
    _tree(tmp_path, {"app/a.py": "x = 1\n"})
    seen = []
    real_popen = subprocess.Popen

    def spy(argv, *args, **kwargs):
        seen.append(list(argv))
        return real_popen(argv, *args, **kwargs)

    monkeypatch.setattr(mc.subprocess, "Popen", spy)
    assert mc.measure(tmp_path, ["app/a.py"]) == {}
    cache = Path(seen[0][seen[0].index("--cache-dir") + 1])
    assert cache != tmp_path / ".mypy_cache"
    assert not cache.is_relative_to(tmp_path)
    assert not cache.exists()                   # removed by the tool itself
    # the tool lets mypy read no config file and keeps targets behind "--" (never options)
    assert "--config-file=" in seen[0]
    assert seen[0][seen[0].index("--") + 1:] == ["app/a.py"]


# Every row is a config that hid a real error on the reviewed sha (rc 0, "mypy_check: ok");
# each must be refused (rc 2) before any measurement. `app/__init__.py` lets mypy name the target
# "app.a" so the override rows really apply on the old code.
_OVERRIDE_FILES = {"app/__init__.py": "", "app/a.py": ASSIGNMENT}
_IMPORT_FILES = {
    "app/__init__.py": "",
    "app/lib.py": 'def thing() -> str:\n    return "x"\n',
    "app/a.py": "from app.lib import thing\n\ndef g() -> int:\n    return thing()\n",
}


@pytest.mark.parametrize("case, files, pyproject, baseline_targets, cli_targets", [
    ("C01 no_ignore_errors = false",
     {"app/a.py": ASSIGNMENT},
     '[tool.mypy]\nfiles = ["app/a.py"]\nno_ignore_errors = false\n',
     ["app/a.py"], None),
    ("C08 implicit_optional = true",
     {"app/a.py": IMPLICIT_OPTIONAL},
     '[tool.mypy]\nfiles = ["app/a.py"]\nimplicit_optional = true\n',
     ["app/a.py"], None),
    ("C02 override module = app.a.*",
     _OVERRIDE_FILES,
     ('[tool.mypy]\nfiles = ["app/a.py"]\n'
      '[[tool.mypy.overrides]]\nmodule = "app.a.*"\nignore_errors = true\n'),
     ["app/a.py"], None),
    ("C03 override module = app.*.a",
     _OVERRIDE_FILES,
     ('[tool.mypy]\nfiles = ["app/a.py"]\n'
      '[[tool.mypy.overrides]]\nmodule = "app.*.a"\nignore_errors = true\n'),
     ["app/a.py"], None),
    ("C04 override no_ignore_errors = false",
     _OVERRIDE_FILES,
     ('[tool.mypy]\nfiles = ["app/a.py"]\n'
      '[[tool.mypy.overrides]]\nmodule = "app.a"\nno_ignore_errors = false\n'),
     ["app/a.py"], None),
    ("C06 override follow_imports = skip on an imported module",
     _IMPORT_FILES,
     ('[tool.mypy]\nfiles = ["app/a.py"]\n'
      '[[tool.mypy.overrides]]\nmodule = "app.lib"\nfollow_imports = "skip"\n'),
     ["app/a.py"], None),
    ("M05 override without a module",
     _OVERRIDE_FILES,
     ('[tool.mypy]\nfiles = ["app/a.py"]\n'
      '[[tool.mypy.overrides]]\nignore_errors = true\n'),
     ["app/a.py"], None),
    ("override for a module that is not a target is still refused",
     _OVERRIDE_FILES,
     ('[tool.mypy]\nfiles = ["app/a.py"]\n'
      '[[tool.mypy.overrides]]\nmodule = "some.other"\nignore_errors = true\n'),
     ["app/a.py"], None),
    ("C16 a root mypy.ini",
     {"app/a.py": ASSIGNMENT, "mypy.ini": "[mypy]\nignore_errors = True\n"},
     None, ["app/a.py"], ["app/a.py"]),
    ("C18 dot-slash targets and an exact override",
     _OVERRIDE_FILES,
     ('[tool.mypy]\nfiles = ["./app/a.py"]\n'
      '[[tool.mypy.overrides]]\nmodule = "app.a"\nignore_errors = true\n'),
     ["./app/a.py"], ["./app/a.py"]),
])
def test_unsafe_mypy_config_is_refused(tmp_path, capsys, case, files, pyproject,
                                       baseline_targets, cli_targets):
    """A config that can hide errors is refused (rc 2) with a named reason, never measured."""
    root = _tree(tmp_path, files)
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, baseline_targets)
    if pyproject is not None:
        (root / "pyproject.toml").write_text(pyproject)
    argv = ["--root", str(root), "--baseline", str(baseline)]
    if cli_targets is not None:
        argv += ["--targets", *cli_targets]
    capsys.readouterr()
    assert mc.main(argv) == 2, case
    assert "refusing" in capsys.readouterr().out, case


@pytest.mark.parametrize("key, value", [
    ("python_version", "3.12"),
    ("follow_imports", "skip"),
])
def test_settings_differing_from_the_baseline_are_refused(tmp_path, capsys, key, value):
    """The run's python_version/follow_imports must equal the baseline's recorded values."""
    root = _tree(tmp_path, {"app/a.py": "x = 1\n"})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])                     # records 3.13 / silent
    (root / "pyproject.toml").write_text(
        f'[tool.mypy]\nfiles = ["app/a.py"]\n{key} = "{value}"\n')
    assert mc.main(["--root", str(root), "--baseline", str(baseline)]) == 2
    out = capsys.readouterr().out
    assert key in out and "differs from the baseline's" in out and "refusing" in out


@pytest.mark.parametrize("case, content", [
    ("C09 inline # mypy: ignore-errors", "# mypy: ignore-errors\n" + ASSIGNMENT),
    ("C10 inline # mypy: disable-error-code",
     '# mypy: disable-error-code="assignment"\n' + ASSIGNMENT),
    ("C19 first-line # type: ignore", "# type: ignore\n" + ASSIGNMENT),
    # C21-C23: mypy drops the whole module for a type: ignore on any line before the first
    # statement, in any spelling. The old check only looked for the exact text on line 1.
    ("C21 ignore after a blank first line", "\n# type: ignore\n" + ASSIGNMENT),
    ("C22 comment without a space after #", "#type:ignore\n" + ASSIGNMENT),
    ("C23 SPDX line 1, ignore line 2", "# SPDX-License-Identifier: MIT\n# type: ignore\n" + ASSIGNMENT),
    ("C23b an error-code tag", "# type: ignore[assignment]\n" + ASSIGNMENT),
])
def test_inline_mypy_config_in_a_target_is_refused(tmp_path, capsys, case, content):
    """An inline config comment or a module-wide ignore before the first statement is refused,
    never measured."""
    root = _tree(tmp_path, {"app/a.py": content})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 2
    assert "refusing" in capsys.readouterr().out, case


def test_a_utf8_bom_before_a_module_ignore_is_refused(tmp_path, capsys):
    """Finding 1 (review of 41c84109): a UTF-8 BOM is stripped by mypy's own decode, so
    `# type: ignore` on BOM'd line 1 still drops the whole module. The file is read as bytes, so
    ast.parse strips the BOM; a text read would raise and silently allow the ignore."""
    root = _tree(tmp_path, {"app/a.py": "x = 1\n"})
    (root / "app" / "a.py").write_bytes(b"\xef\xbb\xbf# type: ignore\n" + ASSIGNMENT.encode())
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 2
    out = capsys.readouterr().out
    assert "# type: ignore" in out and "refusing" in out


def test_a_utf8_bom_before_a_plain_comment_is_allowed(tmp_path, capsys):
    """The BOM handling must not over-refuse: a BOM'd file with an ordinary comment and no
    module-wide ignore is measured, never refused."""
    root = _tree(tmp_path, {"app/a.py": "x = 1\n"})
    (root / "app" / "a.py").write_bytes(b"\xef\xbb\xbf# an ordinary comment\nx = 1\n")
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 0
    assert "mypy_check: ok" in capsys.readouterr().out


def test_a_type_ignore_inside_a_docstring_is_not_a_module_ignore(tmp_path, capsys):
    """Finding 2: `# type: ignore` inside a string before the first statement is not a type-ignore
    comment to the tokenizer, so it is measured, not refused (the text test would over-refuse)."""
    root = _tree(tmp_path, {"app/a.py": '"""# type: ignore"""\nx = 1\n'})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 0
    assert "mypy_check: ok" in capsys.readouterr().out


@pytest.mark.parametrize("case, target, via_files", [
    ("C20 an option as a target (pyproject files)", "--disable-error-code=assignment", True),
    ("dot-slash path", "./app/a.py", False),
    ("parent component", "app/../app/a.py", False),
    ("not a package directory", "app/noinit", False),
    ("not a .py file", "app/a.txt", False),
    ("does not exist", "app/nope.py", False),
])
def test_unsafe_target_is_refused(tmp_path, capsys, case, target, via_files):
    """Every target must be a repo-relative existing .py file or package dir, not an option."""
    root = _tree(tmp_path, {"app/a.py": ASSIGNMENT, "app/a.txt": "x = 1\n",
                            "app/noinit/x.py": "x = 1\n"})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, [target])
    argv = ["--root", str(root), "--baseline", str(baseline)]
    if via_files:
        (root / "pyproject.toml").write_text(
            f"[tool.mypy]\nfiles = [{json.dumps(target)}]\n")
    else:
        argv += ["--targets", target]
    assert mc.main(argv) == 2
    assert "refusing" in capsys.readouterr().out, case


def test_absolute_target_is_refused(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": ASSIGNMENT})
    baseline = root / "mypy-baseline.json"
    target = str(root / "app" / "a.py")
    _write_baseline(root, [target])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", target]) == 2
    assert "not a repo-relative path" in capsys.readouterr().out


def test_pyproject_files_differing_from_baseline_targets_is_refused(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE, "app/b.py": ASSIGNMENT})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py", "app/b.py"]\n')
    assert mc.main(["--root", str(root), "--baseline", str(baseline)]) == 1
    out = capsys.readouterr().out
    assert "--targets" in out and "--init" in out


def test_type_ignore_after_the_first_statement_is_allowed(tmp_path, capsys):
    """A `# type: ignore` after the first statement is an ordinary inline ignore, not a
    module-wide one: it is measured, never refused (mypy only drops the module before line 1's
    first statement)."""
    root = _tree(tmp_path, {"app/a.py": "x = 1\n# type: ignore\ny = 2\n"})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 0
    assert "mypy_check: ok" in capsys.readouterr().out


def test_a_comment_only_file_with_no_statement_is_not_a_module_ignore(tmp_path, capsys):
    """mypy needs a first statement to compare against: an empty or comment-only module is not
    refused on its type: ignore (there is nothing to hide)."""
    root = _tree(tmp_path, {"app/a.py": "# type: ignore\n"})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 0
    assert "mypy_check: ok" in capsys.readouterr().out


def test_unparseable_target_is_left_to_mypy_which_fails_closed(tmp_path):
    """C26: when ast cannot parse the target, the type-ignore check is skipped and mypy reports
    the syntax error: a named failure, never a count."""
    root = _tree(tmp_path, {"app/a.py": "# type: ignore\nx = (\n"})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    with pytest.raises(SystemExit) as exc:
        mc.main(["--root", str(root), "--baseline", str(baseline), "--targets", "app/a.py"])
    assert "mypy failed (rc 2)" in str(exc.value)


@pytest.mark.parametrize("stub", [
    "scanengine/text.pyi",          # C25: beside the target module, which mypy would prefer
    "app/unrelated.pyi",            # any stub under the root can shadow a module later
])
def test_pyi_stub_in_the_tree_is_refused(tmp_path, capsys, stub):
    """C25: a .pyi stub stands in for its .py module and reports no errors, hiding every error in
    it. The tree must carry none; the tool refuses (rc 2) before measuring."""
    root = _tree(tmp_path, {"scanengine/__init__.py": "", "app/__init__.py": "",
                            "scanengine/text.py": ASSIGNMENT, "app/unrelated.py": "x = 1\n"})
    (root / stub).parent.mkdir(parents=True, exist_ok=True)
    (root / stub).write_text("def plural(n: int, word: str) -> str: ...\n")
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["scanengine/text.py"], files={"scanengine/text.py": {"assignment": 1}})
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "scanengine/text.py"]) == 2
    out = capsys.readouterr().out
    assert stub in out and "refusing" in out


def test_pyi_stubs_in_unresolvable_directories_are_ignored(tmp_path, capsys):
    """Finding 3: a stub in a dot-directory (an in-repo .venv), node_modules or __pycache__ is not
    resolved by mypy, so it is ignored; every other .pyi under the root is still refused (see
    test_pyi_stub_in_the_tree_is_refused)."""
    root = _tree(tmp_path, {"scanengine/__init__.py": "", "scanengine/text.py": "x = 1\n"})
    for rel in (".venv/lib/python3.13/site-packages/thing.pyi",
                "node_modules/pkg/thing.pyi",
                "scanengine/__pycache__/thing.pyi"):
        stub = root / rel
        stub.parent.mkdir(parents=True, exist_ok=True)
        stub.write_text("x: int\n")
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["scanengine/text.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "scanengine/text.py"]) == 0
    assert "mypy_check: ok" in capsys.readouterr().out


def test_a_tree_that_cannot_be_scanned_for_stubs_is_refused(tmp_path):
    """A scan failure must refuse, never pass as "no stubs found" (fail closed)."""
    reasons = mc._stub_reasons(tmp_path / "does-not-exist")
    assert len(reasons) == 1 and "cannot scan" in reasons[0] and "refusing" in reasons[0]


def test_setup_cfg_mypy_section_is_refused(tmp_path, capsys):
    """N06 (608 r2 m4): a [mypy] section in setup.cfg configures mypy behind the tool's back."""
    root = _tree(tmp_path, {"app/a.py": ASSIGNMENT,
                            "setup.cfg": "[metadata]\nname = x\n\n[mypy]\nignore_errors = True\n"})
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 2
    out = capsys.readouterr().out
    assert "setup.cfg" in out and "refusing" in out


def test_symlinked_target_outside_the_repo_is_refused(tmp_path, capsys):
    """N13 (608 r2 m4): a target symlinked to a file outside the root must be refused, or mypy
    measures a file the tree does not own."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "a.py").write_text(ASSIGNMENT)
    root = _tree(tmp_path / "root", {"app/__init__.py": "", "app/keep.py": "x = 1\n"})
    os.symlink(outside / "a.py", root / "app" / "a.py")
    baseline = root / "mypy-baseline.json"
    _write_baseline(root, ["app/a.py"])
    assert mc.main(["--root", str(root), "--baseline", str(baseline),
                    "--targets", "app/a.py"]) == 2
    assert "outside the repo" in capsys.readouterr().out


def _wait_pid_gone(pid, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def _hanging_fake_mypy(path, pids):
    """Write an executable at `path` that spawns a child and hangs, recording both pids."""
    path.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, subprocess, sys, time\n"
        f"d = pathlib.Path({str(pids)!r})\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "(d / 'child.pid').write_text(str(child.pid))\n"
        "(d / 'parent.pid').write_text(str(os.getpid()))\n"
        "time.sleep(60)\n")
    path.chmod(0o755)
    return path


def _fake_python_bin(tmp_path):
    """A directory whose `python` is the base interpreter and whose `mypy` the test writes: the
    tool's _mypy_bin() then finds the fake beside sys.executable."""
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    os.symlink(getattr(sys, "_base_executable", sys.executable), fakebin / "python")
    return fakebin


def _wait_file(path, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if path.exists():
            return True
        time.sleep(0.05)
    return False


def test_timeout_kills_the_whole_mypy_process_group(tmp_path, monkeypatch):
    """A hanging mypy is killed with its children: no mypy is left running."""
    pids = tmp_path / "pids"
    pids.mkdir()
    monkeypatch.setattr(mc, "_mypy_bin",
                        lambda: str(_hanging_fake_mypy(tmp_path / "fake_mypy", pids)))
    with pytest.raises(SystemExit) as exc:
        mc.measure(tmp_path, ["app/a.py"], timeout=2.0)
    assert "timed out" in str(exc.value) and "process group" in str(exc.value)
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_to_the_tool_kills_the_mypy_group_and_removes_the_cache(tmp_path, sig):
    """SIGINT/SIGTERM to the real tool kill mypy's own session and remove the temp cache."""
    fakebin = _fake_python_bin(tmp_path)
    pids = tmp_path / "pids"
    pids.mkdir()
    _hanging_fake_mypy(fakebin / "mypy", pids)
    root = _tree(tmp_path / "root", {"app/a.py": "x = 1\n"})
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py"]\n')
    _write_baseline(root, ["app/a.py"])
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    tool = Path(__file__).resolve().parents[1] / "tools" / "mypy_check.py"
    proc = subprocess.Popen(
        [str(fakebin / "python"), str(tool), "--root", str(root)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ, "TMPDIR": str(tmpdir)})
    try:
        assert _wait_file(pids / "child.pid"), "the fake mypy never started"
        time.sleep(0.3)
        proc.send_signal(sig)
        proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 128 + sig
    parent = int((pids / "parent.pid").read_text())
    child = int((pids / "child.pid").read_text())
    assert _wait_pid_gone(parent)
    assert _wait_pid_gone(child)
    assert not list(tmpdir.glob("mypy-check-cache-*"))


def test_main_without_targets_uses_pyproject_files(tmp_path):
    root = _tree(tmp_path, {"app/a.py": RETURN_VALUE})
    (root / "pyproject.toml").write_text('[tool.mypy]\nfiles = ["app/a.py"]\n')
    baseline = root / "mypy-baseline.json"
    assert mc.main(["--root", str(root), "--baseline", str(baseline), "--init"]) == 0
    assert json.loads(baseline.read_text())["files"] == {"app/a.py": {"return-value": 1}}
    assert mc.main(["--root", str(root), "--baseline", str(baseline)]) == 0


def test_safety_files_carry_no_mypy_errors():
    """NEXT 519b (pen RED test): the four safety files reach zero mypy errors; the baseline keeps no counts."""
    baseline = json.loads((Path(__file__).resolve().parents[1] / "mypy-baseline.json").read_text())
    left = {f: c for f, c in baseline["files"].items() if any(c.values())}
    assert not left, f"mypy errors still in the baseline: {left}"
