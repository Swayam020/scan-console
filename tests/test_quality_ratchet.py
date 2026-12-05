"""Code-quality ratchet: counts may stay or fall, never rise (tools/quality_ratchet.py)."""
import importlib.util
import json
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "quality_ratchet", Path(__file__).resolve().parents[1] / "tools" / "quality_ratchet.py"
)
qr = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(qr)

CLOSURE = (
    "def f():\n    out = []\n    for i in range(3):\n"
    "        out.append(lambda: i)\n    return out\n"
)
LONG = "def big():\n" + "    print(1)\n" * 100


def _complex(name, branches):
    """A function whose mccabe complexity is 1 + branches (each `if` adds one)."""
    body = "".join(f"    if x == {i}:\n        x += 1\n" for i in range(branches))
    return f"def {name}(x):\n{body}    return x\n"


def _tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def test_measure_counts_rules_and_long_functions(tmp_path):
    _tree(tmp_path, {"scanengine/a.py": CLOSURE + LONG, "scanengine/clean.py": "x = 1\n"})
    got = qr.measure(tmp_path, ["scanengine"])
    assert got == {"scanengine/a.py": {"B023": 1, qr.LONG: 1}}


def test_function_of_exactly_100_lines_is_not_long(tmp_path):
    _tree(tmp_path, {"app/a.py": "def ok():\n" + "    print(1)\n" * 99})
    assert qr.measure(tmp_path, ["app"]) == {}


def test_measure_counts_c901_only_above_max_complexity(tmp_path):
    # complexity 15 == MAX_COMPLEXITY is allowed; 16 is one finding.
    _tree(tmp_path, {"app/a.py": _complex("at_limit", 14) + _complex("over", 15)})
    assert qr.measure(tmp_path, ["app"]) == {"app/a.py": {"C901": 1}}


def test_max_complexity_is_pinned():
    assert qr.MAX_COMPLEXITY == 15


def test_c901_gate_fails_on_rise_and_update_lowers_on_fall(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": _complex("f", 15) + _complex("g", 15)})
    baseline = root / "quality-baseline.json"
    args = ["--root", str(root), "--baseline", str(baseline), "--paths", "app"]
    assert qr.main(args + ["--init"]) == 0
    assert json.loads(baseline.read_text())["files"] == {"app/a.py": {"C901": 2}}
    capsys.readouterr()
    # fall: one function fixed; check passes with a note, --update lowers
    (root / "app/a.py").write_text(_complex("f", 15))
    assert qr.main(args) == 0
    out = capsys.readouterr().out
    assert "may lower baseline" in out and "C901" in out
    assert qr.main(args + ["--update"]) == 0
    assert json.loads(baseline.read_text())["files"] == {"app/a.py": {"C901": 1}}
    capsys.readouterr()
    # rise: the second too-complex function is back; check fails and --update refuses
    (root / "app/a.py").write_text(_complex("f", 15) + _complex("g", 15))
    assert qr.main(args) == 1
    assert "C901" in capsys.readouterr().out
    before = baseline.read_text()
    assert qr.main(args + ["--update"]) == 1
    assert baseline.read_text() == before


def test_check_passes_when_equal_and_fails_on_rise(tmp_path):
    root = _tree(tmp_path, {"app/a.py": CLOSURE})
    base = qr.measure(root, ["app"])
    assert qr.compare(base, base) == ([], [])
    worse = {"app/a.py": {"B023": 2}}
    errors, _ = qr.compare(base, worse)
    assert errors and "app/a.py" in errors[0] and "B023" in errors[0]


def test_new_file_with_any_finding_fails(tmp_path):
    errors, _ = qr.compare({}, {"app/new.py": {"F401": 1}})
    assert errors and "app/new.py" in errors[0]


def test_new_rule_in_known_file_fails(tmp_path):
    errors, _ = qr.compare({"app/a.py": {"B023": 1}}, {"app/a.py": {"B023": 1, "F811": 1}})
    assert errors and "F811" in errors[0]


def test_fall_reports_may_lower(tmp_path):
    errors, notes = qr.compare({"app/a.py": {"B023": 3}}, {"app/a.py": {"B023": 1}})
    assert errors == []
    assert notes == ["ratchet: may lower baseline: app/a.py B023 3 -> 1"]


def test_vanished_file_reports_may_lower():
    errors, notes = qr.compare({"app/gone.py": {"F401": 2}}, {})
    assert errors == [] and "app/gone.py" in notes[0]


def test_main_check_and_update_cycle(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": CLOSURE + CLOSURE.replace("def f", "def g")})
    baseline = root / "quality-baseline.json"
    args = ["--root", str(root), "--baseline", baseline, "--paths", "app"]
    args = [str(a) for a in args]
    # no baseline file yet: --init writes it
    assert qr.main(args + ["--init"]) == 0
    assert json.loads(baseline.read_text())["files"] == {"app/a.py": {"B023": 2}}
    assert qr.main(args) == 0
    # fix one: check passes with a note, update lowers
    (root / "app/a.py").write_text(CLOSURE)
    assert qr.main(args) == 0
    assert "ratchet: may lower baseline" in capsys.readouterr().out
    assert qr.main(args + ["--update"]) == 0
    assert json.loads(baseline.read_text())["files"] == {"app/a.py": {"B023": 1}}
    # rise: check fails, update refuses and leaves the file alone
    (root / "app/a.py").write_text(CLOSURE + CLOSURE.replace("def f", "def g"))
    assert qr.main(args) == 1
    before = baseline.read_text()
    assert qr.main(args + ["--update"]) == 1
    assert baseline.read_text() == before


def test_update_drops_cleaned_files(tmp_path):
    root = _tree(tmp_path, {"app/a.py": CLOSURE})
    baseline = root / "b.json"
    args = ["--root", str(root), "--baseline", str(baseline), "--paths", "app"]
    qr.main(args + ["--init"])
    (root / "app/a.py").write_text("x = 1\n")
    assert qr.main(args + ["--update"]) == 0
    assert json.loads(baseline.read_text())["files"] == {}


def _run_main(argv):
    try:
        return qr.main(argv)
    except Exception as exc:  # a traceback is the bug this test guards
        raise AssertionError(f"main raised instead of refusing: {exc!r}") from exc


def test_missing_or_unreadable_baseline_prints_init_hint(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": "x = 1\n"})
    baseline = root / "quality-baseline.json"
    args = ["--root", str(root), "--baseline", str(baseline), "--paths", "app"]
    for extra in ([], ["--update"]):
        assert _run_main(args + extra) == 1
        out = capsys.readouterr()
        assert out.out.count("\n") == 1 and "--init" in out.out
    baseline.write_text("{not json")
    assert _run_main(args) == 1
    assert "--init" in capsys.readouterr().out
    baseline.write_text("{}")  # valid JSON, no "files" key
    assert _run_main(args) == 1
    assert "--init" in capsys.readouterr().out


def test_long_func_docstring_states_limits():
    doc = " ".join((qr.__doc__ or "").split())
    assert "100" in doc
    assert "can grow" in doc
    assert "nested functions are counted separately" in doc


def test_explicit_paths_must_match_baseline_paths(tmp_path, capsys):
    root = _tree(tmp_path, {"app/a.py": CLOSURE, "scanengine/b.py": CLOSURE})
    baseline = root / "quality-baseline.json"
    init = ["--root", str(root), "--baseline", str(baseline),
            "--paths", "app", "scanengine", "--init"]
    assert _run_main(init) == 0
    capsys.readouterr()
    before = baseline.read_text()
    for extra in ([], ["--update"]):
        argv = ["--root", str(root), "--baseline", str(baseline),
                "--paths", "scanengine"] + extra
        assert _run_main(argv) == 1
        out = capsys.readouterr().out
        assert out.count("\n") == 1 and "--paths" in out and "--init" in out
        assert baseline.read_text() == before  # app/ entries not dropped
    # order alone is not a difference
    assert _run_main(["--root", str(root), "--baseline", str(baseline),
                      "--paths", "scanengine", "app"]) == 0
    # older baseline with no "paths" field: --paths is not refused
    doc = json.loads(before)
    del doc["paths"]
    baseline.write_text(json.dumps(doc))
    for extra in ([], ["--update"]):
        assert _run_main(["--root", str(root), "--baseline", str(baseline),
                          "--paths", "scanengine"] + extra) == 0
        capsys.readouterr()
    # --init may write a baseline with new paths
    assert _run_main(["--root", str(root), "--baseline", str(baseline),
                      "--paths", "app", "--init"]) == 0
    assert json.loads(baseline.read_text())["paths"] == ["app"]
    capsys.readouterr()
