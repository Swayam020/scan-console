"""Tests for tools/coverage_summary.py (NEXT 605), on synthetic coverage JSON only.

The tool is a dev script, not a package module, so it is loaded from its path. No coverage
run happens here: the fixtures are hand-built reports in the shape `coverage json` writes
(files -> summary with num_statements, missing_lines, percent_covered; totals likewise).
"""
import importlib.util
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOL_PATH = REPO_ROOT / "tools" / "coverage_summary.py"


def _load_tool():
    spec = importlib.util.spec_from_file_location("coverage_summary", TOOL_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


coverage_summary = _load_tool()


def _file(statements=10, missed=2, percent=80.0):
    return {
        "executed_lines": list(range(1, statements - missed + 1)),
        "missing_lines": list(range(statements - missed + 1, statements + 1)),
        "excluded_lines": [],
        "summary": {
            "covered_lines": statements - missed,
            "num_statements": statements,
            "percent_covered": percent,
            "missing_lines": missed,
            "excluded_lines": 0,
            "num_branches": 0,
            "covered_branches": 0,
            "missing_branches": 0,
        },
    }


def _report(files, statements=100, missed=10, percent=90.0):
    return {
        "meta": {"format": 3, "version": "7.18.0"},
        "files": files,
        "totals": {
            "covered_lines": statements - missed,
            "num_statements": statements,
            "percent_covered": percent,
            "missing_lines": missed,
            "excluded_lines": 0,
            "num_branches": 0,
            "covered_branches": 0,
            "missing_branches": 0,
        },
    }


def test_total_and_product_files_only():
    """Only scanengine/ and app/ files are listed; totals come from the report's totals."""
    report = _report(
        {
            "scanengine/guard.py": _file(200, 40, 80.0),
            "scanengine/nested/deep.py": _file(50, 5, 90.0),
            "app/manager.py": _file(100, 10, 90.0),
            "tests/test_guard.py": _file(500, 500, 0.0),
            "tools/quality_ratchet.py": _file(90, 90, 0.0),
            "scanenginex/other.py": _file(10, 9, 10.0),
        },
        statements=1234,
        missed=181,
        percent=85.33333333333334,
    )

    text = coverage_summary.summarize(report)
    lines = text.splitlines()

    assert lines[0] == "total: 85.3% (1234 statements, 181 missed)"
    assert "  scanengine/guard.py: 200 statements, 40 missed, 80.0%" in lines
    assert "  app/manager.py: 100 statements, 10 missed, 90.0%" in lines
    # A nested path under a product package is still a product file.
    assert "  scanengine/nested/deep.py: 50 statements, 5 missed, 90.0%" in lines
    # Non-product paths never appear, including one that merely shares a prefix.
    joined = "\n".join(lines)
    assert "tests/test_guard.py" not in joined
    assert "tools/quality_ratchet.py" not in joined
    assert "scanenginex/other.py" not in joined
    # Ranked by missed lines, descending.
    assert lines.index("  scanengine/guard.py: 200 statements, 40 missed, 80.0%") < lines.index(
        "  app/manager.py: 100 statements, 10 missed, 90.0%"
    ) < lines.index("  scanengine/nested/deep.py: 50 statements, 5 missed, 90.0%")


def test_caps_at_25_and_breaks_ties_by_path():
    """30 product files: the top 25 by missed lines, ties in path order, say 25 of 30."""
    files = {
        f"scanengine/mod{index:02d}.py": _file(10, index, 0.0)
        for index in range(30)
    }
    # Two files with the same missed count pin the alphabetical tie-break.
    files["app/z_tie.py"] = _file(10, 29, 0.0)
    files["app/a_tie.py"] = _file(10, 29, 0.0)

    text = coverage_summary.summarize(_report(files))
    lines = text.splitlines()

    assert "product files with the most uncovered lines (25 of 32):" in lines
    rows = [line for line in lines if line.startswith("  ")]
    assert len(rows) == 25
    # Highest missed first, ties "app/a_tie.py" before "app/z_tie.py".
    assert rows[0] == "  app/a_tie.py: 10 statements, 29 missed, 0.0%"
    assert rows[1] == "  app/z_tie.py: 10 statements, 29 missed, 0.0%"


def test_file_with_zero_missed_still_lists_and_empty_report_is_honest():
    """A 100% file is listed (it is a product file); an empty report lists none."""
    text = coverage_summary.summarize(_report({"app/healthy.py": _file(20, 0, 100.0)}))
    assert "app/healthy.py: 20 statements, 0 missed, 100.0%" in text

    empty = coverage_summary.summarize(_report({}))
    assert empty.splitlines()[0] == "total: 90.0% (100 statements, 10 missed)"
    assert empty.splitlines()[-1] == "  (none)"


def test_main_reads_a_report_file_and_prints_it(tmp_path, capsys):
    report = _report({"app/manager.py": _file(100, 10, 90.0)})
    path = tmp_path / "c.json"
    path.write_text(json.dumps(report), encoding="utf-8")

    assert coverage_summary.main([str(path)]) == 0

    out = capsys.readouterr().out
    assert "total: 90.0% (100 statements, 10 missed)" in out
    assert "app/manager.py: 100 statements, 10 missed, 90.0%" in out


def test_main_reports_a_missing_or_bad_report_with_exit_2(tmp_path, capsys):
    missing = tmp_path / "absent.json"
    assert coverage_summary.main([str(missing)]) == 2
    assert "absent.json" in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert coverage_summary.main([str(bad)]) == 2
    err = capsys.readouterr().err
    assert "bad.json" in err
    assert "Traceback" not in err

    wrong_shape = tmp_path / "list.json"
    wrong_shape.write_text("[]", encoding="utf-8")
    assert coverage_summary.main([str(wrong_shape)]) == 2
    assert "not a coverage JSON report" in capsys.readouterr().err
