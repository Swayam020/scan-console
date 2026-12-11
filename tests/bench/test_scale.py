"""Scale bench tests (tools/bench_scale.py). The e2e fixture runs the real pipeline at N=5 and N=20: several
children each, a few seconds; it is not `slow`, so a bench that masks a failure or measures an empty run is caught."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

WORKTREE = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def bench_run(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("bench")
    done = subprocess.run([sys.executable, "tools/bench_scale.py", "--sizes", "5,20", "--output", str(tmp / "out"),
                           "--json", str(tmp / "r.json")], capture_output=True, text=True, cwd=WORKTREE)
    data = json.loads((tmp / "r.json").read_text()) if (tmp / "r.json").exists() else None
    return done, data


def _result(data, size):
    return next(r for r in data["results"] if r["size"] == size)


def test_e2e_every_stage_rc0_and_inventory_has_n_hosts(bench_run):
    done, data = bench_run
    assert done.returncode == 0, done.stdout + done.stderr
    for size in (5, 20):
        r = _result(data, size)
        assert [s["stage"] for s in r["stages"]] == ["synth", "rebuild", "analysis", "cve", "report", "console"]
        assert all(s["rc"] == 0 and s["ok"] for s in r["stages"]), r["stages"]
        assert r["inventory_hosts"] == size


def test_e2e_report_grows_with_n(bench_run):
    _done, data = bench_run
    small, big = _result(data, 5)["report_kb"], _result(data, 20)["report_kb"]
    assert big > small > 0, (small, big)


def test_e2e_console_pages_200_and_name_hosts(bench_run):
    _done, data = bench_run
    pages = _result(data, 20)["console"]["pages"]
    assert set(pages) == {"run", "report"}
    assert all(p["status"] == 200 and p["hosts_named"] > 0 for p in pages.values()), pages


def test_e2e_every_stage_has_a_child_time_and_rss(bench_run):
    _done, data = bench_run
    for s in _result(data, 20)["stages"]:
        assert s["seconds"] > 0 and s["rss_kb"] > data["floor_kb"] // 2, s


def test_e2e_report_says_html_only_when_there_is_no_chrome(bench_run):
    _done, data = bench_run
    report = next(s for s in _result(data, 5)["stages"] if s["stage"] == "report")
    assert report["note"] == "html+pdf" or (report["note"].startswith("html-only") and report["rc"] == 0)


def _bench_module():
    sys.path.insert(0, str(WORKTREE))
    import tools.bench_scale as bench
    return bench


@pytest.mark.parametrize("rc,out,html,ok,note", [
    (0, '{"mode": "html+pdf"}', True, True, "html+pdf"),
    (0, '{"mode": "html+pdf"}', False, False, "html+pdf"),                  # rc 0 but no report.html: fails
    (0, '{"mode": "html-only"}', True, True, "html-only"),
    (0, '{"mode": "html-only"}', False, False, "html-only"),
    (0, "", True, False, "failed"),                                          # rc 0 that does not say its mode
    (1, '{"mode": "html-only"}', True, False, "failed"),                     # any failure (Chrome that broke, a traceback)
])
def test_report_stage_gates_rc_mode_and_file(tmp_path, rc, out, html, ok, note):
    if html:
        (tmp_path / "report.html").write_text("x")
    child = {"rc": rc, "seconds": 1.0, "rss_kb": 1, "stdout": out, "stderr": "Traceback"}
    stage = _bench_module().report_stage(child, tmp_path)
    assert stage["ok"] is ok and stage["note"].startswith(note)


def _report_child(monkeypatch, tmp_path, error):
    """tools.bench_stages.report with report.generate replaced by one that raises `error` (or returns)."""
    from scanengine import report
    from scanengine.site import Site
    sys.path.insert(0, str(WORKTREE))
    import tools.bench_stages as stages

    def generate(*_a, **_k):
        if error is not None:
            raise error
    monkeypatch.setattr(report, "generate", generate)
    monkeypatch.setattr("scanengine.site.load_site", lambda *_a, **_k: Site)
    return stages.report(tmp_path, "x", tmp_path)


def test_report_child_no_chrome_is_html_only_rc0(monkeypatch, tmp_path, capsys):
    from scanengine import report
    assert _report_child(monkeypatch, tmp_path, report.PrintError(report.NO_CHROME)) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "html-only"


def test_report_child_a_chrome_that_fails_is_not_masked(monkeypatch, tmp_path):
    from scanengine import report
    with pytest.raises(report.PrintError, match="Chrome exited 1"):
        _report_child(monkeypatch, tmp_path, report.PrintError("Chrome exited 1"))
    with pytest.raises(ValueError):
        _report_child(monkeypatch, tmp_path, ValueError("render broke"))


def test_report_child_with_chrome_says_html_plus_pdf(monkeypatch, tmp_path, capsys):
    assert _report_child(monkeypatch, tmp_path, None) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "html+pdf"


def test_child_rss_is_the_childs_own_not_the_parents(tmp_path):
    """A 120 MB child reads >= 120 MB, an empty one far less. Run from a fresh lean interpreter: Linux reports at
    least the parent's size at spawn, and pytest's own process is hundreds of MB."""
    grow = "x = bytearray(120 * 2**20)\nfor i in range(0, len(x), 4096): x[i] = 1"
    code = ("import json, sys; sys.path.insert(0, %r); import tools.bench_scale as b\n"
            "from pathlib import Path\n"
            "big = b.run_child([sys.executable, '-c', %r], Path(%r))\n"
            "empty = b.run_child([sys.executable, '-c', 'pass'], Path(%r))\n"
            "print(json.dumps([big['rc'], big['rss_kb'], empty['rss_kb']]))") % (
                str(WORKTREE), grow, str(WORKTREE), str(WORKTREE))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=tmp_path, check=True)
    rc, big, empty = json.loads(out.stdout)
    assert rc == 0 and big >= 120 * 1024 and empty < 60 * 1024 and big - empty >= 100 * 1024


def test_run_child_reports_a_failing_child(tmp_path):
    child = _bench_module().run_child([sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"], tmp_path)
    assert child["rc"] == 3 and "boom" in child["stderr"]


def test_inventory_hosts_counts_and_flags_a_missing_file(tmp_path):
    bench = _bench_module()
    (tmp_path / "inventory.json").write_text('[{"id": "10.0.0.1"}, {"id": "10.0.0.2"}]')
    assert bench.inventory_hosts(tmp_path) == 2
    assert bench.inventory_hosts(tmp_path / "missing") == -1
