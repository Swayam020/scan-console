"""NEXT 168 R3 (PLAN §2 FIX 2, RED list 3): a port whose version named no one version was not matched. Annex B says so
beside the port (FIX 2, carried from v1); page 5 of the main report says how many, once, and points to Annex B. A run
written before the record existed (no `version_not_exact` key) prints no count, and nothing reads as 0; an empty record
prints no line. The count is Annex B's own marked rows, so the pointer finds every port it counts."""
import json
import re
from html import unescape
from pathlib import Path

import pytest

import test_report_context as trc
from scanengine import report
from scanengine.report import build_context, render_annex, render_main
from scanengine.run import StageState
from test_report_render import site  # noqa: F401  (pytest fixture)

A, B = "192.0.2.30", "192.0.2.31"
INEXACT, INEXACT_2 = "10.3.23 or earlier", "3.X - 4.X"
DEVICES = [trc.device(A, ports=[{**trc.port(53, product="Acme Resolver"), "version": INEXACT},
                                {**trc.port(53, proto="udp", product="Acme Resolver"), "version": "10.3.23"}]),
           trc.device(B, ports=[{**trc.port(8080, product="Acme Web"), "version": INEXACT_2},
                                {**trc.port(22, product="OpenSSH"), "version": "8.9p1"}])]
ROWS = [{"device": A, "port": 53, "proto": "tcp", "version": INEXACT},
        {"device": B, "port": 8080, "proto": "tcp", "version": INEXACT_2}]


def _ctx(tmp_path, site, rows="absent"):  # noqa: F811
    vj = {"vulns": [], "ruled_out": []} | ({} if rows == "absent" else {"version_not_exact": rows})
    run = trc.plant(tmp_path, artefacts=trc.run_files({"inventory.json": DEVICES, "vulns.json": vj}),
                    stages={**trc.STAGES, "vulns": StageState(state="done")})
    return build_context(run, site, trc.NOW)


def _sec(page: str, sid: str) -> str:
    m = re.search(rf'<section[^>]*id="{sid}"[^>]*>(.*?)</section>', page, re.S)
    assert m, sid
    return m.group(1)


def _text(fragment: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def test_annex_b_marks_each_not_exact_port_with_the_uis_words(tmp_path, site):  # noqa: F811
    b = _text(_sec(render_annex(_ctx(tmp_path, site, ROWS)), "annex-b"))
    assert f"version not exact ({INEXACT}): not matched" in b
    assert f"version not exact ({INEXACT_2}): not matched" in b
    assert b.count("not matched") == 2                       # the udp 53 and the exact 22 carry no note


def test_page_5_counts_them_once_and_points_to_annex_b(tmp_path, site):  # noqa: F811
    ctx = _ctx(tmp_path, site, ROWS)
    assert ctx["vulns"]["status"] == "done"
    p5 = _text(_sec(render_main(ctx), "cves"))
    assert ("2 ports had no exact version, so they were not matched; each is listed, with the version it gave, "
            "in Appendix B of the annex.") in p5
    assert p5.count("no exact version") == 1


def test_one_port_reads_in_the_singular(tmp_path, site):  # noqa: F811
    p5 = _text(_sec(render_main(_ctx(tmp_path, site, ROWS[:1])), "cves"))
    assert "1 port had no exact version, so it was not matched; each is listed" not in p5
    assert ("1 port had no exact version, so it was not matched; it is listed, with the version it gave, "
            "in Appendix B of the annex.") in p5


@pytest.mark.parametrize("rows", ["absent", []], ids=["older-run-not-recorded", "every-version-exact"])
def test_no_record_or_an_empty_one_prints_no_count(tmp_path, site, rows):  # noqa: F811
    ctx = _ctx(tmp_path, site, rows)
    assert ctx["versions_not_exact"] == (None if rows == "absent" else 0)   # not recorded is never a 0 (mutant M2)
    main, b = render_main(ctx), _text(_sec(render_annex(ctx), "annex-b"))
    p5 = _text(_sec(main, "cves"))
    assert "no exact version" not in p5 and "0 ports" not in p5
    assert "not matched" not in b
    assert "not recorded" not in p5                         # an older run says nothing here, never a 0 or a guess


def test_a_count_only_where_the_lookup_ran(tmp_path, site):  # noqa: F811
    """The rows are the lookup's own record; a run whose CVE step did not finish prints its own note, no count."""
    ctx = _ctx(tmp_path, site, ROWS)
    ctx["vulns"] = {**ctx["vulns"], "status": "failed", "note": "the lookup stopped"}
    assert "no exact version" not in _text(render_main(ctx))


def test_the_count_is_annex_bs_marked_rows(tmp_path, site):  # noqa: F811
    """A record row for a port Annex B does not list (no product, or a device not in this run) is not counted: the
    pointer must find every port the line counts."""
    stray = [*ROWS, {"device": "192.0.2.99", "port": 80, "proto": "tcp", "version": "2.x"}]
    ctx = _ctx(tmp_path, site, stray)
    assert ctx["versions_not_exact"] == sum(1 for v in ctx["appendix_versions"] if v["not_exact"]) == 2
    assert "2 ports had no exact version" in _text(_sec(render_main(ctx), "cves"))


def test_the_record_reaches_the_annex_through_the_real_reader(tmp_path, site):  # noqa: F811
    run = trc.plant(tmp_path, artefacts=trc.run_files({"inventory.json": DEVICES, "vulns.json": {
        "vulns": [], "ruled_out": [], "version_not_exact": ROWS}}), stages={**trc.STAGES, "vulns": StageState(state="done")})
    assert json.loads((run / "vulns.json").read_text())["version_not_exact"] == ROWS
    assert build_context(run, site, trc.NOW)["versions_not_exact"] == 2


# --- R3 carry, review 3368759f NIT-6 (pen: R3): a full theme reads no variable v2 never sets --------------------------
THEMES = sorted((Path(report.__file__).parent / "templates" / "themes").glob("*.css"))


@pytest.mark.parametrize("theme", THEMES, ids=lambda p: p.stem)
def test_every_variable_a_theme_reads_is_set_by_the_theme_or_by_v2(theme):
    """With report.V2_THEME_FULL on, the theme goes in after report-v2.css. A var() of a variable no one sets is invalid at
    computed-value time: navy's `@top-right{content:var(--report-marking)}` reset v2's running head to nothing."""
    v2 = (Path(report.__file__).parent / "templates" / "report-v2.css").read_text(encoding="utf-8")
    css = report.CSS_COMMENT.sub("", theme.read_text(encoding="utf-8"))
    used = set(re.findall(r"var\(\s*(--[\w-]+)", css))
    assert used, theme.name
    assert used <= set(re.findall(r"(--[\w-]+)\s*:", css + v2)), theme.name


def test_a_full_theme_keeps_v2s_running_head(monkeypatch, tmp_path, site):  # noqa: F811
    monkeypatch.setattr(report, "V2_THEME_FULL", True)
    css = report.v2_css({"org": "Lab", "site": "lab", "title": "Internal Network Scan", "started": "2026-11-30"},
                        type("T", (), {"name": "navy"})())
    tops = re.findall(r"@top-right\s*\{([^}]*)\}", css)
    assert tops and 'content:"site lab · Internal Network Scan · 2026-11-30"' in tops[0]
    assert all("var(" not in t for t in tops)
