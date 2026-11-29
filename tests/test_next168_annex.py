"""NEXT 168 step 4: the technical annex (annex.html / annex.pdf), the report's second file. Its index and sections A-I follow the
approved design (report-design/1-final-approved/scan-report/pages/annex-*.png); every table and empty-state word is today's report
section, moved, never reworded. generate() writes four files from one context."""
import re
from pathlib import Path

import pytest

from scanengine import report
from scanengine.report import ReportError, annex_index, build_context, generate, render_annex, render_html
from test_report_context import NOW, plant
from test_report_render import fake_print, run_dir, site  # noqa: F401  (fixtures)

TEMPLATES = Path(report.__file__).resolve().parent / "templates"
MAIN = (TEMPLATES / "report.html").read_text(encoding="utf-8")
ANNEX = (TEMPLATES / "report-annex.html").read_text(encoding="utf-8")


def empties(src):
    return set(re.findall(r'<p class="empty">(.*?)</p>', src))


def test_every_empty_state_word_of_the_appendices_is_moved_verbatim():
    """Appendix A-I's and section 2b/3's empty-state sentences in today's report: each one is in the annex, character for character."""
    i, j = MAIN.index("<h2>3 Exposed services</h2>"), MAIN.index("<h2>4 Monitoring coverage</h2>")
    k = MAIN.index('<h2 class="pb">Appendix A — Inventory</h2>')
    v = MAIN.index('<h2 id="cves">2b Known vulnerabilities (CVEs)</h2>')
    moved = empties(MAIN[i:j]) | empties(MAIN[k:]) | empties(MAIN[v:i])
    assert len(moved) >= 12, moved
    assert moved <= empties(ANNEX), moved - empties(ANNEX)


def test_the_annex_names_no_tool_path(tmp_path, site):
    page = render_annex(build_context(plant(tmp_path), site, NOW))
    assert "/usr/bin" not in page and "/opt/" not in page and "/data/" not in page


def test_the_index_lists_a_to_i_with_counts_or_a_word(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    idx = annex_index(ctx)
    assert [r["letter"] for r in idx] == list("ABCDEFGHI")
    for r in idx:
        assert (r["count"] is None) != (r["word"] is None), r
    assert idx[0]["count"] == len(ctx["appendix_inventory"])
    page = render_annex(ctx)
    for r in idx:
        assert f'data-letter="{r["letter"]}"' in page


def test_a_site_with_no_siem_says_not_set_up_never_a_zero(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    ctx = dict(ctx, coverage=dict(ctx["coverage"], siem_configured=False), fleet=None)
    f = annex_index(ctx)[5]
    assert f == {"letter": "F", "title": "Devices your SIEM does not see", "count": None, "word": "not set up"}
    assert "Not set up: this site has no SIEM connected" in render_annex(ctx)


def test_the_annex_carries_what_the_main_report_used_to(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    page, main = render_annex(ctx), render_html(ctx)
    for text in ("192.0.2.9", "file01.lab", "Technical annex", "SMB", "counter(pages)"):
        assert text in page, text
    assert "Appendix A" in main          # step 4 does not cut the main report; ui-3's render_main replaces it


def test_generate_writes_four_files_from_one_context(tmp_path, site, run_dir, fake_print):
    out = generate(run_dir, site, NOW, chrome="/usr/bin/chromium")
    names = [p.name for p in out]
    assert names == ["report.html", "report.pdf", "annex.html", "annex.pdf"]
    assert all(p.parent == run_dir for p in out)
    assert [(a.name, b.name) for a, b, _ in fake_print] == [("report.html", "report.pdf"), ("annex.html", "annex.pdf")]
    assert "Technical annex" in (run_dir / "annex.html").read_text(encoding="utf-8")


def test_both_pages_are_written_before_any_print(tmp_path, site, run_dir, monkeypatch):
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    with pytest.raises(ReportError):
        generate(run_dir, site, NOW)
    assert (run_dir / "report.html").is_file() and (run_dir / "annex.html").is_file()
    assert not (run_dir / "annex.pdf").exists()


@pytest.mark.parametrize("name", ["annex.html", "annex.pdf"])
def test_a_planted_link_at_an_annex_name_is_refused_and_left_alone(tmp_path, site, run_dir, fake_print, name):
    target = tmp_path / "elsewhere"
    target.write_text("keep")
    (run_dir / name).symlink_to(target)
    with pytest.raises(ReportError, match="not a plain file"):
        generate(run_dir, site, NOW, chrome="/usr/bin/chromium")
    assert (run_dir / name).is_symlink() and target.read_text() == "keep"


def test_an_old_annex_pdf_never_outlives_a_failed_print(tmp_path, site, run_dir, monkeypatch):
    (run_dir / "annex.pdf").write_bytes(b"%PDF old")
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    with pytest.raises(ReportError):
        generate(run_dir, site, NOW)
    assert not (run_dir / "annex.pdf").exists()


def _section(page, letter):
    i = page.index(f'<section id="annex-{letter.lower()}">')
    return page[i:page.index("</section>", i)]


@pytest.mark.parametrize("vulns, says, word", [
    ({"unreadable": True, "note": "vulns.json is not JSON"}, "CVE results unreadable: vulns.json is not JSON.", "unreadable"),
    ({"status": "skipped", "note": "no knowledge base", "notices": []},
     "CVEs were not looked up in this run (skipped): no knowledge base.", "not checked"),
    (None, "Not checked: this run has no vulnerability step.", "not checked"),
])
def test_appendix_b_says_why_it_has_no_rows_and_the_index_agrees(tmp_path, site, vulns, says, word):
    ctx = dict(build_context(plant(tmp_path), site, NOW), vulns=vulns)
    b = _section(render_annex(ctx), "B")
    assert says in b, b
    assert "<table" not in b
    assert [r["word"] for r in annex_index(ctx) if r["letter"] in "BGHI"] == [word] * 4
