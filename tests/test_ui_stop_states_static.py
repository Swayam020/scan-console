"""3B (BATCH3B-APPROVED-27N): the Stop states of Overview, Fix first, Vulnerabilities and Devices (08-stop-<page>-stopped/-lan),
read as text. A stopped run says it was stopped in the feed's own note words, says what it found and what it did not check,
and never reads as a clean result; the LAN view shows coverage words instead of the step strip (it has no stages)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PAGES = REPO / "app" / "static" / "ui" / "pages"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_overview_a_stopped_run_heads_with_the_feeds_own_stop_note():
    home = _code((PAGES / "home.js").read_text())
    assert "(feed.state.notes || []).find((x) => x.kind === 'stopped')" in home        # feed.js notes(): the note of a run that really was stopped
    assert "const STOPPED = ['stopped', 'interrupted'];" in home
    assert "if (sn) {" in home and "ctx.model.uncheckedWhy(feed.state)" in home        # the lede says what was not checked, from the model
    assert "if (stopNote()) return thisScan();" in home                                # the score slot gives way to the run itself


def test_overview_this_scan_lists_steps_on_loopback_and_coverage_on_lan():
    home = _code((PAGES / "home.js").read_text())
    body = home[home.index("function thisScan()"):home.index("function scoreSlot()")]
    assert "new Map((s.stages || []).map((x) => [x.name, x]))" in body and "byName.size ? STEPS.map(" in body
    assert ": Object.entries(s.coverage || {})" in body                               # LAN: no stages, its coverage words instead
    assert "'not checked in this scan'" in body and "never none." in body


def test_overview_fix_first_says_only_findings_were_ranked():
    home = _code((PAGES / "home.js").read_text())
    assert "Only findings are ranked: known vulnerabilities were not checked in this scan." in home
    assert "new Set(all.flatMap((x) => [...x.devs.keys()])).size" in home


def test_fix_first_a_run_that_ended_short_says_where_the_fixes_came_from():
    fix = _code((PAGES / "fix.js").read_text())
    assert "endWord(d.s.run && d.s.run.state) ? 'from what the scan found' : 'in the plan'" in fix


def test_vulns_an_unchecked_run_lists_its_findings_then_says_vulnerabilities_were_not_checked():
    vn = _code((PAGES / "vulns.js").read_text())
    assert "return view.findingRows(k);" in vn and "Good to know · not a problem on its own" in vn
    rows = vn[vn.index("  findingRows({"):vn.index("  coverage({")]
    assert "Not checked in this scan." in rows and "An empty list here means not checked, not safe." in rows
    assert '<td class="num hide-sm">—</td><td class="num hide-sm mono">—</td>' in rows   # a finding has no match count and no CVSS
    assert "` + view.coverage({ feed, model, ui });" in vn                             # Checked / Not checked in this scan


def test_the_csv_line_and_the_lan_buttons_stay_byte_identical():
    vn = (PAGES / "vulns.js").read_text()
    assert ("      ${ctx.lan ? '' : `<a class=\"btn small\" href=\"/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(ctx.runId)}"
            "/cves.csv\">Download CSV</a>`}</div>\n") in vn
    home = (PAGES / "home.js").read_text()
    assert "${ctx.lan ? '' : '<button class=\"btn primary es-go\" type=\"button\" data-scan-now>Scan this network</button>'}" in home


def test_the_new_page_css_holds_tokens_only():
    for name in ("home.css", "vulns.css", "changes.css"):
        css = (PAGES / name).read_text()
        assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", css), name
        assert not re.search(r"rgba?\(\s*\d", css), name


def test_t11b_review_words():
    ch = (PAGES / "changes.js").read_text()
    assert "none could be used as the baseline" in ch and "same range with the same profile" not in ch   # 7f091c79 S2
    sv = (PAGES / "services.js").read_text()
    assert "(${fmt(named.filter((r) => r.version).length)} with a version)" in sv                       # 7f091c79 N1
