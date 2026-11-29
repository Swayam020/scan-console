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
    assert "if (sn) {" in home and "whyNot(ctx, ctx.model, feed.state)" in home        # the lede says what was not checked, from the model (T08b: through whyNot)
    assert "if (stopNote()) return thisScan();" in home                                # the score slot gives way to the run itself


def test_overview_this_scan_lists_steps_on_loopback_and_coverage_on_lan():
    home = _code((PAGES / "home.js").read_text())
    body = home[home.index("function thisScan()"):home.index("function scoreSlot()")]
    assert "new Map((s.stages || []).map((x) => [x.name, x]))" in body and "byName.size ? STEPS.map(" in body
    assert ": Object.entries(s.coverage || {})" in body                               # LAN: no stages, its coverage words instead
    assert "'not checked in this scan'" in body and "never none." in body


def test_overview_fix_first_says_only_findings_were_ranked():
    home = _code((PAGES / "home.js").read_text())
    # NEXT 232 N3 (review 5b3e143b MUST-1): the tail holds under checking() / a Stop out and is final only once ended
    assert ("Only findings are ranked: known vulnerabilities ${H() && !W() ? `are not shown while ${CHECKING_WHY}` : soFar ? 'are not checked yet' "
            ": 'were not checked in this scan'}.") in home
    assert "new Set(all.flatMap((x) => [...x.devs.keys()])).size" in home


def test_fix_first_a_run_that_ended_short_says_where_the_fixes_came_from():
    fix = _code((PAGES / "fix.js").read_text())
    assert "const end = k.he ?? endWord(d.s.run && d.s.run.state);" in fix and "${end ? 'from what the scan found' : 'in the plan'}" in fix   # T08b


def test_vulns_an_unchecked_run_lists_its_findings_then_says_vulnerabilities_were_not_checked():
    vn = _code((PAGES / "vulns.js").read_text())
    assert "return view.findingRows(k);" in vn and "Good to know · not a problem on its own" in vn
    rows = vn[vn.index("  findingRows({"):vn.index("  coverage({")]
    assert "Not checked in this scan." in rows and "An empty list here means not checked, not safe." in rows
    assert '<td class="num hide-sm">—</td><td class="num hide-sm mono">—</td>' in rows   # a finding has no match count and no CVSS
    assert "` + view.coverage({ feed, model, ui, he });" in vn                             # Checked / Not checked in this scan


def test_the_csv_line_and_the_lan_buttons_stay_byte_identical():
    vn = (PAGES / "vulns.js").read_text()
    assert ("      ${ctx.lan ? '' : `<a class=\"btn small\" href=\"/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(ctx.runId)}"
            "/cves.csv\">Download CSV</a>`}</div>\n") in vn
    home = (PAGES / "home.js").read_text()
    assert "${ctx.lan || actionsOff(ctx) ? '' : '<button class=\"btn primary es-go\" type=\"button\" data-scan-now>Scan this network</button>'}" in home   # T08b r2: nor while a Stop is out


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


def test_vulns_an_unchecked_run_lists_a_finding_with_no_level_never_drops_it():
    vn = _code((PAGES / "vulns.js").read_text())    # review 3B MUST: feed.js keeps an odd severity as 'unknown'; sub() counts it
    rows = vn[vn.index("  findingRows({"):vn.index("  coverage({")]
    assert "order = [...LEVELS, 'unknown', 'info'];" in rows
    assert "fs.filter((f) => (f.severity || 'info') === lv)" in rows
    feed = (REPO / "app" / "static" / "ui" / "feed.js").read_text()
    assert "export const severityKey = (s) => (SEVERITIES.includes(s) ? s : 'unknown');" in feed
    model = (REPO / "app" / "static" / "ui" / "model.js").read_text()
    assert "unknown: 'No score'" in model                                                  # the group's words (LEVEL_LABEL)


def test_the_stopped_findings_fixture_carries_a_finding_with_no_level():
    import ui_fixture
    assert ui_fixture.ODD_FINDING["severity"] not in ("critical", "high", "medium", "low", "info")
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        run_dir, _ = ui_fixture.plant(Path(d), "stopped_findings")
        import json
        fs = json.loads((run_dir / "findings.json").read_text())["findings"]
    assert ui_fixture.ODD_FINDING in fs


def test_stop_words_name_how_the_run_ended_and_what_the_panel_lacks():
    home = _code((PAGES / "home.js").read_text())    # review 3B SHOULD 2: an interrupted run had no Stop
    assert "cut short ${run.state === 'interrupted' ? 'when the scan was interrupted' : 'by the Stop'}" in home
    vn = (PAGES / "vulns.js").read_text()             # review 3B SHOULD 3: the list beside it shows finding levels
    assert "There are no known-vulnerability levels, known-exploited counts or products to show." in vn


def test_devices_a_stopped_run_reads_not_checked_from_the_model():
    dv = _code((PAGES / "devices.js").read_text())   # review 3B NIT 1: Devices already holds the 08-stop-devices frame
    assert "{ id: 'not-checked', label: 'Not checked', get hint() { return model.capFirst(model.uncheckedWhy(feed.state)); } }" in dv
    assert "if ((ended || (!s.phase.live && model.matchingRan(s))) && (st['not-checked'] || st.checking)) return `${model.capFirst(model.uncheckedWhy(s))}." in dv   # pen 30 Nov 3b: a done run too
    assert "text = view.note(d, { ...k, model: pm });" in dv and "const ST = stRows(pm, feed);" in dv   # 3b: pm = whyNot first, then the device reason
    assert "st === 'fragile' ? '<span class=\"muted\">Not probed, on purpose</span>'" in dv
    assert "${st !== 'fragile' && model.portsChecked(feed.state) ? v.open_ports : '—'}" in dv
