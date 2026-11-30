"""T09 (27 Nov): Vulnerabilities (pages/vulns.js) and Devices (pages/devices.js) in design 3's Telemetry frame
(4-findings.png, 5-devices.png; carbon), read as text. The data functions stay; only the view and the page CSS change.
Vulnerabilities: the list grouped by level beside the four summary panels, no per-row Patch button, possible rows listed
apart under their own group row. Devices: the head figures (the device count from model.totals), a side panel of filters,
and a Flags column. Neither page shows what the feed does not carry (first seen, new since, from the internet)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PAGES = REPO / "app" / "static" / "ui" / "pages"
VULNS, DEVICES = PAGES / "vulns.js", PAGES / "devices.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _between(text, start, end):
    i = text.index(start)
    return text[i:text.index(end, i + len(start))]


def test_the_page_css_holds_tokens_only():
    for name in ("vulns.css", "devices.css"):
        css = (PAGES / name).read_text()
        assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", css), name
        assert not re.search(r"rgba?\(\s*\d", css), name


def test_the_csv_link_line_is_unchanged_and_the_totals_strip_is_gone():
    vulns = VULNS.read_text()
    assert ("      ${ctx.lan ? '' : `<a class=\"btn small\" href=\"/runs/${encodeURIComponent(ctx.site)}/${encodeURIComponent(ctx.runId)}"
            "/cves.csv\">Download CSV</a>`}</div>\n") in vulns                   # LAN-holding: byte-identical (SAFETY T09 moves it)
    for page in (VULNS, DEVICES):
        assert "totalsBlock" not in _code(page.read_text())                     # the frame has no totals strip: the head carries the figures


def test_vulns_groups_by_level_with_the_word_and_no_patch_button():
    vulns = _code(VULNS.read_text())
    rows = _between(vulns, "  rows(list, d, k) {", "  sub(list, d,")
    assert '<tr class="vn-grp"><td colspan="5">${sevMark(lv, grpWord(g))}' in rows    # each group: the level's shape and word (NEXT 248: 0.0 apart)
    assert '<span class="sr">${esc(model.rowWord(x.cvss))}: </span>' in rows          # each row: the word for screen readers
    assert "data-soon" not in rows and "Patch" not in rows                             # patching is not set up: no per-row button
    assert 'colspan="5"' in rows and 'colspan="8"' not in vulns
    poss = _between(vulns, "  possibleRows:", "  rows(list, d, k) {")
    assert "listed apart, never counted, each with its reason (known exploited first)" in poss   # VULN-ACCURACY-29N
    assert '<td class="num hide-sm">—</td><td class="num hide-sm mono">—</td>' in poss  # a possible row has no match count and no CVSS


def test_devices_head_figures_come_from_totals_and_the_status_counts():
    dev = _code(DEVICES.read_text())
    figs = _between(dev, "  figs(d, {", "  minibar(v,")
    assert "n = model.totals(feed.state).devices" in figs
    assert "noDev ? '—' : fmt(n)" in figs and "devices: not checked in this scan" in figs
    assert "!noDev && st.fragile ?" in figs and "!noDev && st['not-checked'] ?" in figs
    assert "$('#dv-figs').innerHTML = view.figs(d, k);" in dev


def test_devices_flags_are_known_exploited_and_left_alone_only():
    dev = _code(DEVICES.read_text())
    flags = _between(dev, "  flags(v, st, {", "  rows(list, {")
    assert "model.hasKev(v) ? ui.kevTag(model.kevWord(v.vulns, model.deviceMark(v).level)) : ''" in flags   # NEXT 248 r2 NIT-3
    assert "st === 'fragile' ? '<span class=\"dv-flag frag\">Left alone</span>' : ''" in flags
    assert "<th class=\"hide-sm\">Flags</th>" in dev and 'colspan="6"' in dev


def test_nothing_the_feed_does_not_carry_is_drawn():
    for page in (VULNS, DEVICES):
        code = _code(page.read_text()).lower()
        for word in ("first seen", "new since", "from the internet", "being fixed", "due in", "overdue"):
            assert word not in code, (page.name, word)


def test_3b_note1_a_not_checked_device_with_a_finding_shows_the_findings_level():
    # 3B card builder note 1: Worst is never blank for a device a finding names, and never "none found" for a not-checked one
    dev = _code(DEVICES.read_text())
    rows = _between(dev, "  rows(list, {", "  sub(list, rows,")
    assert "const named = st !== 'fragile' && st !== 'done' && v.findings.some((x) => x.severity !== 'info');" in rows
    assert "(st === 'done' || named) && mk.level !== 'none'" in rows
    assert "${named ? '<div class=\"conf\">from a finding</div>' : ''}" in rows


def test_review_t09_must_a_fragile_device_reads_a_dash_for_ports_never_0():
    """Review f645f5b4 MUST (pen-raised): a device left alone on purpose was not port-probed, so its Ports cell is "—", never 0."""
    rows = _between(_code(DEVICES.read_text()), "  rows(list, {", "  },\n")
    assert "<td class=\"num hide-sm\">${st !== 'fragile' && model.portsChecked(feed.state) ? v.open_ports : '—'}</td>" in rows
    assert 'placeholder="Name, address or CVE id"' in DEVICES.read_text()   # NIT-1: the placeholder fits the box


def test_t09_stop_legend_nothing_is_being_checked_once_a_run_has_ended():
    dv = re.sub(r"(^|\s)//[^\n]*", r"\1", (PAGES / "devices.js").read_text())   # pen 17:1x: the row and its live dot only while live
    assert "ST.filter((x) => x.id !== 'checking' || live || st.checking).map(" in dv
    assert "${x.id === 'checking' ? (live ? '<span class=\"live-dot\"></span>' : '<span class=\"stat-dot idle\"></span>') : ''}" in dv
