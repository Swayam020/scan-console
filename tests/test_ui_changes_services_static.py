"""T11b (27 Nov): Changes (pages/changes.js; design round 5's 05-changes frames, paper) and Services (pages/services.js; 06-services
frames, carbon, pen option A), read as text. Changes keeps changes.js's words and adds only what the console already holds (the
site's run list); Services lists what runs on the network from the feed's device ports, never the product catalogue, and every
mark comes from the feed (a finding's words, a match's known-exploited flag), never guessed."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PAGES = REPO / "app" / "static" / "ui" / "pages"
CHANGES, SERVICES = PAGES / "changes.js", PAGES / "services.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_the_page_css_holds_tokens_only():
    for name in ("changes.css", "services.css"):
        css = (PAGES / name).read_text()
        assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", css), name
        assert not re.search(r"rgba?\(\s*\d", css), name


def test_changes_draws_nothing_the_feed_does_not_carry():
    ch = _code(CHANGES.read_text())
    assert "Versions changed" not in ch and "needs a feed change" not in ch      # pen Q8: left out until the feed carries it
    assert '<a href="#/history">Compare any two scans in History</a>' in ch       # the known-vulnerability compare is History's
    assert "Not set up yet" in ch and "data-soon" not in ch                        # Alert me / Schedule: Not set up yet panels


def test_changes_says_what_its_change_count_counts():
    ch = _code(CHANGES.read_text())   # build note 1: "8 changes" names its parts; versions are not counted
    assert "plural(chg.length, 'device whose ports changed', 'devices whose ports changed')" in ch
    assert "${plural(total, 'change', 'changes')}: ${esc(counts)}" in ch


def test_changes_tells_a_first_scan_from_one_with_no_finished_baseline():
    ch = _code(CHANGES.read_text())   # pen Q7: from the run list the console already holds (ctx.sites), no new request
    assert "(ctx.sites || []).find((x) => x.site === ctx.site)" in ch and "fetch(" not in ch and "getJSON" not in ch
    assert "'This is the first scan of this network'" in ch and "'No earlier finished scan to compare with'" in ch
    assert "const first = !earlier.length;" in ch
    assert "is' : 'are'} not used as the baseline." in ch                         # a stopped scan between is said, never the baseline
    assert "`The ${endOf(r)}${shortDay(r.id)} scan`" in ch and "The ${END[r.state]}" not in ch   # SAFETY NEXT 183: through endOf
    assert "const endOf = (r) => (perRun(ctx) || !slotRead(ctx) ? '' : `${END[r.state]} `);" in ch


def test_services_is_what_runs_never_the_catalogue():
    sv = _code(SERVICES.read_text())
    assert "feed.meta.services" not in sv and "Coming soon" not in sv
    assert "feed.devices().filter((v) => !v.fragile)" in sv                       # fragile devices are never rows
    assert "for (const m of v.vulns) if (m.port === pt.port) r.hits.push(m);" in sv   # a match counts on its own device + port
    assert "'<b>On the device, no port</b>'" in sv                                 # pen Q10: never dropped
    assert "a fragile device gets no version, web or TLS probe." in sv and "Show them in Devices" in sv


def test_services_marks_come_from_the_feed_only():
    sv = _code(SERVICES.read_text())
    assert "kev: r.hits.some((m) => m.kev)" in sv and "r.kev ? kevTag() : ''" in sv      # build note 2: known exploited where marked
    assert "const support = fs.filter((f) => SUPPORT.test(String(f.title || '')));" in sv  # out of support: a finding's words only
    assert "The scan does not guess a product\\'s support dates." in sv
    assert "fs.filter((f) => /^tls-/.test(f.rule || ''))" in sv and "fs.filter((f) => /smb/.test(f.rule || ''))" in sv
    assert "'Not checked in this scan.'" in sv and "never 0." in sv               # a check that did not run reads not checked
    assert "return matched ? '<span class=\"sv-clean\">Nothing found</span>'" in sv  # "Nothing found" only once matching ran
    assert "${n == null ? '—' : fmt(n)}" in sv and "fig(t.ports, 'open ports')" in sv     # a missing figure is a dash, from totals


def test_services_a_product_with_no_version_is_never_called_clean():
    sv = _code(SERVICES.read_text())   # matching needs a version: a product without one was not checked, never "Nothing found"
    i, j = sv.index("if (!r.version) return"), sv.index("return matched ? '<span class=\"sv-clean\">Nothing found</span>'")
    assert i < j and "'Not checked: no version'" in sv[i:j]
