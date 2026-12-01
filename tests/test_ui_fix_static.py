"""T08 (27 Nov): Fix first (pages/fix.js) in design 3's Broadsheet frame (6-fix-first.png; paper), read as text.
The ranking (plan.js) and planData stay; the new look adds a kicker, a headline that is the plan's own count with one
highlighted phrase, and the right-hand "Why these" panel. No date, deadline, fix tracking or score estimate is shown
(the console has none), and the page CSS holds tokens only (T06A NIT-3: the fixed navy hatch on paper)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
FIX = UI / "pages" / "fix.js"
FIX_CSS = UI / "pages" / "fix.css"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_nit3_the_page_css_holds_tokens_only():
    css = FIX_CSS.read_text()
    assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", css)
    assert not re.search(r"rgba?\(\s*\d", css)


def test_the_head_is_a_kicker_and_the_plans_own_count():
    fix = _code(FIX.read_text())
    head = fix[fix.index("head(d, k) {"):fix.index("why(d, k) {", fix.index("head(d, k) {"))]
    assert "Fix first · " in head                                      # the kicker: page · site
    assert "d.items.length" in head and 'class="hl"' in head
    assert fix.count('class="hl"') == 1                                # one highlighted phrase per page
    assert "model.matchingRan" not in head or "d.ranRan" in head


def test_the_why_panel_keeps_the_figures_and_their_not_checked_words():
    fix = _code(FIX.read_text())
    why = fix[fix.index("why(d, k) {"):fix.index("item(it, i, {", fix.index("why(d, k) {"))]
    # NEXT 354 M2: no CISA list in the KB reads "not checked: no CISA known-exploited list loaded", never 0
    assert "<b>${ranRan && !kevOff ? kevN : '—'}</b>" in why and "ranRan ? 'on the CISA list' : 'not checked in this scan'" in why
    assert "kevOff ? model.KEV_MISSING_LOWER" in why       # NEXT 379: model.js's one lower-case form
    assert "ui.fmt(model.totals(s).devices)} ${model.pl(model.totals(s).devices, 'device', 'devices')}<small>" in why
    assert "model.pl(all.size, 'device', 'devices')} that need attention" in why


def test_nothing_is_dated_tracked_or_scored():
    fix = _code(FIX.read_text())
    for word in ("this week", "overdue", "due in", "Being fixed", "of 1000", "about 6", "So far this week", "Send to the team"):
        assert word not in fix, word


def test_the_lan_line_and_the_list_mount_stay_as_they_were():
    fix = FIX.read_text()
    line = ("        <div class=\"panel-b\"><ol class=\"fx-list\">${shownItems.map((it) => itemHTML(it, items.indexOf(it))).join('') || "
            "`<li class=\"fx-empty\">${items.length ? 'Nothing in this view.' : (s.phase.live ? 'Nothing yet. Fixes appear here as the scan "
            "checks the devices.' : !ranRan ? `Nothing could be ranked: ${model.capFirst(whyNot(ctx, model, s))}. That is not the same as "
            "nothing found.${model.ON_LAN || actionsOff(ctx) ? '' : ' Run the scan again to get a plan.'}` : 'Nothing to fix was found. That is not a promise "
            "the network is safe: the scan cannot see inside devices.')}</li>`}</ol></div></section>\n")
    assert line in fix                                                 # byte for byte: it moves only in a SAFETY commit (last: T08b r6, NEXT 164)


def test_n1_the_kicker_says_how_a_scan_that_did_not_end_done_ended():
    # T01 N1 on Fix first too: a plan from a stopped or partly finished scan says so in its kicker, in History's words
    fix = _code(FIX.read_text())
    head = fix[fix.index("head(d, k) {"):fix.index("why(d, k) {", fix.index("head(d, k) {"))]
    assert "endWord(d.s.run && d.s.run.state)" in head and 'class="fx-end"' in head
    end = fix[fix.index("const END = {"):fix.index("};", fix.index("const END = {"))]
    for word in ("partial: 'Partly finished'", "stopped: 'Stopped'", "interrupted: 'Interrupted'", "failed: 'Failed'"):
        assert word in end
    assert "st === 'done' || st === 'idle' || st === 'running' || st === 'starting' ? ''" in fix   # a live or finished-done plan says nothing extra


def test_should2_an_unchecked_run_says_no_fixes_could_be_ranked():
    fix = _code(FIX.read_text())
    head = fix[fix.index("head(d, k) {"):fix.index("why(d, k) {", fix.index("head(d, k) {"))]
    assert "!d.ranRan && !d.s.phase.live ? 'No fixes could be ranked.' : 'No fixes in the plan.'" in head
