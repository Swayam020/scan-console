"""T08 (27 Nov): the Overview (pages/home.js) in design 3's Broadsheet frame (1-overview.png; paper), read as text.
The look changes; the figures stay the feeds' own. These pins hold what the new look adds or must never do: a latest
finished scan that did not end done says how it ended (T01 N1), the score slot says "Not measured yet" and no grade or
score is shown (SCORE-FIRST-26N), the headline is the plan's own count with one highlighted phrase, nothing is dated or
scheduled that the console does not know, and the page CSS holds tokens only (no fixed navy)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
HOME = UI / "pages" / "home.js"
HOME_CSS = UI / "pages" / "home.css"
HISTORY = UI / "pages" / "history.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _slice(text, start, end):
    return text[text.index(start):text.index(end, text.index(start))]


def test_n1_a_latest_finished_scan_that_did_not_end_done_says_how_it_ended():
    home = _code(HOME.read_text())
    end_line = re.search(r"^const END = \{.*\};$", _code(HISTORY.read_text()), re.M).group(0)
    assert end_line in home                                          # the same words as History, word for word
    assert "const endWord = (st) => (st === 'done' ? '' : (END[st] || 'Could not be read'));" in home
    card = _slice(home, "function card(s) {", "function liveStrip() {")
    assert "endOf(s, latest, run.state)" in card and "const endOf = (s, r, st) => { const k = kindOf(s, r); return k ? holdWords(ctx, k).end : endWord(st); };" in home   # the card footer (T08b r2/r5: endOf; NEXT 162 b: holdOf)
    scans = _slice(home, "function scans() {", "function render() {")
    assert "endOf(s, lastRun, sr.state)" in scans                              # "Last finished" in the Scans list
    kicker = _slice(home, "function kicker() {", "function headline() {")
    assert "endWord(run.state)" in kicker                            # the head line over the headline


def test_the_score_slot_says_not_measured_yet_and_no_grade_is_shown():
    home = _code(HOME.read_text())
    slot = _slice(home, "function scoreSlot() {", "function kicker() {")
    assert "The score" in slot and "Not measured yet" in slot
    assert "A score for this network will show here, measured from what the scan finds and explained." in slot
    assert "It is not built yet, so no grade is shown or guessed." in slot
    assert 'class="hm-q"' not in slot                    # Swayam 29 Nov: the big "?" read as broken
    assert "${" not in slot                                          # no figure reaches the slot
    assert not re.search(r"\b\d+\s*/\s*1000\b|of 1000|lower is better|Target", home)
    assert not re.search(r">\s*[A-F]\s*<", home)                     # no grade letter


def test_the_headline_is_the_plans_own_count_with_one_highlighted_phrase():
    home = _code(HOME.read_text())
    head = _slice(home, "function headline() {", "function lede() {")
    assert "planMod.buildPlan(feed, ctx.model)" in head
    assert "ctx.model.matchingRan(feed.state)" in head               # known-exploited words only when the check ran
    assert home.count('class="hl"') == 1                             # card.md: at most one phrase per page
    assert "known-exploited" in head or "attackers already use" in head


def test_the_lede_reads_model_totals_and_says_not_checked():
    home = _code(HOME.read_text())
    lede = _slice(home, "function lede() {", "function numbers() {")
    assert "ctx.model.totals(feed.state)" in lede
    assert "not checked" in lede


def test_the_numbers_are_the_totals_and_a_dash_when_not_checked():
    home = _code(HOME.read_text())
    nums = _slice(home, "function numbers() {", "function card(s) {")
    assert "ctx.model.totals(feed.state)" in nums
    for key in ("t.devices", "t.matches", "t.kev"):
        assert key in nums, key
    assert "notConfirmed" not in nums and "'Not confirmed'" not in nums   # NEXT 252: always 0, no row
    assert "'—'" in nums and "ctx.model.matchingRan(feed.state)" in nums


def test_nothing_is_dated_or_tracked_that_the_console_does_not_know():
    home = _code(HOME.read_text())
    for word in ("this week", "overdue", "due in", "Being fixed", "since last week", "better than last"):
        assert word not in home, word


def test_the_lan_lines_stay_as_they_were():
    home = _code(HOME.read_text())
    assert "${ctx.lan || actionsOff(ctx) ? '' : '<button class=\"btn primary es-go\" type=\"button\" data-scan-now>Scan this network</button>'}" in home   # T08b r2: nor while a Stop is out
    assert "${ctx.lan ? '' : '<section class=\"panel hm-card hm-more\"><b>Another network</b>" in home


def test_the_page_css_holds_tokens_only():
    css = HOME_CSS.read_text()
    assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", css)                # no fixed colour: every colour is a token (NIT-3 rule)
    assert not re.search(r"rgba?\(\s*\d", css)
    assert ".pg-home .hm-nums span {" not in css                     # ui-1 T06A note: it greyed the worst-level mark


def test_should1_a_run_that_ended_short_never_reads_as_a_clean_result():
    # review d4d5693c SHOULD-1: a stopped, partly finished, interrupted or failed run says so in the lede, and an empty plan
    # from it says "in what was checked"
    home = _code(HOME.read_text())
    assert "const SHORT_WORD = { stopped: 'Stopped early', partial: 'Partly finished', interrupted: 'Interrupted', failed: 'Failed' };" in home
    assert "const SHORT = Object.keys(SHORT_WORD);" in home
    lede = home[home.index("function lede() {"):home.index("function numbers() {")]
    assert "!live && !checking() && SHORT.includes(feed.state.run.state) ? ` ${SHORT_WORD[feed.state.run.state]}, so not everything was checked.` : ''" in lede
    assert "esc(devs + vul + short + none)" in lede
    head = home[home.index("function headline() {"):home.index("function lede() {")]
    assert "SHORT.includes(feed.state.run.state) ? 'Nothing to fix was found in what was checked.' : 'Nothing to fix was found.'" in head


def test_safety_t08_home_before_the_first_scan_keeps_the_overview_layout():
    em = (REPO / "app" / "static" / "ui" / "empty.js").read_text()   # SAFETY T08 (pen 12:07): the 'home' view only, button(lan) unchanged
    assert "if (route === 'home') return home(lan);" in em
    body = em[em.index("function home(lan) {"):em.index("/** The page `route` shows")]
    assert '<div class="hm-es-go">${button(lan)}</div>' in body and body.count("button(lan)") == 1
    assert "<link" not in body and "new URL('./pages/home.css', import.meta.url).href" in body   # CSS from JS, no <link> in the markup
    assert "No scan of this network yet." in body and "no number is guessed" in body
    assert body.count('<span class="hm-n hm-nc">—</span>') == 1 and body.count("${row(") == 3   # every figure a dash (NEXT 298: 3 = the real home's numbers; NEXT 252 had dropped "Not confirmed")
    assert ("const button = (lan) => (lan\n  ? '<p class=\"es-lan\">No scan has been run on this network yet. Your security team starts scans from its own console.</p>'\n"
            "  : `<button class=\"btn primary es-go\" type=\"button\" data-scan-now>${svgIcon('search')}Scan this network</button>`);") in em


def test_safety_t08_home_markup_holds_no_number_and_no_other_action():
    # pen NIT-1 on 50680d60: the home() markup shows no digit outside its tags (no number is guessed), and its only action is the one
    # button(lan) gives: no link, no href, no second data-scan-now.
    em = (REPO / "app" / "static" / "ui" / "empty.js").read_text()
    body = em[em.index("function home(lan) {"):em.index("/** The page `route` shows")]
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", body)
    markup = code[code.index("const row = "):]                         # the row helper and the returned template, CSS loader excluded
    text = re.sub(r"<[^>]*>", " ", markup)
    assert not re.search(r"\d", text), re.findall(r".{0,20}\d.{0,20}", text)
    assert "href" not in markup and not re.search(r"<a[\s>]", markup) and "data-scan-now" not in markup and "onclick" not in markup
    assert markup.count("${button(lan)}") == 1
    code_all = re.sub(r"(^|\s)//[^\n]*", r"\1", em)
    assert code_all.count("data-scan-now") == 1                          # the one in button(lan)


def test_home_kicker_says_a_range_once_when_the_site_name_already_holds_it():
    # ui-3 rehearsal Q8: scanengine/cli.py names a new site "Network <cidr>", so the kicker read "Network 203.0.113.0/24, 203.0.113.0/24."
    # one copy (pages/where.js) for every kicker that says "<site>, <range>": Home, Fix first, Changes
    pages = REPO / "app" / "static" / "ui" / "pages"
    w = re.sub(r"(^|\s)//[^\n]*", r"\1", (pages / "where.js").read_text())
    assert "words = name.split(/[\\s,·]+/);" in w
    assert "const once = allow.length > 0 && allow.every((c) => words.includes(String(c)));" in w
    assert "return once || !allow.length ? name : `${name}, ${allow.join(' · ')}`;" in w
    assert 'f"Network {network.cidr}"' in (REPO / "scanengine" / "cli.py").read_text()      # the name this guards against
    home = re.sub(r"(^|\s)//[^\n]*", r"\1", (pages / "home.js").read_text())
    assert "import { siteWhere } from './where.js';" in home and "const where = `${esc(siteWhere(ctx, feed))}.`;" in home
    for name in ("fix", "changes"):
        src = (pages / f"{name}.js").read_text()
        assert "import { siteWhere } from './where.js';" in src and "const where = () => siteWhere(ctx, feed);" in src, name
    # Q8 b: siteWhere is plain text; each kicker escapes it (the site name and the range come from the console's files)
    assert "<p class=\"fx-kicker\">Fix first · ${esc(k.where)}" in (pages / "fix.js").read_text()
    assert "<p class=\"ch-kicker\">Changes · ${esc(where())}" in (pages / "changes.js").read_text()
    for name in ("fix", "changes"):
        src = (pages / f"{name}.js").read_text()
        assert not re.search(r"(?<!esc\()(k\.where|where\(\))\}", src.replace("const where = () =>", "")), name   # never unescaped
    for f in pages.glob("*.js"):                                          # no second copy of the range words
        if f.name != "where.js":
            assert "feed.meta.scope.allow" not in f.read_text() and "feed.meta.scope?.allow" not in f.read_text(), f.name


def test_home_kicker_says_range_not_read_when_the_scope_is_unknown():
    # review SHOULD on 53df22e7 (pre-existing): feed.meta.scope_known === false (feed.js: snap.scope null) is not "no range"
    w = (REPO / "app" / "static" / "ui" / "pages" / "where.js").read_text()
    # Q8 b (review ad43e536 SHOULD): a missing scope_known is not read either: only true is a known scope (as scope.js)
    assert "if (feed.meta.scope_known !== true) return `${name}, range not read`;" in w and "scope_known === false" not in w
    assert w.index("scope_known !== true") < w.index("const once =")      # before the once-test: an unread scope never reads as a name alone
    feed = (REPO / "app" / "static" / "ui" / "feed.js").read_text()
    assert "scope_known" in feed
