"""P2b Internet-facing (UI-TABS-26N, UI-PICKS-26N option A), read as text: no outside scan on this console yet, so the page
says so and what it will show; its one figure is this scan's own devices on approved public addresses; no invented name."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
PAGE = UI / "pages" / "internet.js"


def test_internet_facing_is_a_tab():
    frame = (UI / "frame.js").read_text()
    nav = frame[frame.index("const NAV = ["):frame.index("let route = ")]
    scan = nav[nav.index("{ group: 'scan'"):nav.index("{ group: 'results'")]                    # T06: Scan > Internet-facing & domains, after Network map
    assert scan.index("tab('map', 'Network map')") < scan.index("tab('internet', 'Internet-facing & domains')")
    assert "const PAGE_MODS = ['home', 'history', 'internet'," in frame


def test_it_says_no_outside_scan_and_shows_only_the_scans_own_devices():
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", PAGE.read_text())
    assert "<h2>No internet-facing scan yet</h2>" in code and "It is not set up on this console yet." in code
    assert "const ext = feed.devices().filter((v) => v.service === 'external')" in code
    assert "getJSON" not in code and "net.js" not in code and "example.com" not in code     # no request, no sample data
    assert "This scan found no device on approved public addresses." in code and "None found yet in this scan." in code


def test_31_the_night_page_keeps_option_a_and_its_honest_words():
    """31 Internet-facing A (round 5 b3, card.md "31"): the night landscape with the gold lines, the inside scan's devices left,
    the outside scan Not set up yet right, the key strip; the source named twice; no scan control of its own."""
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", PAGE.read_text())
    assert "import { createScene } from '../dash/atlas/scene.js';" in code and "districts: () => M.networksOf(feed.meta, feed.state)" in code
    assert "<h2 class=\"in-cap\" id=\"in-left-cap\">Seen from the inside scan</h2>" in code
    assert "From the inside scan only: no outside scan has run." in code
    assert "What this page will show" in code and "<span class=\"in-nsy\">Not set up yet</span>" in code
    for word in ("names found", "the addresses they point to", "in scope or not", "services that answer", "problems found"):
        assert f"'{word}'" in code, word
    # no scan control here: the band keeps Scan this network and Stop; the empty state stays the frame's no-scan page
    assert "scan-btn" not in code and "data-stop" not in code and "<button class=\"btn" not in code and "/api/" not in code
    # the client view: no Next: line
    assert "${ctx.lan ? '<p class=\"in-next\">Until it is set up, this page shows only what the inside scan saw.</p>'" in code


def test_31_not_checked_is_never_zero_or_nothing_found_and_unsure_levels_say_so():
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", PAGE.read_text())
    assert "else if (st === 'checking' && !p.n) probs = '<span class=\"in-mute\">problems not checked yet</span>';" in code
    assert "else if (st === 'not-checked') probs = '<span class=\"in-mute\">problems not checked</span>';" in code
    assert "M.portsChecked(s) ? `${fmt(v.open_ports || 0)} open" in code and "open ports not checked" in code
    assert "if (st === 'fragile') probs = '<span class=\"in-mute\">left alone on purpose: not probed</span>';" in code
    assert "${p.unsure ? ` · ${fmt(p.unsure)} not confirmed` : ''}" in code                     # T07 review SHOULD-2 / MUST-2: said as such
    assert "M.LEVELS.includes(mk.level) && !mk.sure ? ' <span class=\"conf\">not confirmed</span>'" in code
    assert "Problems: not checked, because ${esc(whyNot(ctx, M, s))}." in code   # T08b: whyNot = uncheckedWhy unless the stop was not confirmed
    # every feed string is escaped
    for s in ("esc(M.nameOf(v))", "esc(v.ip)", "esc(M.roleLabel(v))", "esc(v.id)", "esc(fmtTime(feed.meta.run.started))"):
        assert s in code, s


def test_31_the_landscape_sits_between_the_two_cards_centred_never_below_the_floor():
    """Item 6 (Swayam 29 Nov, real scan: 'the graphic is pushed to the bottom and cut'): the picture is centred between the
    head and the key strip, its near rim at least 16 px above the key (T31 review S1 still holds: never below the floor),
    and it grows to fill the gap between the cards."""
    scene = (UI / "dash/atlas/scene.js").read_text()
    assert "const dy = opt.low ? Math.min(Math.max(mid, (opt.ceil?.() ?? 0) - top), room, opt.floor() - 16 - rim) : room < 0 ? room : top < 8 ? Math.min(8 - top, room) : 0;" in scene
    assert "mid = ((opt.ceil?.() ?? 0) + opt.floor()) / 2 - (top + rim) / 2;" in scene
    assert "if (over > 0) { oy -= over; dists = layout(opt.districts()); }" in scene              # item 7 review finding 2: read again after the second layout
    assert "prj0(d.cx, d.cz - d.rz)[1]" in scene                                                  # the near rim, not the middle
    assert "if (opt.fill && room > 0 && total < room * opt.fill) { const f = Math.min(2, room * opt.fill / total);" in scene
    code = PAGE.read_text()
    assert "keep: cards, floor: keyTop, ceil: headBottom, low: true, fill: 0.95," in code and "[$('.in-left'), $('.in-right')].map(box)" in code
    assert "function headBottom() { const a = box($('.in-head'))" in code
    css = (UI / "pages/internet.css").read_text()
    assert "height: min(500px, calc(100% - 200px));" in css                                     # cards run to the key: no cut text at 1366 x 768


def test_31_fix_no_device_only_after_a_whole_scan_else_not_checked():
    """T31 review M1, per state: done/partial may say "no device"; live says none yet; stopped/interrupted/failed and any other
    end (imported, unreadable) say Not checked, never "no device"."""
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", PAGE.read_text())
    assert "const ranAll = ['done', 'partial'].includes(s.run.state), cut = ['stopped', 'interrupted', 'failed'].includes(s.run.state);" in code
    br = code[code.index("set(el.seen, `<div class=\"in-run\">${runLine(s)}</div>${live"):code.index("more();")]
    assert br.index("? '<h2 class=\"in-ttl\">None found yet in this scan.</h2>") < br.index(": ranAll ? '<h2 class=\"in-ttl\">No device on approved public addresses</h2>") < br.index(": `<h2 class=\"in-ttl\">Not checked in this scan</h2>")
    assert "this scan was cut short, so it cannot say whether any device answers on the public addresses you approved" in br
    assert "this scan cannot say whether any device answers on the public addresses you approved" in br


def test_31_fix_rows_that_do_not_fit_say_so():
    code = PAGE.read_text()
    assert "const txt = n ? `+${fmt(n)} more: scroll the list` : '';" in code and '<p class="in-more" hidden></p>' in code
