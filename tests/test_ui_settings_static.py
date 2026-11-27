"""B1 Settings (design 3, frames design-round5-pages/04-settings, -empty; carbon), read as text: read only (no request, no form,
"Add a device" disabled); networks only as the scanner found them; the site's never-touched list as written, said apart on LAN
(the LAN feed does not carry it); the fragile list locked; every safety word of the card kept; every figure from the feed."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
ST = UI / "pages" / "settings.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_settings_is_read_only():
    s = _code(ST.read_text())
    assert "import " not in s                                                      # no net.js, no request helper
    for bad in ("fetch(", "getJSON", "postForm", "<form", "<input", "<select", "<textarea", "location."):
        assert bad not in s, bad
    add = s[s.index('<button class="btn small soon" disabled'):s.index("Add a device</button>")]
    assert "data-soon=" in add                                                     # the add stays disabled (brief, task 3)
    assert s.count("<button") == s.count("data-soon=") + s.count("data-more>") + s.count("data-dev=")


def test_the_card_safety_words_are_kept():
    s = _code(ST.read_text())
    for words in ("You never type a range: the scanner finds its networks itself.",
                  "Switching a network off narrows the scan and needs no new approval. Adding one is never typed: if the scanner finds it, it appears here.",
                  "Never touched wins: an address on this list is skipped even inside a network that is switched on.",
                  "Fragile devices are found but never probed. The scanner detects them itself; you can add more, never remove its own.",
                  'title="Added by the scanner. It cannot be removed."',
                  "Inside this window, on the networks listed here",
                  "Everything works without it. A SIEM only adds context; its logs never leave your network.",
                  "Its password is never shown here.", "Left alone, on purpose"):
        assert words in s, words


def test_never_touched_is_the_sites_own_list_and_said_apart_on_lan():
    s = _code(ST.read_text())
    assert "deny = m.scope.deny;" in s
    assert ": lanNoDeny ? '<p class=\"muted st-note\">This view does not list them: the never-touched list is kept on the console that runs the scans.</p>'" in s
    assert "const lanNoDeny = ctx.lan && known && !Array.isArray(deny)" in s           # the LAN words only on the LAN view
    assert "never touched · from the site's list" in s
    # the LAN feed has no deny list (so the branch above is the LAN one)
    assert 'LAN_SCOPE = ("allow", "fragile")' in (REPO / "app" / "feedview.py").read_text()


def test_figures_come_from_the_feed_and_networks_are_never_typed():
    s = _code(ST.read_text())
    assert "const allow = m.scope.allow || []" in s and "ctx.model.networksOf(m, st)" in s
    assert "const nDev = ctx.model.totals(st).devices;" in s
    assert "fragile = devs.filter((v) => v.fragile)" in s
    assert "const nFrag = nDev == null ? '—' : fmt(fragile.length);" in s and "${tile(nFrag, 'never probed, on purpose', 'frag')}" in s
    assert "fmt(fragile.length)}" not in s.replace("Show all ${fmt(fragile.length)}", "")   # never a bare 0 before devices are checked
    assert "grade" not in s.lower() and "score" not in s.lower()


def test_three_columns_from_the_frame():
    s = _code(ST.read_text())
    for kick in ("What we scan, and what we leave alone", "Who approved it, and how it runs", "What this console cannot see yet"):
        assert f'<p class="st-kick">{kick}</p>' in s, kick
    assert s.index("sec('Networks found'") < s.index("sec('Never touched'") < s.index("sec('Devices we never probe'") < s.index("sec('Authorisation'")


def test_an_unreadable_scope_is_not_available_never_zero_or_untouched():
    # review B1-settings MUST 1: feed.meta.scope_known !== true (loopback) -> networks "not available", never 0 or "No networks
    # were found"; Never touched says it could not be read and assumes nothing; the LAN words stay LAN only
    s = _code(ST.read_text())
    assert "const known = m.scope_known === true;" in s
    assert "const NA = 'Not available: the scope file could not be read.';" in s
    assert "${known ? tile(fmt(allow.length)," in s and ": tile('—', 'networks: not available')}" in s
    assert "const netRows = !known ? `<p class=\"muted st-note\">${NA}</p>` : allow.length ?" in s
    assert "noDeny = !known || (!ctx.lan && !Array.isArray(deny));" in s
    assert "const denyRows = noDeny ? `<p class=\"muted st-note\">${NA} Nothing is assumed untouched.</p>`" in s
    assert "const denyTag = !Array.isArray(deny) || !known ? '<span class=\"chip\">—</span>'" in s
    assert "const nets3 = `${netRows}${known && oth ? `" in s                            # no "in no listed network" against an unknown list
    assert "scope_known: snap.scope != null" in (UI / "feed.js").read_text()          # the flag this reads (T06b)
