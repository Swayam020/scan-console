"""Empty History, Reports and Settings (pen 27 Nov 17:4x; frames design-round5-pages 02/03/04-*-empty, card.md "Patterns"), read
as text. Before a site's first scan the frame mounts empty.js instead of the page; each of these three keeps its page's layout and
classes, shows every figure as a dash, and offers one action: button(lan), unchanged. empty.js has no feed, so it never states a
value it cannot read (approver, window, SIEM, the never-touched list)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
EMPTY = UI / "empty.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _body(name):
    em = _code(EMPTY.read_text())
    start = em.index(f"function {name}(lan) {{")
    return em[start:em.index("\nfunction ", start + 1)]


def test_the_three_routes_take_their_own_empty_view():
    em = _code(EMPTY.read_text())
    for r in ("history", "reports", "settings"):
        assert f"  if (route === '{r}') return {r}(lan);\n" in em
    assert em.index("if (route === 'home')") < em.index("if (route === 'history')") < em.index("if (route === 'dashboard' || !PAGES[route])")


def test_one_action_each_and_it_is_button_lan():
    em = _code(EMPTY.read_text())
    assert em.count("data-scan-now") == 1                                  # button(lan) only: the frame's wiring is untouched
    for r in ("history", "reports", "settings"):
        b = _body(r)
        assert b.count("${button(lan)}") == 1, r
        assert "href" not in b.replace("link.href", "") and not re.search(r"<a[\s>]", b), r
        assert "<button" not in b and "data-soon" not in b and "onclick" not in b and "<input" not in b, r


def test_every_figure_is_a_dash_and_no_value_is_guessed():
    for r in ("history", "reports", "settings"):
        text = re.sub(r"<[^>]*>", " ", _body(r)[_body(r).index("return `"):])
        text = re.sub(r"[Pp]age 1 of the (PDF|report)", "", text)          # the frame's page label, not a figure
        assert not re.search(r"\d", text), (r, re.findall(r".{0,20}\d.{0,20}", text))
    st = _body("settings")
    assert "<b>—</b>" in st and st.count("${tile(") == 5                    # the five tiles, each a dash
    assert "${row('Approved by', '—')}${row('Window', '—')}" in st and "${row('Status', '—')}" in st
    assert "'<span class=\"chip\">—</span>'" in st and "— found" in st
    # review M1 (4508c410): a list the view cannot read is never "none" / "no ... found"
    assert "The networks the scanner finds are listed here once it has run. Read from the site with its first scan." in st
    assert "Read from the site with its first scan. The scanner marks a device fragile itself, while it scans." in st
    assert "None found" not in st and "No networks were found" not in st and "None yet" not in st


def test_the_kept_words():
    hi, rp, st = _body("history"), _body("reports"), _body("settings")
    assert "No finished scan of this network yet." in hi and "Tick two finished scans in the list to compare them." in hi
    assert "No report yet." in rp and "No scheduled reports yet. Once repeating scans are on, each report arrives by email and is kept here." in rp
    assert "none is mapped today, so this report makes no compliance claim." in rp
    assert "You never type a range: the scanner finds its networks itself." in st
    assert "Never touched wins: an address on this list is skipped even inside a network that is switched on." in st
    assert "Everything works without it. A SIEM only adds context; its logs never leave your network." in st
    assert "Its password is never shown here." in st


def test_every_class_the_empty_views_use_exists_in_their_css():
    # they borrow ui-3's page classes: a rename there must fail here, not leave an unstyled empty page
    css = " ".join((UI / p).read_text() for p in ("pages/history.css", "pages/reports.css", "pages/settings.css", "empty.css", "css/app.css", "tokens.css"))
    for r in ("history", "reports", "settings"):
        b = _body(r)                                                       # review S3: every class has a CSS rule
        names = {n for g in re.findall(r'class="([^"]*)"', b) for n in g.split() if re.fullmatch(r"[a-z][\w-]*", n)}   # template parts dropped
        missing = sorted(n for n in names if n not in ("es-page", "sev", "critical", "high", "medium", "low", "t")
                         and not re.search(r"\." + re.escape(n) + r"(?![\w-])", css))
        assert not missing, (r, missing)


def test_empty_css_holds_tokens_only_and_is_loaded_from_js():
    css = (UI / "empty.css").read_text()
    assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", css) and not re.search(r"rgba?\(\s*\d", css)
    assert all(line.startswith((".es-page", "/*", " ")) or not line.strip() for line in css.splitlines())
    em = _code(EMPTY.read_text())
    assert "new URL(n === 'empty' ? './empty.css' : `./pages/${n}.css`, import.meta.url).href" in em
    for r in ("history", "reports", "settings"):
        assert f"pageCss('{r}', 'empty');" in _body(r) and "<link" not in _body(r)
