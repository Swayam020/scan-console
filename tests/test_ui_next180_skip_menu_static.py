"""NEXT 180 (ui-3 keyboard pass): a "Skip to content" link is the first Tab stop and moves the focus to #main without a hash
change (the hash is the route); Tab from an open header menu's label goes into the menu, Shift+Tab on its first item goes back to
the label, Tab on its last item closes it and goes on to what follows the label."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "app/templates/ui.html").read_text()
FRAME = (ROOT / "app/static/ui/frame.js").read_text()
CSS = (ROOT / "app/static/ui/css/app.css").read_text()


def test_skip_link_is_the_first_thing_in_the_body():
    body = HTML[HTML.index('<body'):]
    first = body[body.index('>') + 1:]
    assert first.lstrip().split('{#')[0].replace('\n', ' ').lstrip().startswith('<a class="skip" href="#main" data-skip>Skip to content</a>') \
        or first[first.index('#}') + 2:].lstrip().startswith('<a class="skip" href="#main" data-skip>Skip to content</a>')
    assert "if (e.target.closest('[data-skip]')) { e.preventDefault(); $('#main')?.focus(); }" in FRAME
    assert ".skip:focus, .skip:focus-visible { top: 8px;" in CSS and ".skip { position: fixed; left: 8px; top: -48px;" in CSS


def test_tab_enters_an_open_header_menu_and_leaves_it_in_order():
    assert "e.key === 'Tab' && !e.shiftKey && openGroup === b.dataset.group && !menu.hidden && menu.querySelector('a')) { e.preventDefault(); pinned = true; menu.querySelector('a').focus(); }" in FRAME
    assert "if (e.shiftKey && i === 0 && btn) { e.preventDefault(); btn.focus(); }" in FRAME
    assert "else if (!e.shiftKey && i === items.length - 1 && btn) { e.preventDefault(); const next = afterLabel(btn); closeMenu(); next?.focus(); }" in FRAME
