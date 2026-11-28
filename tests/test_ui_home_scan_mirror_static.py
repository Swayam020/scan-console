"""NEXT 195 G04 (REHEARSAL 3, 28 Nov): while a run is live, Overview's own yellow "Scan this network" looked live beside the top
button's "Scan running" (off). It only clicks #scan-btn (frame.js), so a press did nothing. Now every Scan button on the page
copies the top button: its off state and its words, after every paint and on every change of the top button; no top button
means off (fail closed). Read as text, as the other Home tests are."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HOME = REPO / "app" / "static" / "ui" / "pages" / "home.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_every_scan_button_on_home_copies_the_top_buttons_off_state_and_words():
    home = _code(HOME.read_text())
    assert "const topBtn = document.getElementById('scan-btn');" in home
    assert "const mirror = () => host.querySelectorAll('[data-scan-now]').forEach((b) => {" in home
    assert "b.disabled = !topBtn || topBtn.disabled;" in home                       # off with the top button, off without one
    assert "const say = (topBtn && topBtn.textContent.trim()) || 'Scan this network';" in home
    assert "if (b.textContent.trim() !== say) b.textContent = say;" in home        # the top button's words ("Scan running")


def test_the_copy_follows_every_paint_and_every_change_of_the_top_button():
    home = _code(HOME.read_text())
    body = home[home.index("function render() {"):home.index("for (const s of ctx.sites || [])")]
    assert body.index("host.innerHTML = html; }") < body.index("mirror();")          # after the paint, every render (not only a new html)
    assert "const topWatch = topBtn ? new MutationObserver(mirror) : null;" in home
    assert ("topWatch?.observe(topBtn, { attributes: true, attributeFilter: ['disabled'], childList: true, characterData: true, "
            "subtree: true });") in home
    assert "topWatch?.disconnect();" in home[home.index("return { destroy() {"):]   # a page that is gone stops watching


def test_the_button_markup_and_its_wiring_are_unchanged():
    home = _code(HOME.read_text())
    assert ("${ctx.lan || actionsOff(ctx) ? '' : '<button class=\"btn primary es-go\" type=\"button\" data-scan-now>Scan this "
            "network</button>'}") in home                                            # LAN and a held run: still no button at all
    assert home.count("b.disabled = ") == 1 and "b.disabled = false" not in home     # nothing here turns it on by itself


def test_an_off_page_button_looks_off_as_the_top_one_does():
    css = (REPO / "app" / "static" / "ui" / "pages" / "home.css").read_text()
    top = (REPO / "app" / "static_analyst" / "scan" / "style.css").read_text()
    assert "#scan-btn:disabled, .sc-page .btn:disabled { opacity: .55; cursor: not-allowed; transform: none; }" in top
    assert ".pg-home [data-scan-now]:disabled { opacity: .55; cursor: not-allowed; transform: none; }" in css
