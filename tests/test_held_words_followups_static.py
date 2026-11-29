"""Held words follow-ups (pen 30 Nov, after fix/held-words-pages 8fb8445d):
- Settings redraws on the frame's stopChanged() (as devices and vulns do), not on a 1 s timer;
- the frame's inline Devices page (the fallback when its module fails) redraws its head on a stop change (redrawInline);
- before the first slot read, Home's card says the head's "not shown while the console is still checking this scan's state"."""
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app/static/ui"
HOME, FRAME, SETTINGS = (UI / "pages/home.js").read_text(), (UI / "frame.js").read_text(), (UI / "pages/settings.js").read_text()


def test_settings_follows_stop_changed_not_a_timer():
    assert "setInterval" not in SETTINGS and "holdTick" not in SETTINGS
    assert "return { stopChanged() { last = ''; render(); }, destroy() {" in SETTINGS
    assert "'|' + held();" in SETTINGS                                    # the feed's tick still re-renders on a hold change


def test_the_inline_devices_head_redraws_on_a_stop_change():
    assert ("const devHead = () => (totals(feed.state).devices == null && !feed.state.phase.live ? (heldNow() ? 'Devices: not checked yet.'"
            " : 'Devices: not checked in this scan.') :") in FRAME
    assert "head('Devices', `<span data-inline-devhead>${devHead()}</span>`," in FRAME
    assert "for (const el of document.querySelectorAll('[data-inline-devhead]')) el.innerHTML = devHead();" in FRAME


def test_home_card_before_the_first_read_says_the_heads_words():
    assert "const kind = kindOf(s, latest);" in HOME
    assert "const nc = kind === 'checking' ? `not shown while ${CHECKING_WHY}` : kind ? 'not checked yet' : 'not checked in this scan';" in HOME
    assert 'const bar = !ok ? `<span class="hm-bar nc" title="${esc(nc[0].toUpperCase() + nc.slice(1))}"></span>`' in HOME
