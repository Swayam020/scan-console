"""Swayam 30 Nov 15:10: opening Scan shows the start screen, even when the slot still holds an earlier answer."""
from pathlib import Path

PAGE = Path(__file__).resolve().parents[1] / "app" / "static_analyst" / "scan" / "page.js"


def test_scan_opens_on_the_start_screen_until_a_click():
    s = PAGE.read_text()
    assert "let atEntry = false, fromTop = false;" in s
    # an earlier finished run or an unconfirmed proposal shows the start screen on entry; a live run never does
    assert "[\x27ran\x27, \x27ask\x27, \x27choose\x27].includes(st?.answer?.status)" in s
    assert "!(st.answer.status === \x27ran\x27 && st.run && st.run.state === \x27running\x27)" in s
    assert "ph !== \x27answered\x27 || entryStart(st) ? startScreen()" in s
    assert "if (entryStart(st)) return { cur: 0, stop: false };" in s
    assert "if (LIVE_PH.includes(st?.phase)) atEntry = false;" in s
    # any call on the page, or the top button, shows its own answer at once
    assert "if (r === null) return;\n  atEntry = false;" in s      # NEXT 287 r2 M2: once the call went out (as onTopClick)
    assert "{ fromTop = true; location.hash = \x27#/scan\x27; }" in s
    assert "atEntry = !fromTop; fromTop = false;" in s
