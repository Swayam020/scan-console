"""Whole-branch final 76873fc6 part 3/3 (ui-reviewer, 29 Nov; pen go 20:5x): the open mark key turns static at the same 1100 px
break where the step card goes full width (.at keeps overflow hidden, so beside the card it was cut off), and a stopped, failed,
partly done or dead step's words are never clamped (SAFETY-adjacent: "stop not confirmed" must read whole); other steps clamp at 3."""
import re
from pathlib import Path

ATLAS = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "dash" / "atlas"
CSS = (ATLAS / "style.css").read_text()
MAIN = (ATLAS / "main.js").read_text()


def test_the_open_key_turns_static_at_the_step_cards_full_width_break():
    assert "@media (max-width: 1100px) { .at-mk .mk-panel { position: static;" in CSS
    assert "@media (max-width: 900px) { .at-mk" not in CSS
    assert "@media (max-width: 1100px) {\n  .at { position: relative;" in CSS            # the break it follows
    assert re.search(r"\.at \{[^}]*overflow: hidden", CSS)                              # why it must


def test_held_step_words_are_never_clamped_and_others_clamp_at_three():
    assert ".at-st.hold b, .at-st.hold > span { display: block; overflow: visible; -webkit-line-clamp: none; }" in CSS
    for sel in (".at-st b {", ".at-st > span {"):
        rule = CSS[CSS.index(sel):CSS.index("}", CSS.index(sel))]
        assert "-webkit-line-clamp: 3;" in rule, sel
    assert "line-clamp: 2" not in CSS[CSS.index(".at-steps {"):CSS.index(".at-st.running > span")]


def test_hold_marks_every_stopped_failed_partial_or_dead_step():
    assert "const hold = deadRun || ['stopped', 'failed', 'partial'].includes(st.state) ? ' hold' : '';" in MAIN
    assert '<li class="at-st ${k}${hold}" title=' in MAIN


def test_homes_held_step_note_uses_the_shared_unconfirmed_words():
    """critical-words SHOULD-1 (pen 29 Nov): one stop-not-confirmed phrase on Home, the one unconfirmed.js and frame.js use."""
    home = (ATLAS.parents[1] / "pages" / "home.js").read_text()
    shared = (ATLAS.parents[1] / "pages" / "unconfirmed.js").read_text()
    assert "`${UNCONF}: a step marked ${W().step}`" in home          # NEXT 217: the one sentence and the one step word (unconfirmed.js)
    assert "The Stop did not confirm" not in home
    assert "did not confirm it stopped" in shared


def test_the_open_key_is_capped_to_the_room_above_its_button():
    """pen 29 Nov (his ~1366x768 window): bottom-anchored beside the card, the open key climbed past .at's top (under the header,
    clipped); its height is capped to the room above the button, set on open, on resize and on each tick, and cleaned up."""
    assert "max-height: min(calc(100vh - 140px), var(--mk-room, calc(100vh - 140px))); overflow: auto; }" in CSS
    assert "k.getBoundingClientRect().bottom - root.getBoundingClientRect().top - 12" in MAIN
    assert "markKey.el.addEventListener('toggle', keyRoom); window.addEventListener('resize', keyRoom);" in MAIN
    assert "const s = feed.state; keyRoom();" in MAIN
    assert "markKey.el.removeEventListener('toggle', keyRoom); window.removeEventListener('resize', keyRoom); markKey.destroy();" in MAIN
