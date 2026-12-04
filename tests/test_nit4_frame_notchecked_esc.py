"""N4 (next297-323 product review 6784121e, nit 3): frame.js's two not-checked reason words are escaped like their twins.

frame.js prints model.notCheckedWord(...) in the drawer's level line and the Devices row. map.js/devices.js/changes.js wrap
the same call in esc(); frame.js did not. The word is fixed constant text today (model.js NO_VERSION_WHY /
VERSIONS_UNFINISHED_WHY / NO_VERSION_CHECK_WHY, or unconfirmed.js's held Stop why), so nothing renders differently yet;
this source pin keeps the frame copies escaped so a future wording with markup cannot reach innerHTML raw. No node needed:
the pin reads frame.js's source, every `model.notCheckedWord(` call must sit directly inside `esc(` (a third unescaped call
added later fails too), and both known call sites must still exist."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"

CALL = "model.notCheckedWord("


def _calls(src: str) -> list[tuple[int, str]]:
    """(line number, text from the previous non-space token to the call) for every notCheckedWord call in src."""
    return [(src[:m.start()].count("\n") + 1, src[max(0, m.start() - 8):m.start()])
            for m in re.finditer(re.escape(CALL), src)]


def test_every_frame_not_checked_word_is_escaped():
    src = (UI / "frame.js").read_text()
    calls = _calls(src)
    assert len(calls) >= 2, f"frame.js no longer prints the not-checked word in its two places: {calls}"
    unescaped = [(n, before) for n, before in calls if not re.search(r"esc\(\s*$", before)]
    assert not unescaped, f"model.notCheckedWord(...) not directly inside esc(): {unescaped}"


def test_the_drawer_line_and_the_device_row_both_carry_the_escaped_call():
    src = (UI / "frame.js").read_text()
    call = "esc(model.notCheckedWord(v, feed.state, heldWords(PAGE_CTX)?.why))"
    # the drawer's level words (worstNotDone) and the Devices row's status cell: both places, escaped
    assert f"st === 'not-checked' ? {call} : NOT_DONE_NONE[st]" in src
    assert f'`<span class="muted">${{{call}}}</span>` : minibar(v)' in src
    assert src.count(call) == 2