"""Build 10 words (pen 30 Nov; NEXT 227 and NEXT 218, from ui-4's vuln-accuracy review nit and critical-words 76873fc6 NIT-1..3).
NEXT 227: the device drawer's "possible" lede (frame.js POSSIBLE_LEDE) named only Linux distributions, but a banner-only match
  applies to any product: a vendor's backport changes no version number either. Worded for any product; the reasons stay.
NEXT 218: Settings' free-run row read as a standing rule ("Scans run only: On …"), but its range is the last scan's: past tense while ended,
  present while live, and labelled 'This scan' (the shown run's own range). With the engagement unread, "Inside this window" pointed at a window reading "Not read" (also the no-scan-yet card): "only within
  what was approved" (true for a free run too). A queued step reads "not started" (true under a hold, while the engine may still start it, and after the end)."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
FRAME, SETTINGS, EMPTY, HOME, LIVE = ((UI / f).read_text() for f in ("frame.js", "pages/settings.js", "empty.js", "pages/home.js", "dash/atlas/main.js"))


def _lede():
    m = re.search(r"const POSSIBLE_LEDE = '(.*?)';\n", FRAME)
    assert m
    return m.group(1)


def test_possible_lede_is_worded_for_any_product():
    s = _lede()
    assert "Linux distributions such as" not in s and "Ubuntu" not in s, s
    assert ("The version number a service announces matches the flaw, but a vendor or a Linux distribution often fixes a flaw "
            "without changing that number, so the number alone cannot show it is there;") in s, s
    # the other reasons and the way to settle them stay
    assert "some flaws are only in the SSH client programs, not this server; and some the vendor disputes." in s, s
    assert "A logged-in scan (not set up yet), which reads what is actually installed, would settle most of them." in s, s


def test_free_run_row_is_the_last_scans_range_in_the_past_tense():
    assert "row('Scans run only', `On ${esc(free.cidr)}" not in SETTINGS
    assert ("row('This scan', `${st.phase.live ? 'Running' : 'Ran'} only on ${esc(free.cidr)}, ${free.cidr === free.acknowledged ? 'the network acknowledged' : "
            "`inside the acknowledged ${esc(free.acknowledged)}`}${free.free_run_hours_recorded ? `, for ${free.free_run_hours} hours at most` : '; the limit at the time was not recorded'}`)") in SETTINGS


def test_an_unread_window_is_never_called_this_window():
    assert "row('Scans run only', engUnread ? 'Only within what was approved, on the networks listed here' : 'Inside this window, on the networks listed here')" in SETTINGS
    assert "row('Scans run only', 'Inside this window" not in EMPTY
    assert "${row('Window', '—')}${row('Scans run only', 'Only on a network approved or acknowledged before the scan runs, and only inside it')}" in EMPTY   # NEXT 237


def test_a_queued_step_reads_not_started():
    assert "running: 'running', queued: 'not started', interrupted: 'interrupted', off: 'not part of this scan' };" in HOME   # + NEXT 351
    assert "'not run'" not in HOME
    assert "st.includes('partial') || st.includes('done') ? 'partial' : 'queued';" in HOME   # review SHOULD-1
    assert "ended ? 'not started'" in LIVE and "'not run'" not in LIVE                       # SHOULD-2: Live's strip says the same
