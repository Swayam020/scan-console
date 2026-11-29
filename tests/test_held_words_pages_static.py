"""Held words on every page (pen 30 Nov, after NEXT 232 N3, ruling (a): "unknown never reads as final"). While a Stop is out,
not confirmed, or before the first slot read, a value a run never reported says "not checked yet", never the finished "not
checked in this scan":
- F1: Home's card bar title and its "not checked in this scan" line (held(s, latest));
- F3: the frame's totals, its Devices page head and its event feed; Live's empty line and its device line; the Map's chips
  (re-pinned in test_uip_follow_node);
- NIT-3: Fix first items drop the known-exploited tag under a hold, as the head does (k = ran && !H())."""
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app/static/ui"
HOME, FRAME = (UI / "pages/home.js").read_text(), (UI / "frame.js").read_text()
LIVE, MAP = (UI / "dash/atlas/main.js").read_text(), (UI / "pages/map.js").read_text()


def test_f1_home_card_holds():
    assert "const nc = held(s, latest) ? 'not checked yet' : 'not checked in this scan';" in HOME
    assert "const bar = !ok ? `<span class=\"hm-bar nc\" title=\"${held(s, latest) ? 'Not checked yet' : 'Not checked in this scan'}\"></span>`" in HOME
    assert "${levels ? `<br>${esc(levels)}` : ok ? '' : `<br>${nc}`}" in HOME
    assert '<span class="hm-bar nc" title="Not checked in this scan">' not in HOME and "'<br>not checked in this scan'" not in HOME


def test_f3_frame_holds():
    assert "const heldNow = () => stopping() || stopFailed() || !slotRead({ lan: LAN });" in FRAME
    assert "const hold = s.phase.live || heldNow(), NOT = hold ? 'not checked yet' : 'not checked in this scan';" in FRAME
    assert "title=\"${hold ? 'Not checked yet' : 'Not checked in this scan'}\"" in FRAME
    assert "!feed.state.phase.live ? (heldNow() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in FRAME
    assert "totals(s).devices == null ? (heldNow() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in FRAME


def test_f3_live_and_map_hold():
    assert "noDevs ? (halting || checkingSlot() ? 'Not checked yet' : 'Not checked in this scan')" in LIVE
    assert "noDevs ? (halting || unconfirmed || checking ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in LIVE
    assert "why = noDevs ? (held ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : '';" in MAP
    assert "noDevs ? (halting || checking ? 'Not checked yet' : 'Not checked in this scan')" in MAP                       # the empty box
    assert "${noDevs ? (halting ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in MAP             # the legend
    scene = (UI / "dash/atlas/scene.js").read_text()
    assert "M.totals(s).devices == null ? (held ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : held ?" in scene   # the twin


def test_nit3_fix_first_items_drop_the_kev_tag_under_a_hold():
    assert "${x.kev && !H() ? ctx.ui.kevTag() : ''}" in HOME
