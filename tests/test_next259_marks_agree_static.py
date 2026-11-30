"""NEXT 259 (pen 30 Nov, after the demo; follows NEXT 247/248):
- the legends' "A match with no score" mark is the console's solid grey square (sevMark's), not the hollow ring that
  reads as "not confirmed" (devices/vulns .nc) or "not checked" (the key's grey rings): the map legend and Live's levels;
- the Devices page passes the row's own mark (rows() has it) into its flags and phone line, instead of a second deviceMark;
- the Internet card and the Devices page agree on a fragile device's known-exploited tag: both show it (as the map card and
  the device page's "Known vulnerabilities on a fragile device" do). Hiding a known-exploited flaw on an internet-facing
  device is the worse mistake."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
MAP_CSS = (UI / "pages/map.css").read_text()
ATLAS_CSS = (UI / "dash/atlas/style.css").read_text()
DEVS = (UI / "pages/devices.js").read_text()
INET = (UI / "pages/inetcard.js").read_text()


def before_rule(css: str, sel: str) -> str:
    m = re.search(re.escape(sel) + r"::before \{([^}]*)\}", css)
    assert m, sel
    return m.group(1)


def test_the_no_score_legend_mark_is_a_solid_grey_square():
    for css, sel in ((MAP_CSS, ".mp-k.unknown"), (ATLAS_CSS, ".at-levels .sev.unknown")):
        r = before_rule(css, sel)
        assert "transparent" not in r and "inset" not in r and "50%" not in r, (sel, r)   # filled, square: never a ring
        assert "border-radius: 0" in r, (sel, r)
    assert ".mp-k.unknown { color: var(--d3-unknown); }" in MAP_CSS                    # the colour stays


def test_the_devices_flags_take_the_rows_own_mark():
    assert "  flags(v, st, { model, ui }, mk) {" in DEVS and "  small(v, { model, ui }, mk) {" in DEVS
    assert DEVS.count("ui.kevTag(model.kevWord(v.vulns, mk.level))") == 2
    assert "view.flags(v, st, { model, ui }, mk)" in DEVS and "view.small(v, { model, ui }, mk)" in DEVS
    body = DEVS[DEVS.index("  flags(v, st, {"):DEVS.index("  worstWord(r, {")]
    assert "deviceMark" not in body


def test_the_internet_card_and_devices_agree_on_a_fragile_device_s_kev_tag():
    assert "const kev = M.hasKev(v) ? kevTag(M.kevWord(v.vulns, mk.level)) : '';" in INET
    assert "st !== 'fragile' && M.hasKev" not in INET
    flags = DEVS[DEVS.index("  flags(v, st, {"):DEVS.index("  small(v, {")]
    assert "model.hasKev(v) ? ui.kevTag(" in flags and "st !== 'fragile' && model.hasKev" not in flags
