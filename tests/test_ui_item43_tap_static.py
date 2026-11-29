"""UI polish #43 (sweep 4): the device name in Live's "Happening now" (frame.js button.linkish) gets a 24 px+ tap area on a phone
from a clear absolute layer in dash/atlas/style.css, never padding (a button lays out like an inline block: padding made the row
6 px taller in the render kit). Render kit 390x844: the button's box 19.5 px, taps 2 px above and below it land on it, row unchanged."""
from pathlib import Path

CSS = Path(__file__).resolve().parents[1] / "app/static/ui/dash/atlas/style.css"


def test_the_feed_device_button_has_a_tap_layer_and_no_padding():
    css = CSS.read_text()
    assert ".page-live .feed .linkish { position: relative; }" in css
    assert '.page-live .feed .linkish::after { content: ""; position: absolute; inset: -3px 0; }' in css
    rules = [ln for ln in css.splitlines() if ln.startswith(".page-live .feed .linkish")]
    assert len(rules) == 2 and not any("padding" in r or "height" in r or "display" in r for r in rules)
