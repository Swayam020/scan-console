"""NEXT 214 + 215 (ui-tonight final3 ui-reviewer SHOULD 2, 3, 4; pen 30 Nov; display only).
214: Live's view toolbar (.at-pov) and its one-time zoom note (.at-wheel) sat at fixed bottoms (244 px, 136 px) that assumed the
twin's and the step strip's heights; a taller strip or twin ran under them. They now sit over the measured heights (main.js hudRoom,
as the map's --mp-foot), with the same gaps, so at the usual heights nothing moves (fallbacks 214 + 6, 93 + 19).
215: the night scene's hard-coded colours become tokens with the same values (the look stays pixel-identical): --d3-wait,
--d3-wait-dim, --d3-unknown for the marks (key, map legend, canvas), and the label inks as night tokens."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
ATLAS = UI / "dash" / "atlas"


def test_the_toolbar_and_the_zoom_note_sit_over_the_measured_twin_and_strip():
    css, js = (ATLAS / "style.css").read_text(), (ATLAS / "main.js").read_text()
    assert ".at-pov { position: absolute; z-index: 4; right: 24px; bottom: calc(24px + var(--at-twin-h, 214px) + 6px);" in css
    assert "bottom: calc(24px + var(--at-steps-h, 93px) + 19px); transform" in css
    assert "bottom: 244px" not in css and "bottom: 136px" not in css
    assert "['--at-twin-h', root.querySelector('.at-twin')], ['--at-steps-h', hud.steps]" in js
    assert "const h = e && !e.hidden ? e.offsetHeight : 0" in js                 # a hidden strip: the CSS default
    assert "for (const e of [root.querySelector('.at-twin'), hud.steps]) hudRO?.observe(e, { box: 'border-box' }); hudRoom();" in js
    assert "hudRO?.disconnect();" in js                                          # destroy() lets it go


TOKENS = {"--d3-wait": "#B6C1E0", "--d3-wait-dim": "#6B7598", "--d3-unknown": "#B3ACA2", "--d3-night-ink": "#EAF0FF",
          "--d3-night-ink2": "#DCE4FA", "--d3-night-steel": "#B6C1E0", "--d3-night-mut": "#9AA6C6"}


def test_the_night_colours_are_tokens_with_their_old_values():
    tok = (UI / "tokens.css").read_text()
    for name, hexv in TOKENS.items():
        assert f"{name}: {hexv};" in tok, name                                # same value: the look does not move
    style, mapcss = (ATLAS / "style.css").read_text(), (UI / "pages" / "map.css").read_text()
    for src in (style, mapcss):
        assert not re.search(r"#(B6C1E0|6B7598|B3ACA2|EAF0FF|DCE4FA|9AA6C6|8E97A1)\b", src, re.I)
    key, scene = (ATLAS / "key.js").read_text(), (ATLAS / "scene.js").read_text()
    assert "wait: 'var(--d3-wait, #B6C1E0)'" in key and "unknown: 'var(--d3-unknown, #B3ACA2)'" in key
    assert "known: tok('--d3-unknown', '#B3ACA2'), wait: tok('--d3-wait', '#B6C1E0'), waitDim: tok('--d3-wait-dim', '#6B7598')," in scene
    assert 'fill="${COL.waitDim}"' in scene and scene.count("#6B7598") == 1  # only the token's fallback
