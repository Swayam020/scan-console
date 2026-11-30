"""Pen 30 Nov (NEXT, demo-visible): the open mark key clipped "Nothing found (we cannot see inside the d…" at 1366 on the Network
map. The panel was a fixed 320 px with no-wrap labels inside the map's rail (~250 px, overflow-y: auto, so x is clipped too).
In flow, the panel fits its holder; a label wraps beside its dot instead of running out. Shots: /data/agentic/ui-polish/keyfit/."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
CSS = (UI / "dash/atlas/key.css").read_text()


def rule(sel: str) -> str:
    m = re.search(r"(?m)^" + re.escape(sel) + r" \{([^}]*)\}", CSS)
    assert m, sel
    return m.group(1)


def test_an_in_flow_panel_fits_its_holder():
    assert "max-width: 100%" in rule(".mk:not(.up) .mk-panel")          # the map rail: never wider than the rail


def test_a_label_wraps_beside_its_dot():
    c = rule(".mk-c")
    assert "white-space: normal" in c and "nowrap" not in c and "align-items: flex-start" in c
    assert "flex: none" in rule(".mk-c i")                               # the dot keeps its size on a wrapped label
