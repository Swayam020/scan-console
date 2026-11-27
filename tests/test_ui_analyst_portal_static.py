"""T11c (27 Nov): the Analyst portal (app/static_analyst/pipeline, the loopback-only analyst bundle) on design 3 (b3 card 32,
carbon), read as text: design 3's two columns on a wide page (run strip + Stages left, the selected stage right), carbon panels,
the lime selection, and the controls marked "Later" + "not on a live scan yet" (no bare Soon and no plan id on screen)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PIPE = REPO / "app" / "static_analyst" / "pipeline"


def test_the_portal_css_has_no_hex_colour_left():
    css = (PIPE / "style.css").read_text()
    assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", css)
    assert not re.search(r"#[0-9A-Fa-f]{6}\b", (PIPE / "main.js").read_text())          # review T11c NIT 9
    assert "var(--d3-carbon-panel)" in css and "var(--d3-carbon-panel2)" in css


def test_the_portal_uses_design_3s_two_columns_and_lime_selection():
    css = (PIPE / "style.css").read_text()
    wide = css[css.index("@media (min-width: 1280px) {"):]
    assert 'grid-template-areas: "run detail" "note detail" "flow detail"' in wide
    assert ".a-pipeline .ap-detail, .a-pipeline[data-w] .ap-detail { grid-area: detail; grid-template-columns: minmax(0, 1fr); }" in wide
    assert ".a-pipeline .ap-node.sel { border-color: var(--d3-lime); box-shadow: 0 0 0 2px var(--d3-lime)" in css


def test_the_controls_read_later_never_soon_or_a_plan_id():
    js = (PIPE / "main.js").read_text()
    soon = js[js.index("const SOON = "):js.index("\n", js.index("const SOON_FULL = "))]
    assert ">Later</span>" in soon and "not on a live scan yet" in soon
    assert "Soon" not in soon and "ANALYST-CTL" not in soon


def test_ten_stages_still_lie_across_the_left_column():
    js = (PIPE / "main.js").read_text()   # a real run has 10 stages: at 1440 px the left column gives each node ~126 px
    assert "const vertical = nodeW < 120 || n < 2;" in js
