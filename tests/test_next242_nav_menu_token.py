"""NEXT 242 (pen 30 Nov): app.css's nav menu heading (.nv-menu h5) and item note (.nv-mi em) used the raw #8E97A1; they now use
the --d3-carbon-mut token, whose value is that same #8E97A1 (pixel-identical: the look does not move)."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"


def _rule(css, sel):
    m = re.search(r"^" + re.escape(sel) + r" \{([^}]*)\}", css, re.M)
    assert m, sel
    return m.group(1)


def test_the_nav_menu_greys_are_the_carbon_mut_token():
    assert "--d3-carbon-mut: #8E97A1;" in (UI / "tokens.css").read_text()          # same value
    css = (UI / "css" / "app.css").read_text()
    for sel in (".nv-menu h5", ".nv-mi em"):
        body = _rule(css, sel)
        assert "color: var(--d3-carbon-mut);" in body and "#8E97A1" not in body.upper(), (sel, body)
    assert not re.search(r"#8E97A1\b", css, re.I)                                 # no raw copy left in app.css
