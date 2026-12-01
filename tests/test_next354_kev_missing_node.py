"""NEXT 354 M2 on the console's own pages, with the real model.js: a KB loaded with no CISA KEV list reads "not checked", never 0,
on Home (row and card) and in the frame's totals panel (Live, Devices, Vulnerabilities strips); a dated list keeps its 0; a KB beside
a vulnerability step that did not run keeps the existing not-checked words (no KEV words). Fix-first head/why: the parity test."""
import json

import pytest
import test_none_checked_words_node as nc
from test_l98_js_modules_parse import needs_node

WORDS = "no CISA known-exploited list loaded"


@needs_node
@pytest.mark.parametrize("kb, off", [({"kev": None, "line": "x"}, True), ({}, True), ({"kev": "2026-11-10"}, False)])
def test_home_row_and_card(tmp_path, kb, off):
    out = nc._home(tmp_path, nc.shape("one"), kb=kb)
    sub, val = out["rows"]["Known-exploited"]
    _, _, card_kev = out["card"]
    if off:
        assert val == "—" and sub == f"not checked: {WORDS}", out        # "CISA" keeps its capitals
        assert card_kev[0] == "—" and f"not checked: {WORDS}" in card_kev[1], out
    else:
        assert val == "0" and card_kev[0] == "0" and WORDS not in sub, out


@needs_node
def test_home_kb_beside_a_vulns_step_that_did_not_run_keeps_its_own_words(tmp_path):
    out = nc._home(tmp_path, nc.shape("stop"), kb={"kev": None})
    assert WORDS not in json.dumps(out), out
    assert out["rows"]["Known-exploited"][1] == "—", out


def _panel(kind, kb):
    frame = (nc.UI / "frame.js").read_text()
    return nc._js(f"""
const model = await import({json.dumps(nc.MODEL)});
const {{ totals, LEVELS, LEVEL_LABEL }} = model;
const SEVC = {{}}, fmt = String, esc = (s) => String(s ?? ''), heldNow = () => false;
const feed = {{ meta: {{ knowledge_base: {json.dumps(kb)} }} }};
{nc.TO_STATE}
{nc._fn(frame, "function totalsHTML(s) {")}
const h = totalsHTML(toState({json.dumps(nc.shape(kind))}));
const text = (x) => x.replace(/<[^>]+>/g, ' ').replace(/\\s+/g, ' ').trim();
const kev = h.slice(h.indexOf('<div class="tot kev">'));
console.log(JSON.stringify({{ kev: text(kev), zero: /<span class="n">0<\\/span>/.test(kev), dash: /nc-dash/.test(kev) }}));
""")


@needs_node
@pytest.mark.parametrize("kb, off", [({"kev": None}, True), ({"line": "x"}, True), ({"kev": "2026-11-10"}, False)])
def test_the_totals_panel_the_live_devices_and_vulns_strips_share(kb, off):
    out = _panel("one", kb)
    if off:
        assert not out["zero"] and out["dash"] and f"not checked: {WORDS}" in out["kev"], out
    else:
        assert out["zero"] and WORDS not in out["kev"], out


@needs_node
def test_the_totals_panel_with_no_vulns_check_has_no_kev_words():
    out = _panel("stop", {"kev": None})
    assert WORDS not in out["kev"] and not out["zero"], out
