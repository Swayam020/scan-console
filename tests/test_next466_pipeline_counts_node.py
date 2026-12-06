"""NEXT 466(a), rendered: the pipeline's Counts panel prints a stage's every count but the keys
scanengine/run.py COUNTS_NOT_SHOWN names (give_up_stopped here; the Python test ties the list to that
tuple), and says plainly when only such keys were recorded. The block is lifted from the shipped
main.js and run in node, as the UI tests here do."""
import json
from pathlib import Path

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import _node

PIPE = Path(__file__).resolve().parents[1] / "app" / "static_analyst" / "pipeline" / "main.js"
HIDDEN = ("give_up_stopped", "gave_up_hosts", "estimate_basis")     # three of COUNTS_NOT_SHOWN


def _counts_list() -> str:
    js = PIPE.read_text(encoding="utf-8")
    start = js.index("  function countsList(")
    return js[start:js.index("\n  }\n", start) + len("\n  }")]


@sts.needs_node
def test_a_hidden_key_is_not_rendered_and_a_normal_count_is():
    body = _counts_list()
    src = f"""
const hiddenCounts = new Set({json.dumps(list(HIDDEN))});
const esc = (s) => String(s);
const num = (n) => String(n);
const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const raw = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
{body}
const out = {{
  mixed: countsList({{give_up_stopped: [{{url: 'https://192.0.2.9/x'}}], gave_up_hosts: 2, hosts: 3, estimate_basis: 'the range'}}, 'done', false),
  hiddenOnly: countsList({{give_up_stopped: []}}, 'done', false),
  none: countsList(null, 'done', false),
}};
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out["mixed"]["keys"] == ["hosts"]                       # every other count still shows...
    assert "hosts" in out["mixed"]["html"] and ">3<" in out["mixed"]["html"]
    for key in HIDDEN:                                             # ...and no hidden key reaches the panel
        assert key not in out["mixed"]["html"]
        assert key not in out["hiddenOnly"]["html"] and key not in json.dumps(out["hiddenOnly"]["keys"])
    assert out["hiddenOnly"]["keys"] == []
    assert "only counts this page does not show" in out["hiddenOnly"]["html"]
    assert "recorded no counts" in out["none"]["html"] and "does not show" not in out["none"]["html"]
