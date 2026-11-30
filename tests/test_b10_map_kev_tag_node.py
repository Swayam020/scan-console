"""Build 10 mid-scan walk item 5 (ui-2's walk, shot D-map-1366; pen 30 Nov): on the Map a Medium, known-exploited device got no name
tag while three other lit devices did: the tag budget (TAGS = 3) follows model.labelRank, which lifts only a critical known-exploited
device. A known-exploited device now always gets its tag; a lower device gives up its place. The real lines of pages/map.js run in
node (ranked, tagIds, worse, shownId) over stub recs."""
import json
import subprocess

import pytest

from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from pathlib import Path

MAP = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "pages" / "map.js"


def _src():
    js = MAP.read_text()
    i, j = js.index("  const ranked = () => "), js.index("  // ---------- the page's words, after each repaint ----------")
    return js[i:j]


def _run(recs, picked=None):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    path, env = NODE
    src = f"""
const TAGS = {json.dumps(int(MAP.read_text().split("const TAGS = ")[1].split(";")[0]))};
const LR = {{ critical: 4, high: 3, medium: 2, low: 1, unknown: 0, none: -1 }};
const M = {{ LEVEL_RANK: LR, labelRank: (v) => v.rank }}, feed = {{ state: {{}} }};
const recs = new Map({json.dumps(recs)}.map((r) => [r.id, {{ lit: true, sure: true, kev: false, ...r, v: {{ rank: r.rank }} }}]));
const sc = {{ recs: () => recs }}; let picked = {json.dumps(picked)};
{_src()}
console.log(JSON.stringify(tagIds()));"""
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


WALK = [  # D-map-1366's four lit devices: .21 is Medium and known exploited, ranked last by labelRank
    {"id": "192.0.2.3", "level": "critical", "rank": 100130}, {"id": "192.0.2.5", "level": "medium", "rank": 330},
    {"id": "192.0.2.8", "level": "low", "rank": 220}, {"id": "192.0.2.21", "level": "medium", "kev": True, "rank": 130},
]


@needs_node
def test_item5_a_known_exploited_device_always_gets_its_tag():
    ids = _run(WALK)
    assert "192.0.2.21" in ids and len(ids) == 3, ids
    assert ids == ["192.0.2.21", "192.0.2.3", "192.0.2.5"], ids        # the lowest (.8, low) gives up its place


@needs_node
def test_item5_no_known_exploited_keeps_the_label_order():
    ids = _run([{**r, "kev": False} for r in WALK])
    assert ids == ["192.0.2.3", "192.0.2.5", "192.0.2.8"], ids


@needs_node
def test_item5_more_known_exploited_than_the_budget_tags_every_one():
    recs = [{"id": f"192.0.2.{k}", "level": "medium", "kev": True, "rank": 100 + k} for k in range(1, 6)] + [{"id": "192.0.2.9", "level": "critical", "rank": 9e5}]
    ids = _run(recs)
    assert ids == [f"192.0.2.{k}" for k in (5, 4, 3, 2, 1)] + ["192.0.2.9"], ids   # every known exploited, then the card's device (the worst)


@needs_node
def test_item5_the_picked_device_is_still_added():
    ids = _run(WALK, picked="192.0.2.8")
    assert ids == ["192.0.2.21", "192.0.2.3", "192.0.2.5", "192.0.2.8"], ids


def test_item5_the_rule_is_in_the_page():
    js = MAP.read_text()
    assert "const all = ranked(), kev = all.filter((r) => r.kev), rest = all.filter((r) => !r.kev);" in js
    assert "const ids = [...kev, ...rest].slice(0, Math.max(TAGS, kev.length)).map((r) => r.id);" in js
    assert "const TAGS = 3;" in js
