"""Build 10 mid-scan walk item 5 (ui-2's walk, shot D-map-1366; pen 30 Nov): on the Map a Medium, known-exploited device got no name
tag while three other lit devices did: the tag budget (TAGS = 3) follows model.labelRank, which lifts only a critical known-exploited
device. A known-exploited device now always gets its tag; a lower device gives up its place. The real lines of pages/map.js run in
node (ranked, tagIds, worse, shownId) over stub recs."""
import json
import subprocess

import pytest

from node_timeout import NODE_TIMEOUT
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
const TAGS = 3, TAG_MAX = 5;
const LR = {{ critical: 4, high: 3, medium: 2, low: 1, unknown: 0, none: -1 }};
const M = {{ LEVEL_RANK: LR, labelRank: (v) => v.rank }}, feed = {{ state: {{}} }};
const recs = new Map({json.dumps(recs)}.map((r) => [r.id, {{ lit: true, sure: true, kev: false, ...r, v: {{ rank: r.rank }} }}]));
const sc = {{ recs: () => recs }}; let picked = {json.dumps(picked)};
{_src()}
console.log(JSON.stringify(tagIds()));"""
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


WALK = [  # D-map-1366's four lit devices: .21 is Medium and known exploited, ranked last by labelRank
    {"id": "192.0.2.3", "level": "critical", "rank": 100130}, {"id": "192.0.2.5", "level": "medium", "rank": 330},
    {"id": "192.0.2.8", "level": "low", "rank": 220}, {"id": "192.0.2.21", "level": "medium", "kev": True, "rank": 130},
]


@needs_node
def test_item5_a_known_exploited_device_always_gets_its_tag():
    ids = _run(WALK)
    assert ids == ["192.0.2.3", "192.0.2.5", "192.0.2.8", "192.0.2.21"], ids   # pen 30 Nov: on top of the top 3, none gives up its place


@needs_node
def test_item5_no_known_exploited_keeps_the_label_order():
    ids = _run([{**r, "kev": False} for r in WALK])
    assert ids == ["192.0.2.3", "192.0.2.5", "192.0.2.8"], ids


@needs_node
def test_item5_the_cap_and_the_order_above_it():
    # within the cap: the top 3 and every known exploited (a critical non-KEV keeps its tag)
    recs = [{"id": f"192.0.2.{k}", "level": "medium", "kev": True, "rank": 100 + k} for k in range(1, 3)] + [
        {"id": "192.0.2.9", "level": "critical", "rank": 9e5}, {"id": "192.0.2.8", "level": "high", "rank": 8e5}, {"id": "192.0.2.7", "level": "high", "rank": 7e5}]
    assert _run(recs) == ["192.0.2.9", "192.0.2.8", "192.0.2.7", "192.0.2.2", "192.0.2.1"]
    # above the cap: the known exploited first, worst level first (label order within a level), then the top 3; at most 5
    recs = [{"id": "192.0.2.1", "level": "low", "kev": True, "rank": 101}, {"id": "192.0.2.2", "level": "critical", "kev": True, "rank": 102},
            {"id": "192.0.2.3", "level": "medium", "kev": True, "rank": 103}, {"id": "192.0.2.4", "level": "medium", "kev": True, "rank": 104},
            {"id": "192.0.2.9", "level": "critical", "rank": 9e5}, {"id": "192.0.2.8", "level": "high", "rank": 8e5}, {"id": "192.0.2.7", "level": "high", "rank": 7e5}]
    ids = _run(recs)
    assert ids == ["192.0.2.2", "192.0.2.4", "192.0.2.3", "192.0.2.1", "192.0.2.9"], ids   # the card's device (.9) is already tagged


@needs_node
def test_item5_the_picked_device_is_still_added():
    ids = _run([*WALK, {"id": "192.0.2.30", "level": "low", "rank": 10}], picked="192.0.2.30")
    assert ids == ["192.0.2.3", "192.0.2.5", "192.0.2.8", "192.0.2.21", "192.0.2.30"], ids


def test_item5_the_rule_is_in_the_page():
    js = MAP.read_text()
    assert "const all = ranked(), top = all.slice(0, TAGS), kev = all.filter((r) => r.kev);" in js
    assert "let pick = [...top, ...kev.filter((r) => !top.includes(r))];" in js
    assert "if (pick.length > TAG_MAX) pick = [...[...kev].sort((a, b) => M.LEVEL_RANK[b.level] - M.LEVEL_RANK[a.level]), ...top.filter((r) => !r.kev)].slice(0, TAG_MAX);" in js
    assert "const TAGS = 3, TAG_MAX = 5;" in js


# pen 30 Nov (review 1c6d5e15 NIT 1): the card's device counts inside the cap of 5: never a 6th tag
@needs_node
def test_nit1_the_cards_device_takes_the_lowest_non_kev_place_never_a_sixth():
    full = [{"id": "192.0.2.9", "level": "critical", "rank": 9e5}, {"id": "192.0.2.8", "level": "high", "rank": 8e5},
            {"id": "192.0.2.7", "level": "high", "rank": 7e5}, {"id": "192.0.2.2", "level": "medium", "kev": True, "rank": 102},
            {"id": "192.0.2.1", "level": "medium", "kev": True, "rank": 101}, {"id": "192.0.2.30", "level": "low", "rank": 10}]
    assert _run(full) == ["192.0.2.9", "192.0.2.8", "192.0.2.7", "192.0.2.2", "192.0.2.1"]             # the card's (.9) already tagged
    ids = _run(full, picked="192.0.2.30")
    assert ids == ["192.0.2.9", "192.0.2.8", "192.0.2.30", "192.0.2.2", "192.0.2.1"], ids             # .7, the lowest non-KEV, gives way
    kev5 = [{"id": f"192.0.2.{k}", "level": "medium", "kev": True, "rank": 100 + k} for k in range(1, 6)] + [{"id": "192.0.2.30", "level": "low", "rank": 10}]
    ids = _run(kev5, picked="192.0.2.30")
    assert len(ids) == 5 and ids[-1] == "192.0.2.30" and "192.0.2.1" not in ids, ids                   # all known exploited: the last gives way
