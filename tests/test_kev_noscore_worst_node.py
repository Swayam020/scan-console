"""NEXT (pen 30 Nov, review 7c1524ed SHOULD-2): model.feedProblem started a device's worst at 'low', so a known-exploited CVE with no
score (cvss null: levelOf 'unknown', rank 0) never beat it and Live's feed line read "worst low · known exploited", a level the
row does not have. The worst now starts from nothing: a device whose rows carry no score reads "no score · known exploited"
(LEVEL_LABEL.unknown, as the map card's deviceMark says "No score"); when the device has scored rows but every known-exploited
row is unscored, the tail says so ("known exploited, no score") so the scored worst is not read as the exploited row's level.
The old Patching page's fix groups (frame.js) started at 'low' too: now 'unknown', as pages/patching.js."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

MODEL = UI / "model.js"
FRAME = UI / "frame.js"


def _p(vulns, findings=()):
    src = f"""(async () => {{
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const m = await import({json.dumps(MODEL.as_uri())});
console.log(JSON.stringify(m.feedProblem({json.dumps(list(vulns))}, {json.dumps(list(findings))}, false, false)));
}})();"""
    return _node(src)


@sts.needs_node
def test_an_unscored_known_exploited_cve_reads_no_score():
    for v in ([{"cvss": None, "kev": True}], [{"kev": True}], [{"cvss": None, "kev": True}, {"cvss": None}]):
        p = _p(v)
        assert p["worst"] == "unknown" and p["kev"] and p["show"] and not p["kevNoScore"], p   # the worst word itself says it
    p = _p([{"cvss": None, "kev": True}], [{"severity": "info"}])         # info never lifts it
    assert p["worst"] == "unknown", p


@sts.needs_node
def test_a_scored_worst_with_only_unscored_known_exploited_rows_says_so():
    p = _p([{"cvss": 3.1}, {"cvss": None, "kev": True}])
    assert p["worst"] == "low" and p["kev"] and p["kevNoScore"], p
    p = _p([{"cvss": 3.1, "kev": True}, {"cvss": None, "kev": True}])     # one exploited row has a score: no note
    assert p["worst"] == "low" and not p["kevNoScore"], p
    p = _p([{"cvss": None, "kev": True}], [{"severity": "high"}])         # a finding sets the worst; the exploited row has none
    assert p["worst"] == "high" and p["kevNoScore"], p


@sts.needs_node
def test_scored_rows_and_no_rows_are_as_before():
    assert _p([{"cvss": 3.1}])["worst"] == "low"
    assert _p([{"cvss": 9.8}], [{"severity": "medium"}])["worst"] == "critical"
    p = _p([])
    assert p["worst"] == "none" and not p["show"] and not p["kev"], p     # nothing: no line (show false), never a level
    p = _p([{"cvss": None}])
    assert p["worst"] == "unknown" and not p["show"], p                   # unscored, not exploited: no line, as before


def test_the_feed_line_and_the_old_patching_groups():
    frame = FRAME.read_text()
    i = frame.index("for (const [id] of buf.vulns)")
    line = frame[i:frame.index("buf.vulns.clear();", i)]
    # review b34060f7 NIT-1: "worst: no score", so mid-run ("findings are still being checked, …") it never reads as the findings'
    assert "${p.worst === 'unknown' ? `worst: ${sevMark('unknown', 'no score')}` : `worst ${sevMark(p.worst, LEVEL_LABEL[p.worst].toLowerCase())}`}" in line
    assert "${p.kev ? (p.kevNoScore ? ' · known exploited, no score' : ' · known exploited') : ''}" in line
    assert "worst: 'low', kev: false }" not in frame and "cves: new Set(), worst: 'unknown', kev: false, rows: [] }" in frame   # pen 30 Nov (b): the group keeps its rows
