"""NEXT 234 (pen 29 Nov, ui-4 render): Live's feed line for the worst device said "15 known vulnerabilities" while the map card
said "Its problems: 16" (the 15 CVEs plus its SSH finding). The feed line now counts as the map card does: the known
vulnerabilities, and the findings that are not info, said apart ("15 known vulnerabilities and 1 finding"); its "worst" is the
worst of both, as the card sorts them."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

MODEL = UI / "model.js"
FRAME = UI / "frame.js"
MAP = UI / "pages" / "map.js"


def _words(n_v, n_f):
    src = f"""(async () => {{
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const m = await import({json.dumps(MODEL.as_uri())});
console.log(JSON.stringify(m.problemWords({n_v}, {n_f})));
}})();"""
    return _node(src)


@sts.needs_node
def test_the_feed_words_name_the_cves_and_the_findings_apart():
    assert _words(15, 1) == "15 known vulnerabilities and 1 finding"
    assert _words(1, 0) == "1 known vulnerability"
    assert _words(15, 0) == "15 known vulnerabilities"
    assert _words(2, 3) == "2 known vulnerabilities and 3 findings"
    assert _words(1000, 2) == "1,000 known vulnerabilities and 2 findings"


def test_the_feed_line_counts_what_the_map_card_counts():
    frame, page = FRAME.read_text(), MAP.read_text()
    # the map card's rule: every finding but info, plus every CVE
    assert "v.findings.filter((f) => f.severity !== 'info')" in page and "...v.vulns.map((r)" in page
    # NEXT 235: the line is built by model.feedProblem over the whole device (pinned in test_next235_feed_worst_node.py)
    m = MODEL.read_text()
    i = frame.index("for (const [id] of buf.vulns)")
    line = frame[i:frame.index("buf.vulns.clear();", i)]
    assert "model.feedProblem(v.vulns, v.findings, feed.state.phase.live, later)" in line
    assert "const fs = (findings || []).filter((f) => f.severity !== 'info')" in m           # the card's rule: every finding but info
    assert "nV ? problemWords(nV, fs.length)" in m and "const nV = (vulns || []).length" in m   # review 7c1524ed MUST-1: no CVE rows, findings only (test_next240_feed_pool_node)
    assert "known vulnerabilit${" not in line                                    # the old count, CVEs only, is gone
