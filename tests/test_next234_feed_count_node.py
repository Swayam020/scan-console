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
    i = frame.index("for (const [id, rows] of buf.vulns)")
    line = frame[i:frame.index("buf.vulns.clear();", i)]
    assert "const fs = v.findings.filter((f) => f.severity !== 'info')" in line
    assert "${model.problemWords(v.vulns.length, fs.length)}, worst ${sevMark(ww, LEVEL_LABEL[ww].toLowerCase())}" in line
    assert "fs.reduce((b, f) => (LEVEL_RANK[model.levelClass(f.severity)] ?? -1) > LEVEL_RANK[b] ? model.levelClass(f.severity) : b, w)" in line
    assert "known vulnerabilit${" not in line                                    # the old count, CVEs only, is gone
    assert "if (w === 'critical' || w === 'high' || k)" in line                  # when a line is written is unchanged
