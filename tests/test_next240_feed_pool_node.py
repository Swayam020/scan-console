"""NEXT 240 (pen 30 Nov, ui-1's NEXT 235 NIT 5): Live's "Happening now" seed chose its candidate devices as the top 5 by CVE score,
from devices with CVEs only, so a device whose worst problem is a finding (a critical finding, few or no CVEs) could be left out
while milder CVE devices took the places. The pool (model.feedPool) is now every device that would get a line (model.feedProblem's
show: high or critical over its CVEs and its findings but info, or known exploited), ranked by feedProblem's worst, then known
exploited, then its highest CVE score; at most 5, the worst pushed last (nearest the top). A device that would get no line
takes no place. Never a false line: each line is still model.feedProblem's own words over the whole device."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

MODEL = UI / "model.js"
FRAME = UI / "frame.js"


def _pool(devices, n=None):
    src = f"""(async () => {{
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const m = await import({json.dumps(MODEL.as_uri())});
console.log(JSON.stringify(m.feedPool({json.dumps(devices)}{'' if n is None else f', {n}'}).map((v) => v.id)));
}})();"""
    return _node(src)


def dev(i, cvss=(), findings=(), kev=False):
    return {"id": i, "vulns": [{"cvss": c, "kev": kev} for c in cvss], "findings": [{"severity": s} for s in findings]}


@sts.needs_node
def test_a_device_whose_worst_is_a_finding_gets_a_place():
    # five CVE devices at high, one device with a critical finding and no CVEs: the old pool (CVEs only) left it out
    devs = [dev(f"h{i}", cvss=[7.0 + i / 10]) for i in range(5)] + [dev("fc", findings=["critical"])]
    out = _pool(devs)
    assert "fc" in out and len(out) == 5, out
    assert out[-1] == "fc", out                                   # the worst is pushed last: nearest the top of the list


@sts.needs_node
def test_ranked_by_the_worst_then_known_exploited_then_score():
    devs = [dev("crit-cve", cvss=[9.8]), dev("high-find", cvss=[5.0], findings=["high"]), dev("kev-low", cvss=[3.0], kev=True),
            dev("high-cve", cvss=[7.5]), dev("high-kev", cvss=[7.1], kev=True)]
    assert _pool(devs) == ["kev-low", "high-find", "high-cve", "high-kev", "crit-cve"], _pool(devs)


@sts.needs_node
def test_a_device_with_no_line_takes_no_place():
    devs = [dev("med", cvss=[6.0]), dev("info", findings=["info"]), dev("none"), dev("low-find", findings=["low"]),
            dev("crit", findings=["critical"]), dev("k", cvss=[2.0], kev=True)]
    assert _pool(devs) == ["k", "crit"], _pool(devs)
    assert _pool([dev(f"c{i}", cvss=[9.0 + i / 10]) for i in range(8)]) == ["c3", "c4", "c5", "c6", "c7"]   # at most 5
    assert _pool([dev("a", cvss=[9.1]), dev("b", cvss=[9.9])], 1) == ["b"]


def test_the_seed_uses_the_pool():
    frame = FRAME.read_text()
    assert "const top = model.feedPool(feed.devices());" in frame
    assert "filter((v) => v.vulns.length).sort(" not in frame     # the old CVEs-only pool is gone
    assert "for (const v of top) { buf.vulns.set(v.id, v.vulns); }" in frame


def _problem(vulns, findings, live=False, later=False):
    src = f"""(async () => {{
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const m = await import({json.dumps(MODEL.as_uri())});
console.log(JSON.stringify(m.feedProblem({json.dumps(vulns)}, {json.dumps(findings)}, {json.dumps(live)}, {json.dumps(later)})));
}})();"""
    return _node(src)


@sts.needs_node
def test_a_device_with_no_cve_rows_names_only_its_findings():
    """review 7c1524ed MUST-1: a findings-only device now gets a line; "0 known vulnerabilities" would be false whenever matching
    did not run (a failed or missing vulns step, an imported run). With no CVE rows the line names its findings only."""
    for kw, words in [(dict(), "1 finding"), (dict(live=True), "1 finding so far"),
                      (dict(live=True, later=True), "1 finding so far; findings are still being checked")]:
        p = _problem([], [{"severity": "critical"}], **kw)
        assert p["words"] == words and "known vulnerabilit" not in p["words"] and p["show"] and p["worst"] == "critical", p
    p = _problem(None, [{"severity": "high"}, {"severity": "high"}, {"severity": "info"}])
    assert p["words"] == "2 findings" and p["worst"] == "high", p
    p = _problem([{"cvss": 9.8}], [{"severity": "high"}])                  # with CVE rows: both, as the map card counts them
    assert p["words"] == "1 known vulnerability and 1 finding", p


@sts.needs_node
def test_the_pool_takes_missing_scores_and_fields():
    """review 7c1524ed SHOULD-3: a null or absent CVE score ranks as 0; a device with no vulns or findings field takes no place."""
    devs = [{"id": "bare"}, {"id": "kev-null", "vulns": [{"cvss": None, "kev": True}]}, {"id": "kev-nocvss", "vulns": [{"kev": True}]},
            {"id": "f", "findings": [{"severity": "high"}]}, {"id": "s", "vulns": [{"cvss": 7.2, "kev": True}]}]
    assert _pool(devs) == ["kev-nocvss", "kev-null", "f", "s"], _pool(devs)
