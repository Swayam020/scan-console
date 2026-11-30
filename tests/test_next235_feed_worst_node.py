"""NEXT 235 (pen 30 Nov, ui-1's own NEXT 234 NITs). Live's feed line for a device:
- its "worst" is taken over the whole device (every CVE row it holds and its findings but info), never one batch of rows, so a
  device whose rows came in two batches (a low one, then a critical one) reads "worst critical"; a line is written when that
  whole-device worst is high or critical or a row is known exploited (a critical finding on a device of low CVEs counts too);
- mid-run its findings are not in yet (they arrive after the vulnerability step), so while the scan is live the count says
  "so far", and, while the findings step (analyse) is queued or running, and no Stop is out, "findings are still being checked". A finished scan
  (or one with no stage list, the LAN view, between steps) never claims findings are still to come."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

MODEL = UI / "model.js"
FRAME = UI / "frame.js"


def _line(vulns, findings, live, later):
    src = f"""(async () => {{
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const m = await import({json.dumps(MODEL.as_uri())});
console.log(JSON.stringify(m.feedProblem({json.dumps(vulns)}, {json.dumps(findings)}, {json.dumps(live)}, {json.dumps(later)})));
}})();"""
    return _node(src)


LOW, CRIT, HIGH_KEV = {"cvss": 3.1}, {"cvss": 9.8}, {"cvss": 7.5, "kev": True}


@sts.needs_node
def test_worst_is_over_the_whole_device_not_one_batch():
    r = _line([LOW, CRIT], [], False, False)                  # two batches: the low row came first, then the critical one
    assert r == {"worst": "critical", "kev": False, "kevNoScore": False, "kevWord": "", "show": True, "words": "2 known vulnerabilities"}   # NEXT kev-noscore: one key more
    r = _line([LOW], [{"severity": "critical"}, {"severity": "info"}], False, False)   # a critical finding over low CVEs
    assert r["worst"] == "critical" and r["show"] and r["words"] == "1 known vulnerability and 1 finding"
    r = _line([LOW, HIGH_KEV], [], False, False)
    assert r["worst"] == "high" and r["kev"] and r["show"]
    assert _line([LOW], [{"severity": "medium"}], False, False)["show"] is False   # nothing high, nothing known exploited: no line


@sts.needs_node
def test_mid_run_the_count_says_so_and_findings_are_said_to_come_later():
    assert _line([CRIT], [], True, True)["words"] == "1 known vulnerability so far; findings are still being checked"
    assert _line([CRIT], [], True, False)["words"] == "1 known vulnerability so far"            # findings step done or unknown
    assert _line([CRIT], [{"severity": "high"}], True, False)["words"] == "1 known vulnerability and 1 finding so far"
    assert _line([CRIT], [], False, True)["words"] == "1 known vulnerability"                  # a finished scan: no hedge


def test_the_feed_line_uses_the_whole_device_and_the_findings_step():
    frame = FRAME.read_text()
    i = frame.index("for (const [id] of buf.vulns)")
    line = frame[i:frame.index("buf.vulns.clear();", i)]
    assert "model.feedProblem(v.vulns, v.findings, feed.state.phase.live, later)" in line
    assert "if (p.show) feedPush(" in line and "${p.words}, ${p.worst === 'unknown' ? `worst: ${sevMark('unknown', 'no score')}` : `worst ${sevMark(p.worst, LEVEL_LABEL[p.worst].toLowerCase())}`}" in line   # no-score worst (test_kev_noscore_worst_node)
    assert "rows.reduce(" not in line                                                  # no worst from a batch of rows
    assert ("const later = ['queued', 'running'].includes(feed.state.stages?.find((x) => x.name === 'analyse')?.state) "
            "&& !stopping() && !stopFailed();") in frame             # review cd90b7eb 1-2: a stage waits as 'queued' (app/views.py)
    assert "'pending'" not in line and "'pending'" not in frame[frame.index("const later ="):frame.index("const later =") + 200]
    views = (UI.parents[2] / "app" / "views.py").read_text()
    assert "queued -> running -> done" in views                       # the engine's stage states the line keys on
