"""Home's worst level (pen 28 Nov, after Live sweep 2 #30), in node: home.js worst() took the feed's by_severity, which counts
CVE matches only, so a device whose worst is a finding (9 fragile cameras with a Medium finding on the real run) read "None
found" when no match had a level. It now takes each device's model.deviceMark level (findings and confirmed or likely
matches, as Live's card, the lights, the drawer and the map), and still says "Not checked" when the match check did not run.
The real worst() source from pages/home.js runs against the real model.js (the whole ui tree copied as an ES module tree)."""
import json
import shutil
import subprocess

import pytest
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import UI

HARNESS = r"""
const [, , root, worstSrc, casesJson] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };   // model.js reads the page's shape meta at load
const model = await import(root + '/model.js');
const LEVELS = ['critical', 'high', 'medium', 'low'];
const LEVEL_WORD = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const ctx = { model, ui: { sevMark: (l, w) => `<sev ${l}>${w}` } };
const matchesChecked = (r) => r.checked;
const worst = new Function('ctx', 'LEVELS', 'LEVEL_WORD', 'matchesChecked', `return (${worstSrc});`)(ctx, LEVELS, LEVEL_WORD, matchesChecked);
const dev = (d) => ({ fragile: false, findings: [], vulns: [], ...d });
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const snap = { checked: c.checked, t: { byLevel: c.byLevel || {} }, state: { devices: new Map(c.devices.map((d, i) => [String(i), dev(d)])) } };
  out[name] = worst(snap).replace(/<[^>]+>/g, '');
}
console.log(JSON.stringify(out));
"""
CRIT = {"cve": "CVE-2026-0001", "cvss": 9.8, "tier": "likely"}
LOW = {"cve": "CVE-2026-0002", "cvss": 3.1, "tier": "likely"}
CASES = {
    # the real run's shape at one level: a fragile camera's Medium finding, no match with a level -> Medium (was "None found")
    "finding_only": {"checked": True, "devices": [{"fragile": True, "findings": [{"severity": "medium"}]}, {}]},
    "finding_over_match": {"checked": True, "byLevel": {"low": 1}, "devices": [{"vulns": [LOW]}, {"fragile": True, "findings": [{"severity": "high"}]}]},
    "match_over_finding": {"checked": True, "byLevel": {"critical": 1}, "devices": [{"vulns": [CRIT]}, {"findings": [{"severity": "medium"}]}]},
    "info_only": {"checked": True, "devices": [{"findings": [{"severity": "info"}]}]},
    "not_checked": {"checked": False, "devices": [{"findings": [{"severity": "high"}]}]},
    "no_devices": {"checked": True, "devices": []},
}


@needs_node
def test_home_worst_level_is_each_devices_mark_findings_included(tmp_path):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    shutil.copytree(UI, root, ignore=shutil.ignore_patterns("*.css", "*.woff2", "*.png", "*.svg", "*.html", "fonts"))
    (root / "package.json").write_text('{"type":"module"}')
    home = (UI / "pages" / "home.js").read_text()
    i = home.index("  function worst(snap) {")
    src = home[i:home.index("\n  }\n", i) + 4].strip()
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), src, json.dumps(CASES)], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == {"finding_only": "Medium", "finding_over_match": "High", "match_over_finding": "Critical", "info_only": "None found",
                   "not_checked": "Not checked", "no_devices": "None found"}, out
