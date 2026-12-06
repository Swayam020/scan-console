"""demo walk B14 (ui-1's walk, 28 Nov): Reports' "What this report checked" read "Partial · Finding devices: not checked in this
scan. inventory.json is missing": feedview's coverage reason for a file it could not read names the file (the analyst's words),
and feed.js notes() put it on the client's pages (Reports, the frame's note). notes() now says feedview.PLAIN_REASON's words
for a missing or unreadable file; any other reason is the snapshot's own. The real feed.js runs in node."""
import json
import shutil
import subprocess

import pytest
from app.feedview import PLAIN_REASON
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import UI

HARNESS = r"""
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const { createFeed } = await import(process.argv[2] + '/feed.js');
const nc = 'not checked in this scan';
const f = createFeed({ snapshot: { run: { state: 'done', stage_order: [] }, coverage: {
  devices: { word: nc, reason: 'inventory.json is missing', state: 'missing' },
  vulns: { word: nc, reason: 'vulns.json is not readable yet', state: 'unreadable' },
  ports: { word: 'partly checked', reason: 'Part of the network could not be checked in this step.', state: 'partial' },
  services: { word: nc, state: 'skipped' }, findings: { word: 'recorded by an import' } } } });
console.log(JSON.stringify(Object.fromEntries(f.state.notes.map((n) => [n.area, n.text]))));
console.log(JSON.stringify(Object.fromEntries(f.state.notes.map((n) => [n.area, [n.why, n.why === null || n.text.endsWith(' ' + n.why)]]))));
"""


@needs_node
def test_a_file_the_console_could_not_read_is_never_named_on_the_page(tmp_path):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    shutil.copytree(UI, root, ignore=shutil.ignore_patterns("*.css", "*.woff2", "*.png", "*.svg", "*.html", "fonts"))
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri()], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    out, whys = (json.loads(x) for x in r.stdout.strip().splitlines()[-2:])
    assert PLAIN_REASON["missing"] == PLAIN_REASON["unreadable"]
    assert out == {"devices": f"Finding devices: not checked in this scan. {PLAIN_REASON['missing']}",
                   "vulns": f"Known vulnerabilities: not checked in this scan. {PLAIN_REASON['unreadable']}",
                   "ports": "Open ports: partly checked. Part of the network could not be checked in this step.",
                   "services": "Services and versions: not checked in this scan.",
                   "findings": "Findings: recorded by an import. From an imported scan file, not a scan this console ran."}, out
    # ui-1 (frame.js bare(), T07c): each area note's why is exactly the reason appended after its space; null when none was
    assert whys == {"devices": [PLAIN_REASON["missing"], True], "vulns": [PLAIN_REASON["unreadable"], True],
                    "ports": ["Part of the network could not be checked in this step.", True], "services": [None, True],
                    "findings": ["From an imported scan file, not a scan this console ran.", True]}, whys
    assert ".json" not in json.dumps(out)
    assert f"const FILE_WHY = \"{PLAIN_REASON['missing']}\";" in (UI / "feed.js").read_text()   # word for word
