"""Build 10 mid-scan walk item 4 (ui-2's walk, shots B/C-dashboard; pen 30 Nov): mid-scan, "Happening now" said only "40 devices
found" through Open ports, Services and File sharing. One plain line per finished step now, counted off the records the feed holds
(never a guessed number): "N open ports found" once Open ports is done (model.totals: null when the area was not checked: no line),
"N services identified" once Services (versions) is done (a port with a product read). A step not done says nothing; the LAN view
lists no steps, so it says nothing either. The real frame.js seedFeed runs in node over stubs."""
import json
import subprocess

import pytest

from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from pathlib import Path

FRAME = (Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "frame.js").read_text()
SEED = FRAME[FRAME.index("function seedFeed() {"):FRAME.index("feed.on('reset'")]


def _seed(case):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    path, env = NODE
    src = f"""
const c = {json.dumps(case)};
const lines = [], ul = {{ innerHTML: '', get children() {{ return lines; }} }}, h = {{ textContent: '' }};
const $ = (q) => (q === '#feedlist' ? ul : q === '#feed-h' ? h : null);
const feedPush = (html, cls = '', t = null) => lines.push([html, t]);
const devs = c.devices.map((d, i) => ({{ id: `d${{i}}`, vulns: [], findings: [], ...d }}));
const s = {{ phase: {{ live: c.live !== false }}, devices: new Map(devs.map((v) => [v.id, v])), stages: c.stages, findings: [], liveEvents: [] }};
const feed = {{ state: s, devices: () => devs, device: () => null }};
const totals = () => ({{ devices: devs.length, ports: c.portsChecked ? devs.reduce((n, v) => n + v.open_ports, 0) : null }});
const model = {{ pl: (n, a, b) => (n === 1 ? a : b), feedPool: () => [] }};
const fmt = (n) => String(n), esc = (x) => x, sevMark = (x) => x, clientText = (x) => x, eventWords = () => '';
const stopping = () => false, stopFailed = () => false, heldNow = () => false, flush = () => {{}}, buf = {{ vulns: new Map() }};
let evHeldSeen = null; const LIVE_EVENTS_SHOWN = 5, LIVE_EVENTS_MIN = 2, FEED_KEEP = 7;
{SEED}
seedFeed();
console.log(JSON.stringify(lines));"""
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


DEVS = [{"open_ports": 3, "ports": [{"port": 22, "product": "OpenSSH"}, {"port": 80, "product": ""}, {"port": 443}]},
        {"open_ports": 1, "ports": [{"port": 445, "product": "Samba smbd"}]}, {"open_ports": 0, "ports": []}]
st = lambda name, state, t=None: {"name": name, "state": state, "finished_t": t}


@needs_node
@pytest.mark.parametrize("stages, checked, want", [
    ([st("discover", "done", 17), st("ports", "running")], False, [["3 devices found", None]]),
    ([st("discover", "done", 17), st("ports", "done", 77), st("versions", "running")], True,
     [["3 devices found", None], ["4 open ports found", 77]]),
    ([st("ports", "done", 77), st("versions", "done", 131), st("smb", "running")], True,
     [["3 devices found", None], ["4 open ports found", 77], ["2 services identified", 131]]),
    ([st("ports", "stopped", 77), st("versions", "stopped", 80)], False, [["3 devices found", None]]),          # not done: no line
    ([st("ports", "partial", 77), st("versions", "done", 131)], True, [["3 devices found", None], ["2 services identified", 131]]),
    ([st("ports", "done", 77)], False, [["3 devices found", None]]),        # totals null (the area not checked): never a 0
    ([], True, [["3 devices found", None]]),                                # the LAN view: no steps listed
], ids=["ports-running", "ports-done", "services-done", "stopped", "ports-partial", "ports-unchecked", "lan"])
def test_item4_one_line_per_finished_step_with_its_count(stages, checked, want):
    assert _seed({"devices": DEVS, "stages": stages, "portsChecked": checked}) == want


@needs_node
def test_item4_one_of_each_reads_singular():
    out = _seed({"devices": [{"open_ports": 1, "ports": [{"port": 22, "product": "OpenSSH"}]}],
                 "stages": [st("ports", "done", 5), st("versions", "done", 9)], "portsChecked": True})
    assert out == [["1 device found", None], ["1 open port found", 5], ["1 service identified", 9]]
