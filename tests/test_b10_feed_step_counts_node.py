"""Build 10 mid-scan walk item 4 (ui-2's walk, shots B/C-dashboard; pen 30 Nov): mid-scan, "Happening now" said only "40 devices
found" through Open ports, Services and File sharing. One plain line per finished step now, counted off the records the feed holds
(never a guessed number): "N open ports found" once Open ports is done (model.totals: null when the area was not checked: no line),
"N services identified" once Services (versions) is done (a port with a product read). A step not done says nothing; the LAN view
lists no steps, so it says nothing either. The real frame.js seedFeed runs in node over stubs."""
import json
import subprocess

import pytest

from node_timeout import NODE_TIMEOUT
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
const stopping = () => Boolean(c.stopping), stopFailed = () => false, heldNow = () => false, flush = () => {{}}, buf = {{ vulns: new Map() }};
let evHeldSeen = null; const LIVE_EVENTS_SHOWN = 5, LIVE_EVENTS_MIN = 2, FEED_KEEP = 7;
const LAN = false;   // NEXT 256: this file is the analyst view (the LAN lines: test_next256_lan_step_lines_node.py)
{SEED}
seedFeed();
console.log(JSON.stringify(c.head ? {{ head: h.textContent, lines }} : lines));"""
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True,
                       timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


DEVS = [{"open_ports": 3, "ports": [{"port": 22, "product": "OpenSSH"}, {"port": 80, "product": ""}, {"port": 443}]},
        {"open_ports": 1, "ports": [{"port": 445, "product": "Samba smbd"}]}, {"open_ports": 0, "ports": []}]
st = lambda name, state, t=None: {"name": name, "state": state, "finished_t": t}


@needs_node
@pytest.mark.parametrize("stages, checked, want", [
    ([st("discover", "done", 17), st("ports", "running")], False, [["3 devices found", 17]]),      # NIT 3: Find devices' end time
    ([st("discover", "done", 17), st("ports", "done", 77), st("versions", "running")], True,
     [["3 devices found", 17], ["4 open ports found", 77]]),
    ([st("discover", "running"), st("ports", "running")], False, [["3 devices found", None]]),   # discover not done: the clock
    ([st("ports", "done", 77), st("versions", "done", 131), st("smb", "running")], True,
     [["3 devices found", None], ["4 open ports found", 77], ["2 services identified", 131]]),
    ([st("ports", "stopped", 77), st("versions", "stopped", 80)], False, [["3 devices found", None]]),          # not done: no line
    ([st("ports", "partial", 77), st("versions", "done", 131)], True, [["3 devices found", None], ["2 services identified", 131]]),
    ([st("ports", "done", 77)], False, [["3 devices found", None]]),        # totals null (the area not checked): never a 0
    ([], True, [["3 devices found", None]]),                                # a run that lists no steps (the LAN view: NEXT 256)
], ids=["ports-running", "ports-done", "discover-running", "services-done", "stopped", "ports-partial", "ports-unchecked", "no-steps"])
def test_item4_one_line_per_finished_step_with_its_count(stages, checked, want):
    assert _seed({"devices": DEVS, "stages": stages, "portsChecked": checked}) == want


@needs_node
def test_item4_one_of_each_reads_singular():
    out = _seed({"devices": [{"open_ports": 1, "ports": [{"port": 22, "product": "OpenSSH"}]}],
                 "stages": [st("ports", "done", 5), st("versions", "done", 9)], "portsChecked": True})
    assert out == [["1 device found", None], ["1 open port found", 5], ["1 service identified", 9]]


# review 25ddc8cc SHOULD-1: the step lines are past facts: they still show under a Stop hold (the card reads "What this scan did")
# and on a finished scan's summary card; a step with no end time is stamped with the feed's clock
FULL = [st("ports", "done", 77), st("versions", "done", 131)]
LINES = [["3 devices found", None], ["4 open ports found", 77], ["2 services identified", 131]]


@needs_node
def test_review_s1_under_a_stop_hold_the_step_lines_stay_and_the_card_is_the_summary():
    assert _seed({"devices": DEVS, "stages": FULL, "portsChecked": True, "stopping": True, "head": True}) == {"head": "What this scan did", "lines": LINES}


@needs_node
def test_review_s1_a_finished_scans_summary_card_keeps_them():
    assert _seed({"devices": DEVS, "stages": FULL, "portsChecked": True, "live": False, "head": True}) == {"head": "What this scan did", "lines": LINES}
    assert _seed({"devices": DEVS, "stages": FULL, "portsChecked": True, "head": True})["head"] == "Happening now"


@needs_node
def test_review_s1_no_end_time_falls_back_to_the_clock():
    out = _seed({"devices": DEVS, "stages": [st("ports", "done", None), st("versions", "done", None)], "portsChecked": True})
    assert out == [["3 devices found", None], ["4 open ports found", None], ["2 services identified", None]]   # feedPush(…, null): its clock


# pen 30 Nov (review 25ddc8cc NIT 2): Services done but no port with a product read: no line, never "0 services identified"
@needs_node
def test_nit2_no_services_line_when_none_was_identified():
    devs = [{"open_ports": 2, "ports": [{"port": 22, "product": ""}, {"port": 80}]}, {"open_ports": 0, "ports": []}]
    out = _seed({"devices": devs, "stages": [st("discover", "done", 10), st("ports", "done", 50), st("versions", "done", 90)], "portsChecked": True})
    assert out == [["2 devices found", 10], ["2 open ports found", 50]]
