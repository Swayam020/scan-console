"""NEXT 256 (pen rulings 30 Nov: both lines, stamped with the stage's own end time, safety-reviewer): the client's (LAN) "Happening
now" gets the analyst's two step lines, "N open ports found" and "N services identified". The LAN snapshot lists no steps, so on LAN a
step reads done by its area's coverage word, exactly "checked" (feedview _word: the stage is done; never "partly checked" or
"recorded by an import", which model.portsChecked also passes), and the line is stamped with the area's first update time (each
update event's t is its stage's end, feedview at()), folded per area by feed.js; no such time: no stamp, never the clock.
Nothing new is sent to LAN: lan_view's output and the LAN lists are pinned to their 889d1fe5 values (RED list item 6).
The real feedview.snapshot + lan_view over ui_fixture runs, the real feed.js and model.js, and the real frame.js seedFeed in node.
Synthetic addresses (192.0.2.x) only."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

import ui_fixture
from app import feedview
from app.feedview import lan_view
from app.feedview import FileMemo, snapshot
from node_timeout import NODE_TIMEOUT
from test_feedview_lan import _snap_of, _status
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
FRAME = (UI / "frame.js").read_text()
SEED = FRAME[FRAME.index("function seedFeed() {"):FRAME.index("feed.on('reset'")]
PUSH = FRAME[FRAME.index("function feedPush("):FRAME.index("function fixRail()")]
# review 9f429cdd M2: the Stop hold's helpers are frame.js's own (lanUnconfirmed, stopFailed, stopping, heldNow), never stubs; only
# the loopback slot readers below them are stubbed (LAN has no slot; on the analyst view nothing is out)
HOLD = FRAME[FRAME.index("const slotHeld = () => !LAN;"):FRAME.index("function updateStatus()")]

# the real feed fold and model; seedFeed and feedPush from frame.js verbatim; the page's other helpers stubbed
HARNESS = r"""
const [, , root, snapPath, lanArg] = process.argv;
const LAN = lanArg === 'lan';
const lis = [];
const mkLi = () => ({ innerHTML: '' });
globalThis.document = { querySelector: () => null, querySelectorAll: () => [], createElement: mkLi };
const { readFileSync } = await import('node:fs');
const { createFeed } = await import(root + '/feed.js');
const model = await import(root + '/model.js');
const feed = createFeed({ snapshot: JSON.parse(readFileSync(snapPath, 'utf8')) });
feed.devices = () => [...feed.state.devices.values()]; feed.device = (id) => feed.state.devices.get(id);
const ul = { innerHTML: '', get children() { return lis; }, prepend: (li) => lis.unshift(li), get lastChild() { return { remove: () => lis.pop() }; } };
const h = { textContent: '' };
const $ = (q) => (q === '#feedlist' ? ul : q === '#feed-h' ? h : null);
const totals = model.totals, fmt = (n) => String(n), esc = (x) => String(x), sevMark = (x) => x, clientText = (x) => x;
const eventWords = () => '', flush = () => {};
const slotFailed = () => false, slotStopping = () => false, slotRead = () => true, stoppedHere = () => null;
@@HOLD@@
const buf = { vulns: new Map() };
let evHeldSeen = null; const LIVE_EVENTS_SHOWN = 5, LIVE_EVENTS_MIN = 2, FEED_KEEP = 7;
@@PUSH@@
@@SEED@@
seedFeed();
const text = (li) => li.innerHTML.replace(/<time[^>]*>([^<]*)<\/time>/, ' @$1').replace(/<[^>]+>/g, '').replace(/^[+•]/, '');
console.log(JSON.stringify({ head: h.textContent, lines: lis.map(text).reverse(), hold: lanUnconfirmed() }));
"""


def _run(tmp_path, snap, lan, timeout=NODE_TIMEOUT):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "snap.json").write_text(json.dumps(snap))
    (tmp_path / "h.mjs").write_text(HARNESS.replace("@@PUSH@@", PUSH).replace("@@SEED@@", SEED).replace("@@HOLD@@", HOLD))
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), UI.as_uri(), str(tmp_path / "snap.json"), "lan" if lan else "analyst"],
                       env=env, capture_output=True, text=True, timeout=timeout)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def _lines(tmp_path, snap, lan, timeout=NODE_TIMEOUT):
    return _run(tmp_path, snap, lan, timeout)["lines"]


def _both(tmp_path, run_dir):
    snap = _snap_of(run_dir)
    return _lines(tmp_path, snap, False), _lines(tmp_path, lan_view(snap), True)


def _steps(lines):
    return [x for x in lines if " open port" in x or " identified" in x]


def _restage(run_dir, run_state=None, **states):
    raw = json.loads((run_dir / "run.json").read_text())
    for name, state in states.items():
        raw["stages"][name]["state"] = state
        if state in ("running", "queued"):
            raw["stages"][name]["finished"] = None
    if run_state:
        raw["state"] = run_state
    (run_dir / "run.json").write_text(json.dumps(raw))
    return run_dir


@needs_node
def test_items_1_2_5_lan_gets_both_lines_with_the_analysts_counts_and_stage_end_stamps(tmp_path):
    run_dir = ui_fixture.plant(tmp_path, "full")[0]
    analyst, lan = _both(tmp_path, run_dir)
    a = _steps(analyst)
    assert [x.split(" @")[0] for x in a] and any("open port" in x for x in a) and any("identified" in x for x in a), analyst
    assert _steps(lan) == a, (analyst, lan)               # the same words, counts and stage end stamps (never the clock)


@needs_node
@pytest.mark.parametrize("states, gone", [
    ({"ports": "partial"}, "open port"),                  # item 3: partly checked: no line (as the analyst; not portsChecked)
    ({"versions": "partial"}, "identified"),
    ({"versions": "stopped"}, "identified"),
], ids=["ports-partial", "versions-partial", "versions-stopped"])
def test_item_3_a_step_not_fully_done_says_nothing_on_either_view(tmp_path, states, gone):
    run_dir = _restage(ui_fixture.plant(tmp_path, "full")[0], "partial", **states)
    analyst, lan = _both(tmp_path, run_dir)
    assert not [x for x in _steps(analyst) if gone in x] and not [x for x in _steps(lan) if gone in x], (analyst, lan)
    assert _steps(lan) == _steps(analyst)


@needs_node
@pytest.mark.parametrize("live", [True, False], ids=["running", "interrupted"])
def test_item_4_a_scan_in_services_says_only_the_steps_that_finished(tmp_path, live):
    """Ports done, Services running: the ports line, no services line. Live through a manager status that says running; without
    one the same folder reads interrupted (no manager holds it), which must say the same."""
    later = {n: "queued" for n in ("smb", "web", "tls", "ssh", "wazuh", "vulns", "analyse")}
    run_dir = _restage(ui_fixture.plant(tmp_path, "full")[0], "running", versions="running", **later)
    status = _status(run_dir)
    if live:
        status = {**(status or {}), "state": "running", "running": True}
    snap = snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, status, memo=FileMemo(),
                    sites_root=run_dir.parents[2] / "sites")
    assert snap["run"]["state"] == ("running" if live else "interrupted"), snap["run"]
    analyst, lan = _lines(tmp_path, snap, False), _lines(tmp_path, lan_view(snap), True)
    assert any("open port" in x for x in _steps(lan)) and not any("identified" in x for x in _steps(lan)), lan
    assert _steps(lan) == _steps(analyst)


@needs_node
def test_item_5b_lan_with_no_area_update_prints_its_line_unstamped(tmp_path):
    """Ports and Services checked, but no device's ports or services update reached the feed (each patch dropped): the lines read
    from the words and the records the feed holds (here 0 open ports), with no stamp at all: never the feed's clock."""
    snap = lan_view(_snap_of(ui_fixture.plant(tmp_path, "full")[0]))
    snap["events"] = [e for e in snap["events"] if not (e["type"] == "update" and e["what"] in ("ports", "services"))]
    assert _steps(_lines(tmp_path, snap, True)) == ["0 open ports found"]     # no " @+m:ss"; services: none identified, no line


def test_item_5b_lan_with_no_update_time_prints_no_stamp_never_the_clock():
    seed = SEED[SEED.index("b10 mid-scan walk item 4"):]
    assert "NEXT 256" in seed and "area_t" in seed            # the stamp is the area's folded update time
    assert "t === false" in PUSH                              # feedPush(…, false): no <time> at all


# RED list item 6: nothing new reaches LAN. The lists as they stood at 889d1fe5, and lan_view's output of the full fixture.
# NEXT 495c adds `seen` to LAN_PATCH and to the device record on purpose (the console's host page shows it); the value is
# None on every run without a listener, and the output pin below drops the key before hashing, as it does for unknown_why.
LISTS_889 = {
    "LAN_TOP": ("id", "label", "sample", "site", "engagement", "scope", "run", "knowledge_base", "external",
                "duration", "events", "totals", "coverage", "shape", "progress", "stop_unconfirmed",
                "not_exact_recorded"),   # NEXT 278 (a4a0ccc5, pen ruling (a)) adds this one LAN bool on purpose
    "LAN_EVENTS": {"run": ("t", "type", "state", "finished"), "sweep": ("t", "type", "probed", "total"),
                   "device": ("t", "type", "id", "record"), "update": ("t", "type", "id", "what", "port", "patch"),
                   "vuln": ("t", "type", "row"), "finding": ("t", "type", "finding"), "diff": ("t", "type", "diff"),
                   "done": ("t", "type")},
    "LAN_PATCH": ("role", "role_provisional", "unknown_why", "ports", "names", "smb", "smb_signing", "http", "web", "tls_issues",
                  "ssh", "wazuh", "wazuh_checked", "seen"),
    "LAN_PORT": ("port", "proto", "service", "product", "version"),
    "LAN_COVERAGE_AREAS": ("devices", "ports", "services", "smb", "web", "tls", "ssh", "agent", "vulns", "findings"),
    "LAN_COVERAGE": ("word", "reason"),
}


def test_item_6_the_lan_lists_are_as_they_were():
    for name, want in LISTS_889.items():
        assert getattr(feedview, name) == want, name


def test_item_6_lan_views_output_is_unchanged(tmp_path):
    run_dir = ui_fixture.plant(tmp_path, "full")[0]
    view = lan_view(_snap_of(run_dir))
    assert view["knowledge_base"].pop("kev")                       # NEXT 354 MF1: the KEV feed's date, the one added key; the pin is without it
    # NEXT 496: the one deliberate LAN addition, removed before the pin: the fixed unknown-role reason on the device record
    # and on the role patch (its own tests pin the wording and the allow-lists)
    for e in view["events"]:
        if e.get("type") == "device":
            e["record"].pop("unknown_why", None)       # NEXT 496: the fixed unknown reason, as its own tests pin it
            e["record"].pop("seen", None)               # NEXT 495c: the listener's hint (None on this fixture)
        elif e.get("type") == "update":
            e.get("patch", {}).pop("unknown_why", None)
            e.get("patch", {}).pop("seen", None)
    out = json.dumps(view, sort_keys=True)
    assert hashlib.sha256(out.encode()).hexdigest() == LAN_SHA_889, out[:400]


# computed at 889d1fe5 under this suite's conftest (no knowledge-base facts on the rows; the output carries no path);
# recomputed at the 256 x 263 merge: 263 (3b336c8f) renames the LAN total `not_confirmed` to `likely` (LAN_TOTALS), the
# only change in this output (was b719a6b3273dcb7d05790a28742cfd7521fc294ad17bad64858643c248c1a702 on 256 alone)
# recomputed again at the x 278 merge: 278 adds `not_exact_recorded` (False here) to LAN_TOP, the only change; its
# test_red8 pins the body minus that key to d2305d80e540… (the value before 278)
LAN_SHA_889 = "73d04db96eab7488da69f2ebec02206b1922d8a02c720a0cd622d39442d476e4"


def test_item_8_the_comment_no_longer_says_lan_says_nothing():
    seed = SEED[SEED.index("b10 mid-scan walk item 4"):SEED.index("const top = model.feedPool")]
    assert "the LAN view (no steps listed), says nothing here" not in seed


# review 9f429cdd (safety-reviewer) round: M1, M2, N1, N3
# NEXT 614: the 200k test runs frame.js's real AREA+lanAt source over 200k synthetic devices. Folding
# 200k device+update events through feed.js (view/refresh/recount) and model.feedPool (per-device
# Number.toLocaleString) took ~17 s and proved only that the fold is slow, not anything lanAt's bug needs.
LANAT = FRAME[FRAME.index("const AREA = { ports:"):FRAME.index("const step = (n)")]
LANAT_HARNESS = r"""
const N = Number(process.argv[2]);
const devices = Array.from({ length: N }, (_, i) => ({ area_t: { ports: i === (N >> 1) ? 30 : 99 } }));
const feed = { devices: () => devices };
@@LANAT@@
console.log(JSON.stringify({ ports: lanAt('ports'), versions: lanAt('versions'), count: feed.devices().length }));
"""


def _run_lanat(tmp_path, n):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    p = tmp_path / "lanat.mjs"
    p.write_text(LANAT_HARNESS.replace("@@LANAT@@", LANAT))
    path, env = NODE
    r = subprocess.run([path, str(p), str(n)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_m1_the_earliest_stamp_of_200k_devices_never_throws(tmp_path):
    """Math.min(...ts) throws a RangeError past ~120k values (Safari ~65k): the step line's stamp is found by a loop.

    NEXT 614: run the real lanAt source (extracted from frame.js, never re-written) over 200,000 devices. 200,000
    is above V8's spread limit measured on this node (125,000 ok, 126,000 throws), with the same headroom the
    test always had, so restoring the spread still throws; the loop must return the earliest stamp, 30 s (a
    middle device, so a keep-first or keep-last fold returns 99 and fails too). The full feed fold that once
    built these 200k devices (~17 s) exercised feed.js's view/refresh and model.feedPool's per-device number
    formatting, none of it lanAt's bug; the end-to-end line and stamp stay covered by test_items_1_2_5_...
    over the real fixture. The scale run covers lanAt only; the rest of the seed's device path is guarded
    statically by test_m1_no_spread_into_a_call_in_the_feed_seeding_or_the_step_lines."""
    out = _run_lanat(tmp_path, 200_000)
    assert out["count"] == 200_000 and out["ports"] == 30 and out["versions"] is False, out


_SPREAD_IN_CALL = re.compile(r"(?:\(|,)\s*\.\.\.")


def test_m1_no_spread_into_a_call_in_the_feed_seeding_or_the_step_lines():
    """A spread into a call anywhere in seedFeed() fails, not only Math.min(...)/Math.max(...): the same
    argument-spread shape over the device list (`[].concat(...feed.devices())`, `fn(...arr)`) throws past
    ~120k values too, and the step lines are seeded from that same list (review L5). Array and object
    literal spreads (`[...xs]`, `{...x}`) pass no arguments and stay allowed. The 200k scale run covers
    lanAt only; the rest of the seeding path is guarded here, statically."""
    hit = _SPREAD_IN_CALL.search(SEED)
    assert hit is None, SEED[max(0, hit.start() - 80):hit.end() + 80]
    assert "for (const v of feed.devices())" in SEED      # lanAt still finds the earliest stamp by a loop


@needs_node
def test_m2_lan_stop_not_confirmed_on_noversion_gives_the_ports_line_only(tmp_path):
    """The reviewer's p3 shape: the stop-not-confirmed marker on a run stopped in Services. frame.js's own lanUnconfirmed() reads
    the LAN feed's stop_unconfirmed and holds (output `hold`), and only the step that finished (ports) prints its line."""
    from app.manager import STOP_MARKER
    run_dir = ui_fixture.plant(tmp_path, "noversion")[0]
    (run_dir / STOP_MARKER).write_text("")
    snap = lan_view(_snap_of(run_dir, lan=True))
    assert snap["stop_unconfirmed"] is True and snap["coverage"]["services"]["word"] != "checked", snap["coverage"]
    out = _run(tmp_path, snap, True)
    assert out["hold"] is True, out                      # the real helper, not a stub
    steps = _steps(out["lines"])
    assert len(steps) == 1 and "open port" in steps[0], out["lines"]
    assert out["head"] == "What this scan did"           # the hold: no "Happening now"
    (run_dir / STOP_MARKER).unlink()                     # control: the same run, no marker, holds nothing
    assert _run(tmp_path, lan_view(_snap_of(run_dir, lan=True)), True)["hold"] is False


@needs_node
@pytest.mark.parametrize("t", [None, "", "<img onerror=x>"], ids=["no-t", "empty", "not-a-number"])
def test_n1_an_update_with_no_usable_t_gives_no_stamp_never_plus_0_00(tmp_path, t):
    snap = lan_view(_snap_of(ui_fixture.plant(tmp_path, "full")[0]))
    for e in snap["events"]:
        if e["type"] == "update" and e["what"] == "ports":
            if t is None:
                e.pop("t")
            else:
                e["t"] = t
    ports = [x for x in _steps(_lines(tmp_path, snap, True)) if "open port" in x]
    assert len(ports) == 1 and " @" not in ports[0], ports


@needs_node
def test_n1_a_done_step_with_no_finished_stamp_prints_no_stamp_on_lan_never_run_end(tmp_path):
    """feedview at() gives such a stage's updates the run's end (run_end); on LAN that is no step's end, so the line has no stamp."""
    run_dir = ui_fixture.plant(tmp_path, "full")[0]
    raw = json.loads((run_dir / "run.json").read_text())
    assert raw["stages"]["ports"]["state"] == "done" and raw["finished"]
    raw["stages"]["ports"]["finished"] = None
    (run_dir / "run.json").write_text(json.dumps(raw))
    snap = lan_view(_snap_of(run_dir))
    ups = {e["t"] for e in snap["events"] if e["type"] == "update" and e["what"] == "ports"}
    assert ups == {snap["duration"]}, (ups, snap["duration"])          # the fallback this guards against
    lines = _steps(_lines(tmp_path, snap, True))
    ports = [x for x in lines if "open port" in x]
    assert len(ports) == 1 and " @" not in ports[0], lines


def test_n3_one_map_for_the_area_and_its_updates():
    seed = SEED[SEED.index("NEXT 256"):SEED.index("const top = model.feedPool")]
    assert "UPD" not in seed and "const AREA = { ports: 'ports', versions: 'services' };" in seed
