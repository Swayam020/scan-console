"""Build 10 (pen 30 Nov, after ui-3's build-10 render walk items 6 and 3). Pins only: the code was checked and holds.
(6) Live's step strip read "Find devices · done" on a planted running run with no devices. The "done" was the run's own: tests/helpers.py
    plant_run writes stages={"discover": done}. A step the run never reported must never read done (fail closed):
    - app/feedview.py: stage_order is run.json's own stage list (none: an empty list, and the strip hides), and a stage event says
      done only from a recorded state; a queued stage gets no end event;
    - main.js stepStrip: a stage with no event (queued) reads "waiting" while live and "not started" once ended.
(3) The pen's ruling: per-device verdicts may stay under a hold, but a device whose matching is not done (model.deviceChecked false)
    never reads "None found" / "Nothing found" on Devices, Map or Services, held or not:
    - Devices: the row's "None found" and the legend's level counts are reached only for deviceStatus 'done';
    - Map: the tag and the legend are reached only for a lit device, lit = deviceChecked; the card body only for status 'done';
    - Services: rows are built from non-fragile devices only and say "Nothing found" only when matchingRan;
    and in the real model.js, 'done' with level none, and non-fragile with matchingRan, each imply deviceChecked, for every
    coverage word. Real main.js / model.js lines in node; synthetic devices, 192.0.2.x."""
import json
from pathlib import Path

import pytest

import test_ui_b9_carryover_node as co
import ui_fixture
from test_feedview_lan import _snap_of
from test_l98_js_modules_parse import needs_node

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
WORDS = ["checked", "partly checked", "being checked", "waiting", "not checked in this scan", "could not finish", None]


def _plant_stages(tmp_path, stages, state="running"):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    path = run_dir / "run.json"
    raw = json.loads(path.read_text())
    raw["stages"], raw["state"] = stages, state
    path.write_text(json.dumps(raw))
    return _snap_of(run_dir)


def test_item6_feedview_reports_only_the_stages_the_run_recorded(tmp_path):
    snap = _plant_stages(tmp_path / "a", {"discover": {"state": "queued", "started": None, "finished": None, "reason": None, "counts": {}},
                                          "ports": {"state": "running", "started": "2026-11-17T10:02:10+05:30", "finished": None,
                                                    "reason": None, "counts": {}}})
    assert snap["run"]["stage_order"] == ["discover", "ports"]
    ends = [e for e in snap["events"] if e["type"] == "stage"]
    assert [(e["name"], e["state"]) for e in ends] == [("ports", "running")]          # no done for either; queued gets no event
    empty = _plant_stages(tmp_path / "b", {})
    assert empty["run"]["stage_order"] == [] and not [e for e in empty["events"] if e["type"] == "stage"]


STRIP = r"""
const [, , src, caseJson] = process.argv;
const c = JSON.parse(caseJson), out = {};
const M = { matchingDone: () => false, matchingRan: () => false };
const st = { name: 'discover', state: c.state, started_t: null, finished_t: null }, s = { step: null, coverage: {} };
const ended = c.ended, unconfirmed = false, checking = false, noResult = false, deadRun = ended && st.state === 'running';
const dur = () => '0:00';
const got = eval('(() => {' + src + '\nreturn { word, k }; })()');
console.log(JSON.stringify(got));
"""


def _strip_src():
    js = (UI / "dash" / "atlas" / "main.js").read_text()
    i = js.index("      const word = noResult ? 'no result'"); word = js[i:js.index(";\n", i) + 1]
    j = js.index("      const k = noResult || deadRun"); k = js[j:js.index(";\n", j) + 1]
    return (word + "\n" + k).replace("const word", "var word").replace("const k", "var k")


@needs_node
@pytest.mark.parametrize("state, ended, want", [("queued", False, "waiting"), ("queued", True, "not started"),
                                                ("done", False, "done")], ids=["unreported-live", "unreported-ended", "reported-done"])
def test_item6_an_unreported_step_never_reads_done(tmp_path, state, ended, want):
    out = co._node(tmp_path, STRIP, _strip_src(), json.dumps({"state": state, "ended": ended}))
    assert out["word"] == want, out
    assert (out["k"] == "done") == (state == "done"), out


MODEL = r"""
const [, , root, wordsJson] = process.argv;
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
const dev = (id, o) => ({ id, ip: id, fragile: false, vulns: [], findings: [], possible: [], record: { ips: [id] }, ...o });
const devs = [dev('192.0.2.1'), dev('192.0.2.2', { fragile: true }), dev('192.0.2.3', { findings: [{ severity: 'info' }] })];
const bad = [];
for (const w of JSON.parse(wordsJson)) for (const end of ['running', 'done', 'stopped', 'partial', 'interrupted']) {
  const state = { run: { state: end }, phase: { live: end === 'running' }, coverage: w === null ? {} : { vulns: { word: w } }, findings: [],
                  devices: new Map(devs.map((v) => [v.id, v])) };
  for (const v of devs) {
    const none = M.deviceMark(v).level === 'none', ok = M.deviceChecked(v, state);
    if (M.deviceStatus(v, state) === 'done' && none && !ok) bad.push(['devices/map', w, end, v.id]);
    if (!v.fragile && M.matchingRan(state) && none && !ok) bad.push(['services', w, end, v.id]);
  }
}
console.log(JSON.stringify(bad));
"""


@needs_node
def test_item3_none_found_is_only_reached_for_a_checked_device(tmp_path):
    assert co._node(tmp_path, MODEL, UI.as_uri(), json.dumps(WORDS)) == []


def test_item3_the_pages_reach_the_verdict_words_only_through_those_rules():
    dv = (UI / "pages" / "devices.js").read_text()
    assert "const done = rows.filter((r) => r.st === 'done');" in dv
    assert "for (const r of done) { const o = lvl[r.mk.level] || lvl.none; o.n++;" in dv                       # the legend counts
    assert ("st === 'fragile' ? '<span class=\"muted\">Not probed, on purpose</span>' : st === 'checking' ? "
            "'<span class=\"muted\"><span class=\"live-dot\"></span>Being checked</span>' : st === 'not-checked' ? "
            "'<span class=\"muted\">Not checked</span>' : v.vulns.length ? view.minibar(v, { model }) : ") in dv  # the row: only 'done' left
    mp = (UI / "pages" / "map.js").read_text()
    assert "const lit = M.deviceChecked(v, s);" in (UI / "dash" / "atlas" / "scene.js").read_text()
    assert "!r.lit ? `<span class=\"mp-k ${r.status}\">${r.status === 'checking' ? 'Still being checked' : 'Not checked'}</span>`\n      : r.level === 'none' ?" in mp
    assert "function bucket(r) { return r.status === 'fragile' ? 'fragile' : !r.lit ? r.status :" in mp
    assert "else if (r.status === 'checking') probs =" in mp and "else if (r.status === 'not-checked') probs =" in mp
    sv = (UI / "pages" / "services.js").read_text()
    assert "devs = feed.devices().filter((v) => !v.fragile);" in sv and "matched = model.matchingRan(s);" in sv
    assert "return matched ? '<span class=\"sv-clean\">Nothing found</span>' :" in sv
