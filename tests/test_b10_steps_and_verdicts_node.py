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
const st = { name: 'discover', state: c.state, started_t: null, finished_t: null }, s = { step: null, coverage: {}, phase: { live: !c.ended } }, area = 'devices';
const ended = c.ended, unconfirmed = false, checking = false, noResult = false, deadRun = ended && st.state === 'running';
const dur = () => '0:00';
const got = eval('(() => {' + src + '\nreturn { word, k }; })()');
console.log(JSON.stringify(got));
"""


def _strip_src():
    js = (UI / "dash" / "atlas" / "main.js").read_text()
    i = js.index("      const word = noResult ? "); word = js[i:js.index(";\n", i) + 1]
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
const dev = (id, o) => ({ id, ip: id, fragile: false, vulns: [], findings: [], possible: [], ports: [{ port: 22, product: 'OpenSSH' }], record: { ips: [id] }, ...o });   // 3b: a matchable port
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
    assert "for (const r of done) { const o = lvl[bucketOf(r)] || lvl.none; o.n++;" in dv                       # the legend counts
    assert ("st === 'fragile' ? '<span class=\"muted\">Not probed, on purpose</span>' : st === 'checking' ? "
            "'<span class=\"muted\"><span class=\"live-dot\"></span>Being checked</span>' : st === 'not-checked' ? "
            "`<span class=\"muted\">${esc(model.notCheckedWord(v, feed.state, hw?.()))}</span>` : v.vulns.length ? view.minibar(v, { model }) : ") in dv  # the row: only 'done' left (3b: the reason)
    mp = (UI / "pages" / "map.js").read_text()
    assert "const lit = M.deviceChecked(v, s);" in (UI / "dash" / "atlas" / "scene.js").read_text()
    assert "!r.lit ? `<span class=\"mp-k ${r.status}\">${r.status === 'checking' ? 'Still being checked' : esc(M.notCheckedWord(v, s, words(ctx)?.why))}</span>`\n      : r.level === 'none' ?" in mp   # 3b: the reason
    assert "function bucket(r) { return r.status === 'fragile' ? 'fragile' : !r.lit ? r.status :" in mp
    assert "else if (r.status === 'checking') probs =" in mp and "else if (r.status === 'not-checked') probs =" in mp
    sv = (UI / "pages" / "services.js").read_text()
    assert "devs = feed.devices().filter((v) => !v.fragile);" in sv and "matched = model.matchingRan(s);" in sv
    assert "return matched ? '<span class=\"sv-clean\">Nothing found</span>' :" in sv


# critical-reviewer 90e14a3e item 6 SHOULD 1: the strip trusted run.json's stage state even when the same snapshot had demoted that
# area because its file is missing or unreadable (app/feedview.py coverage: state 'missing' / 'unreadable'), so an interrupted run with
# no inventory.json read "Find devices · done in m:ss" while Devices said "not checked in this scan". The vulns step's own "no result"
# rule (rehearsal Q6) now covers every step through its area. The real STAGE_AREA, noResult, word and k lines run in node.
STRIP2 = r"""
const [, , src, caseJson] = process.argv;
const c = JSON.parse(caseJson);
const M = { matchingDone: () => c.mdone, matchingRan: () => c.mran };
const st = { name: c.name, state: c.state, started_t: 10, finished_t: 24 }, s = { step: null, coverage: c.coverage, phase: { live: !c.ended } };
const ended = c.ended, unconfirmed = false, checking = false, deadRun = ended && st.state === 'running';
const dur = () => '0:14';
const got = eval('(() => {' + src + '\nreturn { word, k }; })()');
console.log(JSON.stringify(got));
"""


def _strip2_src():
    js = (UI / "dash" / "atlas" / "main.js").read_text()
    a = js.index("      const area = { discover:"); area = js[a:js.index(";\n", a) + 1]
    i = js.index("      const noResult = "); nr = js[i:js.index(";\n", i) + 1]
    return "\n".join([area, nr, _strip_src()]).replace("const noResult", "var noResult")


GONE = {"word": "not checked in this scan", "state": "missing"}
BAD = {"word": "not checked in this scan", "state": "unreadable"}
OK = {"word": "checked"}


@needs_node
@pytest.mark.parametrize("name, state, coverage, ended, mdone, mran, want, k", [
    ("discover", "done", {"devices": GONE}, True, True, True, "no result", "wait"),          # interrupted, no inventory.json
    ("discover", "done", {"devices": BAD}, False, False, False, "not read yet", "wait"),     # live, a half-written file (NOT_YET): review 34ca2095 S2/NIT 4
    ("discover", "done", {"devices": BAD}, True, True, True, "no result", "wait"),           # the same once ended
    ("discover", "done", {"devices": GONE}, False, False, False, "no result", "wait"),      # live, file gone: never "not read yet" (review 17af4714 NIT 2)
    ("versions", "partial", {"services": BAD}, True, True, True, "no result", "wait"),
    ("wazuh", "done", {"agent": GONE}, True, True, True, "no result", "wait"),
    ("analyse", "done", {"findings": BAD}, True, True, True, "no result", "wait"),
    ("discover", "done", {"devices": OK}, True, True, True, "done in 0:14", "done"),        # its file is there: done
    ("ports", "done", {"devices": GONE, "ports": OK}, True, True, True, "done in 0:14", "done"),   # the lookup: only its own area counts (not a real state: both rest on inventory.json)
    ("discover", "stopped", {"devices": GONE}, True, True, True, "stopped", "wait"),           # not a done step: its own word
    ("vulns", "done", {"vulns": {"word": "not checked in this scan", "reason": "x"}}, True, True, False, "no result", "wait"),  # the old rule kept
    ("vulns", "done", {"vulns": OK}, True, True, True, "done in 0:14", "done"),
], ids=["interrupted-no-inventory", "live-unreadable", "ended-unreadable", "live-missing", "versions-partial-unreadable", "wazuh-missing", "analyse-unreadable",
        "file-there", "other-area-missing", "stopped-own-word", "vulns-rule-kept", "vulns-checked"])
def test_review_s1_a_step_whose_file_is_missing_reads_no_result_not_done(tmp_path, name, state, coverage, ended, mdone, mran, want, k):
    out = co._node(tmp_path, STRIP2, _strip2_src(), json.dumps({"name": name, "state": state, "coverage": coverage, "ended": ended,
                                                                "mdone": mdone, "mran": mran}))
    assert out == {"word": want, "k": k}, out


def test_review_s1_stage_area_matches_the_server():
    """main.js's step -> area lookup is feedview.py AREA_STAGE turned round (a step not listed has its area's name)."""
    import re as _re
    from app.feedview import AREA_STAGE
    js = (UI / "dash" / "atlas" / "main.js").read_text()
    body = js[js.index("      const area = { discover:"):]; body = body[:body.index("}") + 1]
    named = dict(_re.findall(r"(\w+): '(\w+)'", body))
    assert {st: named.get(st, st) for st in AREA_STAGE.values()} == {v: k for k, v in AREA_STAGE.items()}


# critical-reviewer 90e14a3e item 3 SHOULD 2 (pen: build it): the Devices legend filed a device with only possible matches under
# "Nothing found" and its filter showed it there, while the row says "No confirmed or likely vulnerability" and the map files it under
# "Possible matches: check first" (b9 S5). The legend and its filter now bucket it as 'possible', as map.js bucket() does.
DEVS = r"""
const [, , root] = process.argv;
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
const D = await import(root + '/pages/devices.js');
const dev = (id, o) => ({ id, ip: id, fragile: false, vulns: [], findings: [], possible: [], ports: [{ port: 22, product: 'OpenSSH' }], record: { ips: [id] }, ...o });   // 3b: a matchable port
const devs = [dev('192.0.2.1'), dev('192.0.2.2', { possible: [{ cve: 'CVE-2026-0001' }] }), dev('192.0.2.3', { findings: [{ severity: 'high' }] })];
const state = { run: { state: 'done' }, phase: { live: false }, coverage: { vulns: { word: 'checked' } }, findings: [], totals: { devices: 3 },
                devices: new Map(devs.map((v) => [v.id, v])) };
const feed = { state, devices: () => devs };
const rows = devs.map((v) => ({ v, st: M.deviceStatus(v, state), mk: M.deviceMark(v), cls: 'unknown' }));
const sd = D.summaryData(rows, feed, M, []);
const only = (lvl) => D.listData(rows, { cls: 'all', kev: false, lvl, st: null, q: '' }, M, { nameOf: (v) => v.id }).map((r) => r.v.id);
console.log(JSON.stringify({ none: sd.lvl.none.n, possible: sd.lvl.possible?.n ?? null, high: sd.lvl.high.n, rows: sd.lvRows,
                             fNone: only('none'), fPossible: only('possible') }));
"""


@needs_node
def test_review_s2_a_possible_only_device_is_never_counted_or_filtered_as_nothing_found(tmp_path):
    out = co._node(tmp_path, DEVS, UI.as_uri())
    assert out["none"] == 1 and out["possible"] == 1 and out["high"] == 1, out
    assert "possible" in out["rows"] and out["rows"].index("possible") == out["rows"].index("none") - 1, out   # just above "Nothing found"
    assert out["fNone"] == ["192.0.2.1"] and out["fPossible"] == ["192.0.2.2"], out
    js = (UI / "pages" / "devices.js").read_text()
    assert "possible: 'Possible matches: check first'" in js                                   # the map's words (b9 S5)
    css = (UI / "pages" / "devices.css").read_text()                                            # review 34ca2095 SHOULD 1: its own shape
    assert ".pg-devices .sev.possible::before { box-sizing: border-box; border-radius: 2.5px; background: transparent; box-shadow: none; border: 1.5px dashed currentColor; }" in css
    app = (UI / "css" / "app.css").read_text()                                                  # "Nothing found" keeps its solid edge (review 17af4714 NIT 1)
    assert ".sev.none::before { border-radius: 50%; background: transparent; box-shadow: inset 0 0 0 1.5px currentColor; }" in app
    assert ".sev.none::before { border-radius: 2.5px; }" in app
    assert not [ln for ln in app.splitlines() if ".sev.none" in ln and "dashed" in ln]
