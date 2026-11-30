"""NEXT 232 (ui-4 re-check 29 Nov; pen 30 Nov): Home's "Nothing to fix on the N devices checked" (home.js nothingLeft) counted
every device not left alone as checked, while Live's "checked" counts only the devices the scene lights (a device whose matching
is done, or one that has a finding or a match); on a run whose matching did not finish the two disagreed. Both now read one rule,
model.deviceChecked, so they give the same count on the same feed. Real model.js in node; synthetic devices, 192.0.2.x."""
import json
from pathlib import Path

import pytest

import test_ui_b9_carryover_node as co
from test_l98_js_modules_parse import needs_node

UI = Path(__file__).resolve().parents[1] / "app/static/ui"

RULE = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
const state = { run: { state: c.end }, phase: { live: false }, coverage: { vulns: { word: c.word } }, findings: [], devices: new Map() };
const dev = (id, o) => ({ id, ip: id, fragile: false, vulns: [], findings: [], ports: [{ port: 22, product: 'OpenSSH' }], record: { ips: [id] }, ...o });   // 3b: a port it can be matched by
const devs = [dev('192.0.2.1', { fragile: true }), dev('192.0.2.2'), dev('192.0.2.3', { findings: [{ severity: 'high' }] })];
console.log(JSON.stringify({ checked: devs.map((v) => M.deviceChecked(v, state)) }));
"""


@needs_node
@pytest.mark.parametrize("word, end, want", [
    ("checked", "done", [False, True, True]),              # matching ran: every probed device was checked
    ("being checked", "running", [False, False, True]),    # still matching: only the one with a finding so far
    ("not checked in this scan", "stopped", [False, False, True]),   # matching did not finish: an empty device was not checked
    ("partly checked", "partial", [False, False, True]),    # pen 30 Nov 3c: fail closed, a partly checked lookup is not "ran"
], ids=["done", "matching-running", "matching-not-finished", "partly"])
def test_one_rule_counts_only_checked_devices(tmp_path, word, end, want):
    out = co._node(tmp_path, RULE, UI.as_uri(), json.dumps({"word": word, "end": end}))
    assert out["checked"] == want, out


def test_home_and_live_read_the_same_rule():
    model = (UI / "model.js").read_text()
    assert ("export const deviceChecked = (v, state) => { const st = deviceStatus(v, state); "
            "return st !== 'fragile' && (deviceMark(v).level !== 'none' || st === 'done'); };") in model
    scene = (UI / "dash/atlas/scene.js").read_text()
    assert "const lit = M.deviceChecked(v, s);" in scene and "const lit = status !== 'fragile'" not in scene
    live = (UI / "dash/atlas/main.js").read_text()
    assert "const checked = all.filter((r) => r.lit && r.status !== 'fragile')" in live      # Live's "checked" is the lit set
    home = (UI / "pages/home.js").read_text()
    assert "checked = devs.filter((v) => ctx.model.deviceChecked(v, feed.state)).length," in home   # pen 30 Nov 3b: the nover count follows
    assert "probed = devs.length - left" not in home


# review b846d60c SHOULD-1: the state the real model can produce: matching did not run (stopped, or still running), rule checks
# gave info-only findings (no fix item, no level), so no device is checked; one device was left alone. The stubs follow the real
# model there: matchingRan false and deviceChecked false for every device (deviceMark is 'none' for info only)
_LIVE = "phase: { live: false, text: '' }"
_REAL = (co.HEAD.replace("matchingRan: () => true", "matchingRan: () => !c.noMatch")
         .replace("deviceChecked: (v) => !v.fragile, noneChecked(st) { const d = st.devices; return !st.phase?.live && d instanceof Map && d.size > 0 && ![...d.values()].some((v) => this.deviceChecked(v, st)); }, noneCheckedWhy: () => 'the version check did not finish',", "deviceChecked: (v) => !v.fragile && !c.noMatch, noneChecked(st) { const d = st.devices; return !st.phase?.live && d instanceof Map && d.size > 0 && ![...d.values()].some((v) => this.deviceChecked(v, st)); }, noneCheckedWhy: () => 'the version check did not finish',")
         .replace("findings: [], notes: [], devices: new Map((c.frag", "findings: c.findings || [], notes: [], devices: new Map((c.frag")
         .replace(_LIVE, "phase: { live: Boolean(c.live), text: '' }")
         .replace("(?:Nothing to fix|No device was checked)", "(?:Nothing to fix|No device)"))
for _old in ("(?:Nothing to fix|No device was checked)", "matchingRan: () => true", "deviceChecked: (v) => !v.fragile, noneChecked(st) { const d = st.devices; return !st.phase?.live && d instanceof Map && d.size > 0 && ![...d.values()].some((v) => this.deviceChecked(v, st)); }, noneCheckedWhy: () => 'the version check did not finish',", "findings: [], notes: [], devices: new Map((c.frag", _LIVE):
    assert co.HEAD.count(_old) == 1, _old
INFO = [{"severity": "info", "title": "zz-info"}]


@needs_node
@pytest.mark.parametrize("kw, want", [
    (dict(ends=["stopped"]), "No device was fully checked; 1 fragile device was left alone."),
    (dict(ends=["done"], live=True), "No device has been fully checked yet; 1 fragile device was left alone."),
    (dict(ends=["stopped"], frag=[True, True]), "No device was checked for problems; 2 fragile devices were left alone."),
], ids=["stopped", "live", "all-left-alone"])
def test_home_says_no_device_fully_checked_when_matching_did_not_run(tmp_path, monkeypatch, kw, want):
    monkeypatch.setattr(co, "HEAD", _REAL)
    out = co._h1(tmp_path, **{"frag": [False, False, True], "noMatch": True, "findings": INFO, **kw})
    assert out["h1"] == want and out["att"] == want, out


@needs_node
def test_home_with_matching_run_still_counts_every_probed_device(tmp_path, monkeypatch):
    monkeypatch.setattr(co, "HEAD", _REAL)
    out = co._h1(tmp_path, frag=[False, False, True], ends=["stopped"])
    assert out["h1"] == out["att"] == "Nothing to fix on the 2 devices checked; 1 fragile device was left alone.", out
