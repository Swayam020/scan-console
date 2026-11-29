"""NEXT 232 follow-ups (pen 30 Nov, after critical-reviewer b846d60c / 7100b985):
- model.barShare (the status bar of a run that ended short) reads model.deviceChecked, the one "checked" rule Live and Home read:
  before, a device still "checking" when the run ended (coverage word 'being checked' or 'waiting' after the end) filled the bar
  as if checked.
- Home's all-left-alone sentence has a "yet" form while the scan runs or a Stop is out (later devices may still be probed).
Real model.js in node; synthetic devices, 192.0.2.x."""
import json
from pathlib import Path

import pytest

import test_next232_checked_count_node as n232
import test_ui_b9_carryover_node as co
from test_l98_js_modules_parse import needs_node

UI = Path(__file__).resolve().parents[1] / "app/static/ui"

BAR = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
const dev = (id, o) => ({ id, ip: id, fragile: false, vulns: [], findings: [], ports: [{ port: 22, product: 'OpenSSH' }], record: { ips: [id] }, ...o });   // 3b: a port it can be matched by
const devs = [dev('192.0.2.1', { fragile: true }), dev('192.0.2.2'), dev('192.0.2.3'), dev('192.0.2.4', { findings: [{ severity: 'high' }] })];
const state = { run: { state: c.end }, phase: { live: Boolean(c.live) }, progress: 0.5, coverage: { vulns: { word: c.word } }, findings: [],
                devices: new Map(devs.map((v) => [v.id, v])) };
console.log(JSON.stringify({ share: M.barShare(state), checked: devs.filter((v) => !v.fragile && M.deviceChecked(v, state)).length }));
"""


@needs_node
@pytest.mark.parametrize("word, end, live, want", [
    ("not checked in this scan", "stopped", False, 1 / 3),     # matching never ran: only the device with a finding was checked
    ("being checked", "stopped", False, 1 / 3),                # ended while matching was still running: was 1 (all "checking")
    ("waiting", "interrupted", False, 1 / 3),
    ("partly checked", "partial", False, 1 / 3),               # pen 30 Nov 3c: fail closed, "partly checked" is not "ran" (was 1.0)
    ("checked", "partial", False, 1.0),                        # the lookup ran: every probed device with a matchable port was checked
    ("being checked", "running", True, 0.5),                   # live: the feed's own progress, unchanged
], ids=["never-ran", "ended-while-checking", "ended-waiting", "partly", "ran", "live"])
def test_bar_share_is_the_checked_share(tmp_path, word, end, live, want):
    out = co._node(tmp_path, BAR, UI.as_uri(), json.dumps({"word": word, "end": end, "live": live}))
    assert out["share"] == pytest.approx(want), out
    if not live:
        assert out["share"] == pytest.approx(out["checked"] / 3), out        # the same count Live and Home read


def test_bar_share_reads_the_one_rule():
    model = (UI / "model.js").read_text()
    assert "return probed.filter((v) => deviceChecked(v, state)).length / probed.length;" in model
    assert "deviceStatus(v, state) === 'not-checked' && deviceMark(v).level === 'none'" not in model


_SLOT = "failed: false, stopping"


@needs_node
@pytest.mark.parametrize("kw, want", [
    (dict(ends=["stopped"]), "No device was checked for problems; 2 fragile devices were left alone."),
    (dict(ends=["done"], live=True), "No device has been checked for problems yet; 2 fragile devices were left alone."),
    (dict(ends=["done"], stopping=True), "No device has been checked for problems yet; 2 fragile devices were left alone."),
    (dict(ends=["done"], slotFailed=True), "No device has been checked for problems yet; 2 fragile devices were left alone."),   # review S1
], ids=["ended", "live", "stop-out", "stop-failed"])
def test_home_all_left_alone_says_yet_while_live_or_a_stop_is_out(tmp_path, monkeypatch, kw, want):
    assert n232._REAL.count(_SLOT) == 1
    monkeypatch.setattr(co, "HEAD", n232._REAL.replace(_SLOT, "failed: Boolean(c.slotFailed), stopping"))   # review S1: a Stop that failed
    out = co._h1(tmp_path, **{"frag": [True, True], "noMatch": True, "findings": n232.INFO, **kw})
    assert out["att"] == want, out
    if not (kw.get("stopping") or kw.get("slotFailed")):
        assert out["h1"] == want, out          # under a Stop the head says the Stop's own words
