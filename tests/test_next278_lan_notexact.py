"""NEXT 278 (pen ruling (a), 30 Nov): one server flag for the version-not-exact note, read by both views.

feedview's snapshot carries `not_exact_recorded`: True only when the run's vulns stage recorded counts.versions_not_exact as an
int (the engine that writes the note's record ran the lookup; 274b's analyst rule, now computed once on the server). The LAN
view passes it as a strict boolean (LAN_TOP gains the one key; nothing else on LAN changes). feed.js carries it into the state,
and model.portVersionNote has one rule for both shapes: the flag AND no vmsa row on that port (274b S1). FIX 2's LAN-only
"no row on that port number" rule (rowOnPort) is gone: a tcp row no longer hides a udp port's note on LAN, and an old run
(no flag) says nothing on either view. Synthetic data only: RFC 5737 addresses, CVE-2099-*."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

import ui_fixture
from app import feedview
from app.feedview import FileMemo, lan_view, snapshot
from test_feedview_lan import _status
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "app" / "static" / "ui"
OLD_LAN_TOP = ("id", "label", "sample", "site", "engagement", "scope", "run", "knowledge_base", "external", "duration", "events",
               "totals", "coverage", "shape", "progress", "stop_unconfirmed")
# re-pinned at the 278 x 263 merge: 263 (3b336c8f) renames the LAN total `not_confirmed` to `likely`; was b719a6b3273d… at
# 0a008ec8; d2305d80e540… is test_next256's pin of the same output before 278.
# NEXT 512: the diff event gains `changes[].filtered` (a port that became filtered is not closed).
BASE_FULL_LAN_SHA = "273d760c8c75e56e0d32aa3dfdd37949c2c64cb473dd165594a68f65fc5cab58"


def _snap(run_dir, *, lan=False):
    return snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, _status(run_dir), memo=FileMemo(), lan=lan,
                    sites_root=run_dir.parents[2] / "sites")


def _restage(run_dir, value):
    raw = json.loads((run_dir / "run.json").read_text())
    counts = raw["stages"]["vulns"].setdefault("counts", {})
    if value is _MISSING:
        counts.pop("versions_not_exact", None)
    else:
        counts["versions_not_exact"] = value
    (run_dir / "run.json").write_text(json.dumps(raw))


_MISSING = object()


def _stage_rule(run_dir):
    """274b's rule, as model.js read it from the stage events, over the raw run.json."""
    try:
        raw = json.loads((run_dir / "run.json").read_text())
        counts = raw["stages"]["vulns"]["counts"]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return isinstance(counts, dict) and type(counts.get("versions_not_exact")) is int


# --- the server flag -----------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_red1_a_run_that_recorded_the_count_carries_the_flag_on_both_views(tmp_path, lan):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _restage(run_dir, 2)
    snap = _snap(run_dir, lan=lan)
    assert snap["not_exact_recorded"] is True
    assert (lan_view(snap) if lan else snap)["not_exact_recorded"] is True


@pytest.mark.parametrize("value", [_MISSING, None, "1", 1.5, True, [1], {}], ids=["missing", "none", "str", "float", "bool",
                                                                              "list", "dict"])
def test_red2_a_count_that_is_not_an_int_gives_no_flag(tmp_path, value):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _restage(run_dir, value)
    assert _snap(run_dir)["not_exact_recorded"] is False
    assert lan_view(_snap(run_dir, lan=True))["not_exact_recorded"] is False


def test_red3_counts_that_are_not_a_mapping_give_no_flag(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    raw = json.loads((run_dir / "run.json").read_text())
    raw["stages"]["vulns"]["counts"] = [2]
    (run_dir / "run.json").write_text(json.dumps(raw))
    assert _snap(run_dir)["not_exact_recorded"] is False


@pytest.mark.parametrize("kind", ui_fixture.KINDS)
def test_red4_the_flag_is_the_stage_rule_for_every_kind(tmp_path, kind):
    run_dir, _ = ui_fixture.plant(tmp_path, kind)
    for value in (_MISSING, 3):
        if kind != "unreadable" and (run_dir / "run.json").is_file():
            try:
                _restage(run_dir, value)
            except (ValueError, KeyError, TypeError):
                pass                                     # a run.json with no vulns stage: the rule says False
        snap = _snap(run_dir)
        if snap is None:
            continue
        want = _stage_rule(run_dir) and snap["run"]["state"] in feedview.TABLE_STATES
        assert snap["not_exact_recorded"] is want, (kind, value)


def test_red5_an_unreadable_run_gives_no_flag(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _restage(run_dir, 2)
    snap = snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, None, memo=FileMemo(),
                    sites_root=run_dir.parents[2] / "sites")
    assert snap["not_exact_recorded"] is False


@pytest.mark.parametrize("value", ["yes", 1, {}, [True], None])
def test_red6_lan_view_passes_only_a_true_boolean(tmp_path, value):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    snap = {**_snap(run_dir, lan=True), "not_exact_recorded": value}
    assert lan_view(snap)["not_exact_recorded"] is False


def test_red7_lan_lists_gain_the_one_key_only():
    assert feedview.LAN_TOP == OLD_LAN_TOP + ("not_exact_recorded",)
    assert feedview.LAN_PORT == ("port", "proto", "service", "product", "version")
    assert "not_exact_recorded" not in feedview.LAN_PATCH and "not_exact_recorded" not in feedview.LAN_ROW


def test_red8_the_lan_body_differs_only_by_the_key(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    out = lan_view(_snap(run_dir, lan=True))
    assert out.pop("not_exact_recorded") is False
    assert out["knowledge_base"].pop("kev") == "2026-11-14"        # NEXT 354 MF1: the one other key, the KEV feed's date
    # NEXT 496 (r1, review minor 5): the other deliberate LAN addition, the fixed unknown-role reason
    # on the device record and the role patch, is PINNED to one of the engine's fixed words (or
    # null for a known role) before it is removed for the byte pin — never silently dropped.
    allowed = {None, "no open ports", "locally assigned MAC (privacy or virtual)",
               "locally assigned MAC (virtual)", "fragile: not probed",
               "services seen, no matching rule"}
    seen = set()
    for e in out["events"]:
        if e.get("type") == "device":
            assert "unknown_why" in e["record"]
            seen.add(e["record"].pop("unknown_why"))
        elif e.get("type") == "update" and "unknown_why" in e.get("patch", {}):
            seen.add(e["patch"].pop("unknown_why"))
    assert seen <= allowed
    # the fixture's unknown device is covered (it is fragile with no listed port: r1's "no open
    # ports" is never claimed for it); the known-role devices send an explicit null
    assert "fragile: not probed" in seen and None in seen
    assert hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest() == BASE_FULL_LAN_SHA


# --- the pages (real feed.js and model.js) -------------------------------------------------------------------------------------
FEED = r"""
const [, , root, snapPath] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const { readFileSync } = await import('node:fs');
const { createFeed } = await import(root + '/feed.js');
const snap = JSON.parse(readFileSync(snapPath, 'utf8'));
const feed = createFeed({ snapshot: snap });
const first = feed.state.not_exact_recorded;
feed.load({ ...snap, not_exact_recorded: !snap.not_exact_recorded });
console.log(JSON.stringify([first, feed.state.not_exact_recorded]));
"""

NOTE_JS = r"""
const [, , root, casesJson] = process.argv;
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
console.log(JSON.stringify(JSON.parse(casesJson).map(([p, state, v]) => M.portVersionNote(p, state, v))));
"""
DEV = "192.0.2.53"
UDP = {"port": 53, "proto": "udp", "service": "domain", "product": "Acme Resolver 9.x", "version": "9.x",
       "cpes": ["cpe:/a:acme:resolver"]}
NOTE = "version not exact (9.x): not matched"
TCP_ROW = {"vulns": [{"device": DEV, "port": 53, "cve": "CVE-2099-0001", "source": "nvd"}], "possible": []}
VMSA_ROW = {"vulns": [], "possible": [{"device": DEV, "port": 53, "cve": "CVE-2099-0002", "source": "vmsa"}]}
NO_ROWS = {"vulns": [], "possible": []}
TCP = {**UDP, "proto": "tcp"}


def _node(script, *args, tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "h.mjs").write_text(script)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), UI.as_uri(), *args], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def _state(shape, flag=_MISSING):
    s = {"shape": shape, "coverage": {"vulns": {"word": "checked"}}, "stages": []}
    if flag is not _MISSING:
        s["not_exact_recorded"] = flag
    return s


@needs_node
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_red9_feed_js_carries_the_flag_into_the_state_and_on_load(tmp_path, lan):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _restage(run_dir, 1)
    snap = lan_view(_snap(run_dir, lan=True)) if lan else _snap(run_dir)
    (tmp_path / "snap.json").write_text(json.dumps(snap))
    assert _node(FEED, str(tmp_path / "snap.json"), tmp_path=tmp_path) == [True, False]


@needs_node
@pytest.mark.parametrize("shape", ["analyst", "lan"])
def test_red10_one_rule_on_both_views(tmp_path, shape):
    """The flag set: a udp port's note shows although a tcp row shares its number (on LAN too, now), and not beside a vmsa row
    on that port when the port is tcp (NEXT 291 N4: the engine's without_vmsa_ports drops tcp only, so a udp port keeps its note).
    No flag, or anything but true: no note, whatever the rows."""
    on = _state(shape, True)
    cases = [[UDP, on, NO_ROWS], [UDP, on, TCP_ROW], [UDP, on, VMSA_ROW], [TCP, on, VMSA_ROW], [{**TCP, "proto": None}, on, VMSA_ROW],
             [UDP, _state(shape), NO_ROWS], [UDP, _state(shape, False), NO_ROWS], [UDP, _state(shape, "yes"), NO_ROWS],
             [UDP, _state(shape, 1), NO_ROWS], [UDP, {"shape": shape, "coverage": {"vulns": {"word": "checked"}}}, None]]
    assert _node(NOTE_JS, json.dumps(cases), tmp_path=tmp_path) == [NOTE, NOTE, NOTE, "", "", "", "", "", "", ""]


@needs_node
def test_red11_the_analyst_view_no_longer_reads_the_stage_counts(tmp_path):
    """Stage counts that say recorded, with no server flag: no note (the server's flag is the one source)."""
    staged = {**_state("analyst"), "stages": [{"name": "vulns", "counts": {"versions_not_exact": 1}}]}
    assert _node(NOTE_JS, json.dumps([[UDP, staged, NO_ROWS]]), tmp_path=tmp_path) == [""]


def test_red12_static_one_rule_no_shape_branch_no_row_on_port():
    src = (UI / "model.js").read_text()
    assert "rowOnPort" not in src
    body = src[src.index("export const portVersionNote"):]
    body = body[:body.index(";\n")]
    assert "shape" not in body
    assert re.search(r"notExactRecorded\(state\)\s*&&\s*!vmsaOnPort\(v, p\)", body), body
