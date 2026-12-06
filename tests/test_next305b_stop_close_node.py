"""NEXT 305b (DECIDE-NIGHT-30N, pen on review c5438d27 N4/N3; item 6): the Stop's confirm closes by itself only once the run itself
is over (no longer live, or the state route's slot is no longer this run) and no POST of this page is pending; a one-poll
stoppable=false (or a stop of this run already out) with the run still live never closes it (the box is not yanked away),
so "NOT STOPPED YET" never sits next to a finished run. Nothing is sent. Focus moves only when it was inside the confirm (to the
page, as NEXT 179 N1 does when "Stop scan" is gone), never stolen from elsewhere. N3: at 860 px and below, while the band shows,
the live status takes the whole row.

Runs the real uistop.js and frame.js's band block on NEXT 305's harness (tests/test_next305_stop_loud_node.py), with steps that
change the state route's answer and fire uistop's own poll timer."""
import re

import pytest
import test_next305_stop_loud_node as base
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import needs_node

import json
import subprocess

RUNNING = "{ here: true, site: 'lab', run_id: 'r1', phase: 'running', stoppable: true, stopping: false, stop_failed: false }"
EXTRA = r"""
  if (s === 'ended') { state = { here: false, site: null, run_id: null, stopping: false, stop_failed: false }; live = false; }
  if (s === 'not-stoppable') state = { ...state, stoppable: false };
  if (s === 'other-stop') state = { here: false, site: null, run_id: null, stopping: true, stop_failed: false };
  if (s === 'own-stopping') state = { ...state, stopping: true };            // review 8c2e6ed7 N1: the server keeps stoppable true here
  if (s === 'own-stop-failed') state = { ...state, stop_failed: true };
  if (s === 'other-run') state = { ...state, run_id: 'r2' };                 // the slot now holds another run
  if (s === 'outside-same-run') state = { ...state, here: false };            // review 60605f57 N1: a console restart, engine still running
  if (s === 'not-live') live = false;                                         // the feed says over; the slot still answers stoppable
  if (s === 'read-fails') globalThis.__get = async () => { throw new Error('down'); };
  if (s === 'look-away') new El('input').focus();
  if (['ended', 'not-stoppable', 'other-stop', 'own-stopping', 'own-stop-failed', 'other-run', 'outside-same-run', 'not-live', 'read-fails', 'poll'].includes(s)) { const t = timers; timers = []; t.forEach((f) => f()); stop.update(); }
"""


def _tail():
    tail = base.TAIL
    for a, b in [
        ("state = { here: true, site: 'lab', run_id: 'r1', phase: 'running', stopping: false, stop_failed: false };",
         f"state = {RUNNING};"),
        ("  if (s === 'ends') live = false;\n", "  if (s === 'ends') live = false;\n" + EXTRA),
        ("focus: f ? [...f.attrs.keys()].find((k) => k.startsWith('data-stop-')) || f.tag : null });",
         "focus: f ? [...f.attrs.keys()].find((k) => k.startsWith('data-stop-')) || f.attrs.get('id') || f.tag : null,\n"
         "             other: !q('[data-stop-other]').hidden, line: q('[data-stop-line]') ? [...box.querySelectorAll('[data-stop-line]')].filter((e) => !e.hidden).map((e) => e.dataset.stopLine).join(',') || null : null });"),
    ]:
        assert tail.count(a) == 1, a
        tail = tail.replace(a, b)
    return tail


def _head():
    """NEXT 305's head edits, plus focus() setting document.activeElement and a #main the page focus can land on."""
    head = base.H31B[:base.H31B.index("const { mount } = await import(root + '/uistop.js');")]
    for a, b in [
        ("const [, , root, stepsJson] = process.argv;", "const [, , root, stepsJson, bandSrc] = process.argv;"),
        ("  focus() {} before() {} remove() {}",
         "  focus() { globalThis.__focused = this; document.activeElement = this; } before() {} remove() {}\n"
         "  contains(e) { return this === e || this.all().includes(e); }"),
        ("globalThis.document = { createElement: (t) => new El(t) };",
         "const main = new El('main', { id: 'main' });\n"
         "globalThis.document = { createElement: (t) => new El(t), activeElement: null, getElementById: (id) => (id === 'main' ? main : null),\n"
         "  querySelector: (sel) => (sel === '.ui-stop [data-stop-confirm]' && globalThis.__box ? globalThis.__box.querySelector('[data-stop-confirm]') : null) };"),
    ]:
        assert head.count(a) == 1, a
        head = head.replace(a, b)
    return head


def run(tmp_path, steps):
    path, env = base.NODE if base.NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {base.NODE_BROKEN}")
    root = tmp_path / "scan"
    root.mkdir(parents=True)
    src = base.UISTOP.read_text()
    assert src.count("from '/static/ui/net.js';") == 1
    (root / "uistop.js").write_text(src.replace("from '/static/ui/net.js';", "from './net.js';"))
    (root / "net.js").write_text("export const getJSON = (u) => globalThis.__get(u);\n"
                                 "export const postAnswer = async (u, b) => { globalThis.__posts.push([u, b]); return { status: 202, json: { status: 'stopping' } }; };\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(_head() + _tail())
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(steps), base._band_src()],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_the_confirm_closes_and_the_band_clears_when_the_run_ends(tmp_path):
    opened, ended = run(tmp_path, ["open", "ended"])
    assert opened["open"] and opened["band"]
    assert not ended["open"] and not ended["band"] and ended["posts"] == 0


@needs_node
@pytest.mark.parametrize("step, line", [("other-stop", "stopping"), ("other-run", None), ("outside-same-run", None),
                                        ("not-live", "button")])
def test_the_confirm_closes_when_the_run_itself_is_over(tmp_path, step, line):
    opened, after = run(tmp_path, ["open", step])
    assert opened["open"] and not after["open"] and not after["band"] and after["posts"] == 0
    # the line is the usual choice after the close: "not-live" (the feed says over while the slot still answers stoppable) shows
    # "Stop scan" from the server's word, as before 305b; nothing is sent until a new deliberate open + Yes
    assert after["line"] == line


@needs_node
@pytest.mark.parametrize("step", ["not-stoppable", "own-stopping", "own-stop-failed", "read-fails"])
def test_a_blip_while_the_run_is_live_never_closes_the_confirm(tmp_path, step):
    """DECIDE-NIGHT-30N item 6: one stoppable=false poll (or this run's own stop already out, or a failed read) with the run still
    live keeps the box where it is, focus on Keep; Yes still sends."""
    opened, blip, yes = run(tmp_path, ["open", step, "yes"])
    assert opened["open"] and blip["open"] and blip["band"] and blip["focus"] == "data-stop-keep" and blip["posts"] == 0
    assert yes["posts"] == 1 and not yes["open"]


@needs_node
def test_a_running_stoppable_run_keeps_the_confirm_open_across_polls(tmp_path):
    opened, polled, again = run(tmp_path, ["open", "poll", "poll"])
    assert opened["open"] and polled["open"] and again["open"] and again["band"] and again["posts"] == 0
    assert again["focus"] == "data-stop-keep"                            # K1: a poll never moves the focus


@needs_node
def test_focus_moves_to_the_page_only_when_it_was_in_the_confirm(tmp_path):
    (_, ended) = run(tmp_path / "in", ["open", "ended"])
    assert ended["focus"] == "main"                                      # it was on Keep scanning: to the page, never lost
    (_, away, ended) = run(tmp_path / "away", ["open", "look-away", "ended"])
    assert away["focus"] == "input" and ended["focus"] == "input"         # elsewhere: left where it is


@needs_node
def test_yes_still_sends_one_post_and_the_run_ending_after_it_sends_none(tmp_path):
    opened, yes, ended = run(tmp_path, ["open", "yes", "ended"])
    assert yes["posts"] == 1 and ended["posts"] == 1 and not ended["open"]


def test_n3_at_860_and_below_the_live_status_takes_the_row_while_the_band_shows():
    css = re.sub(r"/\*.*?\*/", "", base.CSS.read_text(), flags=re.S)
    assert ("@media (max-width: 860px) { .top .status.live:has(.unsent:not([hidden])) { max-width: none; flex-basis: 100%; } }"
            in css)


def test_the_close_rule_is_one_block_before_the_confirm_hold():
    src = base.UISTOP.read_text()
    hold = src.index("    if (answered || confirming) return;")
    rule = src.index("    if (confirming && !pending && runOver) {")
    assert rule < hold
    # NEXT 468: never while stop_ready offers this dead run's Stop (the run is over by definition; the Stop is the point)
    assert "const runOver = !ready && (!live() || Boolean(st && (st.here !== true || st.site !== site || st.run_id !== runId)));" in src


@needs_node
def test_after_a_console_restart_the_run_reads_started_by_another_console(tmp_path):
    """Review 60605f57 N1: the same run, no longer this console's (here false): the confirm closes, nothing is sent, and the
    'started by another console' way shows (this tab's stop would answer stale)."""
    (_, after) = run(tmp_path, ["open", "outside-same-run"])
    assert not after["open"] and not after["band"] and after["posts"] == 0 and after["other"]
