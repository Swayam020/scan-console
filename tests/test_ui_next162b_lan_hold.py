"""SAFETY NEXT 162 b (pen 00:3x, b2116eb9 review MUST-1, SHOULD-1): on the client's LAN view the hold is per run.

MUST-1: the LAN feed of every run carries its own stop flag (stop_unconfirmed: the loopback console's marker in that run's folder),
but only the shown run's reached the pages, so a marked run that was not on screen (another site, or an older run open) still read
"Stopped" on Home, History and Reports, and an unrelated site's newest run was over-held (NIT-2). Now each page keeps
f.meta.stop_unconfirmed for every run whose feed it reads, and pages/unconfirmed.js holdOf decides each run's hold: on LAN a marked
run is 'failed' (UL's words: no end word, no "finished", no by-hand half), a site's newest run whose feed is not read yet is
'checking' (fail closed), any other run keeps its state; loopback holds a run by its own mark too (NEXT 187), else as before. The real holdOf runs here under node.

SHOULD-1: the LAN frame's follow after the end covers post_grace (the post-scan wait before the force) plus the stop's tail.

NEXT 162 c (57747faf review): SHOULD-1, an older finished run the page reads (History's chart runs, Reports' listed runs) is
'checking' on LAN until its own flag is known, so a run marked before a console restart, under a newer finished run, never reads
"Stopped" while its feed is unread or unreadable (rows never read, History past CHART_RUNS: NEXT 178); SHOULD-2, the slow follow
runs for any ended state."""
import inspect
import json
import re
import shutil
import subprocess

import pytest

from app.manager import ScanManager
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN

UI = __import__("pathlib").Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
UNCONF = UI / "pages" / "unconfirmed.js"
REPO = UI.parent.parent.parent

needs_node = pytest.mark.skipif(NODE is None and NODE_BROKEN is None, reason="no node found: holdOf is run under node")

DRIVER = r"""
import * as u from './unconfirmed.mjs';
const lan = (shownMarked) => ({ lan: true, stopFailed: () => shownMarked, stopping: () => false });
const loop = (failed, stopping) => ({ lan: false, stopFailed: () => failed, stopping: () => stopping });
const out = {};
// scenario 1: the shown run is on site Y and not marked; site X's newest run B carries the flag in its own feed
out.s1_x_newest = u.holdOf(lan(false), { newest: true, shown: false, mark: true });
out.s1_y_shown = u.holdOf(lan(false), { newest: true, shown: true, mark: false });
// scenario 2: same site, the older run A is shown (not marked); the newest run B is marked
out.s2_b = u.holdOf(lan(false), { newest: true, shown: false, mark: true });
out.s2_a = u.holdOf(lan(false), { newest: false, shown: true, mark: false });
// an older marked run (after a console restart its marker stays) is held too: the flag is its own, not the newest rule
out.older_marked = u.holdOf(lan(false), { newest: false, shown: false, mark: true });
// NIT-2: the shown run is marked; an unrelated site's newest run (its own feed: no flag) is no longer held
out.nit2_other = u.holdOf(lan(true), { newest: true, shown: false, mark: false });
out.nit2_shown = u.holdOf(lan(true), { newest: true, shown: true, mark: false });   // the frame's newer flag wins for the shown run
// fail closed while a feed is not read yet: the newest is 'checking', an older run keeps its state
out.loading_newest = u.holdOf(lan(false), { newest: true, shown: false });
out.loading_older = u.holdOf(lan(false), { newest: false, shown: false });   // not in the page's read set: its own state
// NEXT 162 c SHOULD-1: an older finished run the page reads (History's chart, Reports' list) is 'checking' until its flag is known:
// a failed stop, a console restart (the marker stays), a newer run B finished; row A never reads "Stopped" while unread/unreadable
out.read_unread = u.holdOf(lan(false), { newest: false, shown: false, read: true });
out.read_clear = u.holdOf(lan(false), { newest: false, shown: false, read: true, mark: false });
out.read_marked = u.holdOf(lan(false), { newest: false, shown: false, read: true, mark: true });
out.words_failed = u.holdWords(lan(false), 'failed');
out.words_checking = u.holdWords(lan(false), 'checking');
out.words_loop_failed = u.holdWords(loop(true, false), 'failed');
// SAFETY NEXT 187: per run always on LAN, on loopback only while a stop is not confirmed (not while one is merely stopping)
out.per_run = [u.perRun(loop(false, false)), u.perRun(loop(true, false)), u.perRun(loop(false, true)), u.perRun({ lan: true })];
out.words_none = u.holdWords(lan(false), null);
// loopback: holdOf is heldNewest's newest, or the shown run under the frame's own Stop, a marked run 'failed' (NEXT 187); the kind is said's
out.loop = [];
for (const failed of [false, true]) for (const stopping of [false, true]) for (const newest of [false, true])
  for (const shown of [false, true]) for (const mark of [undefined, false, true]) for (const read of [false, true]) {
    const c = loop(failed, stopping);
    const before = u.heldNewest(c, newest) || (shown && (failed || stopping));
    out.loop.push({ failed, stopping, newest, shown, mark: mark ?? null, read, kind: u.holdOf(c, { newest, shown, mark, read }), before,
                    said: u.said(c) ? u.said(c).end : null, end: u.heldEnd(c) });
  }
console.log(JSON.stringify(out));
"""


def _run_driver(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    shutil.copyfile(UNCONF, tmp_path / "unconfirmed.mjs")
    (tmp_path / "driver.mjs").write_text(DRIVER)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "driver.mjs")], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT, cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@needs_node
def test_safety_next162_b_on_lan_the_marked_run_is_held_even_when_another_run_is_shown(tmp_path):
    o = _run_driver(tmp_path)
    assert o["s1_x_newest"] == "failed" and o["s1_y_shown"] is None          # another site: X's card held, Y's own run free
    assert o["s2_b"] == "failed" and o["s2_a"] is None                       # an older run open: the newest marked run held
    assert o["older_marked"] == "failed"
    assert o["nit2_other"] is None and o["nit2_shown"] == "failed"           # NIT-2 closed: only the marked run is held
    assert o["loading_newest"] == "checking" and o["loading_older"] is None
    assert o["read_unread"] == "checking" and o["read_clear"] is None and o["read_marked"] == "failed"   # NEXT 162 c SHOULD-1
    ul = o["words_failed"]
    # UL: the failed stop's words with LAN's note (no "stop it by hand"); no end word, no "finished"
    assert ul["end"] == "Stop not confirmed" and "hand" not in ul["note"] and "kill" not in ul["note"]
    assert ul["note"] == "Its tools may still be running. What it found so far is shown; anything it did not reach reads not checked."
    for w in (ul["end"], ul["why"], ul["head"]):
        assert not re.search(r"(?i)\bstopped\b(?! )|finish|ended|complete", w.replace("confirm it stopped", "")), w
    assert o["words_checking"]["end"] == "Checking…" and o["words_none"] is None
    assert o["words_loop_failed"]["end"] == ul["end"] and o["words_loop_failed"]["note"] != ul["note"]   # loopback: U, the by-hand note
    assert o["per_run"] == [False, True, False, True]                             # NEXT 187: perRun


@needs_node
def test_safety_next162_b_loopback_holds_as_before_and_next187_by_its_own_mark(tmp_path):
    rows = _run_driver(tmp_path)["loop"]
    assert len(rows) == 96                                                    # NEXT 162 c: read on and off, ignored on loopback
    for r in rows:
        if r["mark"] is True:                                                 # SAFETY NEXT 187: the run's own feed carries its marker
            assert r["kind"] == "failed", r                                   # (a restart forgot the stop): held, whatever else
            continue
        if r["failed"] and r["read"] and r["mark"] is None and not r["before"]:   # NEXT 187: a stop not confirmed: per run, as on LAN
            assert r["kind"] == "checking", r                                 # a read run whose flag is not known yet
            continue
        assert bool(r["kind"]) == bool(r["before"]), r                       # otherwise the same runs held as before
        if r["kind"]:                                                         # the same words: said's end, else Checking…
            want = {"failed": "Stop not confirmed", "stopping": "Stopping…", "checking": "Checking…"}[r["kind"]]
            assert want == (r["end"] or "Checking…"), r


def test_safety_next162_b_each_page_keeps_every_read_runs_own_flag_and_holds_by_it():
    u = UNCONF.read_text()
    assert ("  if (ctx?.lan) return mark === true || (shown && unconfirmed(ctx)) ? 'failed' : (newest === true || read === true)"
            " && mark === undefined ? 'checking' : null;") in u
    assert ("export const holdWords = (ctx, kind) => (kind === 'failed' ? (ctx?.lan ? UL : U) : kind === 'stopping' ? S"
            " : kind === 'checking' ? C : null);") in u
    pages = {p: (UI / "pages" / f"{p}.js").read_text() for p in ("home", "history", "reports")}
    # the flag of the feed each page read for that run, kept beside its figures (no new read: the same getJSON as before)
    assert ("scope: Array.isArray(f.meta.scope?.allow) ? f.meta.scope.allow : [], mark: f.meta.stop_unconfirmed === true"
            " || snapOf(site, run.id)?.mark === true });") in pages["home"]   # A5 r1 SHOULD-1: a flag read true stays true (mount)
    assert "snaps.set(run.id, { state: f.state, t, kevOff: ctx.model.kevNotChecked(f.meta.knowledge_base, t.kev), mark: f.meta.stop_unconfirmed === true });" in pages["history"]
    assert "report: snap?.run?.report || {}, mark: f.meta.stop_unconfirmed === true });" in pages["reports"]
    for name, src in pages.items():
        assert src.count("/feed`") == 1 if name == "reports" else src.count("getJSON(") == (2 if name == "home" else 1), name
        assert "v && v !== 'failed' ? v.mark === true : undefined" in src, name    # not read yet (or unreadable): undefined
    assert "getJSON('/api/sites')" in pages["home"]   # demo walk A5: Home's second read is the run list, never a feed
    # Home: a card / the Scans list is held by its own run's flag; shown only on LAN (loopback: heldNewest alone, as before)
    h = pages["home"]
    assert "const markOf = (s, r) => { const v = s && r ? snaps.get(keyOf(s.site, r.id)) : null;" in h
    assert "shown: Boolean(ctx.lan && s && r) && s.site === ctx.site && r.id === ctx.runId, mark: markOf(s, r) });" in h
    # History: every row through holdOf with its own id's flag; a read flag holds or frees its run (compute again); the held
    # finished runs are read too on LAN, so a 'checking' newest is always read
    hi = pages["history"]
    assert "shown: r.id === ctx.runId, mark: markOf(r.id), read: Boolean(reads?.has(r.id)) });" in hi
    # NEXT 162 c SHOULD-1: the read set is the chart's finished runs (what toLoad reads), on LAN only
    assert "const reads = perRun(ctx) ? new Set(runs.filter((r) => FINISHED.includes(r.state)).slice(0, CHART_RUNS).map((r) => r.id)) : null;" in hi
    assert hi.index("const reads = perRun(ctx)") < hi.index("runs = runs.map((r, i) => { const hold = holdOf(")
    assert "if (perRun(ctx) || snaps.get(run.id)?.mark === true) { compute(); tick(); for (const r of toLoad()) load(r); }" in hi   # NEXT 187: loopback too
    assert "const unread = (r) => perRun(ctx) && NOT_READ.includes(r.state) && !got(r.id);" in hi   # NEXT 178 rows, loopback too (187)
    assert "...(perRun(ctx) ? runs.filter((r) => r.state === HELD && FINISHED.includes(r.was)) : [])" in hi
    # item 4 (28 Nov): every view waits for no 'checking' run before the first ticks (loopback ticked the older scans)
    assert "const tick = () => { if (byHand || runs.some((r) => r.hold === 'checking')) return;" in hi   # NEXT S1: byHand
    # Reports: every listed run and the shown one; the shown run's flag is the frame's feed's, the others' their own feed's
    rp = pages["reports"]
    assert "const markOf = (id) => { if (id === ctx.runId) return feed.meta.stop_unconfirmed === true;" in rp
    assert "shown: r.id === ctx.runId, mark: markOf(r.id), read: Boolean(reads?.has(r.id)) });" in rp
    # NEXT 162 c SHOULD-1: the read set is exactly the runs this page loads (one list for both)
    assert "const toRead = () => runs.filter((x) => x.id !== ctx.runId && !LIVE.includes(x.state)).slice(0, LIST_RUNS);" in rp
    assert "const reads = perRun(ctx) ? new Set(toRead().map((r) => r.id)) : null;" in rp and "for (const r of toRead()) load(r);" in rp
    assert rp.count("slice(0, LIST_RUNS)") == 2                                   # toRead + the shown list, no third copy
    assert "if (!gone) { last = ''; dirty = true; }" in rp                         # a read feed draws again (heldNow per draw)
    # no page reads a hold from the shown run alone any more
    for src in pages.values():
        assert "heldNewest(" not in src and "heldRun(" not in src


def test_safety_next162_b_the_lan_follow_outlasts_post_grace_and_the_stop_tail():
    frame = (UI / "frame.js").read_text()
    slow_ms = int(re.search(r"const LAN_SLOW_MS = (\d+), LAN_SLOW_FOR_MS = (\d+);", frame).group(1))
    slow_for = int(re.search(r"const LAN_SLOW_MS = (\d+), LAN_SLOW_FOR_MS = (\d+);", frame).group(2))
    post_grace = inspect.signature(ScanManager.__init__).parameters["post_grace"].default
    mgr = (REPO / "app" / "manager.py").read_text()
    seq = mgr[mgr.index("    def _stop_sequence("):mgr.index("    def ", mgr.index("    def _stop_sequence(") + 10)]
    reap = float(re.search(r"proc\.wait\(timeout=(\d+)\)", seq).group(1))
    gone = float(re.search(r"^TOOLS_GONE_WAIT = ([\d.]+)", mgr, re.M).group(1))
    # the flag lands at most post_grace (from the SIGINT, before the LAN frame saw the end) + the reap + the sweep after it; one
    # slow poll later the frame has read it
    assert slow_for / 1000 >= post_grace + reap + gone + slow_ms / 1000, (slow_for, post_grace, reap, gone, slow_ms)
    assert slow_ms == 10000                                                        # the pen's pace: one small cached ask per 10 s
    # NEXT 162 c SHOULD-2: any ended state (done / partial too: _post_scan_state waits post_grace whenever run.json is not running)
    assert "const lanSlow = () => LAN && Date.now() < lanSlowUntil && shownNewest() && FINISHED.includes(feed.state.run?.state);" in frame
    fin = re.search(r"^const FINISHED = \[([^\]]*)\];", frame, re.M).group(1)
    assert all(f"'{s}'" in fin for s in ("done", "partial", "stopped", "interrupted"))
    assert ("const shownNewest = () => { const runs = boot.site?.runs || []; return !runs.some((r) => r.id === boot.run?.id)"
            " || runs[0].id === boot.run.id; };") in frame
    assert "if (following()) setTimeout(poll, boot.snapshot && !lanFast() ? LAN_SLOW_MS : POLL_MS);" in frame
    # loopback: lanSlow is LAN only and lanFast is the live test, so the loopback frame polls exactly as before
    assert "const lanFast = () => feed.state.phase.live || (LAN && Date.now() < lanSettleUntil);" in frame
