"""P2b History (UI-TABS-26N, UI-PICKS-26N option A; B1 design 3, frame 02-history), read as text: every figure through
model.totals; a scan that did not check draws a dash and is not compared on vulnerabilities; "no longer found" only for a
device the later scan saw again and checked in full, never "fixed" (pen-notes 10:44); finished scans only."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
HIST = UI / "pages" / "history.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_history_is_a_tab():
    frame = _code((UI / "frame.js").read_text())
    nav = frame[frame.index("const NAV = ["):frame.index("let route = ")]
    results = nav[nav.index("{ group: 'results'"):nav.index("{ group: 'fix'")]                 # T06: Results > History, after Changes
    assert results.index("tab('changes', 'Changes')") < results.index("tab('history', 'History')")
    assert "const PAGE_MODS = ['home', 'history'," in frame
    assert "  history: ['History', 'clock', 'No scans yet'," in (UI / "empty.js").read_text()


def test_history_figures_are_the_feeds_own():
    h = _code(HIST.read_text())
    assert h.count("getJSON(") == 1
    assert "snaps.set(run.id, { state: f.state, t: ctx.model.totals(f.state), kevOff: ctx.model.kevListMissing(f.meta.knowledge_base), mark: f.meta.stop_unconfirmed === true });" in h   # NEXT 162 b: + its LAN flag
    assert "const checked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null && !ctx.model.noneChecked(r.state);" in h
    assert "    done = runs.filter((r) => FINISHED.includes(r.state));" in h      # B1: in compute(), read again when the Stop changes
    chart = h[h.index("function chart() {"):h.index("function table() {")]
    assert "!by ? '<div class=\"hi-bar nc\" title=\"Not checked in this scan\"></div>'" in chart
    assert "PARTIAL.includes(r.state) ? 'part' : ''" in chart


def test_compare_is_honest():
    h = _code(HIST.read_text())
    cmp = h[h.index("function compare() {"):h.index("function render() {")]
    assert "if (!checked(a) || !checked(b)) return" in cmp and "Known vulnerabilities are not compared" in cmp
    assert "const seenFull = (d) => full(b) && devB.has(d) && !b.state.devices.get(d)?.fragile;" in cmp
    assert "noLonger = goneRows.filter((k) => seenFull(devOf(k))).length" in cmp   # a device not seen again in full is said apart
    assert "const full = (r) => checked(r) && r.state.coverage?.vulns?.word === 'checked';" in h
    assert not re.search(r"\bfixed\b", cmp, re.I)                               # never "fixed": a scan cannot see a fix
    assert "big(noLonger, `no longer found${pc}`, both)" in cmp and "not counted" in cmp and "none in these two scans" in cmp
    assert "a.state.headline" in cmp and "b.state.headline" in cmp                 # confirmed and likely only (the one split)


def test_the_logo_link_keeps_its_colour_everywhere():
    css = (UI / "css" / "app.css").read_text()
    assert ".brand { display: flex; align-items: center; gap: var(--s3); padding: var(--s1) var(--s2) var(--s5); color: inherit; text-decoration: none; }" in css


# -- B1 (design 3, frames 02-history, -empty, -running) ---------------------------------------------------------------------
def test_b1_the_head_states_the_finding_from_the_feeds_only():
    h = _code(HIST.read_text())
    head = h[h.index("function headline() {"):h.index("function chart() {")]
    assert "if (!done.length) return 'No finished scan of this network yet.';" in head
    assert "'Known vulnerabilities were not checked in these scans.'" in head          # never "0 matches" when none checked
    assert "const ck = done.filter((r) => checked(got(r.id)));" in head               # only scans that checked are compared
    assert "<span class=\"hl\">${fmt(d)} fewer</span>" in head and "<span class=\"hl\">${fmt(-d)} more</span>" in head
    assert "grade" not in h.lower() and "score" not in h.lower()


def test_b1_the_list_says_how_each_scan_ended_and_took():
    h = _code(HIST.read_text())
    assert "<th class=\"num\">Took</th>" in h and "ctx.model.tookWords(r.started, s.state.run?.finished)" in h
    assert "const CUT = ['stopped', 'interrupted'];" in h
    assert "<span class=\"hi-why\">· after step ${fmt(k)}</span>" in h
    assert '${ok ? cell(s.t.matches) : dash}${ok && s.kevOff ? \'<td class="num" title="Not checked: no CISA known-exploited list loaded"><span class="muted">—</span></td>\' : ok ? cell(s.t.kev) : dash}' in h        # not checked is a dash, never 0
    assert "function tally()" in h and "if (!runs.length) return 'none yet';" in h


def test_b1_states_words_from_the_frames():
    h = _code(HIST.read_text())
    for words in ("A scan is running now. It joins the chart and the compare when it finishes.",
                  "Every scan of this network is listed here, with a chart across them and a compare of any two.",
                  "Tick two finished scans in the list to compare them.",
                  "A compare needs two finished scans of this network; the first one becomes the start of this page.",
                  "Known vulnerabilities are not compared when one of the two scans did not check for them",
                  "Hatched: not every step of the scan finished. A dash: it did not check for known vulnerabilities."):
        assert words in h, words
    assert "const none = ctx.lan || actionsOff(ctx) ? '<p class=\"steel hi-none\">No scan of this network yet.</p>'" in h   # no Scan link on LAN (nor before the first read, r5)


def test_b1_history_css_is_paper_tokens_only():
    css = (UI / "pages" / "history.css").read_text()
    assert ".pg-history" in css and not re.search(r"#[0-9a-fA-F]{3,8}\b", css)       # surface token names only


def test_b1_a_partly_checked_scan_is_never_read_as_an_improvement():
    # pen MUST 16:52: either end only partly checked -> no "fewer"/"more", no highlight, each partial end said "(partly checked)"
    h = _code(HIST.read_text())
    head = h[h.index("function headline() {"):h.index("function chart() {")]
    guard = "if (pc(now) || pc(then)) return `${open}${pc(now)}, against ${fmt(m)} on ${on}${pc(then)}.`;"
    assert "const pc = (r) => (full(got(r.id)) ? '' : ' (partly checked)');" in head and guard in head
    assert head.index(guard) < head.index("fewer</span>") and "hl" not in guard and "fewer" not in guard
    cmp = h[h.index("function compare() {"):h.index("function render() {")]
    assert "const both = full(a) && full(b), pc = both ? '' : ' (partly checked)';" in cmp
    assert "big(fresh, `new ${ctx.model.pl(fresh, 'match', 'matches')}${pc}`)" in cmp and "big(open, `still open${pc}`)" in cmp
    assert cmp.count("big(") == 5                                                     # 2 device + 3 match tiles; only noLonger may light
    assert "${hl && n > 0 ? `<span class=\"hl\">" in cmp                            # never a highlighted 0


def test_b1_the_run_on_screen_takes_its_state_from_its_own_feed():
    # rehearsal 27 Nov: a scan stopped in this load read "Running" and "No finished scan" (the frame's site list is from boot)
    h = _code(HIST.read_text())
    assert "const fed = feed.state?.run, fedEnded = fed && fed.state && !feed.state.phase?.live;" in h
    assert "(r.id === ctx.runId && fedEnded && r.state !== fed.state ? { ...r, state: fed.state, finished: fed.finished || r.finished } : r)" in h
    comp = h[h.index("function compute() {"):h.index("compute();\n")]
    assert comp.index("runs = ") < comp.index("runs = runs.map((r, i) => { const hold = holdOf(") < comp.index("done = runs.filter((r) => FINISHED.includes(r.state));")   # NEXT 162 b


IMPORT = "import { unconfirmed, stopping as isStopping, readSlot, slotRead, failedRun, actionsOff, holdOf, holdWords, heldSaid, words, CHECKING, perRun } from './unconfirmed.js';"
HOLD_CALL = "runs = runs.map((r, i) => { const hold = holdOf(ctx, { newest: i === 0 && (ctx.lan ? listed && FINISHED.includes(r.state) : true), shown: r.id === ctx.runId, mark: markOf(r.id), read: Boolean(reads?.has(r.id)) });"   # NEXT 162 b MUST-1 (N2: loopback holds the newest whatever the list holds): each run's hold, through the one helper (162 c L99: + read)
# holdOf's loopback branch: heldNewest's newest run, or the shown run under the frame's own Stop (ownStop's test), as before 162 b
HOLD_LOOP = ("  const own = shown && Boolean((typeof ctx?.stopFailed === 'function' && ctx.stopFailed()) || (typeof ctx?.stopping === 'function' && ctx.stopping()));\n"
             "  if (!heldNewest(ctx, newest) && !own) return read === true && mark === undefined && unconfirmed(ctx) ? 'checking' : null;\n"
             "  return unconfirmed(ctx) ? 'failed' : stopping(ctx) ? 'stopping' : 'checking';")
STOP_FAILED = "const stopFailed = () => unconfirmed(ctx);"
STOPPING = "const stopping = () => isStopping(ctx);"
UNCONF = UI / "pages" / "unconfirmed.js"


def test_b1_history_reads_the_one_copy_of_the_stop_test():
    # pen 18:57 + 19:0x: History reads ui-2's pages/unconfirmed.js (the frame's test, its DOM test, the manager's slot), never a
    # copy of its own; the slot is read for this mount, read again when the Stop's lines change, and let go on destroy
    h = _code(HIST.read_text())
    u = UNCONF.read_text()
    for name in ("export const unconfirmed = (ctx)", "export const stopping = (ctx)", "export function readSlot(ctx, then)"):
        assert name in u
    assert IMPORT in h and STOP_FAILED in h and STOPPING in h
    assert "data-stop-line" not in h and "data-stop-note" not in h and "/api/scan/state" not in h
    assert "const slot = readSlot(ctx, redo);" in h
    assert "new MutationObserver(() => { if (gone || holdSig() === sig) return; slot.again(); redo(); })" in h
    assert "destroy() { gone = true; slot();" in h


def test_b1_a_failed_stop_never_reads_as_stopped():
    # pen 17:3x + 17:58, B1 r3 (review r2 MUST-2, SHOULD-2): after a failed stop the feed and the boot list can both read "stopped"
    # while the tool lives on, and once the slot frees nothing says which run the Stop is about. While the frame's test says the
    # stop failed or is under way, the site's LATEST running/stopped/interrupted run is 'held', whichever run is on screen
    h = _code(HIST.read_text())
    assert STOP_FAILED in h and STOPPING in h
    comp = h[h.index("function compute() {"):h.index("compute();\n")]
    # NEXT 162 b (L99 re-anchor): each run's hold is holdOf's; heldFailed / held are read from the result (loopback: the same values)
    assert comp.index("runs = ") < comp.index(HOLD_CALL) < comp.index("heldFailed = stopFailed() || runs.some((r) => r.hold === 'failed');")
    assert "held = actionsOff(ctx) || runs.some((r) => r.state === HELD);" in comp and HOLD_LOOP in UNCONF.read_text()
    # r4 MUST-1 (round 3): the NEWEST run whatever its state (a failed stop's run can read done or partial), never by state
    assert "const HELD = 'held';" in h and "HELD_FROM" not in h
    assert "const ownStop = () => Boolean((typeof ctx.stopFailed === 'function' && ctx.stopFailed()) || (typeof ctx.stopping === 'function' && ctx.stopping()));" in h
    assert "const listed = runs.some((r) => r.id === ctx.runId);" in comp
    assert HOLD_CALL in comp and "return hold ? { ...r, state: HELD, hold, was: r.state } : r; });" in comp
    assert "newest first" in (REPO / "app" / "web_ui.py").read_text()               # the list's order: the latest is the first
    for const in ("const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'];", "const LIVE = ['running', 'starting'];"):
        assert const in h
    ended = h[h.index("function ended(r, s) {"):h.index("function table()")]
    assert "if (r.state === HELD) return r.hold === 'failed' ? `<b class=\"hi-end\">${END_UNCONF}</b> <span class=\"hi-why\">· it may still be running</span>`" in ended   # NEXT 217
    assert "'<b class=\"hi-end\">Stopping…</b> <span class=\"hi-why\">· not confirmed yet</span>'" in ended
    assert "held && heldFailed ? `${UNCONF.replace(/^The/, 'One')} (its row says ${END_UNCONF}): it may still be running." in h   # NEXT 217: the one sentence
    assert "held && !ctx.lan ? 'A scan is stopping. It joins the chart and the compare once the stop is confirmed.'" in h   # LAN: no stopping
    assert "for (const [k, w] of [['failed', STEP_UNCONF], ['stopping', 'stopping'], ['checking', 'being checked']]) {" in h
    assert "const nHeld = runs.filter((r) => r.state === HELD && r.hold === k).length;" in h and "if (nHeld) parts.push(`${fmt(nHeld)} ${w}`);" in h


def _held(runs, run_id, fed_state, held, own=False):
    """compute()'s choice, line for line: the shown run takes its feed's state once ended, then the newest run is held whatever its
    state (when the shown run is listed: else the shown run is the newest and is not in the list), and the shown run too on own"""
    out = [dict(r, state=fed_state) if r["id"] == run_id and fed_state and r["state"] != fed_state else dict(r) for r in runs]
    listed = any(r["id"] == run_id for r in runs)
    if held:
        out = [dict(r, state="held") if (i == 0 and listed) or (r["id"] == run_id and own) else r for i, r in enumerate(out)]
    return [r["state"] for r in out]


def test_b1_the_held_run_is_the_latest_whichever_run_is_shown():
    # review r2 MUST-2: ?run=<older> under a failed stop read the older run as not confirmed and charted the failed one
    runs = [{"id": "c", "state": "stopped"}, {"id": "b", "state": "done"}, {"id": "a", "state": "stopped"}]
    assert _held(runs, "a", "stopped", True) == ["held", "done", "stopped"]          # ?run=a: the newest is held, a is history
    assert _held(runs, "a", "stopped", True, own=True) == ["held", "done", "held"]   # r2's rule: the frame's own Stop holds a too
    assert _held(runs, "c", "stopped", True) == ["held", "done", "stopped"]          # the newest on screen
    assert _held(runs, "b", "done", True) == ["held", "done", "stopped"]
    boot = [{"id": "c", "state": "running"}, {"id": "b", "state": "done"}]           # booted while it ran, stopped in this load
    assert _held(boot, "b", "done", True) == ["held", "done"]
    assert _held(boot, "c", "stopped", True) == ["held", "done"]
    assert _held(runs, "a", "stopped", False) == ["stopped", "done", "stopped"]      # no stop out: nothing held


def test_b1_a_failed_stop_whose_run_reads_done_or_partial_is_held():
    # round 3 MUST-1: the stop fails when a tool outlives the wait, before the run's state is read, so the failed run can read done
    # or partial (a stop clicked while the report is finishing); it is held, never Finished, and an older run is never held for it
    boot = [{"id": "c", "state": "running"}, {"id": "b", "state": "stopped"}]
    assert _held(boot, "c", "done", True) == ["held", "stopped"]
    assert _held(boot, "c", "partial", True) == ["held", "stopped"]
    assert _held([{"id": "c", "state": "done"}, {"id": "b", "state": "stopped"}], "b", "stopped", True) == ["held", "stopped"]
    assert _held([{"id": "b", "state": "done"}], "c", "done", True) == ["done"]      # the shown run is newer than the list: it is the held one, so nothing listed is held


def test_b1_history_reads_the_stop_again_when_its_lines_change():
    # r3 NIT-3: a Stop poll that changes neither test draws nothing
    h = _code(HIST.read_text())
    assert "const holdSig = () => `${stopFailed()}|${stopping()}|${slotRead(ctx)}|${failedRun(ctx)}`;" in h   # r5: the first slot answer draws again
    assert "let sig = holdSig();" in h
    assert "const redo = () => { if (gone || holdSig() === sig) return; sig = holdSig(); reread(); compute();" in h   # NEXT 201: reread first
    assert "obs?.observe(box, { subtree: true, attributes: true, attributeFilter: ['hidden'] });" in h and "obs?.disconnect();" in h


R5_HELPERS = ("export const slotRead = (ctx) => Boolean(ctx && (ctx.lan || answered));",
              "export const actionsOff = (ctx) => Boolean(said(ctx)) || !slotRead(ctx);",
              "export const heldEnd = (ctx) => said(ctx)?.end ?? (slotRead(ctx) ? null : CHECKING);",
              "export const heldNewest = (ctx, newest) => newest === true && actionsOff(ctx);",
              "export const CHECKING = 'Checking…';")


def test_b1_r5_history_holds_the_newest_run_until_the_first_slot_read():
    # B1 r5 (r6 MUST-1's class, REHEARSAL 3 tool smoke 27 Nov): with the state route held, History said "Finished" for the newest
    # run before anything had said a Stop is not out. Before the first slot read the newest run is held (heldNewest), its word is
    # heldEnd's "Checking…", no head, sub, tally or compare says finished / stopped / ended, and no Scan link shows (actionsOff);
    # the first answer draws again (holdSig). LAN: slotRead() is true there, so nothing changes on the LAN view.
    h = _code(HIST.read_text())
    u = UNCONF.read_text()
    for line in R5_HELPERS:
        assert line in u
    assert IMPORT in h
    comp = h[h.index("function compute() {"):h.index("compute();\n")]
    assert "held = actionsOff(ctx) || runs.some((r) => r.state === HELD);" in comp   # NEXT 162 b re-anchor: holdOf (HOLD_LOOP) as before
    assert HOLD_CALL in comp and HOLD_LOOP in u
    head = h[h.index("function headline() {"):h.index("function chart()")]
    assert head.index("if (!slotRead(ctx)) return esc(CHECKING);") < head.index("if (!done.length)")
    ended = h[h.index("function ended(r, s) {"):h.index("function table()")]
    assert ended.index("r.hold === 'failed' ? `<b class=\"hi-end\">${END_UNCONF}</b>") < ended.index("r.hold === 'stopping' ? '<b class=\"hi-end\">Stopping…</b>") \
        < ended.index(": checkingEnd();") < ended.index("const word = esc(END[r.state] || r.state);")
    # B1 r5b NIT: the checking end is the set's own words, and its "· " only with a why: never a bare dot
    chk = h[h.index("function checkingEnd() {"):h.index("function ended(r, s) {")]
    assert "const c = holdWords(ctx, 'checking');" in chk
    assert "return `<b class=\"hi-end\">${esc(c.end)}</b>${c.why ? ` <span class=\"hi-why\">· ${esc(c.why)}</span>` : ''}`;" in chk
    # the only dot before an interpolated why is that one; the after-step why's dot is behind its own `k > 0 ?`
    assert h.count('<span class="hi-why">· ${') == 1 and "CUT.includes(r.state) && k > 0 ? ` <span class=\"hi-why\">· after step ${fmt(k)}</span>` : ''" in h
    assert "['checking', 'being checked']" in h and "holdWords = (ctx, kind) =>" in u and "kind === 'checking' ? C : null" in u   # Checking… · C's why
    cmp = h[h.index("function compare() {"):h.index("const ids = done.filter")]
    assert "if (!slotRead(ctx)) return `<p class=\"steel\">${esc(CHECKING)}</p>`;" in cmp
    render = h[h.index("function render() {"):h.index("const onChange")]
    sub = render[render.index("const sub = "):render.index("const none = ")]
    first = "checking() ? `${esc(cap(words(ctx).first))}. The list below follows once that is read.`"
    # r7 (pen 27 Nov): the why / how words before the first read are r7's words(ctx) checking set, which says no end word
    assert "const checking = () => !heldSaid(ctx) && Boolean(words(ctx));" in h
    assert "export const words = (ctx) => said(ctx) ?? (slotRead(ctx) ? null : C);" in u
    cw = re.search(r'export const CHECKING_WHY = "([^"]+)";', u).group(1)
    assert "const C = { end: CHECKING, why: CHECKING_WHY, step: CHECKING, first: CHECKING_WHY, how: '' };" in u
    assert not re.search(r"(?i)finish|stopp?ed|ended|complete", cw)
    assert sub.index(first) < sub.index("!done.length ?") and not re.search(r"(?i)finish|stopp?ed|ended", first)
    assert "const none = ctx.lan || actionsOff(ctx) ?" in render
    # the model: before the first read (held = actionsOff = true) the newest is held whatever its state, the older ones are not
    runs = [{"id": "c", "state": "done"}, {"id": "b", "state": "stopped"}]
    assert _held(runs, "c", "done", True) == ["held", "stopped"] and _held(runs, "b", "stopped", True) == ["held", "stopped"]
