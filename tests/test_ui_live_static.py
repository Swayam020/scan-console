"""P2b: the new console follows a live run (brief /data/agentic/briefs/p2b/brief.md items 1-4; design §5.3 P2), read as text.

The frame boots a live run on loopback, asks for its feed every 2 s with the last cursor (S's contract: `unchanged` carries
only the cursor; anything else is a whole snapshot), swaps the snapshot in through feed.load, keeps the last good one on a
400 or no answer, and stops once a snapshot says the run has ended. The progress shown never goes back (N4). Static pins
only; the renders are the UI lead's, on the fakes.
"""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
FRAME = UI / "frame.js"
FEED = UI / "feed.js"


def _code(text: str) -> str:
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


def test_the_frame_boots_a_live_run_on_both_instances():
    frame = _code(FRAME.read_text())
    assert "const LIVE = ['running', 'starting'];" in frame
    assert "const showable = (s) => (s.runs || []).filter((r) => FINISHED.includes(r.state) || LIVE.includes(r.state));" in frame   # LAN too (LAN-LIVE-26N)
    assert "const runs = showable(boot.site);" in frame and "finished(boot.site)" not in frame


def test_the_poll_every_2_s_with_the_cursor():
    frame = _code(FRAME.read_text())
    assert "const POLL_MS = 2000, MIN_REPAINT_MS = 250;" in frame
    assert "let cursor = typeof boot.snapshot?.cursor === 'string' ? boot.snapshot.cursor : '';" in frame
    assert "const sinceQuery = () => (cursor ? `?since=${encodeURIComponent(cursor)}` : '');" in frame
    poll = _between(frame, "async function poll() {", "\n}\n")
    assert poll.count("getJSON(") == 1
    assert "getJSON(`/api/runs/${encodeURIComponent(boot.site.site)}/${encodeURIComponent(boot.run.id)}/feed${sinceQuery()}`)" in poll
    assert "if (body && typeof body.cursor === 'string') cursor = body.cursor;" in poll
    assert "if (body && body.unchanged !== true) {" in poll                 # `unchanged`: the page stays as it is
    assert "if (feed.load(body)) {" in poll
    # NEXT 162 b SHOULD-1 (L99 re-anchor): the loop's next ask is POLL_MS, or LAN_SLOW_MS in the LAN slow follow; still one timer
    assert poll.count("setTimeout(poll, ") == 1 and "setInterval" not in frame   # one ask at a time, never overlapping
    assert f"if (following()) setTimeout(poll, boot.snapshot && !lanFast() ? LAN_SLOW_MS : POLL_MS);" in poll and frame.count("if (following()) setTimeout(poll, POLL_MS);") == 1   # the loop's next and the boot's first ask
    assert "const lanFast = () => feed.state.phase.live || (LAN && Date.now() < lanSettleUntil);" in frame   # loopback: live, so POLL_MS


def test_a_400_or_no_answer_keeps_the_last_good_snapshot():
    frame = _code(FRAME.read_text())
    poll = _between(frame, "async function poll() {", "\n}\n")
    catch = _between(poll, "} catch (err) {", "\n  }")
    assert "if (err && err.message === '400') cursor = '';" in catch       # the next ask gets a whole snapshot
    assert "feed.load" not in catch and "innerHTML" not in catch and "render(" not in catch
    assert poll.index("} catch (err) {") < poll.index("if (following()) setTimeout(poll, boot.snapshot && !lanFast() ? LAN_SLOW_MS : POLL_MS);")   # it tries again


def test_the_poll_stops_once_the_run_has_ended():
    frame = _code(FRAME.read_text())
    # SAFETY NEXT 162: the LAN frame follows on for LAN_SETTLE_MS after the end; the loopback frame stops as before (LAN false)
    # NEXT 162 b SHOULD-1: and then slowly while its run reads stopped / interrupted (lanSlow: LAN only); loopback: lanFast = live
    assert ("const following = () => Boolean(boot.site && boot.run) && (boot.snapshot ? lanFast() || lanSlow() "
            ": LIVE.includes(boot.run.state));") in frame
    assert "const lanFast = () => feed.state.phase.live || (LAN && Date.now() < lanSettleUntil);" in frame
    assert "const lanSlow = () => LAN && Date.now() < lanSlowUntil" in frame
    after = _between(frame, "function afterLoad(first) {", "\n}\n")
    assert "if (!feed.state.phase.live) probeReport();" in after


def test_repaint_at_most_4_a_second():
    frame = _code(FRAME.read_text())
    poll = _between(frame, "async function poll() {", "\n}\n")
    assert "const wait = MIN_REPAINT_MS - (performance.now() - lastLoad);" in poll
    assert poll.index("const wait") < poll.index("if (feed.load(body))") and "lastLoad = performance.now();" in poll


def test_feed_load_swaps_the_snapshot_and_emits_what_changed():
    feed = _code(FEED.read_text())
    load = _between(feed, "function load(next) {", "\n  }\n")
    assert "if (!next || typeof next !== 'object' || !Array.isArray(next.events)) return false;" in load
    assert "if (!sameRun || !before) { emit('reset', {}); return true; }" in load
    for ev in ("emit('stage',", "emit('device', { id, device: v });", "emit('update',", "emit('vuln', { row });",
               "emit('finding', { finding: f });", "emit('diff',", "emit('run', { state: after.run.state });", "emit('tick', {});"):
        assert ev in load, ev
    assert "if (before.phase.live && !after.phase.live) emit('done', {});" in load
    assert "    load," in feed


def test_the_progress_never_goes_back():
    feed = _code(FEED.read_text())
    share = _between(feed, "function liveShare() {", "\n  }\n")
    assert "topProgress = Math.max(topProgress, share);" in share and "return topProgress;" in share
    assert "Math.min(0.99," in share                                     # never 100 % while live
    assert "state.progress = state.phase.live ? liveShare() : 1;" in feed
    assert "if (!sameRun) topProgress = 0;" in feed                     # another run starts from nothing


def test_the_step_words_come_from_the_server_only():
    feed = _code(FEED.read_text())
    words = _between(feed, "function stepWords() {", "\n  }\n")
    assert "if (p.step_over === true) return 'this step is taking longer than estimated';" in words
    # one spelling (Live's "4%"), never "about 0 %" (demo walk B10)
    assert "if (Number.isFinite(p.step_pct)) return p.step_pct === 0 ? 'this step has just started' : `this step about ${p.step_pct}% (estimate)`;" in words
    assert words.rstrip().endswith("return '';")
    frame = _code(FRAME.read_text())
    assert "[`step ${ph.step} of ${ph.total}`, s.step || ''].filter(Boolean).join(' · ')" in frame


def test_the_analyst_pipeline_never_fakes_a_stop_on_a_real_run():
    """P2b render, 26 Nov: on a live run the pipeline header showed its replay-only "Stop scan", which would only have marked
    the picture stopped. A real run gets the pointer to the top bar's real Stop, and no analyst act is recorded."""
    pipe = (REPO / "app" / "static_analyst" / "pipeline" / "main.js").read_text()
    assert "const canAct = Boolean(meta.sample);" in pipe
    head = next(l for l in pipe.splitlines() if l.strip().startswith("E.stopscan.innerHTML ="))
    assert "st === 'running' ? (canAct ? `<button" in head and "'<span class=\"ap-dim\">Stop scan is on the top bar</span>'" in head
    act = _between(pipe, "function doAction(kind, el) {", "\n  }\n")
    assert act.index("const bail = ") < act.index("if (!canAct) return bail();") < act.index("if (kind === 'skip')")


def test_lan_live_says_the_step_in_words_and_never_a_made_up_share():
    """LAN-LIVE-26N: no stage list reaches LAN, so no step index and no whole-run share: the server's plain step sentence, the
    step's own estimate, and the gate says "Scanning" instead of a percent."""
    feed = _code(FEED.read_text())
    assert ("if ((rs === 'running' || rs === 'starting') && lan) return { text: (typeof snap.progress?.step_name === 'string' && "
            "snap.progress.step_name) || 'Scanning', step: 0, total: 0, live: true };") in feed
    assert "state.progressKnown = !(state.phase.live && !state.phase.total);" in feed
    flow = (UI / "dash" / "atlas" / "main.js").read_text()          # T07: the Live scene draws the share once (the big word)
    assert flow.count("s.progressKnown === false ? 'Scanning'") == 1 and "gateText && s.progressKnown !== false" in flow
    frame = _code(FRAME.read_text())
    assert ": s.phase.live ? (s.step || '') : `${Math.round(s.progress * 100)}%`)" in frame


def test_t07_fix2_the_own_run_line_is_never_hidden_or_cut():
    """88a701b5 review NIT-A + MUST-A: the own-run line ("Your scan is running", Watch it live) is placed in Live's top band by CSS
    only; app.css never hides or clips it, and below 1100 px it takes the scene's width and wraps."""
    import re
    css = (REPO / "app/static/ui/css/app.css").read_text()
    rules = [m.group(0) for m in re.finditer(r"[^{}]*own-run[^{}]*\{[^}]*\}", css)]
    assert rules, "the own-run placement rules are gone"
    for r in rules:
        body = r[r.index("{"):]
        assert "overflow" not in body and "display: none" not in body and "visibility" not in body, r
    narrow = css[css.index("88a701b5 review MUST-A"):]
    narrow = narrow[narrow.index("@media (max-width: 1100px) {"):narrow.index("\n}\n", narrow.index("@media (max-width: 1100px) {"))]
    assert "max-width: calc(100% - 24px);" in narrow and "flex-wrap: wrap;" in narrow
