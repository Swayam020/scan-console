"""SAFETY item 6 (Swayam 29 Nov, shot 13: the top button read "Checking…" after the scan finished; pen go (1)+(2) 29 Nov, Scan
button = UI-EFFORT-1). Cause: while a run is live the button read the state route only every 10 s, so its end, and the r3 MUST-1
hold that follows it (SETTLE_MS), came up to 10 s after the card said "Scan complete". frame.js now calls scan/page.js readNow()
when the shown run's feed reads ended: one read at once, then every 2 s while the state route still reads live (END_FOLLOW_MS).

The pen's conditions, pinned here:
(a) readNow only asks for a read sooner: SETTLE_MS, the hold and release lines of publish(), cleanSince and the two-read release are
    byte-identical to the base b969c5a8 (= c43a6cd8 for page.js; static pins below; the A3 early release and the stop lines are pinned in
    test_ui_b1_scan_static.py / test_ui_scan_fixes_static.py); run in node: feed ended -> readNow -> hold('check') -> no release before SETTLE_MS, and a
    stop_failed read during the settle still holds.
(b) readNow with no button wired does nothing (no read, no timer); repeated readNow calls never start a second timer loop; with the
    Scan page up, readNow goes through the page's refresh (one loop), and closing the page hands back to readButton (one loop).
(c) the held button's title is exactly "Making sure the last scan has fully stopped"; its label stays "Checking…".

The real page.js runs in node as a module: its two imports are swapped for stubs (the state route is a scripted answer), and the
clock, the timers and the DOM are stubs."""
import json
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
import test_ui_settings_static as sts

REPO = Path(__file__).resolve().parents[1]
PAGE = REPO / "app" / "static_analyst" / "scan" / "page.js"
FRAME = REPO / "app" / "static" / "ui" / "frame.js"
IMPORTS = ("import { getJSON, postAnswer } from '/static/ui/net.js';\n", "import { esc } from '/static/ui/model.js';\n")

HARNESS = r"""
const [, , page, casesJson] = process.argv;
let clock = 1000000, seq = 0;
const timers = new Map();
globalThis.setTimeout = (fn, ms) => { seq += 1; timers.set(seq, { at: clock + (ms || 0), fn }); return seq; };
globalThis.clearTimeout = (id) => { timers.delete(id); };
Date.now = () => clock;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [], createElement: () => ({ dataset: {} }), head: { appendChild() {} } };
globalThis.__net = { state: null, reads: 0 };
globalThis.location = { hash: '#/scan', assign() {} };
const el = () => ({ innerHTML: '', hidden: false, dataset: {}, setAttribute() {}, removeAttribute() {}, addEventListener() {}, removeEventListener() {},
  classList: { toggle() {}, contains: () => false }, querySelector: () => null, querySelectorAll: () => [], contains: () => false, focus() {} });
// the Scan page's host: its three parts are stub elements (the screen's markup is only a string to them)
const hostEl = () => { const parts = { '.sc-steps-host': el(), '.sc-body': el(), '.sc-page': el() }; return { ...el(), querySelector: (q) => parts[q] ?? null }; };
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
// run every timer due by `to`, in time order, flushing the read each one starts
async function advance(to) {
  for (;;) {
    let next = null;
    for (const [id, t] of timers) if (t.at <= to && (!next || t.at < next[1].at)) next = [id, t];
    if (!next) break;
    timers.delete(next[0]); clock = next[1].at; next[1].fn(); await flush();
  }
  clock = to;
}
const out = {};
let n = 0;
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  timers.clear(); clock = 1000000; __net.reads = 0; __net.state = c.start;
  const m = await import(`${page}?case=${n++}`);    // a fresh module per case: its state starts clean
  const label = { nodeType: 3, nodeValue: 'Checking…' };
  const attrs = {};
  const btn = { childNodes: [label], disabled: true, addEventListener() {}, removeAttribute: (k) => { delete attrs[k]; } };
  Object.defineProperty(btn, 'title', { get: () => attrs.title, set: (v) => { attrs.title = String(v); } });
  const ctx = { sites: [{ runs: [{ id: 'r0' }] }], stopping: () => false, stopFailed: () => false };
  const t0 = clock, log = [];
  let shown = null;
  const look = (ev) => log.push([ev, Math.round((clock - t0) / 100) / 10, label.nodeValue, btn.disabled, attrs.title ?? null, __net.reads, timers.size]);
  if (c.wire !== false) { m.wireButton(btn, ctx); await flush(); }
  look('wired');
  for (const s of c.steps) {
    if (s.at != null) { await advance(t0 + s.at * 1000); look(`t${s.at}`); }
    if (s.state) __net.state = s.state;
    if (s.mount) { shown = m.mount(hostEl(), ctx); await flush(); look('mount'); }
    if (s.destroy) { shown.destroy(); shown = null; await flush(); look('destroy'); }
    if (s.readNow) { for (let i = 0; i < s.readNow; i++) m.readNow(s.key ?? 'net-a/r1'); await flush(); look('readNow'); }
  }
  out[name] = log;
}
console.log(JSON.stringify(out));
"""

RUNNING = {"phase": "running", "here": True, "site": "net-a", "run_id": "r1", "kind": "quickstart", "stopping": False, "stop_failed": False}
ENDED = {"phase": "answered", "here": True, "site": "net-a", "run_id": "r1", "answer_id": "r1", "answer": {"status": "ran"},
         "stopping": False, "stop_failed": False}
FAILED = {**ENDED, "stop_failed": True}
WHY = "Making sure the last scan has fully stopped"
GRID = [{"at": x / 2} for x in range(1, 41)]          # look every 0.5 s for 20 s


def _cases():
    return {
        # the button reads at 0, 2, 4 (justLoaded), then every 10 s while running (14, 24, ...); the run ends at t=15, just after a
        # read; the frame's feed sees it at once and calls readNow
        "readNow at the feed's end": {"start": RUNNING, "steps": [{"at": 15, "state": ENDED, "readNow": 1}] + [{"at": 15 + g["at"]} for g in GRID]},
        # the same end with no readNow (the base b969c5a8's behaviour): the button learns it at its next 10 s read (t=24)
        "no readNow": {"start": RUNNING, "steps": [{"at": 15, "state": ENDED}] + [{"at": 15 + g["at"]} for g in GRID]},
        # a stop that did not confirm lands during the settle: still held, and it says so
        "stop_failed during the settle": {"start": RUNNING, "steps": [{"at": 15, "state": ENDED, "readNow": 1}, {"at": 17, "state": FAILED}]
                                          + [{"at": 17 + g["at"]} for g in GRID]},
        # the feed ended but the state route still reads running (the engine not reaped yet): reads every 2 s, not 10 s
        "readNow while the state still reads running": {"start": RUNNING, "steps": [{"at": 15, "readNow": 1}, {"at": 20, "state": ENDED}]
                                                        + [{"at": 20 + g["at"]} for g in GRID]},
        # (b) three readNow calls at once: one timer loop, never two
        "readNow three times": {"start": RUNNING, "steps": [{"at": 15, "state": ENDED, "readNow": 3}] + [{"at": 15 + g["at"]} for g in GRID]},
        # (b) the Scan page is up (mounted at t=1): readNow goes through page.refresh, the page's own loop, not a second one
        "readNow with the Scan page up": {"start": RUNNING, "steps": [{"at": 1, "mount": True}, {"at": 15, "state": ENDED, "readNow": 1}]
                                          + [{"at": 15 + g["at"]} for g in GRID]},
        # (b) the page closes during the settle (t=16): readButton takes over, one loop, and the settle still runs its course
        "the page closes during the settle": {"start": RUNNING, "steps": [{"at": 1, "mount": True}, {"at": 15, "state": ENDED, "readNow": 1},
                                                                       {"at": 16, "destroy": True}] + [{"at": 16 + g["at"]} for g in GRID]},
        # pen read of 9d23f3e3: the frame calls readNow on every feed answer while the run reads ended (LAN: every 2 s), but the
        # state route stays live (post_grace up to 120 s): the same end must not restart END_FOLLOW_MS or read at once again
        "readNow every 2 s for the same end": {"start": RUNNING, "steps": [{"at": 15 + 2 * k, "readNow": 1} for k in range(31)]},
        # (b) no button wired: nothing is read, no timer is set
        "no button": {"start": RUNNING, "wire": False, "steps": [{"at": 1, "readNow": 2}, {"at": 30}]},
    }


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    tmp = tmp_path_factory.mktemp("item6")
    src = PAGE.read_text()
    for line in IMPORTS:
        assert src.count(line) == 1, line
    src = src.replace(IMPORTS[0], "const getJSON = async () => { globalThis.__net.reads += 1; return JSON.parse(JSON.stringify(globalThis.__net.state)); };\n"
                                  "const postAnswer = async () => null;\n")
    src = src.replace(IMPORTS[1], "const esc = (s) => String(s ?? '');\n")
    (tmp / "page.mjs").write_text(src)
    (tmp / "harness.mjs").write_text(HARNESS)
    path, env = sts.NODE
    r = subprocess.run([path, str(tmp / "harness.mjs"), (tmp / "page.mjs").as_uri(), json.dumps(_cases())], env=env,
                       capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def _freed(log, after):
    """seconds (from wiring) of the first look after `after` where the button is on and says the start word"""
    return next((t for ev, t, word, off, *_ in log if t > after and word == "Scan this network" and off is False), None)


@sts.needs_node
def test_readnow_frees_the_button_after_the_settle_not_before(runs):
    log = runs["readNow at the feed's end"]
    held = [x for x in log if x[0] == "readNow" or 15 < x[1] < 19]   # from the feed's end to SETTLE_MS (4 s) after it
    assert held and all(word == "Checking…" and off is True and title == WHY for _, _, word, off, title, *_ in held), held
    freed = _freed(log, 15)
    assert freed is not None and 19 <= freed <= 21.5, log        # the two-read release: 4-6 s after the hold, never sooner
    after = [x for x in log if x[1] >= freed]
    assert all(x[4] is None for x in after), after                  # the title goes with the hold


@sts.needs_node
def test_without_readnow_the_button_learnt_the_end_up_to_10_s_late(runs):
    freed = _freed(runs["no readNow"], 15)
    assert freed is not None and freed >= 28, runs["no readNow"]   # the 10 s read at t=24, then the same settle
    assert freed - _freed(runs["readNow at the feed's end"], 15) >= 8


@sts.needs_node
def test_a_stop_failed_read_during_the_settle_still_holds(runs):
    log = runs["stop_failed during the settle"]
    late = [x for x in log if x[1] >= 19]
    assert late and all(word == "Stop not confirmed" and off is True for _, _, word, off, *_ in late), late
    assert _freed(log, 15) is None
    assert all(title is None for _, _, _, _, title, *_ in late)      # the title is the settle's only, never a failed stop's


@sts.needs_node
def test_while_the_state_still_reads_running_it_reads_every_2_s_then_settles(runs):
    log = runs["readNow while the state still reads running"]
    at = {t: (word, reads) for _, t, word, _off, _title, reads, _n in log}
    assert at[20.0][0] == "Scan running"
    assert at[20.0][1] - at[15.0][1] >= 2                            # reads at 15, 17, 19: not one at 24
    freed = _freed(log, 20)
    assert freed is not None and 24 <= freed <= 28, log


@sts.needs_node
def test_readnow_never_starts_a_second_timer_loop(runs):
    log = runs["readNow three times"]
    assert all(n <= 1 for *_, n in log), log                          # at most one timer (readButton's) at any look
    once = runs["readNow at the feed's end"]
    reads = lambda lg, t: next(r for _, tt, *_x, r, _n in lg if tt == t)   # noqa: E731
    assert reads(log, 35.0) - reads(log, 15.5) == reads(once, 35.0) - reads(once, 15.5)   # the same 2 s reads after, not twice as many


@sts.needs_node
def test_readnow_with_no_button_reads_nothing_and_sets_no_timer(runs):
    log = runs["no button"]
    assert all(reads == 0 and n == 0 for *_, reads, n in log), log


def test_static_the_hold_and_release_are_unchanged_and_readnow_only_reads_sooner():
    js = PAGE.read_text()
    # (a) byte-identical to the base b969c5a8 (page.js as at c43a6cd8)
    for line in ("const SETTLE_MS = 4000;",
                 "const quietLoad = () => justLoaded() && (lastPhase === 'idle' || (lastPhase === 'answered' && !lastAsk)) && !firstRun();",
                 "const stopHeld = () => lastStopping || stopSeen || domStopping() || quietLoad();",
                 "const holdWord = () => (lastStopping || domStopping() || seenWhy === 'stop' ? 'Stopping…' : 'Checking…');",
                 "function hold(why) { seenWhy = why === 'stop' || (stopSeen && seenWhy === 'stop') ? 'stop' : 'check'; stopSeen = true; cleanSince = 0; }",
                 "  if (lastFailed || lastStopping) hold('stop');",
                 "  else if (LIVE_PH.includes(was) && !LIVE_PH.includes(lastPhase) && !lastAsk) hold('check');",
                 "  else if (stopSeen) { cleanSince = cleanSince || Date.now(); if (Date.now() - cleanSince >= SETTLE_MS) { stopSeen = false; seenWhy = ''; } }",
                 "  topBtn.disabled = !ready || pending || unread || running || starting || failed || stopping;"):
        assert js.count(line) == 1, line
    i = js.index("export function readNow(key = '') {"); body = js[i:js.index("\n}\n", i)]
    assert body == ("export function readNow(key = '') {\n  if (!topBtn || key === endKey) return;\n  endKey = key;\n  feedEndedAt = Date.now();\n"
                    "  if (page) page.refresh(); else readButton();")
    assert js.count("endKey") == 4 and "let endKey = null;" in js           # the comment, the let, and readNow only: one end per run
    assert js.count("feedEndedAt") == 3 and js.count("endFollow()") == 2   # set once, read by endFollow; endFollow only picks 2 s
    assert "const endFollow = () => LIVE_PH.includes(lastPhase) && Date.now() - feedEndedAt < END_FOLLOW_MS;" in js
    assert "lastFailed || stopHeld() || justLoaded() || endFollow() ? 2000 :" in js
    # (c) the title, and only the settle hold carries it
    assert "const HOLD_WHY = 'Making sure the last scan has fully stopped';" in js
    assert "if (!failed && stopping && holdWord() === 'Checking…') topBtn.title = HOLD_WHY; else topBtn.removeAttribute('title');" in js
    frame = FRAME.read_text()
    assert "  if (!feed.state.phase.live) scanMod?.readNow?.(`${boot.site?.site || ''}/${boot.run?.id || ''}`);" in frame


def test_static_fake_run_s_is_test_only():
    """(d) FAKE_RUN_S lives in tests/fake_quickstart.py only; nothing under app/ reads it."""
    for p in (REPO / "app").rglob("*"):
        if p.is_file() and p.suffix in (".py", ".js", ".html"):
            assert "FAKE_RUN_S" not in p.read_text(errors="ignore"), p
    assert "FAKE_RUN_S" in (REPO / "tests" / "fake_quickstart.py").read_text()


@sts.needs_node
def test_with_the_scan_page_up_readnow_uses_the_page_loop_and_the_settle_holds(runs):
    """SHOULD-1 of review 2f6bd639: readNow's page branch, run in node through the real mount()."""
    log = runs["readNow with the Scan page up"]
    at = {t: reads for ev, t, *_x, reads, _n in log if ev.startswith("t")}
    rn = next(x for x in log if x[0] == "readNow")
    assert rn[5] > at[15.0]                                            # readNow read at once, through the page
    assert at[19.0] - rn[5] >= 2                                       # then every 2 s (17, 19), not at the 10 s mark
    held = [x for x in log if x[0] == "readNow" or 15 < x[1] < 19]
    assert held and all(word == "Checking…" and off is True and title == WHY for _, _, word, off, title, *_ in held), held
    freed = _freed(log, 15)
    assert freed is not None and 19 <= freed <= 21.5, log              # the same two-read release as the button's own loop
    # one loop: the page's refresh timer (plus at most its 300 ms quiet-window timer), never readButton's beside it
    assert all(n <= 2 for ev, t, *_x, n in log if t >= 3), log
    after = [x for x in log if x[1] >= freed + 1]
    assert after and all(x[6] == 0 for x in after), after            # answered and free: the page stops reading


@sts.needs_node
def test_closing_the_page_mid_settle_hands_back_to_readbutton_with_one_loop(runs):
    log = runs["the page closes during the settle"]
    gone = next(x for x in log if x[0] == "destroy")
    before = next(x for x in log if x[0] == "t16")
    assert gone[5] == before[5] + 1 and gone[6] == 1, (before, gone)   # readButton reads at once and keeps one timer
    assert all(n <= 1 for ev, t, *_x, n in log if t > 16), log
    freed = _freed(log, 16)
    assert freed is not None and 19 <= freed <= 22, log                 # the settle still runs its course; never sooner


@sts.needs_node
def test_repeated_readnow_for_the_same_end_does_not_extend_the_window(runs):
    """pen read of 9d23f3e3: END_FOLLOW_MS (30 s) is counted from the first time this end is seen; later calls for the same run neither
    read at once nor restart it, so a state route that stays live falls back to the 10 s reads after 30 s."""
    log = runs["readNow every 2 s for the same end"]
    at = {t: reads for ev, t, *_x, reads, _n in log if ev.startswith("t")}
    assert at[45.0] - at[15.0] >= 14                                   # the window: 2 s reads from 15 to 45
    assert at[75.0] - at[47.0] <= 4                                    # after it: the 10 s reads (not one every 2 s, nor one per call)
