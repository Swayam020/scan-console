"""SAFETY NEXT 178 (pen ruling 28 Nov 02:4x, option D): on LAN, History's rows come from /api/sites, whose state is run.json's;
only a run's own feed carries its stop flag (stop_unconfirmed). A finished row (done, partial, stopped, interrupted, failed)
whose feed this page has not read, past the chart's reads, still loading, or whose read failed, says "Not read", never its
end word: before this, a marked run past the rows the page happened to read (24 at 30 runs: the chart's 12, and 12 more by a
side effect of the 162 c hold) read "Stopped" over a stop that was not confirmed. Its figures stay dashes. A row whose feed was
read keeps its words or its hold. Loopback is unchanged.

The real pages/history.js and pages/unconfirmed.js run in node, mounted on 30 finished LAN runs, rows 13 and 26 marked in
their own feeds, the others not; net.js and feed.js are stubs (getJSON answers, hangs or fails per run, as the case says).
The rule is checked against what each row's feed actually did, so it does not lean on which rows the page chooses to read."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
N = 30
IDS = [f"202601{31 - n:02d}_120000" for n in range(1, N + 1)]          # row n (1 = newest) is IDS[n - 1]
MARKED = {13, 26}
STATE = {n: "done" for n in range(1, N + 1)} | {13: "stopped", 26: "stopped", 27: "stopped", 28: "failed", 29: "partial", 30: "interrupted"}
END = {"done": "Finished", "partial": "Partly finished", "stopped": "Stopped", "interrupted": "Interrupted", "failed": "Failed"}
HELD_FAILED = "Stop not confirmed · it may still be running"

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.fetch = () => new Promise(() => {});                    // loopback's slot read: never answers here
const did = {};                                                      // run id -> 'ok' | 'marked' | 'failed' | 'hang' (what its feed did)
globalThis.__get = (url) => {
  const id = decodeURIComponent(url.split('/')[4]), how = c.feeds[id] || 'ok';
  if (how === 'hang') { did[id] = 'hang'; return new Promise(() => {}); }
  if (how === 'fail') { did[id] = 'failed'; return Promise.reject(new Error('no')); }
  did[id] = how;
  return Promise.resolve({ state: { run: { state: c.states[id], finished: '2026-01-01T12:30:00+05:30' }, stages: [], coverage: { vulns: { word: 'checked' } }, devices: new Map(), headline: [] }, mark: how === 'marked' });
};
const { mount } = await import(root + '/pages/history.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/&#39;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
const runs = c.ids.map((id) => ({ id, state: c.states[id], started: 'S' + id }));
const host = { innerHTML: '', addEventListener() {}, removeEventListener() {} };
const ctx = { lan: c.lan, site: 'lab', runId: c.ids[0], sites: [{ site: 'lab', display_name: 'Lab', runs }],
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' },
  model: { kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', tookWords: () => '', totals: () => ({ devices: 6, matches: 3, kev: 1, byLevel: { high: 3 } }), matchingRan: () => true, noneChecked: () => false, noneCheckedWhy: () => '', pl: (n, a, b) => (n === 1 ? a : b) } };
const feed = { state: { run: { state: c.states[c.ids[0]] }, phase: { live: false } }, meta: {} };
const look = () => {
  const h = host.innerHTML, rows = {};
  for (const id of c.ids) { const m = h.match(new RegExp('<td>S' + id + '</td><td>(.*?)</td>\\s*(.*?)<td class="go">', 's')); rows[id] = m ? { end: text(m[1]), figs: text(m[2]) } : null; }
  const t = h.match(/<h2>Scans<\/h2><span class="quiet">([^<]*)<\/span>/);
  return { rows, tally: t ? t[1] : null };
};
const page = mount(host, feed, ctx);
const first = look();
for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r));
const settled = look();
page.destroy();
console.log(JSON.stringify({ first, settled, did }));
"""


def _run(tmp_path, *, feeds, lan=True):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for rel in ("pages/history.js", "pages/unconfirmed.js"):
        shutil.copy(UI / rel, root / rel)
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    case = {"ids": IDS, "states": {IDS[n - 1]: STATE[n] for n in STATE}, "lan": lan,
            "feeds": {IDS[n - 1]: feeds(n) for n in range(1, N + 1)}}
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(case)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _check_rule(out):
    """Each row against what its own feed did: answered unmarked -> its end word (or Checking… while its read is out at first
    paint); marked -> the held words or Not read / Checking…, never an end word; never answered -> Not read or Checking…."""
    for phase in ("first", "settled"):
        for n in range(1, N + 1):
            rid, row = IDS[n - 1], out[phase]["rows"][IDS[n - 1]]
            assert row is not None, (phase, n)
            did = out["did"].get(rid) if phase == "settled" else None     # at first paint no feed has answered yet
            end = row["end"]
            assert end != END[STATE[n]] or did == "ok", (phase, n, end, did)   # an end word only over a read, unmarked feed
            if did == "marked":
                assert end == HELD_FAILED, (phase, n, end)
            elif did == "ok":
                assert end == END[STATE[n]], (phase, n, end)
            elif end == "Checking…":                                      # NEXT 188 N2: its read is on its way (first paint, or hung)
                assert phase == "first" or did == "hang", (phase, n, end, did)
            else:
                assert end in ("Not read", "Checking… · the console is still checking this scan's state"), (phase, n, end)
            if end in ("Not read", "Checking…"):
                assert row["figs"] == "— — — —", (phase, n, row)


@needs_node
def test_safety_next178_every_feed_answers_an_unread_row_never_says_its_end_word(tmp_path):
    out = _run(tmp_path, feeds=lambda n: "marked" if n in MARKED else "ok")
    _check_rule(out)
    s = out["settled"]["rows"]
    unread = [n for n in range(1, N + 1) if IDS[n - 1] not in out["did"]]
    assert unread and all(s[IDS[n - 1]]["end"] == "Not read" for n in unread)      # today rows 25-30: never read
    # NEXT 188 N2: rows 13-24, read from the first mount (the chart's twelve held 'checking' move the reads down), said "Not read"
    # at first paint and then their word; their read is on its way, so they say Checking… (a row read only later still starts Not read)
    f = out["first"]["rows"]
    assert [f[IDS[n - 1]]["end"] for n in range(13, 25)] == ["Checking…"] * 12
    assert s[IDS[25]]["end"] != "Stopped" and s[IDS[26]]["end"] != "Stopped"          # row 26 (marked), row 27 (normal, unread)
    assert f"{len(unread)} not read" in out["settled"]["tally"] and "stopped" not in out["settled"]["tally"].replace("stop not confirmed", "")


@needs_node
def test_safety_next178_rows_past_the_chart_that_never_answer_say_not_read(tmp_path):
    out = _run(tmp_path, feeds=lambda n: "hang" if n > 12 else ("marked" if n in MARKED else "ok"))
    _check_rule(out)
    # NEXT 188 N2: a row whose read is out (hung) says Checking…, one never read says Not read; neither changes, so no flicker
    want = ["Checking…" if out["did"].get(IDS[n - 1]) == "hang" else "Not read" for n in range(13, N + 1)]
    assert "Checking…" in want and "Not read" in want
    for phase in ("first", "settled"):
        rows = out[phase]["rows"]
        assert [rows[IDS[n - 1]]["end"] for n in range(13, N + 1)] == want, phase
    assert out["settled"]["tally"] == f"{N} scans · 12 finished, {N - 12} not read"


@needs_node
def test_safety_next178_a_failed_read_is_not_read_and_a_marked_row_that_answers_is_held(tmp_path):
    out = _run(tmp_path, feeds=lambda n: "marked" if n in MARKED else ("fail" if n > 13 else "ok"))
    _check_rule(out)
    rows = out["settled"]["rows"]
    assert rows[IDS[12]]["end"] == HELD_FAILED                                       # row 13, read (the chart's twelve move down)
    assert all(rows[IDS[n - 1]]["end"] == "Not read" for n in range(14, N + 1) if out["did"].get(IDS[n - 1]) != "marked")
    assert rows[IDS[25]]["end"] in ("Not read", HELD_FAILED)                         # row 26: never "Stopped"


@needs_node
def test_safety_next178_loopback_is_unchanged(tmp_path):
    out = _run(tmp_path, feeds=lambda n: "ok", lan=False)
    rows = out["settled"]["rows"]
    assert not any(r["end"] == "Not read" for r in rows.values())
    assert rows[IDS[26]]["end"].startswith("Stopped") and rows[IDS[29]]["end"].startswith("Interrupted")


def test_safety_next178_reports_lists_no_unread_end_word_on_lan():
    """Reports reads every listed run today (toRead() covers its list); the same word holds if that ever changes."""
    src = (UI / "pages" / "reports.js").read_text()
    assert "const NOT_READ = ['done', 'partial', 'stopped', 'interrupted', 'failed'];" in src
    assert "const word = perRun(ctx) && !cur && NOT_READ.includes(state) && !s ? '<b class=\"rp-end\">Not read</b>'" in src
    i = src.index("function list()")
    assert src.index("const s = cur ?", i) < src.index("const word = perRun(ctx) && !cur", i)   # s (the read) is known before the word
