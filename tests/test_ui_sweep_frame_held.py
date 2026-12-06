"""SAFETY (ui-1's sweep, pen 03:0x): the frame's end words are held on the inline pages and on the no-snapshot run list.

B1: render() painted a page's inline stub (frame.js PAGES[route]()) before that page's module loaded, and kept it when the module
failed. The inline Reports row said the feed's "Scan stopped" (clientPhase, feed.js END_WORDS) while a stop was not confirmed, and
the inline Vulnerabilities page offered "Download CSV". Now a page with a module paints "Loading…" until it resolves. The inline page
shows only when the module fails, with its words held: words() (frame.js heldWords) before clientPhase, and no CSV offer while held.
B3: the no-snapshot page's run list said RUN_WORD[r.state] ("Stopped") for every run. A finished row now reads "Not read" while
words() holds (a Stop out, or the slot not read yet) and always on LAN, where no row's flag is read. The list has its own slot reader,
so the first answer redraws it.
The sliced frame functions run here under node, with the real pages/unconfirmed.js words(). RFC 5737 fakes only.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
FRAME = UI / "frame.js"

needs_node = pytest.mark.skipif(NODE is None and NODE_BROKEN is None, reason="no node found: the frame's words are run under node")


def _slice(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


def _csv_expr(text: str) -> str:
    m = re.search(r"(LAN \|\| heldWords\(PAGE_CTX\) \? '' : '<button[^']*Download CSV</button>')", text)
    assert m, "the inline Vulnerabilities CSV offer is not behind heldWords"
    return m.group(1)


DRIVER = r"""
import * as u from './unconfirmed.mjs';
let LAN = false, HW = u.words, PAGE_CTX = null, boot = { site: { site: 'lab', runs: [] } };
const heldWords = (c) => HW(c);
const esc = (s) => String(s), fmtTime = (s) => s;
const feed = { state: { phase: { live: false }, run: { state: 'stopped' } } };
const clientPhase = () => 'Scan stopped';
const readSlot = () => () => {};
const cells = { '[data-inline-result]': [{ innerHTML: 'Scan stopped' }], '[data-inline-acts]': [{ innerHTML: 'Report PDF' }],
  '[data-inline-csv]': [{ innerHTML: 'Download CSV' }] };
const document = { querySelectorAll: (sel) => cells[sel] || [] };
__SLICES__
const csv = () => (__CSV__);
const csvFn = () => inlineCsv();
const ctx = (failed, stopping, lan = false) => ({ lan, stopFailed: () => failed, stopping: () => stopping });
const rows = () => [...runList().matchAll(/<span class="muted">([^<]*)<\/span>/g)].map((m) => m[1]);
boot.site.runs = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported', 'unreadable', 'running']
  .map((state, i) => ({ id: `2026060${i}_000000`, state, started: '2026-06-01T00:00:00+00:00' }));
const out = {};
// loopback, the slot not read yet (the real words(): Checking…)
PAGE_CTX = ctx(false, false); out.unread = { rows: rows(), result: inlineResult(), csv: csv() !== '', csvFn: csvFn() !== '', acts: inlineActs() !== '' };
// loopback, a failed stop (the frame's stopFailed)
PAGE_CTX = ctx(true, false); out.failed = { rows: rows(), result: inlineResult(), csv: csv() !== '', csvFn: csvFn() !== '', acts: inlineActs() !== '' };
// loopback, a stop still out
PAGE_CTX = ctx(false, true); out.stopping = { rows: rows(), result: inlineResult(), csv: csv() !== '', csvFn: csvFn() !== '', acts: inlineActs() !== '' };
// loopback, the slot read and clear (words() null): the end words show
HW = () => null; PAGE_CTX = ctx(false, false); out.clear = { rows: rows(), result: inlineResult(), csv: csv() !== '', csvFn: csvFn() !== '', acts: inlineActs() !== '' };
feed.state.phase.live = true; out.clear_live = inlineResult(); feed.state.phase.live = false;
// LAN, nothing flagged on the shown run (the list carries no flag): finished rows still read Not read, no CSV
LAN = true; out.lan = { rows: rows(), csv: csv() !== '', csvFn: csvFn() !== '' };
// a slot answer after the inline pages were drawn: redrawInline rewrites the Reports cells and the CSV offer from the hold
HW = u.words; LAN = false; PAGE_CTX = ctx(true, false); redrawInline();
out.redrawn = [cells['[data-inline-result]'][0].innerHTML, cells['[data-inline-acts]'][0].innerHTML, cells['[data-inline-csv]'][0].innerHTML];
// and back: the hold cleared, the redraw offers the CSV again
HW = () => null; redrawInline(); out.unheld_csv = cells['[data-inline-csv]'][0].innerHTML;
out.loading = LOADING;
console.log(JSON.stringify(out));
"""


def _run(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    frame = FRAME.read_text()
    slices = _slice(frame, "const LOADING", "const PAGE_MODS") + _slice(frame, "const RUN_WORD", "const noRun")
    shutil.copyfile(UI / "pages" / "unconfirmed.js", tmp_path / "unconfirmed.mjs")
    (tmp_path / "driver.mjs").write_text(DRIVER.replace("__SLICES__", slices).replace("__CSV__", _csv_expr(frame)))
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "driver.mjs")], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT, cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


HELD_ROWS = ["Not read", "Not read", "Not read", "Not read", "Not read", "Imported", "Could not be read", "Not finished"]   # failed too (review N2)


@needs_node
def test_safety_sweep_b1_b3_held_words_never_say_stopped(tmp_path):
    out = _run(tmp_path)
    for case, end in (("unread", "Checking…"), ("failed", "Stop not confirmed"), ("stopping", "Stopping…")):
        assert out[case]["rows"] == HELD_ROWS, case                    # B3: no finished row says its end word while held
        assert out[case]["result"] == f'<b class="warn">{end}</b>', case   # B1: the inline Reports row says the hold's word
        assert out[case]["csv"] is False and out[case]["csvFn"] is False, case   # B1: no CSV offer while held
        assert out[case]["acts"] is False, case                        # nor the inline row's Report / PDF
    assert out["clear"]["rows"] == ["Finished", "Partly finished", "Stopped", "Interrupted", "Failed", "Imported",
                                    "Could not be read", "Not finished"]   # nothing holds: the run's own words, as before
    assert out["clear"]["result"] == "Scan stopped" and out["clear"]["csv"] is True and out["clear"]["csvFn"] is True and out["clear"]["acts"] is True
    assert "Running" in out["clear_live"]
    assert out["lan"] == {"rows": HELD_ROWS, "csv": False, "csvFn": False}             # LAN: no row flag read, so never an end word; LAN has no CSV
    assert out["redrawn"] == ['<b class="warn">Stop not confirmed</b>', '', '']   # frame held b (S1): the CSV offer too
    assert "Download CSV</button>" in out["unheld_csv"]
    assert out["loading"] == '<div class="page"><p class="steel">Loading…</p></div>'


def test_safety_sweep_b1_render_paints_loading_first_and_the_inline_page_only_when_the_module_fails():
    frame = FRAME.read_text()
    body = _slice(frame, "async function render(", "\nfunction wireTop()")
    first = "$('#main').innerHTML = PAGE_MODS.includes(route) ? LOADING : PAGES[route]();"
    assert first in body and body.count("PAGES[route]()") == 2
    mods = _slice(body, "if (PAGE_MODS.includes(route)) {", "if (route === 'devices' || route === 'vulns')")
    fallback = "if (myRender !== renderSeq || route !== myRoute) return;            // moved on: the newer render paints\n" \
               "    $('#main').innerHTML = PAGES[route]();"
    assert fallback in mods                                            # after the try: only a failed (or mount-less) module, same render
    assert mods.index("viz = mod.mount(host, feed, PAGE_CTX);") < mods.index(fallback)
    assert "esc(clientPhase(feed.state))" not in _slice(frame, "  reports: () =>", "  services: () =>")   # its Result is inlineResult()
    assert "`<span data-inline-csv>${inlineCsv()}</span>`" in _slice(frame, "  vulns: () =>", "\n  ")   # frame held b (S1): redrawn
    assert "Download CSV" not in _slice(frame, "  vulns: () =>", "\n  ").replace("${inlineCsv()}", "")
    assert "<td data-inline-result>${inlineResult()}</td>" in frame and "data-inline-acts>${inlineActs()}</td>" in frame
    assert "seedFeed();\n  redrawInline();" in _slice(frame, "function stopSignal() {", "\n}")   # a slot answer redraws the held cells


def test_safety_sweep_b3_the_no_snapshot_page_reads_the_slot_and_redraws_its_list():
    frame = FRAME.read_text()
    assert "$('#main').innerHTML = noScansHTML(); watchRunPick();" in frame
    watch = _slice(frame, "const watchRunPick", "const runList")
    assert "if (LAN || runPickWatch) return;" in watch                  # loopback only, one reader at a time
    render = _slice(frame, "async function render(", "\n  route = ")
    assert "runPickWatch?.(); runPickWatch = null;" in render          # review N1: released on every render, re-armed by its page
    assert "readSlot({ lan: false }, () => { const rp = document.querySelector('.run-pick'); if (rp) rp.outerHTML = runList(); })" in watch
    assert "held = LAN || Boolean(heldWords(PAGE_CTX))" in frame and "${esc(runWord(r, held))}" in frame
