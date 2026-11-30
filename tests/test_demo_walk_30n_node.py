"""Demo walk 30 Nov (ui-1's walk, the pen's triage): items 13, 10, 1, 9, 12 and 2, on synthetic data only (192.0.2.x).
(13) Devices: a Worst cell is never blank: a checked device with no level says its legend bucket's word ("Nothing found", or
     "Possible matches: check first"), a device not checked says the "Was it checked?" row it is counted under.
(10) the live band's step line ("step 3 of 12 · this step about 40% (estimate)") was cut mid-word at 1366: "step k of n" shows whole,
     the step's estimate is the line's tooltip.
(1)  History: a compare with a scan whose devices were never listed shows dashes plus the reason, never "0 new / 0 gone".
(9)  Live's card: the lone dash on a stopped or failed scan carries its reason under it (test_uip_a3_one_stop_source_node runs it).
(12) History's chart with one scan: one bar at most 88 px wide, never a full-width block.
(2)  Home's subtitle while a scan runs says the end word as the previous scan's, never "which was stopped" next to "Scanning now"."""
from pathlib import Path

import test_ui_b9_carryover_node as co
from test_l98_js_modules_parse import needs_node

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"

WORST = r"""
const [, , root] = process.argv;
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
const D = await import(root + '/pages/devices.js');
const ui = { esc: (x) => String(x) };
const mk = (level) => ({ level, sure: true });
const cases = { none: { st: 'done', mk: mk('none'), v: { possible: [] } }, possible: { st: 'done', mk: mk('none'), v: { possible: [{ cve: 'CVE-2026-0001' }] } },
                'not-checked': { st: 'not-checked', mk: mk('none'), v: { possible: [] } }, checking: { st: 'checking', mk: mk('none'), v: { possible: [] } },
                fragile: { st: 'fragile', mk: mk('none'), v: { possible: [] } } };
const out = {}; for (const [k, r] of Object.entries(cases)) out[k] = D.view.worstWord(r, { model: M, ui });
console.log(JSON.stringify(out));
"""


@needs_node
def test_item13_a_worst_cell_is_never_blank_and_says_the_legends_word(tmp_path):
    out = co._node(tmp_path, WORST, UI.as_uri())
    assert out == {"none": '<span class="sev none">Nothing found</span>',
                   "possible": '<span class="sev possible">Possible matches: check first</span>',
                   "not-checked": '<span class="muted">Not checked</span>', "checking": '<span class="muted">Being checked</span>',
                   "fragile": '<span class="muted">Left alone on purpose</span>'}, out
    js = (UI / "pages" / "devices.js").read_text()
    assert "${named ? '<div class=\"conf\">from a finding</div>' : ''}` : view.worstWord({ v, st, mk }, { model, ui })}</td>" in js
    assert "const LV_WORD = lvWord(model);" in js                     # the legend and the row read one word list


def test_item10_the_live_band_shows_step_k_of_n_whole_and_the_estimate_as_its_tooltip():
    js = (UI / "frame.js").read_text()
    assert "const pe = $('#status-pct'); pe.title = !done && ph.total ? pe.textContent : '';" in js
    assert ("if (!done && ph.total) pe.innerHTML = `<span class=\"st-n\">step ${esc(String(ph.step))} of ${esc(String(ph.total))}</span>"
            "${s.step ? `<span class=\"st-x\"> · ${esc(s.step)}</span>` : ''}`;") in js
    css = (UI / "css" / "app.css").read_text()
    assert ".top .status.live #status-pct .st-x { display: none; }" in css
    # review 3ed5f4d6 10-S1: the title is cleared before every early return (the held "Stopping…" band), set again only live with a total
    i = js.index("function updateStatus() {"); head = js[i:js.index("$('#status').classList.toggle('done', done);", i)]
    assert "$('#status-pct').title = ''; $('#status-pct').removeAttribute('aria-label');" in head
    assert "if (pe.title) pe.setAttribute('aria-label', pe.title);" in js


def test_item1_a_compare_with_no_device_list_says_dashes_and_why():
    js = (UI / "pages" / "history.js").read_text()
    assert "const noDevs = [[a, ra], [b, rb]].find(([x]) => x.t.devices == null);" in js
    assert "const devs = noDevs ? `${dashBig('devices new')}${dashBig('devices gone')}`" in js
    assert "Devices are not compared: the ${esc((END[noDevs[1].state] || noDevs[1].state).toLowerCase())} scan of ${esc(fmtTime(noDevs[1].started))} did not check for devices." in js
    assert "a.t.devices == null && b.t.devices == null ? '<p class=\"quiet\">Devices are not compared: neither scan checked for devices.</p>'" in js
    assert js.count("${devWhy}") == 2                                   # both returns: unchecked vulns and the full compare


def test_item9_the_dash_carries_its_reason_in_the_empty_states_style():
    css = (UI / "dash" / "atlas" / "style.css").read_text()
    assert ".at-big.nc .at-why {" in css and ".at-big.nc { display: grid; gap: 6px; white-space: normal; }" in css
    js = (UI / "dash" / "atlas" / "main.js").read_text()
    assert "set(hud.sub, dash ? '' : esc(isLive ?" in js                 # said once, under the dash
    assert "if (gateText.textContent !== word) { gateText.textContent = word; delete gateText.dataset.h; }" in js


def test_item12_one_scan_is_one_bar_at_a_sane_width():
    css = (UI / "pages" / "history.css").read_text()
    assert ".pg-history .hi-col { flex: 1 1 0; min-width: 44px; max-width: 88px; height: 100%;" in css
    assert ".pg-history .hi-ghost .hi-col { max-width: none; }" in css     # review 12-N1: the empty-state ghost keeps its width


HOME = r"""
const [, , src] = process.argv;
const out = {};
for (const [name, live, ends, going = []] of [['running, last stopped', true, ['stopped']], ['running, last done', true, ['done']],
                                  ['running, mixed', true, ['stopped', 'done']], ['ended, last stopped', false, ['stopped']], ['ended, done', false, ['done']],
                                  ['shown run ended, its site running', false, ['stopped'], [0]], ['two sites, one running', false, ['stopped', 'stopped'], [1]]]) {
  const feed = { state: { phase: { live } } }, H = () => false, anyHeld = () => false, finished = (s) => [{ state: s.e }];
  const sites = ends.map((e, i) => ({ e, going: going.includes(i) })), liveRun = (x) => (x.going ? { state: 'running' } : null);
  out[name] = eval(src + "\nfromHead();");   // the shipped block (home.js, read by the test), run over the stubs above
}
console.log(JSON.stringify(out));
"""


@needs_node
def test_item2_home_says_the_previous_scan_while_a_scan_runs(tmp_path):
    js = (UI / "pages" / "home.js").read_text()
    i = js.index("  const SINCE = {"); j = js.index("  const fromEach = ")
    block = js[i:j]
    assert "const lastEnds" in block and "const PREV" in block and "const fromHead" in block, block
    out = co._node(tmp_path, HOME, block)
    assert out == {"running, last stopped": "from its latest scan (the previous scan was stopped).",
                   "running, last done": "from its latest scan.", "running, mixed": "from its latest scan.",
                   "ended, last stopped": "from its latest scan, which was stopped.",
                   "ended, done": "from its latest finished scan.",
                   "shown run ended, its site running": "from its latest scan (the previous scan was stopped).",   # review 3ed5f4d6 2-S1
                   "two sites, one running": "from its latest scan."}, out                                       # 2-N1: one network only
    assert not any("which was stopped" in v for k, v in out.items() if "running" in k), out
