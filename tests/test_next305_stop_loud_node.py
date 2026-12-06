"""NEXT 305 (STOP-LOUD-30N, Swayam 30 Nov 22:22, "Keep Yes, make it loud"): his top-bar Stop at ~22:15 sent nothing: the confirm
was opened and "Yes, stop it" likely never pressed, and nothing said so while the scan ran on. The two-click Stop stays; while the
confirm is open the top bar says "Not stopped yet" (beside the live status, never in place of it; shown in capitals), cleared on Yes,
Keep scanning, Escape, and when the run is no longer live. The confirm is bigger and red, Yes first and dominant (capitals) but NOT
focused: K1 stands (pen 30 Nov: focus stays on "Keep scanning"). Same send path: still exactly one POST per Yes.

The real app/static_analyst/scan/uistop.js runs in node on item 31 b's DOM stub; the band is frame.js's own NEXT 305 block, lifted
between its markers and run against that DOM (its `$` finds the band element)."""
import json
import re
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_item31b_stop_note_by_hand_once_node import HARNESS as H31B
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

REPO = Path(__file__).resolve().parents[1]
UISTOP = REPO / "app" / "static_analyst" / "scan" / "uistop.js"
FRAME = REPO / "app" / "static" / "ui" / "frame.js"
UIHTML = REPO / "app" / "templates" / "ui.html"
CSS = REPO / "app" / "static" / "ui" / "css" / "app.css"
BAND_OPEN, BAND_CLOSE = "// NEXT 305 band {", "// } NEXT 305 band"

TAIL = r"""
const band = new El('b', { id: 'status-unsent', hidden: '' });
globalThis.$ = (sel) => (sel === '#status-unsent' ? band : null);
let stoppingNow = false;
globalThis.stopping = () => stoppingNow;              // frame.js's own stopping() reads the Stop's lines; the case sets it
const { stopAsking, paintUnsent } = eval(`(() => { ${bandSrc}; return { stopAsking, paintUnsent }; })()`);
globalThis.__posts = [];
const { mount } = await import(root + '/uistop.js');
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
state = { here: true, site: 'lab', run_id: 'r1', phase: 'running', stopping: false, stop_failed: false };   // the stub's own `state`
let live = true;
const stop = mount({ before: (b) => { globalThis.__box = b; } }, { site: 'lab', runId: 'r1', token: 't', live: () => live });
const box = globalThis.__box, q = (s) => box.querySelector(s);
await flush();
const out = [];
for (const s of JSON.parse(stepsJson)) {
  if (s === 'open') q('[data-stop-open]').click();
  if (s === 'keep') q('[data-stop-keep]').click();
  if (s === 'escape') for (const f of q('[data-stop-confirm]').listeners.keydown || []) f({ key: 'Escape', preventDefault() {}, stopPropagation() {} });
  if (s === 'yes') q('[data-stop-yes]').click();
  if (s === 'ends') live = false;
  if (s === 'stopping') stoppingNow = true;
  await flush();
  paintUnsent();                           // the frame's MutationObserver runs updateStatus on every hidden change of the box
  const f = globalThis.__focused;
  out.push({ step: s, band: !band.hidden, open: !q('[data-stop-confirm]').hidden, posts: globalThis.__posts.length,
             focus: f ? [...f.attrs.keys()].find((k) => k.startsWith('data-stop-')) || f.tag : null });
}
stop.destroy();
console.log(JSON.stringify(out));
"""


def _band_src():
    js = FRAME.read_text()
    assert js.count(BAND_OPEN) == 1 and js.count(BAND_CLOSE) == 1, "frame.js has no NEXT 305 band block"
    return js[js.index(BAND_OPEN):js.index(BAND_CLOSE)]


def _run(tmp_path, steps):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "scan"
    root.mkdir(parents=True)
    src = UISTOP.read_text()
    assert src.count("from '/static/ui/net.js';") == 1
    (root / "uistop.js").write_text(src.replace("from '/static/ui/net.js';", "from './net.js';"))
    (root / "net.js").write_text("export const getJSON = (u) => globalThis.__get(u);\n"
                                 "export const postAnswer = async (u, b) => { globalThis.__posts.push([u, b]); return { status: 202, json: { status: 'stopping' } }; };\n")
    (root / "package.json").write_text('{"type":"module"}')
    head = H31B[:H31B.index("const { mount } = await import(root + '/uistop.js');")]
    head = head.replace("const [, , root, stepsJson] = process.argv;", "const [, , root, stepsJson, bandSrc] = process.argv;")
    head = head.replace("  focus() {} before() {} remove() {}", "  focus() { globalThis.__focused = this; } before() {} remove() {}\n  contains(e) { return this === e || this.all().includes(e); }")
    head = head.replace("globalThis.document = { createElement: (t) => new El(t) };",
                        "globalThis.document = { createElement: (t) => new El(t), activeElement: null, getElementById: () => null,\n"
                        "  querySelector: (sel) => (sel === '.ui-stop [data-stop-confirm]' && globalThis.__box ? globalThis.__box.querySelector('[data-stop-confirm]') : null) };")
    assert "bandSrc" in head and "__focused" in head and "querySelector: (sel)" in head
    (tmp_path / "h.mjs").write_text(head + TAIL)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(steps), _band_src()],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
@pytest.mark.parametrize("close", ["keep", "escape"])
def test_the_band_says_not_stopped_yet_while_the_confirm_is_open_and_clears_on_keep_and_escape(tmp_path, close):
    opened, closed = _run(tmp_path, ["open", close])
    assert opened["open"] and opened["band"] and opened["posts"] == 0
    assert opened["focus"] == "data-stop-keep"                          # K1 unchanged: never on Yes
    assert not closed["open"] and not closed["band"] and closed["posts"] == 0


@needs_node
def test_yes_clears_the_band_and_sends_exactly_one_post(tmp_path):
    opened, yes, again = _run(tmp_path, ["open", "yes", "yes"])
    assert opened["band"] and opened["focus"] == "data-stop-keep"
    assert not yes["band"] and not yes["open"] and yes["posts"] == 1
    assert again["posts"] == 1                                           # one click, one POST, never resent


@needs_node
def test_decide_night_the_band_follows_the_confirm_not_the_feeds_live_flag(tmp_path):
    """DECIDE-NIGHT-30N (5): an open confirm always has its band, even when the feed says not live (a first feed read that failed)."""
    opened, ended = _run(tmp_path, ["open", "ends"])
    assert opened["band"] and ended["open"] and ended["band"]
    (idle,) = _run(tmp_path / "idle", ["look"])                          # a live run, the confirm closed: no band
    assert not idle["open"] and not idle["band"]


@needs_node
def test_decide_night_the_band_hides_while_a_stop_is_already_out(tmp_path):
    """DECIDE-NIGHT-30N (4): another console's stop is out ("Stopping…" is the status): no "Not stopped yet" beside it."""
    opened, out = _run(tmp_path, ["open", "stopping"])
    assert opened["band"] and out["open"] and not out["band"]


def test_the_band_element_sits_beside_the_status_and_is_painted_before_any_early_return():
    html = UIHTML.read_text()
    row = html[html.index('<div class="status-row">'):html.index("</div>", html.index('<div class="status-row">'))]
    assert '<b id="status-text">' in row and '<span id="status-unsent" class="unsent" hidden>Not stopped yet</span>' in row
    js = FRAME.read_text()
    upd = js[js.index("function updateStatus() {"):]
    upd = upd[:upd.index("\n}\n")]
    first_return = upd.index("return;")
    assert upd.index("paintUnsent();") < first_return                  # every path of the band writer paints it
    assert js.count("$('#status-text').innerHTML") == 4                 # the band never writes the status text (4-writer pin)
    band = _band_src()
    assert "const stopAsking = () => { const c = document.querySelector('.ui-stop [data-stop-confirm]'); return Boolean(c && !c.hidden); };" in band
    assert "const paintUnsent = () => { const u = $('#status-unsent'); if (u) u.hidden = !(stopAsking() && !stopping()); };" in band


def test_the_confirm_is_loud_yes_first_and_dominant_and_keep_keeps_the_focus():
    src = UISTOP.read_text()
    pop = src[src.index("data-stop-confirm"):src.index("</div>\n  </div>", src.index("data-stop-confirm"))]
    assert '<div class="ui-stop-pop loud" data-stop-confirm role="dialog" aria-label="Stop this scan" hidden>' in src
    assert pop.index("data-stop-yes") < pop.index("data-stop-keep")
    assert '<button class="btn danger stop-yes" type="button" data-stop-yes>Yes, stop it</button>' in pop
    assert '<button class="btn small" type="button" data-stop-keep>Keep scanning</button>' in pop
    css = re.sub(r"/\*.*?\*/", "", CSS.read_text(), flags=re.S)
    assert ".ui-stop-pop.loud .stop-yes {" in css and "text-transform: uppercase" in css[css.index(".ui-stop-pop.loud .stop-yes {"):].split("}")[0]
    loud = css[css.index(".ui-stop-pop.loud {"):].split("}")[0]
    assert "var(--bad)" in loud and "max-width" not in loud            # its 480px is wide-screen only (review d508a441 #3)
    unsent = css[css.index(".status-row .unsent {"):].split("}")[0]
    assert "text-transform: uppercase" in unsent and "var(--bad)" in unsent


def test_review_d508a441_hidden_wins_over_every_status_row_span_rule_and_the_narrow_layout_is_kept():
    """Review d508a441 #1: `.top .status.live .status-row > span { display: block }` (0,4,1) beat `.status-row .unsent[hidden]`
    (0,3,0) and drew the band on every live run. The hidden rule is !important now, and it is the only rule that sets display on the
    band with !important (so nothing can bring a hidden band back). #3: the widening and the box's 480px are wide-screen only."""
    css = re.sub(r"/\*.*?\*/", "", CSS.read_text(), flags=re.S)
    assert ".status-row .unsent[hidden] { display: none !important; }" in css
    rules = re.findall(r"([^{}]+)\{([^{}]*)\}", css)
    for sel, body in rules:
        if "display" in body and "!important" in body and ("unsent" in sel or "status-row" in sel):
            assert sel.strip() == ".status-row .unsent[hidden]", sel
    # review c5438d27 N1: no !important display rule may match the status row's spans at all (a rival would beat line 450), and
    # every rule naming the band with a display other than none matches it shown only
    for sel, body in rules:
        for one in sel.split(","):
            one = one.strip()
            if "display" in body and "!important" in body and re.search(r"\bspan\b|status-row|unsent|#status\b|\.status\b", one):
                assert one == ".status-row .unsent[hidden]", one
            shows = re.search(r"display:\s*([a-z-]+)", body)
            if "unsent" in one and shows and shows.group(1) != "none":
                assert one.endswith(":not([hidden])") or ":not([hidden])" in one.split("unsent", 1)[1], one
    # review c5438d27 N2: the live two-column layout while the band shows
    assert ".top .status.live .status-row:has(> .unsent:not([hidden])) { display: grid; grid-template-columns: minmax(0, 1fr) auto;" in css
    assert "@media (min-width: 861px) { .ui-stop-pop.loud { max-width: 480px; } }" in css
    assert "@media (min-width: 861px) { .top .status.live:has(.unsent:not([hidden])) { flex-basis: 340px; max-width: 360px; } }" in css
    assert ".top .status.live .status-row > span.unsent:not([hidden]) {" in css
    # r3 render: below 1280px `.top .status:not(.live) .status-row > span { display: none }` hid a shown band (confirm open, feed not live)
    assert "@media (max-width: 1280px) { .top .status:not(.live) .status-row > span.unsent:not([hidden]) { display: inline-block; } }" in css
    assert css.index("span.unsent:not([hidden]) { display: inline-block; }") > css.index(".top .status:not(.live) .status-row > span { display: none; }")
