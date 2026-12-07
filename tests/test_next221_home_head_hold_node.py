"""NEXT 221 (29 Nov home-spark-held review; pen 30 Nov: check whether N3-SOFAR-30N already holds it, pin it or fix it): in the
short checking window (the Stop slot not read yet: the band says "Checking…") Home's lede and headline figures hold as the rows
do. Already true on ee8952e6: the lede gives no match / known-exploited / possible figure and says they are not shown
(test_b10_lede_hold_node), and headline() says the fix count "so far" with no known-exploited sentence (k carries !H(),
review 067f10ef SHOULD-1; the so-far form, NEXT 232 N3). This pins the headline in that window, which no test rendered: real
pages/home.js in node on the lede-hold harness, with a plan of three fixes, two known-exploited (synthetic)."""
import json
import subprocess
from html import unescape

import pytest

import test_b10_lede_hold_node as lh
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

_LOG = "console.log(JSON.stringify({ krow:"
assert lh.HARNESS.count(_LOG) == 1
HARNESS = lh.HARNESS.replace(_LOG, "const hh = host.innerHTML.match(/<h1 class=\"hm-h\">([\\s\\S]*?)<\\/h1>/);\n"
                             "console.log(JSON.stringify({ h1: hh ? text(hh[1]) : null, krow:")
_NOTES = "notes: [], devices: new Map(), coverage: [] },"
assert HARNESS.count(_NOTES) == 1
# a run stopped by hand: its end note (stopNote()), as the feed gives it; the head must not say it before the slot is read
STOPPED = HARNESS.replace(_NOTES, "notes: [{ kind: 'stopped', text: 'The scan was stopped. The results are partial.' }], devices: new Map(), coverage: [] },")
# NEXT 325b: plan.js counts the kev fixes on the array (items.kevFixes / kevHeld) and gives the held sentence (heldWords)
# NEXT 641a r4: confirmedKev = True for confirmed-tier KEV (vs possible/banner-only which get kp count)
PLAN = ("export const buildPlan = () => Object.assign([{ kev: true, sure: true, kevfix: true, confirmedKev: true, devs: new Map() }, { kev: true, sure: true, kevfix: true, confirmedKev: true, devs: new Map() },"
        " { kev: false, sure: false, devs: new Map() }], { kevFixes: 2, kevHeld: 0, kevPossible: 0 });\n"   # NEXT 641a r5: home.js reads items.kevPossible
        f"export {{ heldWords }} from {json.dumps((UI / 'pages' / 'plan.js').as_uri())};\n")


def _run(tmp_path, harness=HARNESS, **kw):
    """test_ui_b10_home_kev_node._run with a plan of three fixes in place of its empty plan.js stub."""
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for f in ("pages/home.js", "pages/where.js", "catalog.js"):
        (root / f).write_text((UI / f).read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "pages/plan.js").write_text(PLAN)
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(harness)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps({**lh.RUN, **kw})],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_in_the_checking_window_the_headline_holds_its_figures(tmp_path):
    out = _run(tmp_path, slotPending=True)
    assert unescape(out["h1"]) == "Three fixes so far.", out                # so far, and no known-exploited sentence while held
    assert out["lede"].startswith("9 devices found so far. Known vulnerabilities: not shown while "), out   # exact: test_b10_lede_hold_node


@needs_node
def test_once_read_the_headline_gives_the_figures(tmp_path):
    out = _run(tmp_path)
    # NEXT 641a: the test stub has only confirmed KEV (sure=true), so no possible clause in output
    assert unescape(out["h1"]) == "Three fixes from this scan. Two are for flaws attackers already use.", out
    assert out["lede"].startswith("9 devices found. 15 confirmed or likely vulnerability matches; 2 known-exploited"), out


@needs_node
@pytest.mark.parametrize("kw, want", [(dict(stopping=True), "The scan is stopping."),
                                      (dict(slotFailed=True), "The scan did not confirm it stopped.")], ids=["stopping", "stop-failed"])
def test_under_a_stop_the_headline_is_the_stops_words(tmp_path, kw, want):
    assert unescape(_run(tmp_path, **kw)["h1"]) == want                     # review fa191c73 SHOULD-1: the exact head


@needs_node
def test_a_stopped_runs_end_note_waits_for_the_slot(tmp_path):
    # review fa191c73 SHOULD-2: before the first slot read the head and lede hold a stopped run's end note (sn under checking())
    held = _run(tmp_path, STOPPED, ends=["stopped"], slotPending=True)
    assert unescape(held["h1"]) == "Three fixes so far.", held
    assert "stopped" not in held["lede"] and "partial" not in held["lede"], held
    read = _run(tmp_path / "read", STOPPED, ends=["stopped"])
    assert unescape(read["h1"]) == "The scan was stopped.", read
    assert read["lede"].startswith("The results are partial. "), read
