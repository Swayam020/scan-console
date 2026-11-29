"""SAFETY NEXT 205 (pen 29 Nov, SHOULD-1 of review 66edb7cf): Home's "This scan" panel (pages/home.js thisScan) is shown only for
an ended run (stopped or interrupted, not live). A stage still `running` there is one a dead engine left behind (no end written;
app/manager.py status reads the run interrupted); it said "running". Now it reads "interrupted", marked as a cut-short step,
holds kept (a Stop out / before the first slot read: the Stop's step word, as a stopped step), whatever the end state; the
panel's note names it. The real home.js runs in node on ui-3's harness (tests/test_uip_home_words_node.py)."""
import json
import re

import pytest
import test_uip_home_words_node as hw
from test_l98_js_modules_parse import needs_node

FEED = "const feed = { state: { run: { state: c.ends[0], started: 'start-r0', finished: 'end-r0' }, phase: { live: false, text: '' }, findings: [], notes: [], devices: new Map(), coverage: [] },"
OUT = "page.destroy();"   # review M2: a line ui-3's harness (7a7008f3) keeps; the panel line is printed last, before it


@pytest.fixture
def run_home(tmp_path_factory, monkeypatch):
    assert hw.HARNESS.count(FEED) == 1 and hw.HARNESS.count(OUT) == 1
    h = hw.HARNESS.replace(FEED, FEED.replace("notes: []", "notes: [{ kind: 'stopped', text: 'x' }], stages: c.stages || []"))
    h = h.replace(OUT, "const pan = host.innerHTML.match(/<aside class=\"hm-score hm-run\"[\\s\\S]*?<\\/aside>/);\n"
                       "console.log(JSON.stringify({ rows: pan ? [...pan[0].matchAll(/<li class=\"st-(\\w+)\"><span class=\"dot\"><\\/span><b>([^<]*)<\\/b><span>([^<]*)<\\/span>/g)].map((m) => [m[1], m[2], m[3]]) : null, panel: pan ? text(pan[0]) : null }));\n" + OUT)
    monkeypatch.setattr(hw, "HARNESS", h)
    return lambda **kw: hw._run(tmp_path_factory.mktemp("home"), **kw)   # one folder per page


STAGES = [{"name": "discover", "state": "done"}, {"name": "ports", "state": "running"}, {"name": "vulns", "state": "queued"}]


@needs_node
@pytest.mark.parametrize("end", ["interrupted", "stopped"])
def test_safety_next205_home_leftover_running_stage_reads_interrupted(run_home, end):
    out = run_home(ends=[end], stages=STAGES)
    rows = {b: (k, w) for k, b, w in out["rows"]}
    assert rows["Open ports"] == ("stopped", "interrupted"), out
    assert rows["Find devices"][0] == "done" and rows["Known vulnerabilities"] == ("queued", "not started")
    assert not any(w == "running" for _, _, w in out["rows"])
    assert "A step marked stopped or interrupted was cut short" in out["panel"], out["panel"]


@needs_node
@pytest.mark.parametrize("kw", [{"stopping": True}, {"slotPending": True}], ids=["stop-out", "before-first-slot-read"])
def test_safety_next205_home_leftover_stage_keeps_the_holds(run_home, kw):
    out = run_home(ends=["interrupted"], stages=STAGES, **kw)
    plain = run_home(ends=["interrupted"], stages=[{"name": "ports", "state": "stopped"}], **kw)
    held = {b: w for _, b, w in out["rows"]}["Open ports"]
    assert held == {b: w for _, b, w in plain["rows"]}["Open ports"] and held != "interrupted", (out, plain)


def test_safety_next205_home_source_pins():
    home = (hw.UI / "pages/home.js").read_text()
    assert "st.includes('running') ? 'interrupted'" in home and "cutInt = cutInt || w === 'interrupted';" in home
    assert re.search(r"\(w === 'stopped' \|\| w === 'interrupted'\) && words\(ctx\) \? words\(ctx\)\.step", home)


@needs_node
def test_safety_next205_home_note_names_interrupted_only_when_a_row_shows_it(run_home):
    """review N1: a running stage sharing a step with a stopped one reads 'stopped': the note then names no 'interrupted'."""
    out = run_home(ends=["interrupted"], stages=[{"name": "discover", "state": "done"}, {"name": "vulns", "state": "stopped"},
                                                 {"name": "analyse", "state": "running"}, {"name": "report", "state": "stopped"}])
    assert not any(w == "interrupted" for _, _, w in out["rows"]), out
    assert "A step marked stopped was cut short" in out["panel"], out["panel"]


@needs_node
def test_b10_a_combined_step_that_partly_ran_is_never_not_started(run_home):
    """b10 words review a8d69fe4 SHOULD-1: "What runs on each device" combines every unnamed stage; an engine that died after
    versions/web but before analyst leaves done + queued there: "partly done", never "not started". A wholly queued step stays
    "not started"."""
    out = run_home(ends=["interrupted"], stages=[{"name": "discover", "state": "done"}, {"name": "ports", "state": "done"},
                                                 {"name": "versions", "state": "done"}, {"name": "web", "state": "done"},
                                                 {"name": "analyst", "state": "queued"}, {"name": "vulns", "state": "queued"}])
    rows = {b: (k, w) for k, b, w in out["rows"]}
    assert rows["What runs on each device"][1] == "partly done" and rows["Known vulnerabilities"] == ("queued", "not started"), out
