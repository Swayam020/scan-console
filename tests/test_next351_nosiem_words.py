"""NEXT 351 (1 Dec, 336 review r0 #5): a SIEM read the site's settings leave out (siem none: the wazuh stage skipped with the
reason "site has no SIEM configured", area_words.CONFIGURED_OFF) is "not part of this scan", never a step that was skipped or
did not run: in the agent area's sentence (the console, through area_words._not_checked_reason), the
run page's Stages note and row chip (run.html + the app.js twin), the Live step strip (dash/atlas/main.js) and the analyst's
gap list. Every other skip keeps its words. The area WORD stays "not checked in this scan" (pen ruling (d)). RFC 5737 only."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import test_report_context as t                                                    # noqa: E402
from test_web_runs import DONE_ID, SEVEN, SITE, build, plant_run, stages_note  # noqa: E402

from scanengine import analyst                                                      # noqa: E402
import scanengine.area_words as aw                                                  # noqa: E402
from scanengine.area_words import (CONFIGURED_OFF, NOT_CHECKED, PLAIN_REASON, _not_checked_reason,  # noqa: E402
                                   coverage_words)
from scanengine.report_main import AREAS                                            # noqa: E402
from scanengine.run import StageState                                               # noqa: E402
from scanengine.site import load_site                                               # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
NO_SIEM = "site has no SIEM configured"
SENTENCE = CONFIGURED_OFF[NO_SIEM]
CHIP = "Not part of this scan"


def test_the_agent_area_sentence_is_the_configured_one():
    assert _not_checked_reason("done", "skipped", NO_SIEM) == SENTENCE
    assert _not_checked_reason("partial", "skipped", NO_SIEM) == SENTENCE
    # the whole reason only, and only a skip: anything else keeps its words
    assert _not_checked_reason("done", "skipped", NO_SIEM + "; x") == PLAIN_REASON["skipped"]
    assert _not_checked_reason("done", "failed", NO_SIEM) == PLAIN_REASON["failed"]
    assert _not_checked_reason("done", "skipped", "nxc not installed") == PLAIN_REASON["skipped"]
    assert _not_checked_reason("done", "skipped", "no analyst configured for this site") == PLAIN_REASON["skipped"]


def test_configured_off_is_one_test():
    assert aw.configured_off("skipped", NO_SIEM) is True
    assert aw.configured_off("skipped", NO_SIEM + " ") is False
    assert aw.configured_off("failed", NO_SIEM) is False
    assert aw.configured_off("skipped", None) is False and aw.configured_off("skipped", ["x"]) is False


def test_the_console_says_it():
    from app.feedview import _lan_coverage
    stages = {"wazuh": {"state": "skipped", "reason": NO_SIEM}, "discover": {"state": "done"}}
    cov = coverage_words("done", stages)
    lan = _lan_coverage(cov, "done")
    assert lan["agent"] == {"word": NOT_CHECKED, "reason": SENTENCE}            # (d): the word stays, the sentence changes
    # the report's page-2 area list has no agent row (report_main.AREAS; section 6 says no-SIEM in its own words, 336)
    assert "agent" not in {k for k, _ in AREAS}


# ---- the run page (run.html) and its live twin (app.js) ----

def _stages(**over):
    got = {name: StageState(state="done") for name in SEVEN}
    got.update(over)
    return got


def test_the_run_page_note_counts_it_apart(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, stages=_stages(wazuh=StageState(state="skipped", reason=NO_SIEM)))
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert stages_note(body) == "1 stage not part of this scan"
    row = re.search(r'<tr data-stage="wazuh">(.*?)</tr>', body, re.S).group(1)
    assert f'<span class="state">{CHIP}</span>' in row and "Skipped" not in row
    track = re.search(r'<li data-track-stage="wazuh".*?<span class="when">([^<]*)</span>', body, re.S)
    assert track and track.group(1) == CHIP


def test_the_run_page_with_both_kinds(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, stages=_stages(wazuh=StageState(state="skipped", reason=NO_SIEM),
                                                         smb=StageState(state="skipped", reason="nxc not installed")))
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert stages_note(body) == "1 stage skipped · 1 stage not part of this scan"
    smb = re.search(r'<tr data-stage="smb">(.*?)</tr>', body, re.S).group(1)
    assert '<span class="state">Skipped</span>' in smb                            # every other skip keeps "Skipped"


def test_a_head_match_is_still_skipped_on_the_run_page(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID, stages=_stages(wazuh=StageState(state="skipped", reason=NO_SIEM + "; x")))
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    assert stages_note(body) == "1 stage skipped"


def _js_list(src: str, name: str) -> list[str]:
    m = re.search(rf"const {name} = \[([^\]]*)\]", src)
    assert m, f"{name} not found"
    return [a or b for a, b in re.findall(r'"([^"]+)"|\'([^\']+)\'', m.group(1))]


def test_app_js_twin_holds_the_same_reasons_and_words():
    js = (ROOT / "app/static/app.js").read_text()
    assert sorted(_js_list(js, "CONFIGURED_OFF")) == sorted(CONFIGURED_OFF)
    assert f'const CONFIGURED_LABEL = "{CHIP}";' in js
    from app import views
    assert getattr(views, "CONFIGURED_LABEL", None) == CHIP
    # the label, the light and the note all read the one test
    assert "const offStage = (s) => s.state === \"skipped\" && CONFIGURED_OFF.includes(s.reason);" in js
    assert "stageLabel(stage)" in js and "STAGE_LABELS[stage.state] || stage.state;" not in js
    assert "not part of this scan`" in js
    assert 'all.filter((s) => s.state === "skipped" && !offStage(s))' in js


def test_the_atlas_strip_twin():
    js = (ROOT / "app/static/ui/dash/atlas/main.js").read_text()
    assert sorted(_js_list(js, "CONFIGURED_OFF")) == sorted(CONFIGURED_OFF)
    assert "st.state === 'skipped' ? (CONFIGURED_OFF.includes(st.reason) ? 'not part of this scan' : 'skipped')" in js


# ---- the analyst's gap list ----

def _facts(tmp_path, **over):
    stages = {n: StageState(state="done") for n in ("discover", "ports", "versions", "web", "wazuh", "vulns", "analyse")}
    stages["wazuh"] = StageState(state="skipped", reason=NO_SIEM)
    stages.update(over)
    t.make_site(tmp_path)
    run = t.plant(tmp_path, stages=stages, artefacts=dict(t.FULL))
    facts = analyst.build_facts(run, load_site(t.SITE, root=tmp_path), t.NOW)["facts"]
    return json.dumps([f["data"] for f in facts if f["kind"] == "gap"])


def test_the_analyst_gap_says_not_part_of_this_scan(tmp_path):
    gaps = _facts(tmp_path)
    assert "stage wazuh is not part of this scan: this site has no SIEM connected (an optional add-on), so its monitoring " \
           "was not read" in gaps
    assert "stage wazuh was skipped" not in gaps and NO_SIEM not in gaps


def test_another_skip_keeps_its_gap_words(tmp_path):
    gaps = _facts(tmp_path, web=StageState(state="skipped", reason="needs ports"))
    assert "stage web was skipped: needs ports" in gaps


# ---- r1 (pen 3 Dec): the new UI's "This scan" panel (pages/home.js), the product ----

from test_next205_home_dead_stage_node import run_home  # noqa: E402,F401  (ui-3's node harness, the real home.js)
from test_l98_js_modules_parse import needs_node        # noqa: E402

OFF = {"name": "wazuh", "state": "skipped", "reason": NO_SIEM}


def _rows(out):
    return {b: (k, w) for k, b, w in out["rows"]}


@needs_node
def test_r1_home_a_step_of_only_the_no_siem_stage_is_not_part_of_this_scan(run_home):  # noqa: F811
    out = run_home(ends=["stopped"], stages=[{"name": "discover", "state": "done"}, OFF, {"name": "vulns", "state": "stopped"}])
    assert _rows(out)["What runs on each device"] == ("skipped", "not part of this scan"), out


@needs_node
def test_r1_home_the_no_siem_stage_never_words_its_step(run_home):  # noqa: F811
    out = run_home(ends=["stopped"], stages=[{"name": "web", "state": "done"}, OFF, {"name": "vulns", "state": "stopped"}])
    assert _rows(out)["What runs on each device"] == ("done", "done"), out          # was "done" too: unchanged
    out = run_home(ends=["stopped"], stages=[{"name": "smb", "state": "skipped", "reason": "nxc not installed"}, OFF,
                                             {"name": "vulns", "state": "stopped"}])
    assert _rows(out)["What runs on each device"] == ("skipped", "skipped"), out    # another skip keeps its word
    out = run_home(ends=["stopped"], stages=[dict(OFF, reason=NO_SIEM + "; x"), {"name": "vulns", "state": "stopped"}])
    assert _rows(out)["What runs on each device"] == ("skipped", "skipped"), out    # a head match is no key


def test_r1_home_twin_holds_the_same_reasons():
    js = (ROOT / "app/static/ui/pages/home.js").read_text()
    assert sorted(_js_list(js, "CONFIGURED_OFF")) == sorted(CONFIGURED_OFF)
    assert "const offStage = (x) => x.state === 'skipped' && CONFIGURED_OFF.includes(x.reason);" in js
