"""The full report (Feature A): the analyst and the report run as the last two stages of a scan.

After the deterministic `analyse`, the engine itself runs `analyst` (only for a site with an
analyst block and without --no-analyst) and then `report`, recording both in run.json like any
other stage, so the run page shows them live and Stop works between them. Either can fail without
the run failing: the deterministic findings are the record. No network: the analyst and the
printer are fakes, and the one real report render has no Chrome to call.

The page the run writes is also where the SITE's accepted risks appear (M7 Task 14): the site's
`exceptions.yml` annotates section 2 — a date, a decision, one count line — and a line of that file
the loader could not read is stated in the same block as this run's malformed rules. An exception
annotates and never removes: the findings this run found are the record either way, so both of those
tests read the whole section, between the §2 heading and the CVE section that follows it.
"""
import json
import shutil
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from helpers import FakeGuard, make_ctx
from scanengine import analyst, pipeline, report
from scanengine.analyst_validate import AnalystError
from scanengine.pipeline import run_pipeline
from scanengine.run import RunState, StageState
from scanengine.stages import StageResult

CONFIG = Path(__file__).resolve().parents[1] / "config"
WITH_ANALYST = SimpleNamespace(name="lab", analyst=SimpleNamespace(model="m"))
NO_ANALYST = SimpleNamespace(name="lab", analyst=None)


def new_state(stages=("discover",), post=("analyse", "analyst", "report"), gaps=()):
    return RunState(id="20261112_145000", range="192.0.2.0/29", profile="quick",
                    started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6", privileged=False,
                    stages={s: StageState() for s in [*stages, *post]},
                    pre_run_gaps=list(gaps))


def setup(tmp_path):
    run = tmp_path / "20261112_145000"
    run.mkdir()
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")   # make_ctx uses run_dir as config_dir
    return run


def ok(ctx):
    return StageResult("done")


class Post:
    """Fake analyst and report: each records the run.json it saw when it was called."""

    def __init__(self, monkeypatch, analyst_fn=None, report_fn=None):
        self.calls: list[tuple[str, dict]] = []

        def fake_analyst(run_dir, site, now):
            self.calls.append(("analyst", json.loads((run_dir / "run.json").read_text())))
            if analyst_fn:
                return analyst_fn(run_dir)
            return {"summary": [{"text": "x", "cites": ["F:a"]}], "chains": [], "priorities": [],
                    "gaps": [], "rule_proposals": [], "dropped": [{"section": "summary"}]}

        def fake_report(run_dir, site, now, chrome=None):
            self.calls.append(("report", json.loads((run_dir / "run.json").read_text())))
            if report_fn:
                return report_fn(run_dir)
            return run_dir / "report.html", run_dir / "report.pdf"

        monkeypatch.setattr(analyst, "run_analyst", fake_analyst)
        monkeypatch.setattr(report, "generate", fake_report)


def ctx_for(run, site=WITH_ANALYST, use_analyst=True, guard=None):
    ctx = make_ctx(run, guard)
    ctx.site, ctx.analyst = site, use_analyst
    return ctx


def test_analyst_then_report_run_after_analyse_and_are_recorded(tmp_path, monkeypatch):
    run = setup(tmp_path)
    post = Post(monkeypatch)
    state = run_pipeline(new_state(), ctx_for(run), {}, {"discover": ok})
    assert [name for name, _ in post.calls] == ["analyst", "report"]
    seen = post.calls[0][1]
    # never before analyse is done, and the run page sees the analyst stage running
    assert seen["stages"]["analyse"]["state"] == "done" and (run / "inventory.json").exists()
    assert seen["stages"]["analyst"]["state"] == "running" and seen["state"] == "running"
    assert post.calls[1][1]["stages"]["analyst"]["state"] == "done"
    saved = json.loads((run / "run.json").read_text())
    assert [saved["stages"][s]["state"] for s in ("analyse", "analyst", "report")] == ["done"] * 3
    assert saved["stages"]["analyst"]["counts"] == {"notes": 1, "dropped": 1}
    assert saved["stages"]["report"]["started"] and saved["stages"]["report"]["finished"]
    assert state.state == "done" and list(saved["stages"])[-2:] == ["analyst", "report"]
    assert (run / "analyst.status").read_text() == "done"      # the run page's analyst panel agrees


def test_a_site_without_an_analyst_skips_it_and_still_reports(tmp_path, monkeypatch):
    run = setup(tmp_path)
    post = Post(monkeypatch)
    state = run_pipeline(new_state(), ctx_for(run, site=NO_ANALYST), {}, {"discover": ok})
    assert [name for name, _ in post.calls] == ["report"]
    assert state.stages["analyst"].state == "skipped"
    assert state.stages["analyst"].reason == "no analyst configured for this site"
    assert state.stages["report"].state == "done" and state.state == "done"
    assert not (run / "analyst.status").exists()


def test_no_analyst_flag_skips_it_with_its_own_reason(tmp_path, monkeypatch):
    run = setup(tmp_path)
    post = Post(monkeypatch)
    state = run_pipeline(new_state(), ctx_for(run, use_analyst=False), {}, {"discover": ok})
    assert [name for name, _ in post.calls] == ["report"]
    assert state.stages["analyst"].state == "skipped"
    assert "turned off for this run" in state.stages["analyst"].reason


def test_an_analyst_failure_fails_its_stage_only(tmp_path, monkeypatch):
    run = setup(tmp_path)

    def unreachable(run_dir):
        raise AnalystError("the model did not answer at http://198.51.100.20:8888/v1: timed out")

    post = Post(monkeypatch, analyst_fn=unreachable)
    state = run_pipeline(new_state(), ctx_for(run), {}, {"discover": ok})
    assert state.stages["analyst"].state == "failed"
    assert state.stages["analyst"].reason.startswith("the model did not answer")
    assert state.stages["report"].state == "done" and state.state == "done"
    assert [name for name, _ in post.calls] == ["analyst", "report"]
    assert (run / "analyst.status").read_text().startswith("failed: the model did not answer")


def test_an_unexpected_analyst_crash_is_a_failed_stage_too(tmp_path, monkeypatch):
    run = setup(tmp_path)

    def crash(run_dir):
        raise KeyError("facts")

    Post(monkeypatch, analyst_fn=crash)
    state = run_pipeline(new_state(), ctx_for(run), {}, {"discover": ok})
    assert state.stages["analyst"].state == "failed" and "KeyError" in state.stages["analyst"].reason
    assert state.state == "done"


def test_no_chrome_fails_the_report_stage_but_the_page_is_written(tmp_path, monkeypatch):
    """The real report.generate, with no browser on this machine: the page is still written."""
    run = setup(tmp_path)
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    monkeypatch.setattr(analyst, "run_analyst", lambda *a: pytest.fail("no analyst configured"))
    state = run_pipeline(new_state(), ctx_for(run, site=None), {}, {"discover": ok})
    assert state.stages["report"].state == "failed"
    assert state.stages["report"].reason == report.NO_CHROME
    assert (run / "report.html").is_file() and state.state == "done"


def test_the_report_the_run_writes_names_the_gaps_it_carried(tmp_path, monkeypatch):
    """M7 Task 10, end to end: a run started past the doctor's gaps carries them in run.json, and the
    page the report stage writes for itself — the deliverable — repeats every one of them by name
    inside section 7, beside the stages that ran, and does not claim a check it never recorded."""
    from test_report_context import GAP_FIX_NO_SITE, GAP_SENTENCE, GAPS
    run = setup(tmp_path)
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    monkeypatch.setattr(analyst, "run_analyst", lambda *a: pytest.fail("no analyst configured"))
    run_pipeline(new_state(gaps=GAPS), ctx_for(run, site=None), {}, {"discover": ok})
    assert json.loads((run / "run.json").read_text())["pre_run_gaps"] == GAPS
    page = (run / "report.html").read_text(encoding="utf-8")
    # The v2 main report (C4a) prints section 7 as its method page: the slice is that page's own
    # <section>, from its opening tag to its close (the analyst page, if any, comes after it).
    start = page.index('<section class="page" id="method">')
    end = page.index("</section>", start)
    method = " ".join(page[start:end].split())
    assert " ".join(GAP_SENTENCE.split()) in method
    # the sentence saying where the fixes are, in the page the run wrote: this run's record has no
    # site, so the command the operator can paste names the placeholder, not a host
    assert " ".join(GAP_FIX_NO_SITE.split()) in method
    annex = (run / "annex.html").read_text(encoding="utf-8")         # r7d: each gap is named in the loopback annex (J)
    for gap in GAPS:
        # NEXT 393 r2: through no_paths, so the templates gap names no tree on the scanner
        assert gap not in method and report.no_paths(gap) in annex, gap
    assert "~/nuclei-templates" not in annex and report.PATH_SCRUBBED in annex
    assert "This run recorded no pre-run host check" not in method   # it recorded one, gaps and all


def test_the_page_the_run_writes_marks_what_the_site_accepted(tmp_path, lab_site):
    """M7 Task 14, the deliverable: this site's own `exceptions.yml` annotates section 2 of the page
    the report writes for itself — the date beside the devices it excepted, the decision under the
    action the run still asks for, the one count line above the cards — inside §2's own bounds, and
    takes no finding out of the section."""
    from test_report_context import (EXC_ACCEPTED, EXC_COUNT_LINE, EXC_UNTIL_TEXT, SITE,
                                     accept_both_hosts, exc_run)
    accept_both_hosts(tmp_path / SITE)
    html = rendered(exc_run(tmp_path), lab_site)
    body = " ".join(page_section(html, "findings").split())   # §2 is the v2 findings page (C4a)
    for text in (EXC_UNTIL_TEXT, EXC_ACCEPTED, EXC_COUNT_LINE):
        assert text in body, text
    assert html.count('<tr class="finding') == 2             # both findings are still listed


def test_the_page_the_run_writes_states_an_exception_line_it_could_not_read(tmp_path, lab_site):
    """The site's file is a different document from this run's rules, and a reader of the deliverable
    has to be told that a line of it would not read in the same place they are told a rule did not
    run — and neither may cost a finding, nor a word of the run's own figures."""
    from test_report_context import (EXC_NOT_SIGNED, EXC_PROBLEM, EXC_PROBLEM_HEADING, RULE_ERRORS,
                                     SITE, exc_run, plant_exceptions)
    plant_exceptions(tmp_path / SITE, EXC_NOT_SIGNED)         # an acceptance nobody signed
    html = rendered(exc_run(tmp_path), lab_site)
    body = " ".join(page_section(html, "findings").split())   # §2 is the v2 findings page (C4a)
    assert EXC_PROBLEM_HEADING in body and EXC_PROBLEM in body
    assert "1 rule could not be read" in body and RULE_ERRORS[0] not in body   # r7d: counted; Appendix J names it
    assert html.count('<tr class="finding') == 2
    assert "are accepted for a date" not in body              # nothing to count, so no line


def test_a_stop_before_the_analyst_marks_both_stopped(tmp_path, monkeypatch):
    run = setup(tmp_path)
    guard = FakeGuard(run)
    post = Post(monkeypatch)

    def stopping(ctx):
        guard.stopped = True
        return StageResult("done")

    state = run_pipeline(new_state(), ctx_for(run, guard=guard), {}, {"discover": stopping})
    assert post.calls == []
    assert state.stages["analyst"].state == state.stages["report"].state == "stopped"
    assert state.state == "stopped"


def test_a_stop_while_the_analyst_works_stops_it_without_waiting_for_the_model(tmp_path, monkeypatch):
    run = setup(tmp_path)
    guard = FakeGuard(run)
    release, working = threading.Event(), threading.Event()

    def slow(run_dir):
        working.set()                               # the analyst is at work: now the Stop comes
        release.wait(30)                            # a model taking minutes
        return {"summary": [], "chains": [], "priorities": [], "gaps": [], "rule_proposals": [],
                "dropped": []}

    post = Post(monkeypatch, analyst_fn=slow)
    # NEXT 246 (pen 30 Nov): the Stop lands once the analyst is working, never on a fixed 0.3 s timer: under a loaded suite the
    # pipeline could still be before the analyst at 0.3 s, so the stop came first and the analyst was never called (calls == [])
    threading.Thread(target=lambda: working.wait(30) and setattr(guard, "stopped", True), daemon=True).start()
    began = time.monotonic()
    state = run_pipeline(new_state(), ctx_for(run, guard=guard), {}, {"discover": ok})
    release.set()
    assert time.monotonic() - began < 10
    assert state.stages["analyst"].state == "stopped" and state.stages["report"].state == "stopped"
    assert [name for name, _ in post.calls] == ["analyst"] and state.state == "stopped"


def test_a_failed_analyse_skips_the_analyst_and_the_report(tmp_path, monkeypatch):
    run = setup(tmp_path)
    post = Post(monkeypatch)
    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: (_ for _ in ()).throw(ValueError("x")))
    state = run_pipeline(new_state(), ctx_for(run), {}, {"discover": ok})
    assert post.calls == []
    assert state.stages["analyst"].state == state.stages["report"].state == "skipped"
    assert state.stages["analyst"].reason == "needs analyse"


def test_a_run_state_without_the_two_stages_runs_neither(tmp_path, monkeypatch):
    """An older caller that records only analyse gets exactly what it had."""
    run = setup(tmp_path)
    post = Post(monkeypatch)
    state = run_pipeline(new_state(post=("analyse",)), ctx_for(run), {}, {"discover": ok})
    assert post.calls == [] and set(state.stages) == {"discover", "analyse"}


# --- scan run --no-analyst ------------------------------------------------------------------------

def test_scan_run_records_the_two_stages_and_hands_the_site_to_them(tmp_path, monkeypatch):
    from scanengine import cli
    from test_cli import approve, run_args, stub_pipeline, use_site
    site = use_site(tmp_path, monkeypatch)
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert list(seen["state"].stages)[-3:] == ["analyse", "analyst", "report"]
    assert seen["ctx"].site.name == site.name and seen["ctx"].analyst is True


def test_scan_run_no_analyst_turns_it_off(tmp_path, monkeypatch):
    from scanengine import cli
    from test_cli import approve, run_args, stub_pipeline, use_site
    approve(use_site(tmp_path, monkeypatch))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args("--no-analyst")) == 0
    assert seen["ctx"].analyst is False and "analyst" in seen["state"].stages


# --- the report's section 8 -----------------------------------------------------------------------

FOOTNOTE = ("Automated analysis, checked against this scan's data; the findings in sections "
            "1–7 are the record.")
NOTES = {"meta": {"run_id": "20261112_140000", "model": "secret/model-name",
                  "generated": "2026-11-13 14:30 IST"},
         "summary": [{"text": "Fix SMB signing on the file server first.", "cites": ["F:smb-unsigned"]}],
         "chains": [{"title": "Unsigned SMB on an unmonitored host",
                     "text": "The host has no agent and accepts unsigned SMB.",
                     "cites": ["F:smb-unsigned", "D:192.0.2.9"]}],
         "priorities": [{"finding": "F:smb-unsigned", "rank": 1, "title": "SMB signing not required",
                         "why": "Relay risk.", "first_step": "Require signing.",
                         "cites": ["F:smb-unsigned"]},
                        {"finding": "F:web-panel", "rank": None, "title": "Web panel exposed",
                         "note": "not ranked by the analyst", "cites": ["F:web-panel"]}],
         "gaps": [{"text": "The fragile host was never probed.", "cites": ["G:1"]}],
         "rule_proposals": [{"rule": {"id": "ssh-and-rdp", "severity": "low", "title": "SSH and RDP both open",
                                      "when": {"ports_all": [22, 3389]}, "action": "Close one."},
                             "matches": ["192.0.2.9"], "why": "Two remote doors.", "cites": ["D:192.0.2.9"]}],
         "dropped": [{"section": "summary", "reason": "no citation", "item": "x"}]}


@pytest.fixture
def lab_site(tmp_path):
    from scanengine.site import load_site
    from test_report_context import make_site
    make_site(tmp_path)
    return load_site("lab", root=tmp_path)


def page_section(html, sid):
    """One page of the v2 main report: its own <section>, opening tag to close."""
    start = html.index(f'id="{sid}">')
    return html[start:html.index("</section>", start)]


def rendered(run_dir, site):
    from test_report_context import NOW
    return report.render_main(report.build_context(run_dir, site, NOW))     # C4a: the page generate() prints (review afb3447c item 2)


def test_analyst_notes_are_section_8_between_methodology_and_the_appendices(tmp_path, lab_site):
    from test_report_context import plant
    run_dir = plant(tmp_path)
    (run_dir / "analyst.json").write_text(json.dumps(NOTES))
    html = rendered(run_dir, lab_site)
    heading = html.index('<section class="page" id="analyst">')            # v2: page 8+, after the method page (C4a)
    assert html.index('<section class="page" id="method">') < heading
    body = page_section(html, "analyst")
    assert "Analyst notes" in body
    assert FOOTNOTE in body
    for text in ("Fix SMB signing on the file server first.", "Unsigned SMB on an unmonitored host",
                 "Relay risk.", "Require signing.", "not ranked by the analyst",
                 "The fragile host was never probed.", "ssh-and-rdp", "SSH and RDP both open",
                 "192.0.2.9", "Two remote doors.", "&#34;ports_all&#34;: [22, 3389]"):
        assert text in body, text
    assert '<span class="cite">[F:smb-unsigned]</span>' in body
    assert '<span class="cite">[F:smb-unsigned] [D:192.0.2.9]</span>' in body
    # no model name, no "AI-generated" banner, no dropped count in the deliverable
    assert "secret/model-name" not in html and "AI-generated" not in html
    assert "dropped" not in body.lower() and "validation" not in body.lower()
    assert "section 8" in page_section(html, "method")


def test_no_analyst_json_means_no_section_and_methodology_says_why(tmp_path, lab_site):
    from test_report_context import plant
    run_dir = plant(tmp_path)
    state = RunState.load(run_dir)
    state.stages["analyst"] = StageState(state="skipped", reason="no analyst configured for this site")
    state.save(run_dir)
    html = rendered(run_dir, lab_site)
    assert 'id="analyst"' not in html
    method = page_section(html, "method")
    # r7c: the main report (LAN) says the plain sentence; the stage's own reason is in the annex's Appendix J
    assert "No analyst notes in this report: this step did not run in this scan." in method
    assert "no analyst configured for this site" not in html
    from test_report_context import NOW
    annex = report.render_annex(report.build_context(run_dir, lab_site, NOW))
    assert "Analyst: no analyst configured for this site." in annex                       # r7d (NIT-6): the annex keeps it
    # the analyst has its own line, not a row of the stage table or the "not run to the end" list
    assert "<td>analyst</td>" not in method and "analyst —" not in method


def test_hostile_analyst_text_is_escaped_in_the_report(tmp_path, lab_site):
    from test_report_context import plant
    run_dir = plant(tmp_path)
    notes = json.loads(json.dumps(NOTES))
    notes["summary"][0]["text"] = "<script>alert(1)</script>"
    notes["summary"][0]["cites"] = ["F:<b>x</b>"]
    (run_dir / "analyst.json").write_text(json.dumps(notes))
    html = rendered(run_dir, lab_site)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert "<b>x</b>" not in html


def test_a_malformed_analyst_json_is_left_out_not_a_failed_report(tmp_path, lab_site):
    from test_report_context import plant
    run_dir = plant(tmp_path)
    (run_dir / "analyst.json").write_text(json.dumps({"summary": "not a list", "priorities": [3]}))
    html = rendered(run_dir, lab_site)
    assert 'id="analyst"' in html and "not a list" not in html


def test_the_report_written_inside_the_run_uses_the_last_stage_as_its_finish(tmp_path, lab_site):
    """The report stage prints while run.json still says running: no finish stamp yet, and the
    report stage itself running. Neither may leak into the page as "None" or as a stage row."""
    from test_report_context import plant
    run_dir = plant(tmp_path)
    state = RunState.load(run_dir)
    state.state, state.finished = "running", None
    state.stages["analyst"] = StageState(state="done", finished="2026-11-12T15:41:00+05:30")
    state.stages["report"] = StageState(state="running", started="2026-11-12T15:41:01+05:30")
    state.save(run_dir)
    from test_report_context import NOW
    ctx = report.build_context(run_dir, lab_site, NOW)
    assert ctx["meta"]["finished"] == "2026-11-12 15:41 IST"
    assert "report" not in {st["name"] for st in ctx["method"]["stages"]}
    assert "None" not in report.render_main(ctx) and "None" not in report.render_annex(ctx)


# --- the analyst inside the run, its prompt and its wording -----------------------------------------

def test_the_facts_built_inside_the_run_carry_no_post_stage(tmp_path, lab_site):
    """The analyst reads the run while its own stage runs and the report's is queued: neither is
    a scan stage, so neither may become an S: fact or a "stage was running" gap."""
    from test_report_context import NOW, plant
    run_dir = plant(tmp_path)
    state = RunState.load(run_dir)
    state.state, state.finished = "running", None
    state.stages["analyst"] = StageState(state="running")
    state.stages["report"] = StageState()
    state.save(run_dir)
    facts = analyst.build_facts(run_dir, lab_site, NOW)["facts"]
    assert not [f for f in facts if f["id"] in ("S:analyst", "S:report")]
    assert not [f for f in facts if f["kind"] == "gap" and ("analyst" in f["data"]["gap"]
                                                           or "report" in f["data"]["gap"])]


def test_the_prompt_says_every_number_needs_the_fact_that_holds_it():
    from scanengine.analyst_prompt import SYSTEM_PROMPT
    assert ("Every number you write must appear in a fact you cite; if you mention a count, cite "
            "the fact that holds it.") in SYSTEM_PROMPT


def test_analyst_md_keeps_the_model_line_but_drops_the_ai_banner():
    from scanengine.analyst_validate import render_markdown
    result = {k: [] for k in ("summary", "chains", "priorities", "gaps", "rule_proposals", "dropped")}
    md = render_markdown(result, {"run_id": "20261112_140000", "model": "m/1",
                                  "generated": "2026-11-13 14:30 IST"})
    assert "AI-generated" not in md and "Model m/1" in md
    assert "Automated analysis, checked against this scan's data" in md


# --- the console: restart recovery and the new-scan checkbox ---------------------------------------

def test_a_console_restart_fails_an_analyst_left_running_by_another_process(tmp_path):
    from app import web_analyst
    runs = tmp_path / "runs"
    stuck, done, mine = (runs / "lab" / rid for rid in ("20261112_140000", "20261112_150000",
                                                        "20261112_160000"))
    for d in (stuck, done, mine):
        d.mkdir(parents=True)
    (stuck / "analyst.status").write_text("running")
    (done / "analyst.status").write_text("done")
    (mine / "analyst.status").write_text("running")
    web_analyst._STARTED.add(mine)                    # this process's own worker is still going
    try:
        assert web_analyst.recover_analyst(runs) == ["lab/20261112_140000"]
    finally:
        web_analyst._STARTED.discard(mine)
    assert (stuck / "analyst.status").read_text() == \
        "failed: console restarted while the analyst was working"
    assert (done / "analyst.status").read_text() == "done"
    assert (mine / "analyst.status").read_text() == "running"


def test_server_start_runs_the_analyst_recovery(tmp_path, monkeypatch, capsys):
    from app import server, web_analyst
    run = tmp_path / "runs" / "lab" / "20261112_140000"
    run.mkdir(parents=True)
    (run / "analyst.status").write_text("running")
    monkeypatch.setattr(server.uvicorn, "run", lambda *a, **k: None)
    server.main(["--runs", str(tmp_path / "runs"), "--sites", str(tmp_path / "sites")])
    assert (run / "analyst.status").read_text().startswith("failed: console restarted")
    assert "20261112_140000" in capsys.readouterr().out


def test_the_manager_passes_no_analyst_when_the_box_is_unticked(tmp_path):
    from app.manager import ScanManager, ScanRequest
    argvs = []

    class Done:
        pid = 0
        def poll(self): return 0
        def wait(self, timeout=None): return 0

    m = ScanManager(tmp_path, launcher=lambda argv, log, env: argvs.append(argv) or Done())
    base = dict(site="lab", engagement="e", range="192.0.2.0/29", profile="quick",
                stages=["discover"], baseline=True)
    from test_manager import wait_until
    m.start(ScanRequest(**base))
    # only the run's watcher frees the slot (P3 Task 2, pen R2): wait for it before the next start
    assert wait_until(lambda: m.running_run() is None)
    m.start(ScanRequest(**base, analyst=False))
    assert "--no-analyst" not in argvs[0] and argvs[1][-1] == "--no-analyst"


def test_new_scan_offers_the_analyst_box_only_for_a_site_with_one(tmp_path, monkeypatch):
    from test_analyst_run import with_analyst
    from test_web_scans import SITE, build, flag, post
    app, launcher, client = build(tmp_path, monkeypatch)
    label = "AI analyst notes in the report (advisory)"
    assert label not in client.get(f"/scans/new?site={SITE}").text
    post(client, app)                                 # a site with no analyst: no flag at all
    assert "--no-analyst" not in launcher.argvs[-1]
    with_analyst(tmp_path / "sites" / SITE)
    page = client.get(f"/scans/new?site={SITE}").text
    assert label in page and 'name="analyst" value="on"' in page
    box = page[page.index('name="analyst"'):]
    assert box[:box.index(">")].rstrip().endswith("checked")      # ticked by default
    launcher.procs[-1].finish()                       # one scan at a time: let the first end
    time.sleep(0.05)
    assert post(client, app, analyst="on").status_code == 303
    assert "--no-analyst" not in launcher.argvs[-1]
    launcher.procs[-1].finish()
    time.sleep(0.05)
    assert post(client, app).status_code == 303       # unticked: the box posts nothing
    assert launcher.argvs[-1][-1] == "--no-analyst"
