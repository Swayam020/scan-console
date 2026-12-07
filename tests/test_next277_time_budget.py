"""NEXT 277 (Swayam 30 Nov: "S: skip later checks", TIME-BUDGET-S-30N; "Why cut off the ai", BUDGET-NO-AI-CUT-30N): a per-site
scan time budget. Plan: /data/agentic/briefs/next277/PLAN.md (pen rulings §8-§10). RED tests, written before any code.

The API these tests expect from the build:
- site.yml `time_budget_minutes: <int literal>` (15..1440), strict like hypervisor_read; `Site.time_budget_s` (None = no budget).
- `prestart.budget_words(bound, discover_s, budget_s) -> dict`: {} with no budget, else `time_budget_s` and `time_budget_words`.
- `StageContext.time_budget_s` (default None). The pipeline skips a stage in `pipeline.BUDGET_STAGES` (versions, smb, winreg,
  web, login, tls, ssh) at its boundary when `used + estimate > min(budget, window left)`. `used` is the sum of the counted stages' own durations
  (`pipeline.BUDGET_COUNTED`: discover, ports and the skippable ones) on `pipeline._monotonic`. The skip is state "skipped" with a
  reason starting "time budget:". An unknown estimate runs, with counts["time_budget"] == "not judged".
- A budget skip makes the run partial (`pipeline.budget_skipped(state)`), it is listed by the report's failed_scan_stages, and a run
  whose only problems are budget skips is a ports-diff baseline.
- feedview: a budget-skipped area reads "not checked" with PLAIN_REASON["time budget"] ==
  "Left out to keep to this site's time budget."
Synthetic addresses only (192.0.2.x)."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from helpers import FakeGuard, make_ctx
from scanengine import pipeline
from scanengine.pipeline import run_pipeline
from scanengine.run import RunState, StageState
from scanengine.site import SiteError, load_site
from scanengine.stages import StageResult
from test_pipeline import new_state, setup
from test_site import make_site, site_config

SKIP_WORDS = "Left out to keep to this site's time budget."


# -- 1-3: the site key -----------------------------------------------------------------------------------------------------
def _site(tmp_path, extra_text=None, **over):
    d = make_site(tmp_path, config=site_config(**over))
    if extra_text is not None:
        (d / "site.yml").write_text((d / "site.yml").read_text() + extra_text)
    return load_site("lab", root=tmp_path)


def test_1_a_number_of_minutes_loads_as_seconds_and_absent_or_null_is_no_budget(tmp_path):
    assert _site(tmp_path / "a", extra_text="time_budget_minutes: 90\n").time_budget_s == 5400
    assert _site(tmp_path / "b").time_budget_s is None
    assert _site(tmp_path / "c", extra_text="time_budget_minutes:\n").time_budget_s is None


@pytest.mark.parametrize("line", [
    "time_budget_minutes: yes", "time_budget_minutes: true", "time_budget_minutes: 90.0", 'time_budget_minutes: "90"',
    "time_budget_minutes: 90m", "time_budget_minutes: -5", "time_budget_minutes: 0", "time_budget_minutes: 14",
    "time_budget_minutes: 1441", "time_budget_minutes: [90]", "time_budget_minutes: 0x5a", "time_budget_minutes: 9_0",
    "time_budget_minutes: 90\ntime_budget_minutes: 90",
], ids=["yes", "true", "float", "string", "unit", "negative", "zero", "below-15", "above-1440", "list", "hex", "underscore",
        "twice"])
def test_2_anything_but_one_plain_number_of_minutes_is_a_load_error_naming_the_file(tmp_path, line):
    with pytest.raises(SiteError, match=r"site\.yml.*time_budget_minutes"):
        _site(tmp_path, extra_text=line + "\n")


def test_2b_the_bounds_15_and_1440_load(tmp_path):
    assert _site(tmp_path / "a", extra_text="time_budget_minutes: 15\n").time_budget_s == 900
    assert _site(tmp_path / "b", extra_text="time_budget_minutes: 1440  # a day\n").time_budget_s == 86400


# -- 4: the words before Start (on 272's figure) ---------------------------------------------------------------------------
def _bound(max_s):
    return {"ports_estimate_max_s": max_s, "ports_estimate_max": "x", "ports_estimate_targets": 254,
            "ports_s_per_device": None if max_s is None else round(max_s / 254, 1), "ports_estimate_profile": "standard",
            "ports_estimate_basis": None}


def test_4_no_budget_gives_no_key():
    from scanengine import prestart
    assert prestart.budget_words(_bound(600), 120, None) == {}


def test_4_over_within_and_unknown_say_so_and_never_say_the_scan_fits():
    from scanengine import prestart
    over = prestart.budget_words(_bound(3000), 900, 3600)         # 15 + 50 min > 60 min
    within = prestart.budget_words(_bound(600), 120, 3600)
    unknown = prestart.budget_words(_bound(None), 120, 3600)
    assert over["time_budget_s"] == within["time_budget_s"] == unknown["time_budget_s"] == 3600
    assert "more than this site's time budget" in over["time_budget_words"]
    assert "left out to keep to this site's time budget" in over["time_budget_words"]      # the feed's own words (NIT 6)
    assert "not checked: time budget" not in over["time_budget_words"]
    assert "Within this site's time budget" in within["time_budget_words"]
    assert "not known" in unknown["time_budget_words"]
    for w in (over, within, unknown):
        assert "fits" not in w["time_budget_words"]
        # BUDGET-NO-AI-CUT-30N: the AI notes are no part of the budget's words
        assert "AI" not in w["time_budget_words"] and "notes" not in w["time_budget_words"].lower()


# -- 6-12, 16: the run ---------------------------------------------------------------------------------------------------
class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _budget_run(tmp_path, monkeypatch, budget_s, estimates, takes, *, guard=None, stages=None):
    """A fake registry: each stage advances the fake monotonic clock by takes[name] seconds; the pipeline's estimate for it is
    estimates[name] (None: unknown)."""
    clock = Clock()
    monkeypatch.setattr(pipeline, "_monotonic", clock, raising=False)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: estimates.get(name))
    ran = []

    def stage(name):
        def go(ctx):
            ran.append(name)
            clock.now += takes.get(name, 0)
            return StageResult("done")
        return go

    names = stages or ["discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh"]
    tmp_path.mkdir(parents=True, exist_ok=True)
    run = setup(tmp_path)
    ctx = make_ctx(run, guard)
    ctx.time_budget_s = budget_s
    state = run_pipeline(new_state(names), ctx, {}, {n: stage(n) for n in names})
    return state, ran, run


def test_6_a_stage_that_does_not_fit_is_skipped_with_the_budget_words_and_one_that_fits_runs(tmp_path, monkeypatch):
    est = {"discover": 60, "ports": 600, "versions": 3000, "smb": 60, "web": 60, "tls": 60, "ssh": 60}
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 1800, est, {"discover": 60, "ports": 600})
    assert state.stages["versions"].state == "skipped"
    assert state.stages["versions"].reason.startswith("time budget:")
    assert "versions" not in ran and {"smb", "web", "tls", "ssh", "wazuh"} <= set(ran)
    assert state.state == "partial"
    assert pipeline.budget_skipped(state) == ["versions"]


def test_6b_discover_ports_wazuh_and_analyse_are_never_budget_skipped(tmp_path, monkeypatch):
    huge = {n: 10 ** 6 for n in ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh")}
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 900, huge, {"discover": 5000, "ports": 5000})
    assert {"discover", "ports", "wazuh"} <= set(ran)
    assert state.stages["analyse"].state == "done"
    assert set(pipeline.budget_skipped(state)) == {"versions", "smb", "web", "tls", "ssh"}
    assert set(pipeline.BUDGET_STAGES) == {"versions", "smb", "winreg", "web", "login", "tls", "ssh", "fragile"}


# -- minor 5: winreg spends the clause's timeout on every host; judge it and count its minutes ---------------------------
def test_5_winreg_is_judged_by_the_budget_and_can_be_left_out(tmp_path, monkeypatch):
    est = {"discover": 10, "ports": 10, "smb": 10, "winreg": 5000, "web": 10}
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 600, est,
                                {"discover": 10, "ports": 10},
                                stages=["discover", "ports", "smb", "winreg", "web"])
    assert state.stages["winreg"].state == "skipped"
    assert state.stages["winreg"].reason.startswith("time budget:")
    assert "winreg" not in ran and "web" in ran


def test_5b_the_time_a_winreg_run_took_counts_against_later_stages(tmp_path, monkeypatch):
    est = {"discover": 0, "ports": 0, "smb": 0, "winreg": 100, "web": 10}
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 300, est, {"winreg": 400},
                                stages=["discover", "ports", "smb", "winreg", "web"])
    assert "winreg" in ran and state.stages["winreg"].state == "done"
    assert state.stages["web"].state == "skipped"
    assert state.stages["web"].reason.startswith("time budget:")


def test_5c_the_winreg_estimate_counts_only_the_clauses_hosts_with_445(tmp_path):
    """The counts_in winreg reads: the clause's approved hosts that have a confirmed 445/tcp (not
    one without 445, not udp, not a host the scope now marks fragile), capped at max_hosts, and the
    clause's own timeout."""
    from datetime import date, datetime, timezone

    from helpers import make_scope
    from scanengine.engagement import Credentialed, Engagement
    run = tmp_path / "run"
    run.mkdir()
    hosts = ["192.0.2.20", "192.0.2.21", "192.0.2.22", "192.0.2.23", "192.0.2.24"]
    (run / "ports.json").write_text(json.dumps({
        hosts[0]: [{"port": 445, "proto": "tcp"}],
        hosts[1]: [{"port": 80, "proto": "tcp"}],
        hosts[2]: [{"port": 445, "proto": "udp"}],
        hosts[3]: [{"port": 445, "proto": "tcp"}],        # fragile below: never logged into
        hosts[4]: [{"port": 445, "proto": "tcp"}],        # over max_hosts
    }), encoding="utf-8")
    eng = Engagement(id="2026-11-wr", site="test", approver_name="A", approver_role="Owner",
                     approver_email="owner@example.com", approved_on=date(2026, 11, 16),
                     start=datetime(2026, 11, 16, tzinfo=timezone.utc),
                     end=datetime(2026, 11, 17, tzinfo=timezone.utc),
                     ranges=("192.0.2.0/24",), profiles=("standard",), scope_sha256="0" * 64,
                     credentialed=Credentialed(hosts=tuple(f"{ip}/32" for ip in hosts),
                                               methods=("smb-registry",), timeout_s=90,
                                               max_hosts=1))
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.23/32"])
    from scanengine.creds import SiteCreds
    secret = tmp_path / "cred-secret"
    secret.write_text("S3cret-planted-pw\n", encoding="utf-8")     # pragma: allowlist secret
    secret.chmod(0o600)
    ctx = make_ctx(run, engagement=eng, scope=scope,
                   creds=SiteCreds(user="scan-svc", domain=None, secret_file=secret))
    counts = pipeline._counts_in("winreg", new_state(["discover", "ports", "smb", "winreg"]), ctx)
    assert counts["hosts"] == 1 and counts["timeout_s"] == 90
    assert pipeline.estimate("winreg", counts, ctx.intensity) == 1 * (90 + 20)


def test_6c_a_revised_estimate_moves_no_budget_and_skips_no_stage(tmp_path, monkeypatch):
    """NEXT 641b M3: a stage revising its own estimate to a huge valid value moves no later budget decision and no
    accounting: tls still runs and the run reads exactly as the same run without the revision."""
    est = {"discover": 60, "ports": 600, "versions": 3000, "smb": 60, "web": 60, "tls": 60, "ssh": 60}
    takes = {"discover": 60, "ports": 600}
    names = ["discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh"]

    def one(root, revised_to):
        clock, ran = Clock(), []

        def stage(name):
            def go(ctx):
                ran.append(name)
                clock.now += takes.get(name, 0)
                if name == "web" and revised_to is not None:
                    ctx.revise_estimate(revised_to)
                return StageResult("done")
            return go

        monkeypatch.setattr(pipeline, "_monotonic", clock, raising=False)
        monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: est.get(name))
        root.mkdir(parents=True, exist_ok=True)
        run = setup(root)
        ctx = make_ctx(run)
        ctx.time_budget_s = 1800
        state = run_pipeline(new_state(names), ctx, {}, {n: stage(n) for n in names})
        saved = json.loads((run / "run.json").read_text())["stages"]["web"]["counts"]
        return state, ran, saved

    plain_state, plain_ran, plain_web = one(tmp_path / "plain", None)
    state, ran, saved = one(tmp_path / "revised", 10 ** 8)

    assert "tls" in ran and state.stages["tls"].state == "done"     # not skipped for time
    assert ran == plain_ran and state.state == plain_state.state
    assert pipeline.budget_skipped(state) == pipeline.budget_skipped(plain_state) == ["versions"]
    for name in names:
        assert state.stages[name].state == plain_state.stages[name].state
        assert state.stages[name].reason == plain_state.stages[name].reason
    assert state.stages["web"].counts["estimate_s"] == 10 ** 8          # the revision landed, display only
    assert state.stages["web"].counts["estimate_first_s"] == 60
    assert state.stages["web"].counts["estimate_revised"] == "carry"
    assert saved["estimate_s"] == 10 ** 8 and saved["estimate_revised"] == "carry"   # run.json still saves
    assert "estimate_revised" not in plain_web


def test_7_a_running_stage_is_never_killed_and_the_next_is_judged_by_what_is_left(tmp_path, monkeypatch):
    est = {"versions": 100, "smb": 10, "web": 10}
    # versions is judged to fit (0 used + 100 < 300), then takes 400: it finishes; smb then has nothing left and is skipped
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 300, est, {"versions": 400}, stages=["discover", "ports", "versions",
                                                                                          "smb", "web"])
    assert state.stages["versions"].state == "done" and "versions" in ran
    assert state.stages["smb"].state == state.stages["web"].state == "skipped"


def test_8_stop_beats_the_budget_and_the_budget_never_stops_the_run(tmp_path, monkeypatch):
    run_guard = FakeGuard(tmp_path / "g")
    clock = Clock()
    monkeypatch.setattr(pipeline, "_monotonic", clock, raising=False)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: 10 ** 6)

    def stop(ctx):
        run_guard.stopped = True
        return StageResult("done")

    run = setup(tmp_path)
    ctx = make_ctx(run, run_guard)
    ctx.time_budget_s = 900
    state = run_pipeline(new_state(["discover", "ports", "versions"]), ctx, {},
                         {"discover": lambda c: StageResult("done"), "ports": stop, "versions": lambda c: StageResult("done")})
    assert state.stages["versions"].state == "stopped" and state.stages["versions"].reason == "run stopped before this stage"
    assert state.state == "stopped"
    # the budget alone never sets the guard's stop
    g2 = FakeGuard(tmp_path / "g2")
    _budget_run(tmp_path / "b", monkeypatch, 900, {"versions": 10 ** 6}, {}, guard=g2,
                stages=["discover", "ports", "versions"])
    assert g2.stopped is False


class WindowGuard(FakeGuard):
    def __init__(self, run_dir, left):
        super().__init__(run_dir)
        self.left = left

    def window_left(self):
        return self.left


WINDOW_WORDS = "Left out: it would not finish before the authorised scan time ends."


def test_9_the_window_ends_first_so_the_skip_judges_by_the_window_and_names_it(tmp_path, monkeypatch):
    """§12 (NEXT 281 change request): the binding end names itself. With the window nearer, the skip reads the window's words
    and "time budget" appears nowhere: not in run.json, the feed's coverage or the LAN reason."""
    from app import feedview
    g = WindowGuard(tmp_path / "g", 100)                       # 100 s of authorised window left, budget 1 h
    state, ran, run = _budget_run(tmp_path, monkeypatch, 3600, {"versions": 500, "smb": 50}, {}, guard=g,
                                  stages=["discover", "ports", "versions", "smb"])
    assert state.stages["versions"].state == "skipped"
    assert state.stages["versions"].reason.startswith("authorised time ends first:")
    assert "smb" in ran and state.state == "partial" and pipeline.budget_skipped(state) == ["versions"]
    saved = (run / "run.json").read_text()
    assert "time budget" not in saved
    stages = json.loads(saved)["stages"]
    lan = feedview._lan_coverage(feedview.coverage_words("partial", stages), "partial")
    assert lan["services"] == {"word": feedview.NOT_CHECKED, "reason": WINDOW_WORDS}     # "not checked in this scan"
    assert "time budget" not in json.dumps(lan)
    assert g.stopped is False                                   # the window skip is no Stop either


def test_9c_the_window_and_the_budget_ending_together_read_the_window(tmp_path, monkeypatch):
    g = WindowGuard(tmp_path / "g", 600)
    state, _, _ = _budget_run(tmp_path, monkeypatch, 600, {"versions": 700}, {}, guard=g,
                              stages=["discover", "ports", "versions"])
    assert state.stages["versions"].reason.startswith("authorised time ends first:")


def test_9d_the_budget_nearer_than_the_window_reads_the_budget(tmp_path, monkeypatch):
    g = WindowGuard(tmp_path / "g", 7200)
    state, _, run = _budget_run(tmp_path, monkeypatch, 600, {"versions": 700}, {}, guard=g,
                                stages=["discover", "ports", "versions"])
    assert state.stages["versions"].reason.startswith("time budget:")
    assert "authorised time ends first" not in (run / "run.json").read_text()


def test_9e_a_window_left_that_fits_the_stage_runs_it(tmp_path, monkeypatch):
    g = WindowGuard(tmp_path / "g", 100)
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 3600, {"versions": 90}, {}, guard=g,
                                stages=["discover", "ports", "versions"])
    assert "versions" in ran and state.stages["versions"].state == "done"


class EndingWindowGuard(WindowGuard):
    """NEXT 281's guard API (window_over: the window has ended, so the run is stopped like a Stop) on the fake."""

    def __init__(self, run_dir, left, ends_after):
        super().__init__(run_dir, left)
        self.ends_after, self.calls = ends_after, 0

    def window_over(self):
        self.calls += 1
        if self.calls > self.ends_after:
            self.stopped = True
            return True
        return False


@pytest.mark.xfail(strict=True, reason="needs NEXT 281 (window_over in the stage loop); remove this mark when 281 lands")
def test_9f_after_281_a_window_end_stops_the_run_and_a_budget_skip_keeps_its_own_reason(tmp_path, monkeypatch):
    """§12 items 2 and 3 (RED 9 flips): a window end stops the run (281); later stages read "authorised window ended", never
    "time budget"; a stage the budget already left out keeps its budget reason; the budget never sets guard.stopped."""
    from scanengine.guard import WINDOW_ENDED
    g = EndingWindowGuard(tmp_path / "g", 10 ** 6, ends_after=3)   # discover, ports, versions judged; the window ends at smb
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 900, {"versions": 10 ** 5, "smb": 1, "web": 1}, {}, guard=g,
                                stages=["discover", "ports", "versions", "smb", "web"])
    assert state.stages["versions"].reason.startswith("time budget:")
    assert state.stages["smb"].reason == WINDOW_ENDED and state.stages["web"].reason == WINDOW_ENDED
    assert state.state == "stopped"


def test_9b_no_budget_ignores_the_window_as_today(tmp_path, monkeypatch):
    g = WindowGuard(tmp_path / "g", 100)
    state, ran, _ = _budget_run(tmp_path, monkeypatch, None, {"versions": 500}, {}, guard=g,
                                stages=["discover", "ports", "versions"])
    assert "versions" in ran and state.stages["versions"].state == "done"     # pin: green on the base too


def test_10_an_unknown_estimate_runs_and_says_the_budget_could_not_judge_it(tmp_path, monkeypatch):
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 900, {"versions": None}, {"ports": 899},
                                stages=["discover", "ports", "versions"])
    assert "versions" in ran and state.stages["versions"].state == "done"
    assert state.stages["versions"].counts.get("time_budget") == "not judged"


def test_11_the_budget_reads_the_monotonic_clock_never_the_wall_clock(tmp_path, monkeypatch):
    import time as _time
    monkeypatch.setattr(_time, "time", lambda: 10 ** 10)          # a wall clock that jumped years ahead
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 900, {"versions": 10}, {}, stages=["discover", "ports", "versions"])
    assert "versions" in ran


def test_12_the_budget_changes_no_intensity_rate_or_timeout(tmp_path, monkeypatch):
    """Pin (green on the base too): the run's recorded intensity is the same with and without a budget."""
    a, _, run_a = _budget_run(tmp_path / "a", monkeypatch, None, {}, {}, stages=["discover", "ports"])
    b, _, run_b = _budget_run(tmp_path / "b", monkeypatch, 900, {}, {}, stages=["discover", "ports"])
    assert a.intensity == b.intensity


def test_16_the_ai_notes_report_and_analyse_are_outside_the_budget(tmp_path, monkeypatch):
    """BUDGET-NO-AI-CUT-30N: with the budget long used up, analyse, the analyst (AI notes) post-stage and the report all run; the
    analyst's own time is no part of what the budget counts, and neither is in the skippable or counted stages."""
    from scanengine import analyst, report
    took = {}
    clock = Clock()

    def notes(run_dir, site, now):
        took["analyst"] = True
        clock.now += 7200                                       # two hours of AI notes

    monkeypatch.setattr(analyst, "run_analyst", notes)
    monkeypatch.setattr(report, "generate", lambda run_dir, site, now, chrome=None: (run_dir / "report.html",
                                                                                    run_dir / "report.pdf"))
    monkeypatch.setattr(pipeline, "_monotonic", clock, raising=False)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: 10 ** 6)
    run = setup(tmp_path)
    state = new_state(["discover", "ports", "versions"])
    state.stages |= {"analyst": StageState(), "report": StageState()}
    ctx = make_ctx(run)
    ctx.site = SimpleNamespace(analyst=object())
    ctx.time_budget_s = 900

    def ports(c):
        clock.now += 5000                                       # over the budget already
        return StageResult("done")

    final = run_pipeline(state, ctx, {}, {"discover": lambda c: StageResult("done"), "ports": ports,
                                          "versions": lambda c: StageResult("done")})
    assert took.get("analyst") and final.stages["analyst"].state != "skipped"
    assert final.stages["report"].state == "done" and final.stages["analyse"].state == "done"
    for name in ("analyse", "analyst", "report", "wazuh", "vulns"):
        assert name not in pipeline.BUDGET_STAGES and name not in pipeline.BUDGET_COUNTED
    assert not (final.stages["analyst"].reason or "").startswith("time budget")


# -- 13, ruling (c): the record and the diff -------------------------------------------------------------------------------
def _budget_partial_state(ports_state="done"):
    st = RunState(id="20261130_100000", range="192.0.2.0/24", profile="standard", started="2026-11-30T10:00:00+05:30",
                  scanner_ip="192.0.2.6", privileged=False,
                  stages={n: StageState() for n in ("discover", "ports", "versions", "analyse")})
    st.stages["discover"].state = "done"
    st.stages["ports"].state = ports_state
    st.stages["versions"].state, st.stages["versions"].reason = "skipped", "time budget: about 50 min needed, 10 min left of 1 h"
    st.stages["analyse"].state = "done"
    st.state = "partial"
    return st


def test_13_the_report_names_a_budget_skipped_stage_as_left_out_never_failed():
    """Review 2cd2bf2c MINOR 2: failed_scan_stages is the failed ones only again; the left-out ones have their own label."""
    from scanengine.report import failed_scan_stages
    from scanengine.run import left_out_labels
    st = _budget_partial_state()
    assert failed_scan_stages(st) == []
    assert left_out_labels(st.stages) == ["versions (time budget)"]
    st.stages["versions"].reason = "authorised time ends first: about 50 min needed, 10 min left"
    assert left_out_labels(st.stages) == ["versions (authorised time ends first)"]
    assert left_out_labels({"versions": {"state": "skipped", "reason": "time budget: x"}}) == ["versions (time budget)"]


def test_13d_the_report_cover_says_left_out_not_failed():
    import re
    for name in ("report-main.html", "report-annex.html"):        # NEXT 168 R1: v2's cover on both pages (carry C1/M8)
        tpl = (Path(pipeline.__file__).parent / "templates" / name).read_text()
        m = re.search(r"\{% if meta.left_out_stages %\}(.*?)\{% endif %\}", tpl, re.S)
        assert m and "left out" in m.group(1) and "failed" not in m.group(1), name
    from scanengine import report
    assert '"left_out_stages": left_out_labels(run.stages)' in Path(report.__file__).read_text()


def test_13b_a_skip_for_any_other_reason_is_not_a_budget_skip():
    st = _budget_partial_state()
    st.stages["versions"].reason = "needs ports"
    assert pipeline.budget_skipped(st) == []


def test_c_a_budget_partial_run_is_a_ports_diff_baseline_and_a_ports_partial_one_still_is_not():
    from scanengine.diff import _comparable
    assert _comparable(_budget_partial_state()) is True
    assert _comparable(_budget_partial_state(ports_state="partial")) is False


def test_c2_a_stage_skipped_because_it_needs_a_left_out_one_is_still_a_baseline():
    """vulns needs versions (DEPENDS): with versions left out it is skipped "needs versions", which is the budget's doing too."""
    from scanengine.diff import _comparable
    st = _budget_partial_state()
    st.stages["vulns"] = StageState(state="skipped", reason="needs versions")
    st.stages["smb2"] = StageState(state="skipped", reason="needs vulns")          # and down the chain
    assert _comparable(st) is True


def test_13c_the_area_reads_not_checked_with_the_budget_words_never_zero():
    from app import feedview
    assert feedview.PLAIN_REASON["time budget"] == SKIP_WORDS
    cov = feedview.coverage_words("partial", {"versions": {"state": "skipped",
                                                           "reason": "time budget: about 50 min needed, 10 min left of 1 h"}})
    assert cov["services"]["word"] == feedview.NOT_CHECKED              # "not checked in this scan", never 0
    lan = feedview._lan_coverage(cov, "partial")
    assert lan["services"]["reason"] == SKIP_WORDS


# -- 15: no budget, nothing changes ----------------------------------------------------------------------------------------
def test_15_no_budget_leaves_the_run_record_as_today(tmp_path, monkeypatch):
    state, ran, run = _budget_run(tmp_path, monkeypatch, None, {"versions": 10 ** 6}, {"ports": 10 ** 6})
    assert ran == ["discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh"]
    saved = json.loads((run / "run.json").read_text())
    assert not any("time_budget" in (s.get("counts") or {}) for s in saved["stages"].values())
    assert "time_budget" not in json.dumps(saved)


# -- 5: the proposal, the CLI line and the Scan page -----------------------------------------------------------------------
from test_next272_ports_estimate import doc_of, naabu, sites  # noqa: E402,F401  (fixture)
from test_scope_propose_cli import A, propose_cli, site_new, texts  # noqa: E402


def test_5_the_proposal_carries_the_budget_keys_and_the_cli_prints_the_line(sites, monkeypatch, capsys):
    site_new()
    naabu(monkeypatch, True)
    assert "time_budget_s" not in doc_of(monkeypatch, capsys)              # no budget: no key, as today
    f = sites / "lab" / "site.yml"
    f.write_text(f.read_text() + "time_budget_minutes: 15\n")
    doc = doc_of(monkeypatch, capsys)
    assert doc["time_budget_s"] == 900 and "time budget of 15 min" in doc["time_budget_words"]
    capsys.readouterr()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab") == 0
    (ln,) = [x for x in capsys.readouterr().out.splitlines() if x.strip().startswith("time budget:")]
    assert doc["time_budget_words"] in ln


def test_5b_the_run_context_gets_the_sites_budget():
    import inspect
    from scanengine import cli
    src = inspect.getsource(cli)
    assert src.count("time_budget_s=effective_time_budget(site.time_budget_s, auth.time_budget_s)") == 1   # RED 3: min()


def test_5c_the_scan_page_shows_the_sentence_under_the_ports_fact_and_nothing_on_start():
    from test_ui_b1_scan_static import PAGE, _fn
    page = PAGE.read_text()
    facts = _fn(page, "gridFacts")
    assert facts.index("Ports step") < facts.index("Time budget") and "esc(p.time_budget_words)" in facts
    assert "Number.isInteger(p.time_budget_s) && p.time_budget_s > 0" in facts and "nets.length === 1 && Number.isInteger(p.time" in facts
    assert page.count("time_budget") == facts.count("time_budget")        # read nowhere else: Start and the authorisation unchanged


# -- 14: LAN -----------------------------------------------------------------------------------------------------------------
def test_14_the_reason_text_is_the_only_new_lan_datum():
    from app import feedview
    assert not any("budget" in str(k) for k in feedview.LAN_TOP)
    left = {"versions": {"state": "skipped", "reason": "time budget: about 50 min needed, 10 min left of 1 h"}}
    other = {"versions": {"state": "skipped", "reason": "needs ports"}}
    a = feedview._lan_coverage(feedview.coverage_words("partial", left), "partial")
    b = feedview._lan_coverage(feedview.coverage_words("partial", other), "partial")
    diff = {k for k in a if a[k] != b[k]}
    assert diff == {"services"} and a["services"]["word"] == b["services"]["word"]
    assert a["services"]["reason"] == SKIP_WORDS and b["services"]["reason"] == feedview.PLAIN_REASON["skipped"]
    assert "50 min" not in json.dumps(a)                                   # the figures stay analyst-only


# -- 3: an engagement only lowers the budget (pen ruling 30 Nov on 71fe05e5) ---------------------------------------------------
from test_engagement import base_doc, load_doc, site as eng_site, write_doc  # noqa: E402,F401  (fixture)


def test_3_an_engagement_budget_loads_and_none_is_no_budget(eng_site):
    from scanengine.engagement import load_engagement
    assert load_doc(eng_site, [("time_budget_minutes", 30)]).time_budget_s == 1800
    write_doc(eng_site, base_doc(eng_site))
    assert load_engagement(eng_site, base_doc(eng_site)["id"]).time_budget_s is None


@pytest.mark.parametrize("value", [True, 90.0, "90", 14, 1441, 0, -5, [90], None])
def test_3b_an_engagement_budget_must_be_a_plain_whole_number_15_to_1440(eng_site, value):
    from scanengine.engagement import EngagementError, _engagement
    doc = base_doc(eng_site) | {"time_budget_minutes": value}
    with pytest.raises(EngagementError, match="time_budget_minutes"):
        _engagement("x.yml", doc["id"], eng_site.name, doc)


def test_3c_the_checksum_covers_the_budget_and_an_approval_without_one_hashes_as_before(eng_site):
    from scanengine.engagement import _engagement, engagement_checksum
    doc = base_doc(eng_site)
    before = engagement_checksum(_engagement("x", doc["id"], eng_site.name, doc))
    from dataclasses import replace
    e = _engagement("x", doc["id"], eng_site.name, doc)
    assert engagement_checksum(replace(e, time_budget_s=None)) == before
    with_budget = engagement_checksum(_engagement("x", doc["id"], eng_site.name, doc | {"time_budget_minutes": 30}))
    assert with_budget != before
    assert engagement_checksum(_engagement("x", doc["id"], eng_site.name, doc | {"time_budget_minutes": 31})) != with_budget


def test_3d_the_run_takes_the_smaller_budget_and_an_engagement_never_raises_the_sites():
    from scanengine.authority import effective_time_budget
    assert effective_time_budget(5400, 1800) == 1800               # lowers
    assert effective_time_budget(1800, 5400) == 1800               # never raises
    assert effective_time_budget(1800, None) == 1800               # none: the site's
    assert effective_time_budget(None, 1800) == 1800               # the engagement's alone binds when the site has none
    assert effective_time_budget(None, None) is None


def test_3e_the_authority_carries_the_engagements_budget_and_a_free_run_none(eng_site):
    from scanengine import authority
    e = load_doc(eng_site, [("time_budget_minutes", 30)])
    assert authority.from_engagement(e, "c" * 64).time_budget_s == 1800
    assert authority.Authority.__dataclass_fields__["time_budget_s"].default is None


def test_3f_the_cli_builds_the_run_context_from_the_smaller_budget():
    import inspect
    from scanengine import cli
    src = inspect.getsource(cli)
    assert src.count("time_budget_s=effective_time_budget(site.time_budget_s, auth.time_budget_s)") == 1
    assert "time_budget_s=site.time_budget_s" not in src



# -- review 2cd2bf2c round 2 (safety-reviewer REQUEST-CHANGES; pen 30 Nov) ---------------------------------------------------------
# MUST 1: the other skips are judged as the done path judges them (a skip is no problem stage), so a budget site with siem none,
# no analyst or a tool that is not usable still gets a ports baseline; only the hand-off block (the auto-fragile set not in
# place: no deep stage ran by design of a failure) still refuses, as such a run is never "done" either.
@pytest.mark.parametrize("stage, reason", [
    ("wazuh", "site has no SIEM configured"), ("analyst", "no analyst configured for this site"),
    ("analyst", "turned off for this run (--no-analyst)"), ("ssh", "tool not usable: ssh-audit not found"),
], ids=["siem-none", "no-analyst", "analyst-off", "tool-not-usable"])
def test_must1_a_budget_partial_run_with_an_ordinary_skip_is_a_baseline(stage, reason):
    from scanengine.diff import _comparable
    st = _budget_partial_state()
    st.stages[stage] = StageState(state="skipped", reason=reason)
    assert _comparable(st) is True


def test_must1_a_done_run_with_those_skips_is_a_baseline_too_pin():
    from scanengine.diff import _comparable
    st = _budget_partial_state()
    st.stages["versions"] = StageState(state="done")
    st.stages["wazuh"] = StageState(state="skipped", reason="site has no SIEM configured")
    st.state = "done"
    assert _comparable(st) is True


def test_must1_the_hand_off_block_still_refuses(tmp_path, monkeypatch):
    from scanengine.diff import _comparable
    from scanengine.run import BLOCKED_MARK
    st = _budget_partial_state()
    st.stages["smb"] = StageState(state="skipped", reason="recorded auto-fragile set could not be applied (TypeError: x)"
                                  + BLOCKED_MARK + " judged fragile")
    assert _comparable(st) is False
    st.stages["vulns"] = StageState(state="skipped", reason="needs versions")
    assert _comparable(st) is False
    # both block reasons the pipeline writes carry the mark
    src = Path(pipeline.__file__).read_text()
    assert src.count("BLOCKED_MARK") >= 2 and "not run, so no deep probe can reach a host" not in src


def test_must1_a_budget_partial_run_from_the_pipeline_with_siem_none_is_a_baseline(tmp_path, monkeypatch):
    from scanengine.diff import _comparable
    est = {"versions": 10 ** 6}

    def wazuh(ctx):
        return StageResult("skipped", reason="site has no SIEM configured")

    clock = Clock()
    monkeypatch.setattr(pipeline, "_monotonic", clock)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: est.get(name))
    names = ["discover", "ports", "versions", "wazuh"]
    run = setup(tmp_path)
    ctx = make_ctx(run)
    ctx.time_budget_s = 900
    state = run_pipeline(new_state(names), ctx, {}, {"discover": lambda c: StageResult("done"),
                                                       "ports": lambda c: StageResult("done"),
                                                       "versions": lambda c: StageResult("done"), "wazuh": wazuh})
    assert state.state == "partial" and state.stages["wazuh"].state == "skipped"
    assert _comparable(state) is True


# MINOR 2: the console's pages say a left-out stage was left out.
def test_minor2_run_notice_names_the_left_out_stages():
    from app import views
    st = {"state": "partial", "stages": {"versions": {"state": "skipped", "reason": "time budget: about 50 min needed"},
                                         "ports": {"state": "done"}}}
    n = views.run_notice(st)
    assert n["partial_failed"] == [] and n["partial_left_out"] == ["versions (time budget)"]
    assert views.run_notice({**st, "state": "done"})["partial_left_out"] == []


# NEXT 458a (3 Dec): the old hosts, host, findings and run pages were deleted, so the unknowns page is the kept
# artefact page that carries the left-out notice (the run page's own notice went with it; the feed's is pinned by
# feedview's tests and /ui reads the feed).
@pytest.mark.parametrize("page", ["unclassified.html"])
def test_minor2_the_artefact_pages_show_a_left_out_notice(page):
    from app import views
    tpl = (Path(views.__file__).parent / "templates" / page).read_text()
    assert "{% if run_finished and partial_left_out %}" in tpl
    assert "{{ partial_left_out|join(\", \") }} left out" in tpl


# MINOR 3: M13 and M19 (mutations that survived).
def test_m13_the_budget_clock_is_the_monotonic_one():
    import time as _time
    import importlib
    assert pipeline._monotonic is _time.monotonic
    src = importlib.util.find_spec("scanengine.pipeline").origin
    assert "_monotonic = time.monotonic" in Path(src).read_text()


def test_m19_depends_and_the_block_come_before_the_budget(tmp_path, monkeypatch):
    """Plan §12.3: Stop, then the hand-off block, then DEPENDS, then the budget. A stage whose dependency did not run reads
    "needs <dep>", never the budget's words, even when it would not fit."""
    clock = Clock()
    monkeypatch.setattr(pipeline, "_monotonic", clock)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: 10 ** 6)
    run = setup(tmp_path)
    ctx = make_ctx(run)
    ctx.time_budget_s = 900
    state = run_pipeline(new_state(["discover", "ports", "versions", "smb"]), ctx, {},
                         {"discover": lambda c: StageResult("done"), "ports": lambda c: StageResult("failed", reason="x"),
                          "versions": lambda c: StageResult("done"), "smb": lambda c: StageResult("done")})
    assert state.stages["versions"].reason == "needs ports" and state.stages["smb"].reason == "needs ports"
    assert pipeline.budget_skipped(state) == []


def test_m19b_the_block_beats_the_budget(tmp_path, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(pipeline, "_monotonic", clock)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: 10 ** 6)
    monkeypatch.setattr(pipeline, "_apply_recorded", lambda state, ctx: "blocked: x" + pipeline.BLOCKED_MARK)
    run = setup(tmp_path)
    ctx = make_ctx(run)
    ctx.time_budget_s = 900
    state = run_pipeline(new_state(["discover", "ports", "versions"]), ctx, {},
                         {n: (lambda c: StageResult("done")) for n in ("discover", "ports", "versions")})
    assert pipeline.BLOCKED_MARK in state.stages["versions"].reason and pipeline.budget_skipped(state) == []


# NIT 4: an engagement file refuses the YAML 1.1 number forms, as site.yml does.
@pytest.mark.parametrize("text", ["017", "0x1e", "1_5", "1:30", "+20", "0o20", "20.0"])
def test_nit4_an_engagement_file_refuses_yaml_11_number_forms(eng_site, text):
    from scanengine.engagement import EngagementError, load_engagement
    f = write_doc(eng_site, base_doc(eng_site) | {"time_budget_minutes": 30})
    raw = f.read_text().replace("time_budget_minutes: 30", f"time_budget_minutes: {text}")
    assert f"time_budget_minutes: {text}" in raw
    f.write_text(raw)
    with pytest.raises(EngagementError, match="time_budget_minutes"):
        load_engagement(eng_site, base_doc(eng_site)["id"])


def test_nit4_a_plain_number_line_still_loads(eng_site):
    from scanengine.engagement import load_engagement
    write_doc(eng_site, base_doc(eng_site) | {"time_budget_minutes": 30})
    assert load_engagement(eng_site, base_doc(eng_site)["id"]).time_budget_s == 1800


def test_m18_only_a_skipped_step_reads_the_budget_words():
    """Mutation M18 (survived round 1): the reason head is read only for a skipped step; a failed one whose raw reason starts
    "time budget:" (a stage's own error text) reads as failed."""
    from app import feedview
    cov = feedview.coverage_words("partial", {"versions": {"state": "failed", "reason": "time budget: odd tool text"}})
    lan = feedview._lan_coverage(cov, "partial")
    assert lan["services"]["reason"] == feedview.PLAIN_REASON["failed"]


# -- review 30efa997 r2 (critical-reviewer APPROVE-WITH-NITS; pen r3 rulings) ---------------------------------------------------------
def _dev(id, product):
    return {"id": id, "macs": [], "wazuh": None, "wazuh_checked": True,
            "ports": [{"port": 22, "proto": "tcp", "product": product}]}


def test_r3_should3_a_baseline_that_left_versions_out_marks_every_matched_device_unchecked():
    """SHOULD-3 (pen: option a): the baseline's versions stage did not run (time budget), so it has no products to compare;
    every device in both runs is named unchecked, the same as one the baseline's version call failed on."""
    from scanengine.diff import diff
    prev = [_dev("192.0.2.10", ""), _dev("192.0.2.11", "")]
    cur = [_dev("192.0.2.10", "OpenSSH 9.0"), _dev("192.0.2.11", "OpenSSH 9.0"), _dev("192.0.2.12", "nginx")]
    d = diff(prev, cur, frozenset(), baseline_left_out=True)
    assert d["versions_unchecked"] == ["192.0.2.10", "192.0.2.11"] and d["versions_baseline_left_out"] is True
    assert d["new"] == ["192.0.2.12"] and d["changes"] == []
    plain = diff(prev, cur)
    assert plain["versions_unchecked"] == [] and plain["versions_baseline_left_out"] is False


@pytest.mark.parametrize("state,reason,want", [
    ("skipped", "time budget: about 50 min needed, 10 min left of 1 h", True),
    ("skipped", "authorised time ends first: about 50 min needed, 10 min left", True),
    ("stopped", "run stopped before this stage", True),
    ("done", None, False),
    ("partial", "2 hosts failed", False)])
def test_r3_should3_versions_left_out_reads_the_baselines_versions_stage(tmp_path, state, reason, want):
    from scanengine.diff import versions_left_out
    st = _budget_partial_state()
    st.stages["versions"].state, st.stages["versions"].reason = state, reason
    st.save(tmp_path)
    assert versions_left_out(tmp_path) is want


def test_r3_should3_a_profile_without_versions_is_not_left_out(tmp_path):
    """quick has no versions stage at all (cli records only the profile's stages): both runs have no products, so nothing is
    named unchecked, as before."""
    from scanengine.diff import versions_left_out
    st = _budget_partial_state()
    del st.stages["versions"]
    st.save(tmp_path)
    assert versions_left_out(tmp_path) is False


def test_r3_should3_an_unreadable_baseline_record_is_left_out(tmp_path):
    from scanengine.diff import versions_left_out
    (tmp_path / "run.json").write_text("{not json")
    assert versions_left_out(tmp_path) is True
    assert versions_left_out(tmp_path / "nope") is True


def test_r3_should3_analyse_passes_it_to_the_diff(tmp_path, monkeypatch):
    import shutil
    from pathlib import Path
    from helpers import make_scope
    from scanengine import analyse as analyse_mod
    prev = tmp_path / "20261130_090000"
    prev.mkdir()
    st = _budget_partial_state()
    st.save(prev)
    (prev / "inventory.json").write_text(json.dumps([]))
    monkeypatch.setattr(analyse_mod, "previous_run", lambda *a, **k: prev)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    cfg = tmp_path / "config"
    cfg.mkdir()
    shutil.copy(Path(__file__).resolve().parents[1] / "config" / "rules.yml", cfg / "rules.yml")
    analyse_mod.analyse(run_dir, cfg, make_scope(["192.0.2.0/24"]), {}, "192.0.2.0/24", "standard")
    assert json.loads((run_dir / "diff.json").read_text())["versions_baseline_left_out"] is True


def test_r3_should3_the_report_says_why_versions_were_not_checked(tmp_path):
    from test_report_context import NOW, SITE, make_site, plant, run_files
    from scanengine.report import build_context, render_annex, render_main
    from scanengine.site import load_site

    def render_html(ctx):                            # NEXT 168 R1: v2 main + annex (p7 holds the changes line, carry C2)
        return render_main(ctx) + render_annex(ctx)
    make_site(tmp_path)
    files = run_files({"diff.json": {"previous": "20261101_100000", "new": [], "gone": [], "changes": [], "agents": None,
                                     "versions_unchecked": ["192.0.2.5"], "versions_baseline_left_out": True}})
    page = render_html(build_context(plant(tmp_path, artefacts=files), load_site(SITE, root=tmp_path), NOW))
    assert "Version changes not checked" in page and "192.0.2.5" in page
    assert "left its version check out" in page and "version calls failed" not in page
    for flag in (False, None):                       # r3 NIT-1 (B11): the failed-calls wording stays for an ordinary baseline
        body = {"previous": "20261101_100000", "new": [], "gone": [], "changes": [], "agents": None,
                "versions_unchecked": ["192.0.2.5"], **({} if flag is None else {"versions_baseline_left_out": flag})}
        other = render_html(build_context(plant(tmp_path / f"o{flag}", artefacts=run_files({"diff.json": body})),
                                          load_site(SITE, root=tmp_path), NOW))
        assert "version calls failed on them" in other and "left its version check out" not in other


# -- r3 (C, pen: before merge): the reviewer r2 probes pE/pF (real block paths) and pH/pI (rendered pages) as tests ----------------
from scanengine.diff import _comparable  # noqa: E402
from scanengine.run import BLOCKED_MARK, budget_skipped  # noqa: E402
# Q2c: the real pipeline paths. A block and a budget skip together: what does _comparable say?


class _TickClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        self.t += 1.0
        return self.t


def _done_reg(names):
    return {n: (lambda c: StageResult("done")) for n in names}


def test_r3_pE_handoff_failure_with_budget_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "_monotonic", _TickClock())
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: 10 ** 6)
    def boom(*a, **k):
        raise OSError("synthetic")
    monkeypatch.setattr(pipeline, "_classified_with", boom)   # hv5e's hand-off calls _classified_with (merge onto 3e1823e6)
    names = ["discover", "ports", "versions", "smb"]
    run = setup(tmp_path)
    ctx = make_ctx(run)
    ctx.time_budget_s = 900
    st = run_pipeline(new_state(names), ctx, {}, _done_reg(names))
    assert st.state == "partial"
    assert BLOCKED_MARK in st.stages["versions"].reason and st.stages["ports"].state == "partial"
    assert _comparable(st) is False


def test_r3_pF_recorded_set_not_applied_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "_monotonic", _TickClock())
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: 10 ** 6)
    names = ["discover", "ports", "versions", "smb"]
    run = setup(tmp_path)
    ctx = make_ctx(run)
    ctx.time_budget_s = 900
    state = new_state(names)
    state.auto_fragile = ["not a mapping"]
    st = run_pipeline(state, ctx, {}, _done_reg(names))
    assert st.state == "partial" and budget_skipped(st) == []
    assert all(BLOCKED_MARK in st.stages[n].reason for n in ("versions", "smb"))
    assert _comparable(st) is False



from test_web_unclassified import RUN_ID, SITE, UNKNOWN_CAM, build, plant   # noqa: E402

R3_LEFT = {"discover": StageState(state="done"), "ports": StageState(state="done"),
        "versions": StageState(state="skipped", reason="time budget: about 50 min needed, 10 min left of 1 h"),
        "web": StageState(state="skipped", reason="authorised time ends first: about 9 min needed, 2 min left"),
        "analyse": StageState(state="done", counts={"devices": 3, "findings": 3, "rule_errors": 0})}
# the old hosts, host, findings and run pages went with NEXT 458a: the unknowns page is the old page left that says it
R3_URLS = [f"/runs/{SITE}/{RUN_ID}/unclassified"]
R3_WANT = "versions (time budget), web (authorised time ends first) left out"


def _r3_bodies(tmp_path, state, stages):
    runs_root, _sites, made = build(tmp_path)
    run_dir = plant(runs_root, RUN_ID, devices=[UNKNOWN_CAM])
    st = RunState.load(run_dir)
    st.state, st.stages = state, dict(stages)
    st.save(run_dir)
    out = {}
    for u in R3_URLS:
        r = made.get(u)
        out[u] = (r.status_code, " ".join(r.text.split()))
    return out


def test_r3_pH_partial_run_every_page_names_left_out_and_never_failed(tmp_path):
    for u, (code, body) in _r3_bodies(tmp_path, "partial", R3_LEFT).items():
        assert code == 200, u
        assert R3_WANT in body, u
        assert "versions failed" not in body and "time budget failed" not in body, u
        assert "50 min needed" not in body, u                           # names only, never the figures


@pytest.mark.parametrize("word", ["done", "stopped", "interrupted", "imported", "running"])
def test_r3_pI_no_left_out_notice_unless_partial(tmp_path, word):
    for u, (code, body) in _r3_bodies(tmp_path, word, R3_LEFT).items():
        assert "left out —" not in body and R3_WANT not in body, (word, u)



def test_r3_nit3_left_out_labels_names_only_skipped_stages():
    """r2 NIT 3: a failed or stopped stage whose reason happens to start "time budget:" is not left out (as the feed's m18)."""
    from scanengine.run import left_out_labels
    stages = {"versions": StageState(state="failed", reason="time budget: about 50 min needed, 10 min left of 1 h"),
              "web": {"state": "stopped", "reason": "authorised time ends first: about 9 min needed, 2 min left"},
              "tls": StageState(state="skipped", reason="time budget: about 5 min needed, 1 min left of 1 h")}
    assert left_out_labels(stages) == ["tls (time budget)"]


def test_r3_nit2_the_engagement_file_is_read_once(monkeypatch):
    import inspect
    from scanengine import engagement
    src = inspect.getsource(engagement.load_engagement)
    assert src.count("read_text(") == 1 and "budget_line_ok(text," in src


def test_merge_hv5e_backstop_failure_carries_the_mark_and_is_refused(tmp_path):
    """Merge of 277 onto hv5e: a failed hypervisor backstop blocks smb, web, tls and ssh on its own, like the hand-off block; its
    reason carries BLOCKED_MARK, so a budget-partial run with that block is no baseline."""
    run = setup(tmp_path)
    ctx = make_ctx(run)
    state = new_state(["discover", "ports", "versions", "smb", "web"])
    state.hypervisor = ["not a mapping"]
    why = pipeline._backstop(state, ctx, state.stages["versions"])
    assert why is not None and BLOCKED_MARK in why and why.startswith("hypervisor backstop failed (TypeError")
    st = _budget_partial_state()
    st.stages["smb"] = StageState(state="skipped", reason=why)
    assert _comparable(st) is False
