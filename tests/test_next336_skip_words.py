"""NEXT 336 (1 Dec, laptop scan QA gap #7): the main report's section 7 put a step the site's settings leave out (the SIEM read
on a site with no SIEM, an optional add-on: siem none) under "Not run to the end: wazuh — This step did not run in this scan.."
(and a double full stop). Now a configured-off step says so under "Not part of this scan", with a sentence that names why
(area_words.CONFIGURED_OFF, read by the stage's exact reason, never shown raw), and the list ends with one full stop. Web
findings carried from an earlier run are disclosed on the findings page too, not only in the method section.
Fixture addresses are RFC 5737 only."""
import re
import sys
from html import unescape
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_report_context as t                                       # noqa: E402

from scanengine.area_words import CONFIGURED_OFF, PLAIN_REASON         # noqa: E402
from scanengine.report import build_context, render_main              # noqa: E402
from scanengine.run import StageState                                  # noqa: E402
from scanengine.site import load_site                                  # noqa: E402
from scanengine.stages import StageContext                             # noqa: E402
from scanengine.stages import wazuh as wazuh_stage                     # noqa: E402

SCAN_STAGES = ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh", "vulns", "analyse")
NO_SIEM = "This site has no SIEM connected (an optional add-on), so its monitoring was not read"


def text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def no_siem_reason(tmp_path: Path) -> str:
    """The wazuh stage's own reason on a site with no SIEM (siem none): the real stage, not a copy of its text."""
    ctx = StageContext(run_dir=tmp_path, target_range=t.RANGE, scope=None, guard=None, profile={}, local_ips=set(),
                       read_neigh=lambda: "", started="2026-11-12T14:00:00+05:30", scanner_ip="192.0.2.2",
                       config_dir=tmp_path, siem=None)
    got = wazuh_stage.run(ctx)
    assert got.state == "skipped"
    return got.reason


def page_for(tmp_path, **over):
    stages = {n: StageState(state="done") for n in SCAN_STAGES}
    stages["wazuh"] = StageState(state="skipped", reason=no_siem_reason(tmp_path))
    stages.update(over)
    t.make_site(tmp_path)
    run = t.plant(tmp_path, stages=stages, artefacts=dict(t.FULL))
    return render_main(build_context(run, load_site(t.SITE, root=tmp_path), t.NOW))


def test_the_no_siem_reason_is_a_configured_skip(tmp_path):
    assert no_siem_reason(tmp_path) in CONFIGURED_OFF
    assert CONFIGURED_OFF[no_siem_reason(tmp_path)] == NO_SIEM + "."


def test_a_configured_off_step_is_not_part_of_this_scan(tmp_path):
    page = text(page_for(tmp_path))
    assert f"Not part of this scan: wazuh — {NO_SIEM}. Every other stage ran to the end." in page
    assert "Not run to the end" not in page and "No stage was skipped" not in page
    assert ".." not in page.replace("...", "")                                         # no double full stop anywhere


def test_with_a_step_that_did_not_finish_too(tmp_path):
    page = text(page_for(tmp_path, tls=StageState(state="failed", reason="testssl exit 2"),
                         ssh=StageState(state="partial", reason="ssh-audit timeout")))
    want = (f"Not part of this scan: wazuh — {NO_SIEM}. Not run to the end: tls — {PLAIN_REASON['failed'][:-1]}; "
            f"ssh — {PLAIN_REASON['partial'][:-1]}.")
    assert want in page and "testssl exit 2" not in page and "ssh-audit timeout" not in page
    assert ".." not in page.replace("...", "")


def test_the_stage_table_says_the_configured_sentence(tmp_path):
    page = page_for(tmp_path)
    row = re.search(r"<tr><td>wazuh</td>(.*?)</tr>", page, re.S).group(1)
    assert NO_SIEM in unescape(row) and PLAIN_REASON["skipped"] not in unescape(row)
    assert "<td>not part of this scan</td>" in row and "skipped" not in row       # r1 NIT-6: the State column too


def test_any_other_skip_still_did_not_run(tmp_path):
    page = text(page_for(tmp_path, smb=StageState(state="skipped", reason="needs ports")))
    assert f"Not run to the end: smb — {PLAIN_REASON['skipped'][:-1]}." in page
    # the no-SIEM reason only counts when it is the stage's whole reason, not a head
    page = text(page_for(Path(str(tmp_path) + "-b"), wazuh=StageState(state="skipped", reason="site has no SIEM configured; x")))
    assert "Not part of this scan" not in page and f"Not run to the end: wazuh — {PLAIN_REASON['skipped'][:-1]}." in page


def test_no_skip_at_all_reads_as_before(tmp_path):
    page = text(page_for(tmp_path, wazuh=StageState(state="done")))
    assert "No stage was skipped: every stage ran to the end." in page and "Not part of this scan" not in page


CARRY = {"carried": 12, "scanned": 9, "carried_from": "20261201_000558", "carried_findings": 55}
LEAD = ("12 of 21 web services were unchanged since run 20261201_000558 (same page fingerprint, last full check at most 7 days "
        "ago), so they were not checked again in this scan: ")


def findings_page(html: str) -> str:
    m = re.search(r'<section class="page" id="findings">(.*?)</section>', html, re.S)
    assert m
    return text(m.group(1))


def test_carried_web_results_are_disclosed_on_the_findings_page(tmp_path):
    """r1 (review 438710cc MUST-1/2): they are web check matches in Appendix C, never findings of the table (no rule reads them),
    and a run from before the web/other split says the total only."""
    page = findings_page(page_for(tmp_path, web=StageState(state="done", counts=CARRY)))
    assert (LEAD + "55 check matches from that run were reused. Appendix C of the technical annex lists web check results by device "
            "and check; those matches are not rows of the table below.") in page
    assert "web finding" not in page
    method = text(page_for(Path(str(tmp_path) + "-m"), web=StageState(state="done", counts=CARRY)))       # r2 SHOULD-7: section 7 agrees
    assert "their check results were reused; Appendix C marks a check as carried where only that run found it" in method
    assert "each marked" not in method and "findings were carried" not in method


def test_the_web_and_other_port_split_is_named(tmp_path):
    split = {**CARRY, "carried_web_findings": 50, "carried_other_findings": 5}
    page = findings_page(page_for(tmp_path, web=StageState(state="done", counts=split)))
    assert (LEAD + "55 check matches from that run were reused (50 on those services, 5 on other ports of the same hosts). Appendix C") in page
    # no other-port line: no split to name
    only = findings_page(page_for(Path(str(tmp_path) + "-w"), web=StageState(state="done", counts={
        **CARRY, "carried_web_findings": 55, "carried_other_findings": 0})))
    assert "were reused. Appendix C" in only and "other ports" not in only


def test_one_and_none(tmp_path):
    one = findings_page(page_for(tmp_path, web=StageState(state="done", counts={**CARRY, "carried_findings": 1, "carried": 1})))
    assert ("1 of 10 web services was unchanged since run 20261201_000558 (same page fingerprint, last full check at most 7 days "
            "ago), so it was not checked again in this scan: 1 check match from that run was reused. Appendix C of the technical "
            "annex lists web check results by device and check; that match is not a row of the table below.") in one
    none = findings_page(page_for(Path(str(tmp_path) + "-0"), web=StageState(state="done", counts={**CARRY, "carried_findings": 0})))
    assert LEAD + "they had no web check match in that run." in none
    assert 'id="carried-web"' not in page_for(Path(str(tmp_path) + "-n"))                 # nothing carried: no line


def test_the_raw_reason_never_shows(tmp_path):
    """r1 NIT-7: the stage's raw reason is never in the main report."""
    assert "site has no SIEM configured" not in page_for(tmp_path)


def test_only_a_skipped_stage_is_configured_off(tmp_path):
    """The reason alone is not enough: a stage that failed or stopped with that text did not run to the end."""
    page = text(page_for(tmp_path, wazuh=StageState(state="failed", reason="site has no SIEM configured")))
    assert "Not part of this scan" not in page and f"Not run to the end: wazuh — {PLAIN_REASON['failed'][:-1]}." in page


# --- T11 lane r1 (safety final MINOR-3): the fragile step on a site whose fragile mode is leave-alone by choice -------------
LEFT_ALONE_WORDS = ("This site's settings leave devices the scanner judged fragile alone, so their deeper checks were not "
                    "part of this scan")


def test_a_fragile_step_left_alone_by_choice_is_not_part_of_this_scan(tmp_path):
    """The no-sources skip of a site whose fragile mode is leave-alone (absent or set, settings that read) is listed with
    the SIEM read under "Not part of this scan", never as a step that did not run, and its raw reason never shows."""
    from scanengine.area_words import FRAGILE_LEFT_ALONE
    assert CONFIGURED_OFF[FRAGILE_LEFT_ALONE] == LEFT_ALONE_WORDS + "."
    html = page_for(tmp_path, fragile=StageState(state="skipped", reason=FRAGILE_LEFT_ALONE))
    page = text(html)
    assert f"Not part of this scan: wazuh — {NO_SIEM}; fragile — {LEFT_ALONE_WORDS}. Every other stage ran to the end." \
        in page
    assert "Not run to the end" not in page and FRAGILE_LEFT_ALONE not in html


@pytest.mark.parametrize("stage", [
    pytest.param(StageState(state="failed", reason="no tier plan: the fragile settings did not read: site.yml: bad"),
                 id="a-setting-that-did-not-read"),
    pytest.param(StageState(state="skipped", reason="no tier plan: the guard was given no tier sources"),
                 id="no-settings-recorded"),
    pytest.param(StageState(state="failed", reason="fragile mode leave-alone: this site leaves every device judged "
                                                   "fragile alone"), id="the-words-on-a-failed-step")])
def test_a_fragile_step_that_did_not_run_for_any_other_reason_stays_a_gap(tmp_path, stage):
    page = text(page_for(tmp_path, fragile=stage))
    assert "Not run to the end: fragile — " in page and LEFT_ALONE_WORDS not in page
