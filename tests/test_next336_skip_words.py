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


def test_carried_web_findings_are_disclosed_on_the_findings_page(tmp_path):
    page = page_for(tmp_path, web=StageState(state="done", counts=CARRY))
    m = re.search(r'<section class="page" id="findings">(.*?)</section>', page, re.S)
    assert m
    want = ("55 web findings in this report come from run 20261201_000558: 12 of 21 web services were unchanged since then "
            "(same page fingerprint, last full check at most 7 days ago), so they were not checked again in this scan; "
            "Appendix C of the technical annex marks each.")
    assert want in text(m.group(1))
    one = page_for(Path(str(tmp_path) + "-1"), web=StageState(state="done", counts={**CARRY, "carried_findings": 1, "carried": 1}))
    assert "1 web finding in this report comes from run 20261201_000558: 1 of 10 web services was unchanged" in text(one)
    none = page_for(Path(str(tmp_path) + "-0"), web=StageState(state="done", counts={**CARRY, "carried_findings": 0}))
    assert ("No web findings come from an earlier run: 12 of 21 web services were unchanged since run 20261201_000558 and "
            "had none then") in text(none)
    assert "come from run" not in text(page_for(Path(str(tmp_path) + "-n")))            # nothing carried: no line


def test_only_a_skipped_stage_is_configured_off(tmp_path):
    """The reason alone is not enough: a stage that failed or stopped with that text did not run to the end."""
    page = text(page_for(tmp_path, wazuh=StageState(state="failed", reason="site has no SIEM configured")))
    assert "Not part of this scan" not in page and f"Not run to the end: wazuh — {PLAIN_REASON['failed'][:-1]}." in page
