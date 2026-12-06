"""The report's "What the scan could not check" appendix lines (PORTS-FAIL-1, PARTIAL-1, PASSB-2)."""
import pytest
from test_report_context import NOW, SITE, make_site, plant

from scanengine.report import _scan_gaps, build_context, render_main
from scanengine.run import StageState
from scanengine.site import load_site

VERSIONS = StageState("partial", reason="x", counts={"failed": [
    {"ip": "192.0.2.5", "reason": "nmap exited 1"}, {"ip": "192.0.2.6", "reason": "timed out"}]})
PORTS = StageState("partial", reason="x", counts={"failed_groups": [
    {"group": 1, "hosts": ["192.0.2.7", "192.0.2.8"], "reason": "nmap exited 2"}]})
WEB = StageState("done", counts={"pass_b_unmapped_tech": {"Zope": 2, "Acme CMS": 5},
                                 "pass_b_unmapped_templates": {"odd-template": 1}})


def html_for(tmp_path, **stages):
    make_site(tmp_path)
    stages = {"discover": StageState("done"), **stages, "analyse": StageState("done")}
    return render_main(build_context(plant(tmp_path, stages=stages),
                                     load_site(SITE, root=tmp_path), NOW))


def test_the_three_lists_render(tmp_path):
    page = html_for(tmp_path, versions=VERSIONS, ports=PORTS, web=WEB)
    section = page.split("What the scan could not check", 1)[1].split("<h", 1)[0]
    # r7c: the hosts and the group stay; the tool's own reason is the loopback annex's (Appendix J), never the LAN page's
    assert "192.0.2.5; 192.0.2.6." in section and "nmap exited" not in page and "timed out" not in page
    assert "group 1 (192.0.2.7, 192.0.2.8)" in section
    assert "Acme CMS: 5; Zope: 2" in section and "odd-template: 1" in section
    assert "Pass B" not in page and "template map" not in page and "template tag" not in page


def test_nothing_renders_when_every_key_is_absent(tmp_path):
    assert "could not check" not in html_for(tmp_path, versions=StageState("done"), web=StageState("done"))


@pytest.mark.parametrize("web_counts", [
    {"pass_b_unmapped_tech": "not run", "pass_b_unmapped_templates": "not run"},
    {"pass_b_unmapped_tech": {}, "pass_b_unmapped_templates": {}},
    {"pass_b_unmapped_tech": None}])
def test_not_run_empty_or_odd_web_values_render_nothing(tmp_path, web_counts):
    assert "could not check" not in html_for(tmp_path, web=StageState("done", counts=web_counts))


def test_only_the_keys_present_render():
    from scanengine.run import RunState
    run = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                   stages={"ports": PORTS}, state="partial")
    gaps = _scan_gaps(run)
    assert gaps["version_hosts"] == [] and gaps["unmapped_tech"] == [] and gaps["port_groups"]


def test_changes_section_names_hosts_whose_versions_were_not_checked(tmp_path):
    make_site(tmp_path)
    from test_report_context import run_files
    files = run_files({"diff.json": {"previous": "20261101_100000", "new": [], "gone": [],
                                     "changes": [], "agents": None,
                                     "versions_unchecked": ["192.0.2.5"]}})
    page = render_main(build_context(plant(tmp_path, artefacts=files),
                                     load_site(SITE, root=tmp_path), NOW))
    assert "Version changes not checked" in page and "192.0.2.5" in page


@pytest.mark.parametrize("fallback,marker", [
    ({"wordpress": 2}, "(too broad for a check: automatic scan ran)"),     # PASSB-3 ran -as for it
    (None, "(too broad, not run)"),                                       # an older run: nothing ran
    ({"joomla": 1}, "(too broad, not run)")])                             # -as ran for another name
def test_a_tag_too_broad_for_pass_b_says_what_ran(tmp_path, fallback, marker):
    """tfw4 N1 + R33: an over-cap name says "automatic scan ran" only when this run's
    pass_b_as_fallback names it; otherwise nothing ran for it and the report says so."""
    from scanengine.nuclei_pass_b import PASS_B_TAG_MAX
    counts = {"pass_b_unmapped_tech": {"WordPress": 3},
              "pass_b_unmapped_templates": {"wordpress": PASS_B_TAG_MAX + 900, "odd": 1, "none": 0}}
    if fallback is not None:
        counts["pass_b_as_fallback"] = fallback
    section = html_for(tmp_path, web=StageState("done", counts=counts)).split(
        "What the scan could not check", 1)[1].split("<h", 1)[0]
    assert f"wordpress: {PASS_B_TAG_MAX + 900} {marker}" in section
    assert "odd: 1;" in section and "odd: 1 (too broad" not in section
    assert "none: 0 (nothing to run)" in section


def test_pass_b_as_fallback_is_listed_and_the_marker_names_the_automatic_scan(tmp_path):
    """R31: an unrecognised tag over the cap runs main's -as for that device; the report says so."""
    from scanengine.nuclei_pass_b import PASS_B_TAG_MAX
    web = StageState("done", counts={"pass_b_unmapped_tech": {"WordPress": 3},
                                     "pass_b_unmapped_templates": {"wordpress": PASS_B_TAG_MAX + 1},
                                     "pass_b_as_fallback": {"wordpress": 3}})
    section = html_for(tmp_path, web=web).split("What the scan could not check", 1)[1].split("<h", 1)[0]
    assert ("Unrecognised technologies with too many checks to pick: the automatic scan ran on "
            "those devices instead (wordpress: 3)") in section
    assert "(too broad for a check: automatic scan ran)" in section and "not run)" not in section


@pytest.mark.parametrize("fallback", ["not run", None, {}, {"x": "many"}])
def test_an_absent_or_not_run_as_fallback_renders_nothing(tmp_path, fallback):
    counts = {"pass_b_unmapped_tech": {"Zope": 2}}
    if fallback is not None:
        counts["pass_b_as_fallback"] = fallback
    section = html_for(tmp_path, web=StageState("done", counts=counts)).split(
        "What the scan could not check", 1)[1].split("<h", 1)[0]
    assert "automatic scan on" not in section
