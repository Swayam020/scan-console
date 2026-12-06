"""GIVEUP-1 task 5: the report's "What the scan could not check" says what the tools gave up on."""
import re

from test_report_context import NOW, SITE, make_site, plant

from scanengine.report import _scan_gaps, build_context, render_main
from scanengine.run import RunState, StageState
from scanengine.site import load_site

WEB = StageState("done", counts={
    "gave_up": 3, "gave_up_hosts": [
        {"ip": "192.0.2.5", "port": 80, "tool": "nuclei"}, {"ip": "192.0.2.5", "port": 8080, "tool": "nuclei"},
        {"ip": "192.0.2.6", "port": 443, "tool": "nuclei"},
        {"ip": "192.0.2.9", "port": 80, "tool": "nuclei", "carried_from": "20261101_100000"}],
    "gave_up_carried": 1, "gave_up_unknown_carried": 2, "unattributed": 4})
PORTS = StageState("done", counts={"gave_up": 1, "gave_up_hosts": [{"ip": "192.0.2.7", "tool": "nmap"}]})
VERS = StageState("done", counts={"gave_up": 2, "gave_up_hosts": [{"ip": "192.0.2.7", "tool": "nmap"},
                                                                {"ip": "192.0.2.8", "tool": "nmap"}]})


def section(tmp_path, **stages):
    make_site(tmp_path)
    stages = {"discover": StageState("done"), **stages, "analyse": StageState("done")}
    page = render_main(build_context(plant(tmp_path, stages=stages),
                                     load_site(SITE, root=tmp_path), NOW))
    return page.split("What the scan could not check", 1)[1].split("<h", 1)[0] \
        if "could not check" in page else ""


def test_report_says_stopped_testing_n_services_on_m_devices(tmp_path):
    s = section(tmp_path, web=WEB)
    assert "stopped testing 3 web services on 2 devices: they stopped answering" in s
    assert "192.0.2.5:80" in s and "192.0.2.6:443" in s


def test_report_counts_ports_and_versions_devices_once(tmp_path):
    s = section(tmp_path, ports=PORTS, versions=VERS)
    assert "stopped retrying some probes on 2 devices" in s      # 192.0.2.7 is in both, counted once
    assert "192.0.2.7" in s and "192.0.2.8" in s


def test_carried_gap_and_not_known_lines(tmp_path):
    s = section(tmp_path, web=WEB)
    assert "1 web service was not tested in the last full check either" in s
    assert "Not known for 2 carried web services" in s


def test_unattributed_is_a_number_only(tmp_path):
    s = section(tmp_path, web=WEB)
    assert "4 give-up messages could not be tied to a device" in s


def test_version_not_checked_reads_not_checked_never_zero(tmp_path):
    s = section(tmp_path, web=StageState("done", counts={"give_up_check": "not checked for this version (nuclei 3.12.0)"}))
    # NEXT 533: same fact, plain words ("(the web check 3.12.0)" was clumsy)
    assert "not checked for version 3.12.0 of the web check" in s and "0 web services" not in s
    assert "(the web check 3.12.0)" not in s
    assert "nuclei" not in s


def test_httpx_not_visible_sentence(tmp_path):
    s = section(tmp_path, web=StageState("done", counts={"httpx_give_ups": "not visible"}))
    assert "cannot tell whether it skipped unresponsive web services" in s


def test_clean_check_alone_prints_no_section(tmp_path):
    assert section(tmp_path, web=StageState("done", counts={"gave_up": 0, "gave_up_hosts": []}),
                   ports=StageState("done", counts={"gave_up": 0, "gave_up_hosts": []})) == ""


def test_no_path_or_log_name_in_the_new_lines(tmp_path):
    s = section(tmp_path, web=WEB, ports=PORTS)
    assert not re.search(r"\.log\b|/data/|runs/|web-pass", s)


def test_scan_gaps_none_only_when_everything_empty():
    run = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                   stages={"web": StageState("done", counts={"gave_up": 0, "gave_up_hosts": []})}, state="done")
    assert _scan_gaps(run) is None
    run.stages["web"].counts = {"gave_up": 1, "gave_up_hosts": [{"ip": "192.0.2.5", "port": 80, "tool": "nuclei"}]}
    assert _scan_gaps(run) is not None
