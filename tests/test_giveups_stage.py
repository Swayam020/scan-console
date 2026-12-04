"""GIVEUP-1 task 3: one reader per stage, run by the pipeline on every exit (spec §2, S5, S6)."""
import json
import shutil
from pathlib import Path

from helpers import make_ctx
from scanengine import giveups
from scanengine.pipeline import run_pipeline
from scanengine.run import RunState, StageState
from scanengine.stages import StageResult

CONFIG = Path(__file__).resolve().parents[1] / "config"
SKIP = "[INF] Skipped {ip}:{port} from target list as found unresponsive 30 times\n"
BANNER = "Starting Nmap 7.993 ( https://nmap.org ) at 2026-11-25 10:00 IST\n"
NMAP_GIVEUP = "Warning: {ip} giving up on port because retransmission cap hit (2).\n"
# NEXT 512: the ports stage runs --max-retries 1, so cap 1 there is a filtered answer. Tests of
# the give-up path use cap 2; cap-1 tests are below.
NMAP_CAP2 = "Warning: {ip} giving up on port because retransmission cap hit (2).\n"
TOOLS = {"nuclei": {"version": "3.11.1"}, "nmap": {"version": "7.993"}}


def run_dir(tmp_path, ports=None, services=None):
    d = tmp_path / "run"
    d.mkdir()
    (d / "ports.json").write_text(json.dumps(ports or {"192.0.2.5": [], "192.0.2.6": []}))
    (d / "hosts.json").write_text(json.dumps([{"ip": ip} for ip in (ports or {"192.0.2.5": [], "192.0.2.6": []})]))
    (d / "web-services.json").write_text(json.dumps(
        services or {"http://192.0.2.5:80": {}, "http://192.0.2.6:8080": {}}))
    return d


def test_web_counts_services_and_devices(tmp_path):
    d = run_dir(tmp_path)
    (d / "web-pass-a.log").write_text(SKIP.format(ip="192.0.2.5", port=80)
                                      + SKIP.format(ip="203.0.113.9", port=80))
    (d / "nuclei").mkdir()
    (d / "nuclei" / "192.0.2.6-b.log").write_text(SKIP.format(ip="192.0.2.6", port=8080))
    c = giveups.stage_counts(d, "web", TOOLS)
    assert c["gave_up"] == 2 and c["unattributed"] == 1
    assert {(r["ip"], r["port"]) for r in c["gave_up_hosts"]} == {("192.0.2.5", 80), ("192.0.2.6", 8080)}


def test_gave_up_is_zero_when_the_check_ran_clean(tmp_path):
    d = run_dir(tmp_path)
    (d / "web-pass-a.log").write_text("[INF] nothing wrong\n")
    c = giveups.stage_counts(d, "web", TOOLS)
    assert c["gave_up"] == 0 and c["gave_up_hosts"] == [] and "unattributed" not in c


def test_no_logs_means_the_tool_did_not_run_no_counts(tmp_path):
    assert giveups.stage_counts(run_dir(tmp_path), "web", TOOLS) is None


def test_version_mismatch_writes_not_checked_never_zero(tmp_path):
    d = run_dir(tmp_path)
    (d / "web-pass-a.log").write_text(SKIP.format(ip="192.0.2.5", port=80))
    c = giveups.stage_counts(d, "web", {"nuclei": {"version": "3.12.0"}})
    assert c == {"give_up_check": "not checked for this version (nuclei 3.12.0)"}


def test_ports_retry_first_attempt_give_up_not_counted(tmp_path):
    d = run_dir(tmp_path)
    (d / "ports.log").write_text(BANNER + NMAP_GIVEUP.format(ip="192.0.2.5") + "exit 1\n"
                                 + BANNER + "Nmap done\n")
    assert giveups.stage_counts(d, "ports", TOOLS)["gave_up"] == 0


def test_ports_retry_final_attempt_give_up_counted(tmp_path):
    d = run_dir(tmp_path)
    (d / "ports.log").write_text(BANNER + "x\n" + BANNER + NMAP_GIVEUP.format(ip="192.0.2.5"))
    c = giveups.stage_counts(d, "ports", TOOLS)
    assert c["gave_up"] == 1 and c["gave_up_hosts"] == [{"ip": "192.0.2.5", "tool": "nmap", "cap": 2}]


def test_log_without_banner_is_read_whole(tmp_path):
    d = run_dir(tmp_path)
    (d / "versions.log").write_text(NMAP_GIVEUP.format(ip="192.0.2.6"))
    assert giveups.stage_counts(d, "versions", TOOLS)["gave_up"] == 1


def test_per_group_ports_logs_and_per_host_version_logs_are_read(tmp_path):
    d = run_dir(tmp_path)
    (d / "ports").mkdir()
    (d / "ports" / "0.log").write_text(NMAP_GIVEUP.format(ip="192.0.2.5"))
    (d / "versions").mkdir()
    (d / "versions" / "192.0.2.6.log").write_text(NMAP_GIVEUP.format(ip="192.0.2.6"))
    assert giveups.stage_counts(d, "ports", TOOLS)["gave_up"] == 1
    assert giveups.stage_counts(d, "versions", TOOLS)["gave_up"] == 1


def _pipeline(tmp_path, result_for_web):
    run = tmp_path / "20261112_145000"
    run.mkdir()
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")
    (run / "hosts.json").write_text("[]")
    (run / "ports.json").write_text(json.dumps({"192.0.2.5": []}))
    (run / "web-services.json").write_text(json.dumps({"http://192.0.2.5:80": {}}))
    (run / "web-pass-a.log").write_text(SKIP.format(ip="192.0.2.5", port=80))
    state = RunState(id=run.name, range="192.0.2.0/29", profile="standard",
                     started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6", privileged=False,
                     tools=TOOLS, stages={"discover": StageState(), "ports": StageState(), "web": StageState(),
                                          "analyse": StageState()})
    return run_pipeline(state, make_ctx(run), {}, {"discover": lambda ctx: StageResult("done"), "ports": lambda ctx: StageResult("done"),
                                                     "web": result_for_web})


def test_pipeline_adds_the_counts_on_a_failed_exit_too(tmp_path):
    state = _pipeline(tmp_path, lambda ctx: StageResult("failed", reason="nuclei pass A failed"))
    assert state.stages["web"].counts["gave_up"] == 1


def test_pipeline_adds_the_counts_to_a_counts_less_result(tmp_path):
    state = _pipeline(tmp_path, lambda ctx: StageResult("done"))
    assert state.stages["web"].counts["gave_up"] == 1


def test_a_reader_error_never_fails_the_stage(tmp_path, monkeypatch):
    monkeypatch.setattr(giveups, "stage_counts", lambda *a, **k: 1 / 0)
    state = _pipeline(tmp_path, lambda ctx: StageResult("done"))
    assert state.stages["web"].state == "done" and "gave_up" not in state.stages["web"].counts


def test_web_counts_say_httpx_give_ups_are_not_visible(tmp_path):
    # Task 0 (25 Nov): httpx never printed its skip line under our flags, with or without -silent
    d = run_dir(tmp_path)
    (d / "httpx.log").write_text("")
    assert giveups.stage_counts(d, "web", TOOLS)["httpx_give_ups"] == "not visible"
    (d / "web-pass-a.log").write_text("[INF] ok\n")
    c = giveups.stage_counts(d, "web", TOOLS)
    assert c["httpx_give_ups"] == "not visible" and c["gave_up"] == 0
    assert "httpx_give_ups" not in (giveups.stage_counts(d, "ports", TOOLS) or {})


# --- review 78e4374: M2, rows, nuclei-only fallback, atomic write, httpx returns, exits -----------------

import os    # noqa: E402

from scanengine.guard import Stopped    # noqa: E402


def test_ports_attributes_against_hosts_json_not_ports_json(tmp_path):
    # a failed or stopped ports exit never wrote ports.json: the stage's INPUT (hosts.json) is the target set
    d = tmp_path / "run"
    d.mkdir()
    (d / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.5"}, {"ip": "192.0.2.6"}]))
    (d / "ports.log").write_text(BANNER + NMAP_GIVEUP.format(ip="192.0.2.5"))
    c = giveups.stage_counts(d, "ports", TOOLS)
    assert c["gave_up"] == 1 and "unattributed" not in c


def test_versions_still_attributes_against_ports_json(tmp_path):
    d = run_dir(tmp_path)
    (d / "versions.log").write_text(NMAP_GIVEUP.format(ip="192.0.2.6"))
    assert giveups.stage_counts(d, "versions", TOOLS)["gave_up"] == 1


def test_rows_carry_times_or_cap(tmp_path):
    d = run_dir(tmp_path)
    (d / "web-pass-a.log").write_text(SKIP.format(ip="192.0.2.5", port=80))
    (d / "ports.log").write_text(BANNER + NMAP_GIVEUP.format(ip="192.0.2.5"))
    assert giveups.stage_counts(d, "web", TOOLS)["gave_up_hosts"] == [
        {"ip": "192.0.2.5", "port": 80, "tool": "nuclei", "times": 30}]
    assert giveups.stage_counts(d, "ports", TOOLS)["gave_up_hosts"] == [
        {"ip": "192.0.2.5", "tool": "nmap", "cap": 2}]


def test_nuclei_only_run_falls_back_to_the_candidate_ports(tmp_path):
    d = run_dir(tmp_path, ports={"192.0.2.5": [{"port": 80}], "192.0.2.6": [{"port": 8080}]})
    (d / "web-services.json").unlink()                       # no httpx: the services file is never written
    (d / "web-pass-a.log").write_text(SKIP.format(ip="192.0.2.5", port=80))
    c = giveups.stage_counts(d, "web", TOOLS)
    assert c["gave_up"] == 1 and "unattributed" not in c


def test_no_readable_target_list_reads_not_checked_never_zero(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    (d / "web-pass-a.log").write_text(SKIP.format(ip="192.0.2.5", port=80))
    c = giveups.stage_counts(d, "web", TOOLS)
    assert "give_up_check" in c and "gave_up" not in c


def test_a_failed_atomic_replace_leaves_web_services_json_intact(tmp_path, monkeypatch):
    d = run_dir(tmp_path, services={"http://192.0.2.5:80": {"carried_from": None, "gave_up": None}})
    before = (d / "web-services.json").read_text()
    (d / "web-pass-a.log").write_text(SKIP.format(ip="192.0.2.5", port=80))

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", boom)
    c = giveups.stage_counts(d, "web", TOOLS)                # the counts still come back
    assert c["gave_up"] == 1
    assert (d / "web-services.json").read_text() == before
    assert [p.name for p in d.iterdir() if p.name.startswith("web-services.json.")] == []   # no tmp left


def test_counts_less_httpx_returns_stay_without_counts(tmp_path):
    # web.py:554/:564: httpx itself failed, the stage never reached nuclei: no services file, no pass logs
    d = run_dir(tmp_path)
    (d / "web-services.json").unlink()
    (d / "httpx.log").write_text("")
    assert giveups.stage_counts(d, "web", TOOLS) is None


def _pipe(tmp_path, web):
    return _pipeline(tmp_path, web)


def test_pipeline_a_stopped_stage_still_gets_its_counts(tmp_path):
    def stopped(ctx):
        raise Stopped("run stopped")
    state = _pipe(tmp_path, stopped)
    assert state.stages["web"].state == "stopped" and state.stages["web"].counts["gave_up"] == 1


def test_pipeline_a_stage_that_raises_still_gets_its_counts(tmp_path):
    def broken(ctx):
        raise RuntimeError("stage bug")
    state = _pipe(tmp_path, broken)
    assert state.stages["web"].state == "failed" and state.stages["web"].counts["gave_up"] == 1


# --- whole-branch review daa9b8c: M1 name services, m1 unparsable token, m2 carried rows ------------------

NAME_URL = "https://www.example.test:443"


def name_run(tmp_path, extra_services=None):
    d = tmp_path / "run"
    d.mkdir()
    (d / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.5"}]))
    (d / "ports.json").write_text(json.dumps({"192.0.2.5": [{"port": 443}]}))
    services = {NAME_URL: {"carried_from": None, "gave_up": None}} | (extra_services or {})
    (d / "web-services.json").write_text(json.dumps(services))
    return d


def test_name_service_is_marked_gave_up_from_the_name_log(tmp_path):
    # name jobs pass `-u <ip_url>` + `-H Host: nm`: nuclei's token is ip:port, the service is keyed by name
    d = name_run(tmp_path)
    (d / "web-pass-a-www.example.test.log").write_text(SKIP.format(ip="192.0.2.5", port=443))
    c = giveups.stage_counts(d, "web", TOOLS)
    assert c["gave_up"] == 1 and "unattributed" not in c
    assert c["gave_up_hosts"][0]["name"] == "www.example.test" and c["gave_up_hosts"][0]["port"] == 443
    assert json.loads((d / "web-services.json").read_text())[NAME_URL]["gave_up"] is True


def test_name_service_with_a_clean_log_is_false(tmp_path):
    d = name_run(tmp_path)
    (d / "web-pass-a-www.example.test.log").write_text("[INF] fine\n")
    giveups.stage_counts(d, "web", TOOLS)
    assert json.loads((d / "web-services.json").read_text())[NAME_URL]["gave_up"] is False


def test_per_device_name_log_is_tied_to_its_name(tmp_path):
    d = name_run(tmp_path)
    (d / "nuclei").mkdir()
    (d / "nuclei" / "192.0.2.5-www.example.test-b.log").write_text(SKIP.format(ip="192.0.2.5", port=443))
    c = giveups.stage_counts(d, "web", TOOLS)
    assert c["gave_up"] == 1
    assert json.loads((d / "web-services.json").read_text())[NAME_URL]["gave_up"] is True


def test_a_name_record_with_no_log_is_not_known_never_false(tmp_path):
    other = "https://other.example.test:443"
    d = name_run(tmp_path, {other: {"carried_from": None, "gave_up": None}})
    (d / "web-pass-a-www.example.test.log").write_text("[INF] fine\n")      # nothing for other.example.test
    giveups.stage_counts(d, "web", TOOLS)
    saved = json.loads((d / "web-services.json").read_text())
    assert saved[NAME_URL]["gave_up"] is False and saved[other]["gave_up"] is None


def test_a_plain_record_without_its_log_is_not_known_in_per_device_mode(tmp_path):
    d = name_run(tmp_path, {"http://192.0.2.5:80": {"carried_from": None, "gave_up": None},
                            "http://192.0.2.6:80": {"carried_from": None, "gave_up": None}})
    (d / "nuclei").mkdir()
    (d / "nuclei" / "192.0.2.5-a.log").write_text("[INF] fine\n")
    giveups.stage_counts(d, "web", TOOLS)
    saved = json.loads((d / "web-services.json").read_text())
    assert saved["http://192.0.2.5:80"]["gave_up"] is False and saved["http://192.0.2.6:80"]["gave_up"] is None


def test_a_token_with_no_port_or_unparsable_is_unattributed(tmp_path):
    d = run_dir(tmp_path)
    (d / "web-pass-a.log").write_text(
        "Skipped http://192.0.2.4 from target list as found unresponsive 30 times\n"
        "Skipped garbage!! from target list as found unresponsive 30 times\n")
    c = giveups.stage_counts(d, "web", TOOLS)
    assert c["gave_up"] == 0 and c["unattributed"] == 2


def test_version_mismatch_and_no_list_still_carry_the_carried_rows(tmp_path):
    d = run_dir(tmp_path, services={"http://192.0.2.5:80": {"carried_from": "r1", "gave_up": True}})
    (d / "web-pass-a.log").write_text("[INF] x\n")
    c = giveups.stage_counts(d, "web", {"nuclei": {"version": "9.9.9"}})
    assert c["give_up_check"] and c["gave_up_carried"] == 1
    assert c["gave_up_hosts"] == [{"ip": "192.0.2.5", "port": 80, "tool": "nuclei", "carried_from": "r1"}]


def test_no_readable_target_list_says_not_checked_and_counts_nothing(tmp_path):
    """No ports.json and an unreadable web-services.json: the no-list return. Carried rows cannot meet this
    path (they live in web-services.json, and a readable one with entries is the target list itself), so the
    carried half of that return is covered by the version-mismatch test above."""
    d = tmp_path / "run"
    d.mkdir()
    (d / "web-services.json").write_text("not json")
    (d / "web-pass-a.log").write_text(SKIP.format(ip="192.0.2.5", port=80))
    c = giveups.stage_counts(d, "web", TOOLS)
    assert "give_up_check" in c and "gave_up" not in c


# --- nuclei 3.11.1 lines: the first three laptop-verified (masked, byte-exact); nmap 7.92 --------------------------------
NUCLEI_REAL = [
    ("[INF] Skipped 192.0.2.11:5800 from target list as found unresponsive 30 times\n", "192.0.2.11", 5800, 30),
    ("[INF] Skipped 192.0.2.11:5800 from target list as found unresponsive 32 times\n", "192.0.2.11", 5800, 32),
    ('[INF] Skipped 192.0.2.10:4040 from target list as found unresponsive permanently: '
     'cause="port closed or filtered" address=192.0.2.10:4040 chain="no route to host; got err while '
     'executing http://192.0.2.10:4040/x/"\n', "192.0.2.10", 4040, "permanent"),
    # the two below are CONSTRUCTED variants (not laptop lines): an https target with no chain, and a
    # bare host:port URL in the chain; they pin the parser on shapes the real permanently line can take
    ('[INF] Skipped https://192.0.2.10:8443/x from target list as found unresponsive permanently: '
     'cause="port closed or filtered" address=192.0.2.10:8443\n', "192.0.2.10", 8443, "permanent"),
    ('[INF] Skipped 192.0.2.10:4040 from target list as found unresponsive permanently: cause="x" '
     'address=192.0.2.10:4040 chain="got err while executing http://192.0.2.10:4040"\n', "192.0.2.10", 4040, "permanent"),
]


def test_real_nuclei_lines_parse_to_host_port_times():
    for line, ip, port, times in NUCLEI_REAL:
        assert giveups.parse_nuclei_rows(line) == [(ip, port, times)], line


def test_nmap_792_is_a_verified_version():
    assert "7.92" in giveups.REGEX_VERSIONS["nmap"]
    assert giveups.version_check("nmap", "7.92") is None


def test_ports_cap_1_is_a_filtered_answer_not_a_give_up(tmp_path):
    """NEXT 512: the ports stage runs nmap with --max-retries 1, so cap 1 is the normal filtered
    answer: not in gave_up, listed apart as not re-checked."""
    d = run_dir(tmp_path)
    (d / "ports.log").write_text(BANNER + NMAP_GIVEUP.format(ip="192.0.2.5").replace("(2)", "(1)"))
    c = giveups.stage_counts(d, "ports", TOOLS)
    assert c["gave_up"] == 0 and c["gave_up_hosts"] == []
    assert c["not_rechecked"] == 1
    assert c["not_rechecked_hosts"] == [
        {"ip": "192.0.2.5", "tool": "nmap", "cap": 1, "reason": "filtered"}]


def test_versions_cap_1_stays_a_give_up(tmp_path):
    """The versions stage passes no --max-retries (nmap's default is 10), so cap 1 there is a
    real give-up and must not be reclassified."""
    d = run_dir(tmp_path)
    (d / "versions.log").write_text(BANNER + NMAP_GIVEUP.format(ip="192.0.2.6").replace("(2)", "(1)"))
    c = giveups.stage_counts(d, "versions", TOOLS)
    assert c["gave_up"] == 1 and "not_rechecked" not in c
    assert c["gave_up_hosts"] == [{"ip": "192.0.2.6", "tool": "nmap", "cap": 1}]
