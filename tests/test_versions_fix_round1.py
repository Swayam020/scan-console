"""Task 6 fix round 1: a failed -sV host keeps web and TLS coverage, the `partial` stage state is
known to every consumer, rebuild re-derives per-host versions, the live log tails them.
Synthetic RFC 5737 addresses only."""
import json

from app import manager, views
from helpers import FakeGuard, make_ctx, tool_infos
from scanengine import cli, diff, pipeline, report
from scanengine.run import RunState, StageState
from scanengine.stages import tls, web

A, B = "192.0.2.2", "192.0.2.3"


def state_with(**stages):
    return RunState(id="20261120_100000", range="192.0.2.0/29", profile="standard",
                    started="2026-11-20T10:00:00+05:30", scanner_ip="192.0.2.1",
                    privileged=True, stages={k: StageState(state=v) for k, v in stages.items()},
                    state="done")


def test_versions_failed_host_still_gets_web_and_tls(tmp_path):
    # A has a versions entry; B's -sV failed, so only ports.json knows it
    (tmp_path / "ports.json").write_text(json.dumps(
        {A: [{"port": 80}], B: [{"port": 443}, {"port": 8080}, {"port": 465}]}))
    (tmp_path / "versions.json").write_text(json.dumps({A: {"ports": [
        {"port": 80, "proto": "tcp", "service": "http", "product": "", "scripts": {},
         "cert_sha1": None}], "hostscripts": {}}}))
    ctx = make_ctx(tmp_path, FakeGuard(tmp_path), tools=tool_infos("testssl"))
    cands = web._candidates(json.loads((tmp_path / "versions.json").read_text()),
                            json.loads((tmp_path / "ports.json").read_text()))
    urls = [u for _ip, u in cands]
    assert f"http://{A}:80" in urls
    assert {f"https://{B}:443", f"http://{B}:443", f"http://{B}:8080"} <= set(urls)
    assert any(t[0] == B and t[1] == 465 for t in tls.targets(ctx))


def test_web_with_versions_for_every_host_adds_nothing_from_ports():
    versions = {A: {"ports": [{"port": 22, "service": "ssh", "scripts": {}}]}}
    assert web._candidates(versions, {A: [{"port": 80}]}) == []


def test_partial_is_a_problem_state_everywhere():
    st = state_with(discover="done", versions="partial", analyst="partial")
    assert pipeline.failed_scan_stages(st) == ["versions"]
    assert report.failed_scan_stages(st) == ["versions"]
    assert views.failed_stages({"versions": {"state": "partial"}}) == ["versions"]
    assert cli.exit_code(st) == 1
    # item 4 #4 (29 Nov): the analyst post stage no longer voids a baseline, so this run is versions-partial only, which PARTIAL-1
    # (23 Nov, after this test) keeps comparable; a partial SCAN stage other than versions still voids it
    assert diff._comparable(st)
    assert not diff._comparable(state_with(discover="done", ports="partial", analyst="partial"))
    # NEXT 458a: the old run page's stage words are gone from views.py (it keeps the run-state word only); /ui says them from
    # the feed, so this pin follows the kept helper
    assert views.run_label("partial") == "Partial"


def test_clean_run_still_exits_zero_and_is_comparable():
    st = state_with(discover="done", versions="done")
    assert cli.exit_code(st) == 0 and diff._comparable(st)


def test_rebuild_gate_sees_per_host_versions(tmp_path):
    assert not cli._has_versions_xml(tmp_path)
    (tmp_path / "versions").mkdir()
    assert not cli._has_versions_xml(tmp_path)          # purged: empty folder is not raw data
    (tmp_path / "versions" / f"{A}.xml").write_text("<nmaprun/>")
    assert cli._has_versions_xml(tmp_path)
    other = tmp_path / "old"
    other.mkdir()
    (other / "versions.xml").write_text("<nmaprun/>")
    assert cli._has_versions_xml(other)


def test_live_log_tails_per_host_versions_logs():
    assert "versions/*.log" in manager.STAGE_LOGS["versions"]
