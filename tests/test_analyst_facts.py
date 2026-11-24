"""M4b Task 1: the analyst's fact pack — every finding, device, KPI, stage and run gap as a fact
with a stable id the model must cite. Computed from the run files, never by the model. Synthetic
RFC 5737 runs only (the 12 Nov run is held out, Ruling M4b-1)."""
import json

from scanengine.analyst import build_facts
from scanengine.run import StageState
from test_report_context import (DEVICES, FINDINGS, NOW, RUN_ID, plant, run_files,
                                 site)  # noqa: F401  (site is a fixture)


def facts_of(tmp_path, site, over=None, **run):
    return build_facts(plant(tmp_path, artefacts=run_files(over or {}), **run), site, NOW)


def kinds(pack):
    return {f["id"] for f in pack["facts"]}


def test_every_finding_device_kpi_and_stage_is_a_fact(tmp_path, site):
    ids = kinds(facts_of(tmp_path, site))
    assert {f"F:{f['rule']}" for f in FINDINGS} <= ids
    assert {f"D:{d['id']}" for d in DEVICES} <= ids
    assert {"K:devices", "K:agents", "K:findings_by_severity", "K:alerts_from_scan"} <= ids
    assert {"S:discover", "S:web", "S:analyse"} <= ids
    assert "C:changes" in ids and "R:rules" in ids


def test_ids_are_unique_and_the_index_matches(tmp_path, site):
    pack = facts_of(tmp_path, site)
    ids = [f["id"] for f in pack["facts"]]
    assert len(ids) == len(set(ids))
    assert set(pack["index"]) == set(ids)


def test_two_builds_of_one_run_are_identical(tmp_path, site):
    run_dir = plant(tmp_path)
    assert build_facts(run_dir, site, NOW) == build_facts(run_dir, site, NOW)


def test_a_finding_fact_carries_its_devices_and_computed_role_and_agent_counts(tmp_path, site):
    pack = facts_of(tmp_path, site)
    f = pack["index"][f"F:{FINDINGS[0]['rule']}"]
    assert f["kind"] == "finding"
    assert {d["id"] for d in f["data"]["devices"]} == {d["id"] for d in FINDINGS[0]["devices"]}
    assert f["data"]["count"] == len(FINDINGS[0]["devices"])
    assert sum(f["data"]["by_role"].values()) == f["data"]["count"]   # counted, not left to the model
    assert "without_agent" in f["data"]
    for d in f["data"]["devices"]:                                     # each device's own fact says more
        assert f"F:{FINDINGS[0]['rule']}" in pack["index"][f"D:{d['id']}"]["data"]["findings"]


def gap_texts(pack):
    return [f["data"]["gap"] for f in pack["facts"] if f["id"].startswith("G:")]


def test_a_skipped_stage_is_a_gap(tmp_path, site):
    assert any("web" in g and "skipped" in g for g in gap_texts(facts_of(tmp_path, site)))


def test_fragile_hosts_are_a_gap_naming_them(tmp_path, site):
    gaps = gap_texts(facts_of(tmp_path, site))
    assert any("fragile" in g and "192.0.2.7" in g for g in gaps)


def test_unchecked_siem_and_no_previous_run_are_gaps(tmp_path, site):
    pack = facts_of(tmp_path, site, over={"wazuh.json": None, "diff.json": None,
                                         "inventory.json": [dict(d, wazuh=None, wazuh_checked=False)
                                                            for d in DEVICES]})
    gaps = " | ".join(gap_texts(pack))
    assert "agent coverage was not checked" in gaps
    assert "alerts" in gaps and "not checked" in gaps
    assert "no previous run" in gaps
    assert "C:changes" not in kinds(pack)


def test_a_run_with_no_recorded_stages_says_so(tmp_path, site):
    run_dir = plant(tmp_path)
    data = json.loads((run_dir / "run.json").read_text())
    data["stages"] = {}
    (run_dir / "run.json").write_text(json.dumps(data))
    assert any("recorded no stages" in g for g in gap_texts(build_facts(run_dir, site, NOW)))


def test_engine_warnings_and_rule_errors_are_gaps(tmp_path, site):
    pack = facts_of(tmp_path, site, over={"findings.json": {
        "findings": FINDINGS, "rule_errors": ["rules[1]: bad"], "warnings": ["IEEE vendor table missing"]}})
    gaps = " | ".join(gap_texts(pack))
    assert "IEEE vendor table missing" in gaps and "rules[1]: bad" in gaps


def test_the_rules_fact_lists_the_effective_rules_with_their_conditions(tmp_path, site):
    rules = facts_of(tmp_path, site)["index"]["R:rules"]["data"]["rules"]
    assert rules and all({"id", "severity", "when"} <= set(r) for r in rules)
    assert "smb-signing-not-required" in {r["id"] for r in rules}   # a shipped product rule


def test_a_large_network_stays_within_the_request_budget(tmp_path, site):
    big = [{"id": f"192.0.2.{i}", "ips": [f"192.0.2.{i}"], "macs": [], "vendor": "Example Vendor",
            "names": {"netbios": f"HOST-{i:03}", "rdp": None, "tls": []}, "role": "windows",
            "ports": [{"port": p, "proto": "tcp", "service": "svc", "product": "Example 1.0"}
                      for p in (22, 80, 135, 139, 443, 445, 3389, 5985)],
            "smb_signing": None, "wazuh": None, "wazuh_checked": True, "web": [], "fragile": False,
            "evidence": []} for i in range(1, 251)]
    findings = [{"rule": f"r{i}", "severity": "medium", "title": f"Rule {i}", "action": "Fix.",
                 "devices": [{"id": d["id"], "name": d["names"]["netbios"]} for d in big[:120]]}
                for i in range(40)]
    pack = facts_of(tmp_path, site, over={"inventory.json": big,
                                         "findings.json": {"findings": findings, "rule_errors": []}})
    assert len(json.dumps(pack["facts"], separators=(",", ":"))) < 400_000


def test_a_stage_fact_never_carries_the_counts_no_reader_prints(tmp_path, site):
    """NEXT 54 (Z0 leftover review): the ports fallback's address list, the estimate's basis and
    its fallback reason stay out of the model's facts, as they stay out of the report and the
    console (scanengine.run.COUNTS_NOT_SHOWN); the fallback's count still goes in."""
    from test_report_context import STAGES
    stages = dict(STAGES)
    stages["ports"] = StageState("partial", counts={
        "open": 6, "auto_fragile_fallback": [{"ip": "192.0.2.9", "reason": "extra port call failed"}],
        "auto_fragile_fallback_count": 1, "estimate_basis": "exact", "estimate_extra_error": "e"})
    pack = facts_of(tmp_path, site, stages=stages)
    ports = next(f for f in pack["facts"] if f["id"] == "S:ports")
    text = json.dumps(ports)
    assert "auto_fragile_fallback_count" in text and "192.0.2.9" not in text
    assert "estimate_basis" not in text and "estimate_extra_error" not in text


def test_a_stage_whose_counts_are_not_a_dict_becomes_none_and_a_dict_is_still_filtered(tmp_path,
                                                                                       site):
    """scanengine/analyst.py:107 (VM ruling): counts that are not a dict (a list, None: an older or
    hand-edited run.json) become None in the stage fact, never passed through, so an address list
    cannot reach the analyst's prompt that way; a dict is still filtered by COUNTS_NOT_SHOWN."""
    from test_report_context import STAGES
    stages = dict(STAGES)
    stages["ports"] = StageState("partial", counts=["open", "estimate_basis", "192.0.2.9"])
    stages["web"] = StageState("done", counts=None)
    stages["discover"] = StageState("done", counts={"live": 3, "estimate_basis": "exact"})
    index = facts_of(tmp_path, site, stages=stages)["index"]
    assert index["S:ports"]["data"]["counts"] is None          # the list is dropped, not shown
    assert "192.0.2.9" not in json.dumps(index["S:ports"])
    assert index["S:web"]["data"]["counts"] is None             # None stays None, not {}
    assert index["S:discover"]["data"]["counts"] == {"live": 3}  # a dict: filtered as before
