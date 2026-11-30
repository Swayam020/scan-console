"""HYPERVISOR-CHECK-30N step 5b (plan v4 §4, §7): the per-address results file hypervisor/<ip>.json, the device's
`hypervisor` field in the inventory (read fail-closed), and the two 427 (SLP) findings from the port list."""
import json
import stat

import pytest

from scanengine import inventory, pipeline, rules
from scanengine.run import RunState, StageState
from test_hvcheck_step3_handoff import (CONFIRMED, ESXI, KEPT, PLAN, PVE, TWO_A, TWO_B, HvGuard, hand_off, runs)

ROOT_RULES = pipeline.Path(__file__).resolve().parents[1] / "config" / "rules.yml"


# --- the results file -----------------------------------------------------------------------------------------------

def test_every_planned_address_gets_a_results_file_with_its_reads(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN, reads={(PVE, "proxmox"): CONFIRMED, (TWO_B, "vmware"): KEPT})
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    folder = g.run_dir / "hypervisor"
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert sorted(p.name for p in folder.iterdir()) == sorted(f"{ip}.json" for ip in (ESXI, PVE, TWO_A, TWO_B))
    esxi = json.loads((folder / f"{ESXI}.json").read_text())
    assert esxi["ip"] == ESXI and esxi["device"] == [ESXI] and esxi["device_verdict"] == "cleared"
    (read,) = esxi["reads"]
    assert read["port"] == 443 and read["kind"] == "vmware" and read["verdict"] == "cleared"
    assert read["why"] == "clear-negative"
    assert read["answer"] == {"error": None, "status": 404, "reason": "Not Found", "server": "nginx",
                              "content_type": "text/html", "bytes_read": 200}
    assert "body" not in json.dumps(esxi)                # never the answer's body
    pve = json.loads((folder / f"{PVE}.json").read_text())
    assert pve["device_verdict"] == "confirmed" and pve["reads"][0]["product"] == CONFIRMED.product
    two_b = json.loads((folder / f"{TWO_B}.json").read_text())
    assert two_b["device_verdict"] == "kept" and two_b["device"] == [TWO_A, TWO_B]


def test_a_read_that_raised_leaves_its_address_with_no_read_and_the_device_kept(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN, reads={(ESXI, "vmware"): RuntimeError("boom")})
    hand_off(tmp_path, g)
    esxi = json.loads((g.run_dir / "hypervisor" / f"{ESXI}.json").read_text())
    assert esxi["device_verdict"] == "kept" and esxi["reads"] == []


def test_a_results_file_that_cannot_be_written_keeps_every_candidate(tmp_path, monkeypatch):
    def refuse(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(pipeline, "private_mkdir", refuse)
    g = HvGuard(runs(tmp_path), PLAN)
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert {ESXI, PVE, TWO_A, TWO_B} <= set(state.auto_fragile)
    assert {r["why"] for r in state.hypervisor.values()} == {"read-phase-failed"}


# --- the inventory's `hypervisor` field -----------------------------------------------------------------------------

def run_with(tmp_path, hypervisor):
    from test_autofragile import write_run
    run = tmp_path / "run"
    run.mkdir(parents=True)
    write_run(run, [{"ip": ESXI, "family": "unix-like"}], {ESXI: [427, 443, 902]})
    s = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                 scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(state="done")})
    s.hypervisor = hypervisor
    s.save(run)
    if hypervisor == "raw-odd":
        raw = json.loads((run / "run.json").read_text())
        raw["hypervisor"] = {ESXI: {"verdict": "cleared"}}            # a clear with no device: unreadable
        (run / "run.json").write_text(json.dumps(raw))
    return run


def device_of(run, ip=ESXI):
    from helpers import make_scope
    devices = inventory.build(run, {}, make_scope(["192.0.2.0/24"]))
    return next(d for d in devices if ip in d["ips"])


ESXI_HOST = {"full_name": "VMware ESXi 8.0.2 build-22380479", "name": "VMware ESXi", "api_type": "HostAgent",
             "product_line": "embeddedEsx", "version": "8.0.2", "build": "22380479"}


def test_the_inventory_carries_the_devices_hypervisor_record(tmp_path):
    run = run_with(tmp_path, {ESXI: {"verdict": "confirmed", "kinds": ["vmware"], "why": "about", "device": [ESXI],
                                     "product": ESXI_HOST}})
    assert device_of(run)["hypervisor"] == {"verdict": "confirmed", "kinds": ["vmware"], "why": "about",
                                            "product": ESXI_HOST}


def test_no_record_is_none_and_an_unreadable_clear_reads_kept(tmp_path):
    assert device_of(run_with(tmp_path / "a", None))["hypervisor"] is None
    got = device_of(run_with(tmp_path / "b", "raw-odd"))["hypervisor"]
    assert got["verdict"] == "kept" and got["why"] == "unreadable-record"


def test_a_device_whose_addresses_disagree_reads_the_most_careful_verdict():
    rec = {TWO_A: {"verdict": "cleared", "kinds": ["vmware"], "why": "c", "device": [TWO_A, TWO_B]},
           TWO_B: {"verdict": "kept", "kinds": ["vmware"], "why": "no-answer", "device": [TWO_A, TWO_B]}}
    assert inventory.hypervisor_of(rec, [TWO_A, TWO_B])["verdict"] == "kept"
    rec[TWO_B]["verdict"] = "confirmed"
    assert inventory.hypervisor_of(rec, [TWO_A, TWO_B])["verdict"] == "confirmed"
    assert inventory.hypervisor_of(rec, ["192.0.2.99"]) is None


# --- the 427 findings -----------------------------------------------------------------------------------------------

def finding_ids(device):
    ruleset = rules.load_layers(ROOT_RULES, None)
    assert not ruleset.errors
    rules.assign_roles([device], ruleset.roles)
    return {f["rule"]: f for f in rules.evaluate([device], ruleset.rules)}


def test_427_on_a_confirmed_esxi_host_reads_the_esxi_slp_finding(tmp_path):
    run = run_with(tmp_path, {ESXI: {"verdict": "confirmed", "kinds": ["vmware"], "why": "about", "device": [ESXI],
                                     "product": ESXI_HOST}})
    got = finding_ids(device_of(run))
    assert "hypervisor-slp-open" in got and "slp-open" not in got
    f = got["hypervisor-slp-open"]
    assert f["severity"] == "low" and "CVE-2021-21974" in f["action"] and "ESXiArgs" in f["action"]


@pytest.mark.parametrize("record", [None, {ESXI: {"verdict": "kept", "kinds": ["vmware"], "why": "no-answer",
                                                   "device": [ESXI]}},
                                    {ESXI: {"verdict": "confirmed", "kinds": ["vmware"], "why": "about",
                                            "device": [ESXI], "product": {**ESXI_HOST, "api_type": "VirtualCenter"}}}])
def test_427_anywhere_else_reads_the_plain_slp_finding(tmp_path, record):
    got = finding_ids(device_of(run_with(tmp_path, record)))
    assert "slp-open" in got and "hypervisor-slp-open" not in got
    assert got["slp-open"]["severity"] == "low"


def test_no_427_no_slp_finding(tmp_path):
    from test_autofragile import write_run
    run = tmp_path / "run"
    run.mkdir()
    write_run(run, [{"ip": ESXI, "family": "unix-like"}], {ESXI: [443, 902]})
    got = finding_ids(device_of(run))
    assert not {"slp-open", "hypervisor-slp-open"} & set(got)


@pytest.mark.parametrize("bad", ["yes", 1, None, ["true"]])
def test_hypervisor_esxi_takes_true_or_false_only(bad):
    assert rules._check_when({"hypervisor_esxi": bad}) == "hypervisor_esxi must be true or false"


# --- review caa86a41: M1, S1, N1, N3, N4 ----------------------------------------------------------------------------

@pytest.mark.parametrize("line", ["ws", "gsx", "", "vpx"])
def test_a_hostagent_answer_that_is_not_an_esxi_product_line_reads_the_plain_slp_finding(tmp_path, line):
    product = {**ESXI_HOST, "product_line": line, "name": "VMware Workstation"}
    run = run_with(tmp_path, {ESXI: {"verdict": "confirmed", "kinds": ["vmware"], "why": "about", "device": [ESXI],
                                     "product": product}})
    got = finding_ids(device_of(run))
    assert "slp-open" in got and "hypervisor-slp-open" not in got


@pytest.mark.parametrize("line", ["embeddedEsx", "esx", "esxio"])
def test_each_esxi_product_line_reads_the_esxi_slp_finding(tmp_path, line):
    run = run_with(tmp_path, {ESXI: {"verdict": "confirmed", "kinds": ["vmware"], "why": "about", "device": [ESXI],
                                     "product": {**ESXI_HOST, "product_line": line}}})
    assert "hypervisor-slp-open" in finding_ids(device_of(run))


def test_a_write_that_fails_part_way_keeps_every_candidate_and_leaves_no_results_files(tmp_path, monkeypatch):
    real, calls = pipeline._hv_write, []

    def second_fails(path, body):
        calls.append(path)
        if len(calls) == 2:
            raise OSError("disk full")
        real(path, body)
    monkeypatch.setattr(pipeline, "_hv_write", second_fails)
    g = HvGuard(runs(tmp_path), PLAN)
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert len(calls) == 2
    assert {ESXI, PVE, TWO_A, TWO_B} <= set(state.auto_fragile)
    assert {r["why"] for r in state.hypervisor.values()} == {"read-phase-failed"}
    assert not (g.run_dir / "hypervisor").exists()          # no file can say "cleared" for a kept device


def test_the_answer_body_never_reaches_the_file_and_long_headers_are_capped(tmp_path, monkeypatch):
    from test_hvcheck_step3_handoff import NGINX
    from dataclasses import replace as dc_replace
    long = dc_replace(NGINX, headers=(("Server", "x" * 5000), ("Content-Type", "text/html")), reason="R" * 5000)
    g = HvGuard(runs(tmp_path), PLAN)
    real = g.hvread
    g.hvread = lambda ip, port, kind: (long, real(ip, port, kind)[1])
    hand_off(tmp_path, g)
    text = (g.run_dir / "hypervisor" / f"{ESXI}.json").read_text()
    assert "<html>404</html>" not in text and "body" not in text
    answer = json.loads(text)["reads"][0]["answer"]
    assert len(answer["server"]) <= pipeline.hvread.EVIDENCE_CAP and len(answer["reason"]) <= pipeline.hvread.EVIDENCE_CAP


def test_an_address_that_is_not_an_ipv4_literal_is_never_a_filename(tmp_path):
    from test_hvcheck_step3_handoff import dev
    bad = dev("../../etc/x")
    with pytest.raises(ValueError):
        pipeline._hv_results(tmp_path, [bad], {bad.ips: ("kept", None, "x")}, {})
    assert not (tmp_path.parent / "etc").exists()
