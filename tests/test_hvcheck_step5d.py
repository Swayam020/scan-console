"""HYPERVISOR-CHECK-30N step 5d: the words (briefs/hvcheck-5d-words.md; pen 30 Nov: Q2 (a)+(b), the no-design parts).

Synthetic only: RFC 5737 addresses, made-up products and builds.
"""
import json
import re

import pytest
import yaml
from test_report_context import DEVICES, FULL, NOW, SITE, STAGES, device, make_site, plant, port, run_files

from scanengine import hvwords
from scanengine.report import build_context, render_annex, render_main
from scanengine.run import StageState
from scanengine.site import load_site


def render_html(ctx) -> str:
    """NEXT 168 R1 (v1 retired): the client report is v2's main report plus its annex, from one context."""
    return render_main(ctx) + render_annex(ctx)


# NEXT 168 PLAN §9b (c): v2 has no "Devices that looked like a hypervisor" block yet; R4 (ui-4) ports v1's method.hypervisor
# words verbatim, and R8 does not start until these pass. strict: they turn red the day R4 lands, so the marker comes off.
R4_HV = pytest.mark.xfail(strict=True, reason="NEXT 168 R4: v2 does not yet render v1's hypervisor section (PLAN §9b (c))")

ALL_RAN = {s: "done" for s in hvwords.DEEP}
NONE_RAN = {s: "skipped" for s in hvwords.DEEP}
ESXI = {"full_name": "VMware ESXi 8.0.9 build-50000000", "name": "VMware ESXi", "api_type": "HostAgent",
        "product_line": "embeddedEsx", "version": "8.0.9", "build": "50000000"}
VC = {**ESXI, "full_name": "VMware vCenter Server 8.0.9", "api_type": "VirtualCenter", "product_line": "vpx"}


def hv(verdict, why="", kinds=("vmware",), product=None):
    out = {"verdict": verdict, "kinds": list(kinds), "why": why}
    return {**out, "product": product} if product is not None else out


# --- one line per device ------------------------------------------------------------------------------------------

def test_a_confirmed_esxi_names_its_own_product_and_the_virtual_machines():
    line = hvwords.device_line(hv("confirmed", "about", product=ESXI), [443, 902], ALL_RAN)
    assert line == ("VMware ESXi 8.0.9 build-50000000, read with a safe check. Deeper checks were left off "
                    "to protect the virtual machines on it.")


def test_a_confirmed_vcenter_protects_the_systems_it_manages():
    assert hvwords.device_line(hv("confirmed", "about", product=VC), [443], ALL_RAN).endswith(
        "to protect the systems it manages.")


@pytest.mark.parametrize("version, words", [("9.9-9", "Proxmox VE 9.9-9 (from its login page)"),
                                            ("", "Proxmox VE (version not shown on its login page)")])
def test_a_confirmed_proxmox_says_where_its_version_came_from(version, words):
    line = hvwords.device_line(hv("confirmed", "pve_tag", ("proxmox",), {"name": "Proxmox VE", "version": version}),
                               [8006], ALL_RAN)
    assert line.startswith(words + ", read with a safe check.")


def test_a_confirmed_product_name_from_the_wire_is_cut_and_cleaned():
    long = {**ESXI, "full_name": "VMware ESXi\n<b>" + "x" * 500}
    line = hvwords.device_line(hv("confirmed", "about", product=long), [443], ALL_RAN)
    name = line.split(", read with a safe check.")[0]
    assert "\n" not in name and len(name) <= hvwords.NAME_CAP


def test_a_confirmed_record_with_no_product_name_never_says_no_check_was_made():
    line = hvwords.device_line(hv("confirmed", "about", product={}), [443], ALL_RAN)
    assert line.startswith("A hypervisor (its product name was not read), read with a safe check.")


def test_cleared_says_checked_normally_only_when_every_deep_stage_ran():
    ev = {"status": 404, "server": "made-up-web/1"}
    head = ("Its ports looked like a hypervisor (443 and 902 open). Its answer to one safe check did not come from "
            "a hypervisor (HTTP 404, server made-up-web/1), so ")
    assert hvwords.device_line(hv("cleared", "negative"), [22, 443, 902], ALL_RAN, ev) == head + "it was checked normally."
    some = {**NONE_RAN, "versions": "done", "web": "partial"}
    assert hvwords.device_line(hv("cleared", "negative"), [443, 902], some, ev) == (
        head + "it was not treated as a hypervisor; versions, web ran in this scan.")
    assert hvwords.device_line(hv("cleared", "negative"), [443, 902], NONE_RAN, ev) == (
        head + "it was not treated as a hypervisor; no deeper check ran in this scan.")


@pytest.mark.parametrize("bend", ["partial", "skipped"])
def test_one_deep_stage_not_done_is_not_checked_normally(bend):
    line = hvwords.device_line(hv("cleared", "negative"), [443, 902], {**ALL_RAN, "versions": bend}, None)
    assert "checked normally" not in line and "it was not treated as a hypervisor;" in line


def test_a_device_the_version_scan_failed_on_is_not_checked_normally():
    stages = {**{s: StageState("done") for s in hvwords.DEEP},
              "versions": StageState("done", counts={"failed": [{"ip": "192.0.2.41", "reason": "timeout"}]})}
    line = hvwords.device_line(hv("cleared", "negative"), [443, 902], stages, None, ["192.0.2.40", "192.0.2.41"])
    assert "checked normally" not in line
    assert "checked normally" in hvwords.device_line(hv("cleared", "negative"), [443, 902], stages, None, ["192.0.2.40"])


@pytest.mark.parametrize("status", [True, "404", None])
def test_a_status_that_is_not_a_number_is_not_printed(status):
    line = hvwords.device_line(hv("cleared", "negative"), [443], ALL_RAN, {"status": status})
    assert "(an answer)" in line


def test_cleared_with_no_evidence_file_says_an_answer():
    line = hvwords.device_line(hv("cleared", "negative"), [443, 902], ALL_RAN, None)
    assert "did not come from a hypervisor (an answer), so it was checked normally." in line


def test_the_versions_backstop_reads_as_left_alone():
    assert hvwords.device_line(hv("kept", "backstop-marker"), [443], ALL_RAN) == (
        "Its answer to one safe check did not look like a hypervisor, but the version scan that followed did, "
        "so it was left alone to be safe.")


@pytest.mark.parametrize("why, words", [("timeout", "the one safe check got no answer (timed out)"),
                                        ("refused", "the connection was refused"),
                                        ("tls", "the secure connection failed"),
                                        ("incomplete", "the answer was incomplete"),
                                        ("garbage", "the answer could not be read"),
                                        ("no_http", "the one safe check got no answer"),
                                        ("unreadable", "the answer could not be read"),
                                        ("unreadable-record", "its record in this run could not be read"),
                                        ("read-failed", "the safe check did not complete"),
                                        ("read-phase-failed", "the safe check did not complete"),
                                        ("error", "the safe check failed")])
def test_each_kept_reason_has_its_words(why, words):
    assert hvwords.device_line(hv("kept", why), [443], ALL_RAN) == (
        f"Its ports looked like a hypervisor; {words}, so it was left alone to be safe.")


def test_a_read_the_run_ended_during_says_it_did_not_finish():
    assert hvwords.device_line(hv("reading"), [443], ALL_RAN) == (
        "Its ports looked like a hypervisor; the safe check did not finish, so it was left alone to be safe.")


def test_a_rerun_says_the_earlier_try_checked_it():
    assert hvwords.device_line(hv("kept", "read-once-rerun"), [443], ALL_RAN) == (
        "Its ports looked like a hypervisor; it was checked in an earlier try of this scan and that result is not "
        "used again, so it was left alone to be safe.")


def test_a_failed_connect_says_the_connection_failed():
    assert "the connection failed, so" in hvwords.device_line(hv("kept", "reset"), [443], ALL_RAN)


@pytest.mark.parametrize("record", [hv("kept", "not-planned"), hv("kept", "no-verdict"),
                                    hv("kept", "who-knows"), {"verdict": "odd"}])
def test_anything_else_reads_as_no_check_made_and_left_alone(record):
    assert hvwords.device_line(record, [443], ALL_RAN) == hvwords.NO_READ


def test_no_record_gives_no_line():
    assert hvwords.device_line(None, [443], ALL_RAN) is None


# --- the method sentence ------------------------------------------------------------------------------------------

def test_the_method_sentence_prints_only_the_non_zero_parts():
    devs = [{"hypervisor": hv("confirmed", product=ESXI)}, {"hypervisor": hv("kept", "timeout")}, {}]
    assert hvwords.method_sentence(devs, ALL_RAN) == (
        "Devices whose ports looked like a hypervisor got a safe check first (2 devices): "
        "1 was confirmed as a hypervisor and left alone; 1 was left alone to be safe.")


def test_the_method_sentence_counts_never_read_candidates_apart():
    devs = [{"hypervisor": hv("confirmed", product=ESXI)}, {"hypervisor": hv("confirmed", product=ESXI)},
            {"hypervisor": hv("kept", "not-planned")}, {"hypervisor": hv("kept", "no-verdict")}]
    assert hvwords.method_sentence(devs, ALL_RAN) == (
        "Devices whose ports looked like a hypervisor got a safe check first (2 devices): "
        "2 were confirmed as hypervisors and left alone. 2 more were left alone without a check.")
    assert hvwords.method_sentence([{"hypervisor": hv("kept", "not-planned")}], ALL_RAN) == (
        "1 device whose ports looked like a hypervisor was left alone without a check.")


@pytest.mark.parametrize("record", [hv("kept", "read-failed"), hv("kept", "read-phase-failed"), hv("kept", "error"),
                                    hv("kept", "unreadable-record"), hv("kept", "stopped"), hv("kept", "read-once-rerun"),
                                    hv("reading")])
def test_a_check_that_may_or_may_not_have_gone_out_is_counted_apart(record):
    devs = [{"hypervisor": hv("confirmed", product=ESXI)}, {"hypervisor": record}, {"hypervisor": hv("kept", "not-planned")}]
    assert hvwords.method_sentence(devs, ALL_RAN) == (
        "Devices whose ports looked like a hypervisor got a safe check first (1 device): "
        "1 was confirmed as a hypervisor and left alone. 1 more could not be checked to the end, so "
        "was left alone. 1 more was left alone without a check.")
    assert hvwords.method_sentence([{"hypervisor": record}], ALL_RAN) == (
        "1 device whose ports looked like a hypervisor could not be checked to the end, so was left alone.")
    assert hvwords.method_sentence([{"hypervisor": record}, {"hypervisor": record}], ALL_RAN) == (
        "2 devices whose ports looked like a hypervisor could not be checked to the end, so were left alone.")


def test_the_method_sentence_skips_junk_devices():
    assert hvwords.method_sentence(["junk", 5, None, {"hypervisor": "x"}], ALL_RAN) is None


def test_the_method_sentence_says_checked_normally_only_when_true():
    devs = [{"hypervisor": hv("cleared", "negative")}]
    assert hvwords.method_sentence(devs, ALL_RAN).endswith(
        "1 answered the safe check with an answer that did not come from a hypervisor, and was checked normally.")
    assert hvwords.method_sentence(devs, {**ALL_RAN, "versions": "partial"}).endswith(
        "1 answered the safe check with an answer that did not come from a hypervisor, and was not treated as a hypervisor.")
    assert hvwords.method_sentence([{}], ALL_RAN) is None


# --- the 427 finding: Q2 (a) and (b) ------------------------------------------------------------------------------

def test_the_shipped_427_action_is_the_words_and_no_placeholder_is_left():
    text = (hvwords.REPO / "config" / "rules.yml").read_text(encoding="utf-8")
    assert "PLACEHOLDER" not in text
    rule = next(r for r in yaml.safe_load(text)["rules"] if r["id"] == hvwords.SLP_RULE)
    assert rule["action"] == hvwords.SLP_ACTION


def test_the_427_action_calls_exactly_r17s_pair_known_exploited_and_never_esxiargs():
    kev_clause = hvwords.SLP_ACTION.split("two other SLP flaws on ESXi", 1)[1].split("list.", 1)[0]
    assert set(re.findall(r"CVE-\d{4}-\d+", kev_clause)) == set(hvwords.SLP_KEV) == {"CVE-2019-5544", "CVE-2020-3992"}
    assert hvwords.SLP_ESXIARGS not in kev_clause
    assert "known-exploited" not in hvwords.SLP_ACTION_NO_KEV
    assert not set(hvwords.SLP_KEV) & set(re.findall(r"CVE-\d{4}-\d+", hvwords.SLP_ACTION_NO_KEV))


class Kev:
    def __init__(self, ids):
        self.ids = set(ids)

    def is_kev(self, cve):
        return cve in self.ids


@pytest.mark.parametrize("kb, store, action", [
    ({"kev": "2099-01-01"}, Kev(hvwords.SLP_KEV), hvwords.SLP_ACTION),                 # KEV loaded, both ids in
    ({"kev": "2099-01-01"}, Kev(hvwords.SLP_KEV[:1]), hvwords.SLP_ACTION_NO_KEV),      # KEV loaded, one missing
    ({"kev": None}, Kev(()), hvwords.SLP_ACTION),                                       # no KEV loaded: R17 stands
])
def test_the_known_exploited_clause_follows_the_runs_kev_list(kb, store, action):
    kb = {**kb, **hvwords.slp_kev(store, kb)}
    finding = {"rule": hvwords.SLP_RULE, "action": "old"}
    other = {"rule": "slp-open", "action": "Close port 427 (SLP) unless a service here needs it."}
    assert hvwords.apply_slp_kev([finding, other], kb) == [{**finding, "action": action}, other]


@pytest.mark.parametrize("kb", [None, {}, {"hv_slp_kev": "junk"}, {"hv_slp_kev": []}, {"hv_slp_kev": {}},
                                {"hv_slp_kev": {"CVE-2019-5544": False}},
                                {"hv_slp_kev": {"CVE-2019-5544": "no", "CVE-2020-3992": False}},
                                {"hv_slp_kev": {"CVE-2019-5544": 0, "CVE-2020-3992": True}}])
def test_no_readable_kev_record_keeps_r17s_clause(kb):
    assert hvwords.slp_action(kb) == hvwords.SLP_ACTION


# --- the report ---------------------------------------------------------------------------------------------------

HV_IP = "192.0.2.40"
HV_DEV = {**device(HV_IP, ports=[port(443, service="https"), port(427, service="svrloc")], fragile=True),
          "hypervisor": hv("confirmed", "about", product=ESXI)}
SLP = {"rule": hvwords.SLP_RULE, "severity": "low", "title": "SLP (port 427) open on a VMware ESXi host",
       "action": hvwords.SLP_ACTION, "devices": [{"id": HV_IP, "name": None}]}


def page(tmp_path, kb):
    make_site(tmp_path)
    stages = {**STAGES, **{s: StageState("done") for s in hvwords.DEEP}}
    findings = FULL["findings.json"]
    files = run_files({"inventory.json": [*DEVICES, HV_DEV],
                       "findings.json": {**findings, "findings": [*findings["findings"], SLP]}})
    if kb is not None:
        files["vulns.json"] = {"knowledge_base": kb, "vulns": [], "ruled_out": []}
    run_dir = plant(tmp_path, stages=stages, artefacts=files)
    ctx = build_context(run_dir, load_site(SITE, root=tmp_path), NOW)
    import html
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", render_html(ctx))))


@R4_HV
def test_the_report_method_section_carries_the_sentence_and_the_table(tmp_path):
    text = page(tmp_path, None)                     # v2: p8 (method) and/or Annex G, whichever R4 puts it on (§9b (c))
    assert "got a safe check first (1 device): 1 was confirmed" in text
    assert "Devices that looked like a hypervisor" in text
    assert f"{HV_IP} Confirmed VMware ESXi 8.0.9 build-50000000, read with a safe check." in text


def test_the_report_and_console_never_swap_the_action_themselves(tmp_path):
    kb = {"kev": "2099-01-01", "hv_slp_kev": {"CVE-2019-5544": True, "CVE-2020-3992": False}}
    assert hvwords.SLP_ACTION in page(tmp_path, kb)          # findings.json's text, as analyse wrote it


def test_analyse_writes_the_427_action_from_the_runs_kev_record(tmp_path, monkeypatch):
    from helpers import make_scope
    from vuln_fixture import plant_run

    from scanengine import analyse as analyse_mod, rules
    run = plant_run(tmp_path / "run")
    kb = {"kev": "2099-01-01", "hv_slp_kev": {"CVE-2019-5544": False, "CVE-2020-3992": True}}
    (run / "vulns.json").write_text(json.dumps({"knowledge_base": kb, "vulns": [], "ruled_out": []}))
    other = {"rule": "slp-open", "severity": "low", "title": "SLP port 427 open", "action": "Close port 427.",
             "devices": [{"id": "192.0.2.41", "name": None}]}
    monkeypatch.setattr(rules, "evaluate", lambda devices, ruleset: [dict(SLP), dict(other)])
    analyse_mod.analyse(run, hvwords.REPO / "config", make_scope(["192.0.2.0/24"]), {}, "192.0.2.0/24", "standard")
    found = {f["rule"]: f for f in json.loads((run / "findings.json").read_text())["findings"]}
    assert found[hvwords.SLP_RULE]["action"] == hvwords.SLP_ACTION_NO_KEV
    assert found["slp-open"] == other
    (run / "vulns.json").unlink()                               # no vulns step: R17's clause stands
    analyse_mod.analyse(run, hvwords.REPO / "config", make_scope(["192.0.2.0/24"]), {}, "192.0.2.0/24", "standard")
    found = {f["rule"]: f for f in json.loads((run / "findings.json").read_text())["findings"]}
    assert found[hvwords.SLP_RULE]["action"] == hvwords.SLP_ACTION


# --- the evidence file (evidence only) ----------------------------------------------------------------------------

def write_result(run_dir, ip, body):
    (run_dir / "hypervisor").mkdir(parents=True, exist_ok=True)
    path = run_dir / "hypervisor" / f"{ip}.json"
    path.write_text(body if isinstance(body, str) else json.dumps(body))
    return path


def test_the_evidence_is_the_last_reads_answer(tmp_path):
    write_result(tmp_path, HV_IP, {"reads": [{"answer": {"status": 500}}, {"answer": {"status": 404, "server": "s"}}]})
    assert hvwords.evidence(tmp_path, HV_IP) == {"status": 404, "server": "s"}


@pytest.mark.parametrize("body", ["{", "[" * 200000, json.dumps({"reads": []}), json.dumps({"reads": [{"answer": 5}]}),
                                  json.dumps({"x": 1}), json.dumps([1]), " " * (hvwords.RESULT_CAP + 1)])
def test_an_evidence_file_that_is_not_one_gives_none(tmp_path, body):
    write_result(tmp_path, HV_IP, body)
    assert hvwords.evidence(tmp_path, HV_IP) is None


def test_a_missing_or_special_evidence_file_gives_none(tmp_path):
    import os
    assert hvwords.evidence(tmp_path, HV_IP) is None
    (tmp_path / "hypervisor").mkdir()
    os.mkfifo(tmp_path / "hypervisor" / f"{HV_IP}.json")
    assert hvwords.evidence(tmp_path, HV_IP) is None            # a FIFO is never opened (it would block)


@pytest.mark.parametrize("ip", ["../x", "/etc/passwd", "192.0.2.040", "192.0.2.4/32", "", None, 5])
def test_only_a_canonical_ipv4_names_an_evidence_file(tmp_path, ip):
    write_result(tmp_path, "x", {"reads": [{"answer": {"status": 1}}]})
    assert hvwords.evidence(tmp_path / "hypervisor", ip) is None


def test_device_text_loses_unicode_format_and_line_characters():
    name = "VMware\u202eESXi\u2028x\u0085y\u200bz"
    line = hvwords.device_line(hv("confirmed", "about", product={**ESXI, "full_name": name}), [443], ALL_RAN)
    assert not any(c in line for c in "\u202e\u2028\u0085\u200b")


# --- the report: a cleared device with its evidence, and junk ------------------------------------------------------

@R4_HV
def test_a_cleared_device_shows_its_status_and_server_in_section_7(tmp_path):
    make_site(tmp_path)
    stages = {**STAGES, **{s: StageState("done") for s in hvwords.DEEP}}
    dev = {**HV_DEV, "hypervisor": hv("cleared", "negative")}
    run_dir = plant(tmp_path, stages=stages, artefacts=run_files({"inventory.json": [*DEVICES, dev]}))
    write_result(run_dir, HV_IP, {"reads": [{"answer": {"status": 404, "server": "made-up-web/1"}}]})
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", render_html(build_context(run_dir, load_site(SITE, root=tmp_path), NOW))))
    assert f"{HV_IP} Cleared by one safe check Its ports looked like a hypervisor (427 and 443 open)." in text
    assert "(HTTP 404, server made-up-web/1), so it was checked normally." in text


@pytest.mark.parametrize("junk", [{**HV_DEV, "ports": 5}, {**HV_DEV, "ips": 5}, "junk"])
def test_section_7_rows_skip_or_carry_a_junk_device(tmp_path, junk):
    from scanengine.report import _hypervisor_rows
    from scanengine.run import RunState
    run = RunState.load(plant(tmp_path, artefacts=run_files({})))
    got = _hypervisor_rows(tmp_path, [*DEVICES, junk], run)
    assert (len(got["rows"]) if got else None) == (None if junk == "junk" else 1)


@pytest.mark.parametrize("junk", [{**HV_DEV, "ports": 5}, "junk"])
def test_a_junk_device_is_refused_naming_the_run_never_a_raw_error(tmp_path, junk):
    from scanengine.report import ReportError
    make_site(tmp_path)
    run_dir = plant(tmp_path, artefacts=run_files({"inventory.json": [*DEVICES, junk]}))
    with pytest.raises(ReportError, match="malformed record"):
        build_context(run_dir, load_site(SITE, root=tmp_path), NOW)


def test_the_vulns_step_records_both_ids_against_the_kbs_kev_list(tmp_path, monkeypatch):
    import scanengine.vulnkb.http as vulnkb_http
    from helpers import make_scope
    from vuln_fixture import build_store, plant_run

    from scanengine import inventory
    from scanengine.vulns import run_vulns
    monkeypatch.setattr(vulnkb_http, "fetch", lambda *a, **k: pytest.fail("no network"), raising=False)
    run = plant_run(tmp_path / "run")
    scope = make_scope(["192.0.2.0/24"])
    assert run_vulns(run, inventory.build(run, {}, scope), build_store(tmp_path / "kb.sqlite")).state == "done"
    kb = json.loads((run / "vulns.json").read_text())["knowledge_base"]
    assert kb["hv_slp_kev"] == {"CVE-2019-5544": False, "CVE-2020-3992": False}      # the fixture's KEV holds neither
    assert hvwords.slp_action(kb) == hvwords.SLP_ACTION_NO_KEV
