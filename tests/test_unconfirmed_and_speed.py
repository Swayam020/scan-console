"""UNCONF-MARK-1 (R32): an unconfirmed port is marked in the inventory, the findings and the report;
NETLIMIT-2 (R30): the report's method section says the speed the run used."""
import json
from dataclasses import asdict

import pytest
from helpers import make_scope
from test_report_context import NOW, SITE, make_site, plant, run_files

from scanengine.intensity import SCALE, TODAY, Intensity, run_speed_line, speed_summary
from scanengine.inventory import build
from scanengine.report import build_context, render_annex, render_main
from scanengine.rules import evaluate, load, matches
from scanengine.run import StageState
from scanengine.site import load_site

SCOPE = make_scope(["192.0.2.0/24"])
IP = "192.0.2.50"


def _unconf(n):
    return {"port": n, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [],
            "scripts": {}, "cert_sha1": None, "unconfirmed": True}


def _seen(n, service="http"):
    return {"port": n, "proto": "tcp", "service": service, "product": "", "scripts": {},
            "cert_sha1": None}


def _inventory(tmp_path, ports):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": IP, "mac": "", "seen_by": "tcp"}]))
    (tmp_path / "ports.json").write_text(json.dumps({IP: ports}))
    return build(tmp_path, {}, SCOPE)[0]


# --- inventory ---------------------------------------------------------------------------------
def test_the_inventory_port_record_carries_the_unconfirmed_mark(tmp_path):
    dev = _inventory(tmp_path, [_unconf(23), _seen(80)])
    by_port = {p["port"]: p for p in dev["ports"]}
    assert by_port[23]["unconfirmed"] is True
    assert "unconfirmed" not in by_port[80]            # a confirmed port is recorded as before


def test_a_port_another_address_confirmed_is_not_left_marked(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(
        [{"ip": IP, "mac": "aa:00:00:00:00:01", "seen_by": "tcp"},
         {"ip": "192.0.2.51", "mac": "aa:00:00:00:00:01", "seen_by": "tcp"}]))
    (tmp_path / "ports.json").write_text(json.dumps({IP: [_unconf(80)], "192.0.2.51": [_seen(80)]}))
    dev, = build(tmp_path, {}, SCOPE)
    assert "unconfirmed" not in dev["ports"][0]


# --- findings ----------------------------------------------------------------------------------
def _dev(ports, **over):
    return {"id": IP, "ips": [IP], "vendor": "", "names": {"netbios": "PC1", "rdp": None, "tls": []},
            "ports": ports, "smb_signing": None, "wazuh": None, "role": None, **over}


def _p(n, unconfirmed=False):
    return {"port": n, "proto": "tcp", "service": "", "product": "",
            **({"unconfirmed": True} if unconfirmed else {})}


def _vnc(devices):
    rs = load(__import__("pathlib").Path(__file__).resolve().parents[1] / "config" / "rules.yml")
    return [f for f in evaluate(devices, rs.rules) if f["rule"] == "vnc-exposed"]


def test_a_finding_matched_only_by_an_unconfirmed_port_says_so():
    f, = _vnc([_dev([_p(5900, unconfirmed=True)])])
    assert f["unconfirmed_ports"] == [5900]
    assert f["devices"][0]["unconfirmed_ports"] == [5900]


def test_a_finding_matched_by_a_confirmed_port_is_unchanged():
    f, = _vnc([_dev([_p(5900)])])
    assert "unconfirmed_ports" not in f and "unconfirmed_ports" not in f["devices"][0]
    assert f["devices"] == [{"id": IP, "name": "PC1"}]


def test_a_finding_with_one_confirmed_and_one_unconfirmed_device_marks_only_the_second():
    other = {**_dev([_p(5900, unconfirmed=True)]), "id": "192.0.2.51", "ips": ["192.0.2.51"]}
    f, = _vnc([_dev([_p(5900)]), other])
    assert [("unconfirmed_ports" in h) for h in f["devices"]] == [False, True]
    assert f["unconfirmed_ports"] == [5900]


def test_matches_on_a_non_port_condition_is_untouched_by_the_mark():
    assert matches(_dev([_p(5900, unconfirmed=True)]), {"name_regex": "PC1"})


# --- the report --------------------------------------------------------------------------------
def _page(tmp_path, *, devices, findings, stages=None, intensity="absent", render=render_main):
    make_site(tmp_path)
    run_dir = plant(tmp_path, artefacts=run_files({"inventory.json": devices,
                                                   "findings.json": {"findings": findings}}),
                    stages={"discover": StageState("done"), **(stages or {}),
                            "analyse": StageState("done")})
    if intensity != "absent":
        raw = json.loads((run_dir / "run.json").read_text())
        raw["intensity"] = intensity
        (run_dir / "run.json").write_text(json.dumps(raw))
    return render(build_context(run_dir, load_site(SITE, root=tmp_path), NOW))


def _device(ports):
    from test_report_context import device
    return device(IP, netbios="PC1", ports=ports)


FINDING = {"rule": "vnc-exposed", "severity": "high", "title": "VNC exposed", "action": "close it",
           "devices": [{"id": IP, "name": "PC1"}]}


def test_the_device_table_says_unconfirmed_beside_the_port(tmp_path):
    page = _page(tmp_path, devices=[_device([_p(5900, True), _p(22)])], findings=[], render=render_annex)   # Appendix A
    assert "5900/tcp (unconfirmed)" in page and "22/tcp (unconfirmed)" not in page
    assert "22/tcp" in page


def test_a_finding_on_an_unconfirmed_port_says_so_in_the_report(tmp_path):
    f = {**FINDING, "unconfirmed_ports": [5900],
         "devices": [{**FINDING["devices"][0], "unconfirmed_ports": [5900]}]}
    page = _page(tmp_path, devices=[_device([_p(5900, True)])], findings=[f])
    assert "on a port not confirmed by the port check" in page


def test_a_finding_on_a_confirmed_port_does_not_say_so(tmp_path):
    page = _page(tmp_path, devices=[_device([_p(5900)])], findings=[FINDING])
    assert "not confirmed by the port check" not in page


# --- speed line --------------------------------------------------------------------------------
def test_run_speed_line_for_scale_and_a_lowered_scale():
    assert run_speed_line(SCALE) == "standard speed"
    low = Intensity(**{**asdict(SCALE), "web_rps": 100, "tls_parallel": 2})
    assert run_speed_line(low) == "standard speed, lowered: web_rps 100, tls_parallel 2"


def test_run_speed_line_for_today_and_client_numbers():
    assert run_speed_line(TODAY) == \
        "limited (web scanners at most 50 req/s; port scanners at most 300 pps)"
    client = Intensity(**{**asdict(TODAY), "web_rps": 20, "port_rate": 100})
    assert run_speed_line(client) == \
        "limited (web scanners at most 20 req/s; port scanners at most 100 pps)"


def test_speed_summary_names_the_tool_kind():
    got = speed_summary(Intensity(preset="today", web_rps=20, port_rate=100))
    assert got == "limited: network limit (web scanners at most 20 req/s; port scanners at most 100 pps)"


def test_the_method_section_shows_the_run_s_speed(tmp_path):
    page = _page(tmp_path, devices=[], findings=[], intensity=asdict(SCALE))
    assert "Scan speed: standard speed." in page


def test_the_method_section_shows_a_limited_run(tmp_path):
    page = _page(tmp_path, devices=[], findings=[], intensity=asdict(TODAY))
    assert "Scan speed: limited (web scanners at most 50 req/s; port scanners at most 300 pps)." in page


@pytest.mark.parametrize("value", [None, "fast", {"preset": "bogus"}, {"preset": "scale", "web_rps": "x"}])
def test_a_run_without_a_usable_intensity_prints_no_speed_line(tmp_path, value):
    assert "Scan speed" not in _page(tmp_path, devices=[], findings=[], intensity=value)


def test_a_ports_all_rule_met_partly_by_an_unconfirmed_port_marks_only_that_port(tmp_path):
    """Re-review pm1: a ports_all condition met by confirmed 53/88/389 and an unconfirmed 445
    rests on the unconfirmed one: the finding marks [445]."""
    from scanengine.rules import load as load_rules
    f = tmp_path / "rules.yml"
    f.write_text("roles: []\nrules:\n  - id: dc-like\n    severity: info\n    title: t\n"
                 "    when: { ports_all: [53, 88, 389, 445] }\n    action: a\n")
    dev = _dev([_p(53), _p(88), _p(389), _p(445, unconfirmed=True)])
    hit = [x for x in evaluate([dev], load_rules(f).rules) if x["rule"] == "dc-like"]
    assert hit and hit[0]["unconfirmed_ports"] == [445]
    assert hit[0]["devices"][0]["unconfirmed_ports"] == [445]


def test_the_summary_and_the_analyst_carry_the_mark(tmp_path):
    from scanengine.report import _summary_points
    f = {**FINDING, "severity": "high", "unconfirmed_ports": [5900],
         "devices": [{**FINDING["devices"][0], "unconfirmed_ports": [5900]}]}
    kpis = {"findings_by_severity": {"medium": 0, "low": 0, "info": 0},
            "agents": {"devices": 0, "not_reporting": 0}, "devices": 1}
    point = _summary_points([f], kpis, siem_configured=False)[0]
    assert "(port not confirmed)" in point


@pytest.mark.parametrize("unconfirmed", [True, False])
def test_the_analyst_finding_fact_carries_the_mark_only_when_set(tmp_path, unconfirmed):
    """pm1 re-review minor 1: analyst.py's F: fact names unconfirmed_ports for a hit that rests only
    on unconfirmed ports, and adds nothing for a confirmed one."""
    from scanengine.analyst import build_facts
    f = FINDING if not unconfirmed else {
        **FINDING, "unconfirmed_ports": [5900],
        "devices": [{**FINDING["devices"][0], "unconfirmed_ports": [5900]}]}
    make_site(tmp_path)
    run_dir = plant(tmp_path, artefacts=run_files({"inventory.json": [_device([_p(5900, unconfirmed)])],
                                                   "findings.json": {"findings": [f]}}),
                    stages={"discover": StageState("done"), "analyse": StageState("done")})
    fact = build_facts(run_dir, load_site(SITE, root=tmp_path), NOW)["index"]["F:vnc-exposed"]
    hit = fact["data"]["devices"][0]
    assert (hit.get("unconfirmed_ports") == [5900]) if unconfirmed else ("unconfirmed_ports" not in hit)


# --- laptop U-1 (16:56): a role chosen only because of unconfirmed ports marks the findings that rest on it
def _roles_and_findings(devices):
    from scanengine.rules import assign_roles
    rs = load(__import__("pathlib").Path(__file__).resolve().parents[1] / "config" / "rules.yml")
    assign_roles(devices, rs.roles)
    return {f["rule"]: f for f in evaluate(devices, rs.rules)}


def test_a_role_built_from_unconfirmed_ports_marks_its_role_in_findings():
    dc = _dev([_p(53, True), _p(88, True), _p(389, True), _p(445, True)], wazuh=None)
    found = _roles_and_findings([dc])
    assert dc["role"] == "domain-controller" and dc["role_unconfirmed_ports"] == [53, 88, 389, 445]
    tier0 = found["tier0-no-agent"]
    assert tier0["unconfirmed_ports"] == [53, 88, 389, 445]
    assert tier0["devices"][0]["unconfirmed_ports"] == [53, 88, 389, 445]


def test_a_confirmed_role_is_not_marked():
    dc = _dev([_p(53), _p(88), _p(389), _p(445)], wazuh=None)
    found = _roles_and_findings([dc])
    assert dc["role"] == "domain-controller" and "role_unconfirmed_ports" not in dc
    assert "unconfirmed_ports" not in found["tier0-no-agent"]


def test_an_unconfirmed_port_that_changes_the_role_marks_it():
    """a Linux box (confirmed 22) whose only 445 is unconfirmed is first-matched as windows"""
    box = _dev([_p(22), _p(445, True)], wazuh=None)
    _roles_and_findings([box])
    assert box["role"] == "windows" and box["role_unconfirmed_ports"] == [445]


# --- tpm3 review (I-1a/b) and ROLE-BOTH-1 (Swayam): exact marks, and a confirmed finding never vanishes
def test_a_finding_the_confirmed_ports_alone_raise_is_not_marked():
    """I-1a: confirmed 445 + unconfirmed 53/88/389 is a DC only through unconfirmed ports, but its
    agent-not-reporting finding fires as plain windows too: it is confirmed, so unmarked."""
    dev = _dev([_p(53, True), _p(88, True), _p(389, True), _p(445)], wazuh={"status": "disconnected"})
    found = _roles_and_findings([dev])
    assert dev["role"] == "domain-controller" and dev["role_confirmed"] == "windows"
    assert "unconfirmed_ports" not in found["agent-not-reporting"]


def test_an_unconfirmed_port_beside_a_confirmed_role_records_nothing():
    """I-1b (M3): confirmed 445 + unconfirmed 3389 is windows either way: no role mark, and the
    windows-no-agent finding is unmarked."""
    dev = _dev([_p(445), _p(3389, True)], wazuh=None)
    found = _roles_and_findings([dev])
    assert dev["role"] == "windows" and "role_unconfirmed_ports" not in dev and "role_confirmed" not in dev
    assert "unconfirmed_ports" not in found["windows-no-agent"]


def test_a_non_role_finding_on_an_unconfirmed_role_is_not_marked():
    """I-1b (M4): smb-signing-not-required rests on smb evidence, not on the role."""
    dev = _dev([_p(53, True), _p(88, True), _p(389, True), _p(445, True)], wazuh=None,
               smb_signing="not-required")
    found = _roles_and_findings([dev])
    assert dev["role"] == "domain-controller"
    assert "unconfirmed_ports" not in found["smb-signing-not-required"]


def test_role_both_keeps_the_confirmed_finding_and_marks_the_extra_one():
    """ROLE-BOTH-1: confirmed 445 + unconfirmed 554 becomes a camera; the confirmed windows-no-agent
    finding stays (unmarked) and camera-on-lan is marked [554]."""
    dev = _dev([_p(445), _p(554, True)], wazuh=None)
    found = _roles_and_findings([dev])
    assert dev["role"] == "camera" and dev["role_confirmed"] == "windows"
    assert "windows-no-agent" in found and "unconfirmed_ports" not in found["windows-no-agent"]
    assert found["camera-on-lan"]["unconfirmed_ports"] == [554]


def test_assign_roles_twice_leaves_no_stale_marks():
    from scanengine.rules import assign_roles
    rs = load(__import__("pathlib").Path(__file__).resolve().parents[1] / "config" / "rules.yml")
    dev = _dev([_p(53, True), _p(88, True), _p(389, True), _p(445, True)], wazuh=None)
    assign_roles([dev], rs.roles)
    dev["ports"] = [{**p, "unconfirmed": False} for p in dev["ports"]]
    assign_roles([dev], rs.roles)
    assert "role_unconfirmed_ports" not in dev and "role_confirmed" not in dev


# --- tpm3 re-review minors 1-3 (NEXT 44): the role branch is exact, and the fallbacks are pinned
def test_an_unrelated_unconfirmed_port_stays_out_of_the_role_mark():
    """minor 1: unconfirmed 53/88/389/445 make the DC; an unconfirmed 5900 beside them is not one of
    the role's ports, so only the VNC finding carries it."""
    dc = _dev([_p(53, True), _p(88, True), _p(389, True), _p(445, True), _p(5900, True)], wazuh=None)
    found = _roles_and_findings([dc])
    assert dc["role"] == "domain-controller" and dc["role_unconfirmed_ports"] == [53, 88, 389, 445]
    assert found["tier0-no-agent"]["unconfirmed_ports"] == [53, 88, 389, 445]
    assert found["vnc-exposed"]["unconfirmed_ports"] == [5900]


def _synthetic(devices, roles, rule_when):
    from scanengine.rules import Rule, RoleRule, assign_roles
    assign_roles(devices, [RoleRule(r, w) for r, w in roles])
    rule = Rule("synthetic", "high", "t", rule_when, "a")
    return evaluate(devices, [rule])


DC_THEN_WINDOWS = [("domain-controller", {"ports_all": [53, 88, 389, 445]}),
                   ("windows", {"ports_any": [445, 3389]})]


def test_role_ports_are_left_out_when_the_confirmed_role_also_passes_role_in():
    """minor 2: confirmed 445 + unconfirmed 53/88/389 is a DC (windows on confirmed ports alone);
    a rule on either role plus an unconfirmed 3389 rests on 3389 only, not on the DC's ports."""
    dev = _dev([_p(53, True), _p(88, True), _p(389, True), _p(445), _p(3389, True)])
    [f] = _synthetic([dev], DC_THEN_WINDOWS, {"role_in": ["domain-controller", "windows"],
                                              "ports_any": [3389]})
    assert dev["role"] == "domain-controller" and dev["role_confirmed"] == "windows"
    assert f["devices"][0]["unconfirmed_ports"] == [3389]


def test_role_ports_count_when_the_confirmed_role_fails_role_in():
    """minor 2, other side: the same device under a DC-only rule rests on the DC's unconfirmed ports
    and on its own unconfirmed 3389."""
    dev = _dev([_p(53, True), _p(88, True), _p(389, True), _p(445), _p(3389, True)])
    [f] = _synthetic([dev], DC_THEN_WINDOWS, {"role_in": ["domain-controller"], "ports_any": [3389]})
    assert f["devices"][0]["unconfirmed_ports"] == [53, 88, 389, 3389]


def test_the_role_fallback_marks_every_unconfirmed_port_rather_than_none():
    """minor 3: a role that rests on an unconfirmed port through a non-port condition (here a product
    on an unconfirmed port, which today's stages never write) marks all unconfirmed ports."""
    port = {**_p(8443, True), "product": "CyberArk PVWA"}
    dev = _dev([_p(22), port, _p(5900, True)])
    [f] = _synthetic([dev], [("pam-vault", {"product_regex": "CyberArk"}), ("linux", {"ports_any": [22]})],
                     {"role_in": ["pam-vault"]})
    assert dev["role"] == "pam-vault" and dev["role_confirmed"] == "linux"
    assert dev["role_unconfirmed_ports"] == [5900, 8443]
    assert f["devices"][0]["unconfirmed_ports"] == [5900, 8443]


def test_the_hit_fallback_marks_every_unconfirmed_port_rather_than_none():
    """minor 3: a hit that the confirmed copy loses through a non-port condition marks all
    unconfirmed ports."""
    port = {**_p(8443, True), "product": "CyberArk PVWA"}
    dev = _dev([_p(22), port], role="linux")
    [f] = _synthetic([dev], [("linux", {"ports_any": [22]})], {"product_regex": "CyberArk"})
    assert f["devices"][0]["unconfirmed_ports"] == [8443]


def test_speed_summary_scale_with_client_numbers_names_the_tool_kind():
    """NEXT 44: the scale branch used raw key names ("web_rps 20"); it now speaks as R30 does."""
    got = speed_summary(Intensity(preset="scale", web_rps=20, port_rate=100, tls_parallel=4))
    assert got == "limited: web scanners at most 20 req/s; port scanners at most 100 pps; tls_parallel 4"
    assert speed_summary(Intensity(preset="scale", versions_parallel=8)) == "limited: versions_parallel 8"
    assert speed_summary(Intensity(preset="scale", web_rps=5000)) == \
        f"limited: web scanners at most {SCALE.web_rps} req/s"
