import json
from pathlib import Path

import pytest

from scanengine.rules import _check_when, assign_roles, evaluate, load, matches

CONFIG_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"


def device(id, ports=(), netbios=None, rdp=None, tls=(), vendor="", wazuh=None,
           smb=None, product=""):
    return {"id": id, "ips": [id], "vendor": vendor,
            "names": {"netbios": netbios, "rdp": rdp, "tls": list(tls)},
            "ports": [{"port": p, "proto": "tcp", "service": "", "product": product} for p in ports],
            "smb_signing": smb, "wazuh": wazuh, "role": None}


def test_load_reports_bad_entries(tmp_path):
    f = tmp_path / "rules.yml"
    f.write_text("roles:\n  - role: x\n    when: {bogus: 1}\n"
                 "rules:\n  - id: r1\n    severity: urgent\n    title: t\n    when: {ports_any: [1]}\n    action: a\n"
                 "  - id: r2\n    severity: low\n    title: t\n    when: {ports_any: [1]}\n")
    rs = load(f)
    assert rs.roles == [] and rs.rules == []
    assert len(rs.errors) == 3 and "bogus" in rs.errors[0]


BAD_WHENS = [("ports_all", {"ports_all": []}),
             ("ports_all", {"ports_all": [70000]}),
             ("ports_any", {"ports_any": 443}),
             ("ports_any", {"ports_any": ["443"]}),
             ("name_regex", {"name_regex": 5}),
             ("vendor_regex", {"vendor_regex": "["}),
             ("product_regex", {"product_regex": None}),
             ("role_in", {"role_in": []}),
             ("role_in", {"role_in": "windows"}),
             ("wazuh", {"wazuh": "maybe"}),
             ("smb_signing", {"smb_signing": "sometimes"})]


@pytest.mark.parametrize("key,when", BAD_WHENS)
def test_load_checks_condition_values(tmp_path, key, when):
    ok = {"role": "ok", "when": {"ports_any": [22]}}
    f = tmp_path / "rules.yml"
    f.write_text(json.dumps({
        "roles": [ok, {"role": "x", "when": when}],
        "rules": [{"id": "r0", "severity": "low", "title": "t", "when": {"ports_any": [22]}, "action": "a"},
                  {"id": "r1", "severity": "low", "title": "t", "when": when, "action": "a"}]}))
    rs = load(f)                                   # a bad value is reported, never raised
    assert [r.role for r in rs.roles] == ["ok"] and [r.id for r in rs.rules] == ["r0"]
    assert [e.split(":")[0] for e in rs.errors] == ["roles[1]", "rules[1] (r1)"]
    assert all(key in e for e in rs.errors)


def test_check_when_accepts_good_values():
    assert _check_when({"ports_all": [1, 65535], "ports_any": [443], "name_regex": "(?i)^pc",
                        "vendor_regex": "Dell", "product_regex": "IIS", "role_in": ["windows"],
                        "wazuh": "absent", "smb_signing": "not-required"}) is None


def test_conditions():
    d = device("192.0.2.5", ports=(53, 88, 389, 445), netbios="CORP-DC", smb="required",
               vendor="Dell Inc.", product="Microsoft IIS httpd 10.0")
    assert matches(d, {"ports_all": [53, 88, 389, 445]})
    assert not matches(d, {"ports_all": [53, 3389]})
    assert matches(d, {"ports_any": [3389, 445]})
    assert matches(d, {"name_regex": "(?i)-dc$"})
    assert matches(d, {"vendor_regex": "^Dell"})
    assert matches(d, {"product_regex": "IIS"})
    assert matches(d, {"wazuh": "absent"}) and not matches(d, {"wazuh": "present"})
    assert matches(d, {"smb_signing": "required"})


def test_unchecked_wazuh_coverage_matches_neither_state():
    unchecked = device("192.0.2.5", ports=(445,))         # wazuh: None, the stage wrote nothing
    unchecked["wazuh_checked"] = False
    assert not matches(unchecked, {"wazuh": "absent"})
    assert not matches(unchecked, {"wazuh": "present"})
    assert not matches(dict(unchecked, role="windows"), {"role_in": ["windows"], "wazuh": "absent"})
    checked = dict(unchecked, wazuh={"id": "6"}, wazuh_checked=True)
    assert matches(checked, {"wazuh": "present"}) and not matches(checked, {"wazuh": "absent"})
    assert matches(device("192.0.2.5", ports=(445,)), {"wazuh": "absent"})   # older inventory: checked


def test_first_matching_role_wins_and_unknown_default():
    devs = [device("192.0.2.5", ports=(53, 88, 389, 445)), device("192.0.2.6", ports=(445,)),
            device("192.0.2.7")]
    rs_roles = load(CONFIG_RULES).roles
    assign_roles(devs, rs_roles)
    assert [d["role"] for d in devs] == ["domain-controller", "windows", "unknown"]


def test_evaluate_groups_devices_and_orders_by_severity():
    devs = [device("192.0.2.5", ports=(3389,), rdp="PAM-VAULT01"),
            device("192.0.2.6", ports=(5900,), netbios="PC6")]
    rs = load(CONFIG_RULES)
    assign_roles(devs, rs.roles)
    findings = evaluate(devs, rs.rules)
    assert findings[0]["severity"] == "high"
    ids = [f["rule"] for f in findings]
    assert "rdp-on-vault" in ids and "vnc-exposed" in ids
    vnc = next(f for f in findings if f["rule"] == "vnc-exposed")
    assert vnc["devices"] == [{"id": "192.0.2.6", "name": "PC6"}]


def test_shipped_rules_file_is_valid():
    rs = load(CONFIG_RULES)
    assert rs.errors == [] and rs.rules and rs.roles
