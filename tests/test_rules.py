from pathlib import Path

from scanengine.rules import assign_roles, evaluate, load, matches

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
