import json
from pathlib import Path

import pytest
import yaml

from scanengine.rules import _check_when, assign_roles, evaluate, load, load_layers, matches

CONFIG_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"
CONFIG_PORTS = Path(__file__).resolve().parents[1] / "config" / "ports.yml"
EXAMPLE_SITE_RULES = Path(__file__).resolve().parents[1] / "sites" / "example" / "rules.yml"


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
             ("smb_signing", {"smb_signing": "sometimes"}),
             ("smbv1", {"smbv1": "yes"}),
             ("smbv1", {"smbv1": True}),
             ("smb_dc", {"smb_dc": "true"}),
             ("smb_dc", {"smb_dc": 1})]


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
    devs = [device("192.0.2.5", ports=(3389,), rdp="CYBERARK-01"),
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


# --- load_layers: config/rules.yml as the product default, a site rules.yml on top -------

DEFAULT_YAML = ("roles:\n"
                "  - role: windows\n"
                "    when: {ports_any: [445]}\n"
                "  - role: linux\n"
                "    when: {ports_any: [22]}\n"
                "rules:\n"
                "  - {id: r1, severity: high, title: default one, when: {ports_any: [445]}, action: a}\n"
                "  - {id: r2, severity: low, title: default two, when: {ports_any: [22]}, action: a}\n")


def rules_file(tmp_path, name, text):
    f = tmp_path / name
    f.write_text(text)
    return f


def test_site_roles_are_evaluated_before_default_roles(tmp_path):
    default = rules_file(tmp_path, "default.yml", DEFAULT_YAML)
    site = rules_file(tmp_path, "site.yml", "roles:\n"
                                            "  - role: file-server\n"
                                            "    when: {ports_any: [445]}\n")
    rs = load_layers(default, site)
    assert [r.role for r in rs.roles] == ["file-server", "windows", "linux"]
    devs = [device("192.0.2.5", ports=(445,))]
    assign_roles(devs, rs.roles)                   # the site role is listed first, so it wins
    assert devs[0]["role"] == "file-server"


def test_site_rule_replaces_the_default_rule_in_its_position(tmp_path):
    default = rules_file(tmp_path, "default.yml", DEFAULT_YAML)
    site = rules_file(tmp_path, "site.yml", "rules:\n"
                                           "  - {id: r1, severity: critical, title: site one,"
                                           " when: {ports_any: [443]}, action: block}\n")
    rs = load_layers(default, site)
    assert [r.id for r in rs.rules] == ["r1", "r2"]          # replaced, not moved to the end
    assert rs.rules[0].title == "site one" and rs.rules[0].severity == "critical"
    assert rs.rules[0].when == {"ports_any": [443]} and rs.rules[0].action == "block"
    assert rs.rules[1].title == "default two"
    assert rs.errors == []


def test_new_site_rule_is_appended_after_the_default_rules(tmp_path):
    default = rules_file(tmp_path, "default.yml", DEFAULT_YAML)
    site = rules_file(tmp_path, "site.yml", "rules:\n"
                                           "  - {id: r3, severity: info, title: site three,"
                                           " when: {ports_any: [8443]}, action: a}\n")
    rs = load_layers(default, site)
    assert [r.id for r in rs.rules] == ["r1", "r2", "r3"]
    assert rs.rules[2].title == "site three" and rs.errors == []


def test_disable_removes_a_default_rule(tmp_path):
    default = rules_file(tmp_path, "default.yml", DEFAULT_YAML)
    site = rules_file(tmp_path, "site.yml", "rules: []\ndisable: [r1]\n")
    rs = load_layers(default, site)
    assert [r.id for r in rs.rules] == ["r2"]
    assert rs.errors == []


def test_unknown_disable_id_is_reported_not_raised(tmp_path):
    default = rules_file(tmp_path, "default.yml", DEFAULT_YAML)
    site = rules_file(tmp_path, "site.yml", "rules: []\ndisable: [nope]\n")
    rs = load_layers(default, site)
    assert rs.errors == ["site: disable: unknown rule id 'nope'"]
    assert [r.id for r in rs.rules] == ["r1", "r2"]           # the rest of the layer still applies


DISABLE_NOT_IDS = ['"x"', "[1]", "{r1: true}"]      # a list of str, or it is an error


@pytest.mark.parametrize("value", DISABLE_NOT_IDS)
def test_disable_must_be_a_list_of_rule_ids(tmp_path, value):
    default = rules_file(tmp_path, "default.yml", DEFAULT_YAML)
    site = rules_file(tmp_path, "site.yml", f"rules: []\ndisable: {value}\n")
    rs = load_layers(default, site)
    assert len(rs.errors) == 1 and rs.errors[0].startswith("site: disable")
    assert [r.id for r in rs.rules] == ["r1", "r2"]


def test_layer_errors_are_default_first_then_prefixed_site_errors(tmp_path):
    default = rules_file(tmp_path, "default.yml",
                         "roles: []\n"
                         "rules:\n"
                         "  - {id: r1, severity: urgent, title: t, when: {ports_any: [1]}, action: a}\n")
    site = rules_file(tmp_path, "site.yml",
                      "roles:\n"
                      "  - role: x\n"
                      "    when: {bogus: 1}\n"
                      "rules:\n"
                      "  - {id: r9, severity: low, title: t, when: {ports_any: [1]}}\n"
                      "disable: [nope]\n")
    rs = load_layers(default, site)
    assert len(rs.errors) == 4
    assert rs.errors[0].startswith("rules[0] (r1)") and not rs.errors[0].startswith("site:")
    site_errors = [e for e in rs.errors if e.startswith("site: ")]
    assert len(site_errors) == 3                             # every site error is prefixed
    assert "site: roles[0]: unknown condition 'bogus'" in site_errors
    assert "site: rules[0] (r9): missing action" in site_errors
    assert "site: disable: unknown rule id 'nope'" in site_errors
    assert [r.id for r in rs.rules] == []                    # the bad site rule is skipped


def test_site_none_is_just_the_default_file(tmp_path):
    default = rules_file(tmp_path, "default.yml", DEFAULT_YAML)
    assert load_layers(default, None) == load(default)


def test_load_ignores_a_top_level_disable_key(tmp_path):
    f = rules_file(tmp_path, "site.yml", "roles: []\nrules: []\ndisable: [r1]\n")
    assert load(f).errors == []                              # a site file is valid on its own


NOT_MAPPINGS = ["- id: r1\n- id: r2\n", "just a string\n", "42\n"]


@pytest.mark.parametrize("text", NOT_MAPPINGS)
def test_load_reports_a_file_whose_top_level_is_not_a_mapping(tmp_path, text):
    f = rules_file(tmp_path, "site.yml", text)
    rs = load(f)                                     # one error naming the file, never a raise
    assert rs.errors == ["site.yml: must be a mapping"]
    assert rs.roles == [] and rs.rules == []


@pytest.mark.parametrize("text", NOT_MAPPINGS)
def test_load_layers_reports_a_site_file_whose_top_level_is_not_a_mapping(tmp_path, text):
    default = rules_file(tmp_path, "default.yml", DEFAULT_YAML)
    site = rules_file(tmp_path, "site.yml", text)
    rs = load_layers(default, site)
    assert rs.errors == ["site: site.yml: must be a mapping"]
    assert [r.id for r in rs.rules] == ["r1", "r2"]   # the default layer still applies in full
    assert [r.role for r in rs.roles] == ["windows", "linux"]


@pytest.mark.parametrize("text", NOT_MAPPINGS)
def test_load_layers_reports_a_default_file_whose_top_level_is_not_a_mapping(tmp_path, text):
    default = rules_file(tmp_path, "default.yml", text)
    site = rules_file(tmp_path, "site.yml", "rules: []\n")
    rs = load_layers(default, site)
    assert rs.errors == ["default.yml: must be a mapping"]   # not prefixed: it is not a site file
    assert rs.rules == [] and rs.roles == []


def test_committed_default_and_example_site_rules_layer_without_errors():
    rs = load_layers(CONFIG_RULES, EXAMPLE_SITE_RULES)
    assert rs.errors == []
    assert rs.roles[0].role == "example-app"                 # site roles come first
    assert "domain-controller" in [r.role for r in rs.roles]
    assert len(rs.rules) == len(load(CONFIG_RULES).rules)    # the example site disables nothing


# --- the shipped rules are a product default: generic, never one client's names -------------------

def _role_of(dev):
    assign_roles([dev], load(CONFIG_RULES).roles)
    return dev["role"]


@pytest.mark.parametrize("name", ["CYBERARK-01", "corp-vault01", "SRV-BEYONDTRUST", "delinea-ss",
                                  "THYCOTIC-SS1", "hashi-vault"])
def test_any_privileged_access_vault_is_a_pam_vault(name):
    assert _role_of(device("192.0.2.10", ports=(443,), netbios=name)) == "pam-vault"


@pytest.mark.parametrize("name", ["CORP-PSM", "PSM01", "jumphost-2", "BASTION"])
def test_a_privileged_session_or_jump_host_is_a_jump_server(name):
    assert _role_of(device("192.0.2.11", ports=(3389,), netbios=name)) == "jump-server"


@pytest.mark.parametrize("name", ["PAMELA-PC", "VAULTBOY-LAPTOP", "XPSM", "DESKTOP-JUMPER7"])
def test_a_user_pc_whose_name_merely_contains_the_word_is_not_tier0(name):
    assert _role_of(device("192.0.2.12", ports=(445,), netbios=name)) == "windows"


@pytest.mark.parametrize("vendor", ["Hangzhou Hikvision Digital Technology", "Zhejiang Dahua Technology",
                                    "Axis Communications AB", "Hanwha Vision", "Zhejiang Uniview Technologies"])
def test_well_known_camera_makers_are_cameras_without_rtsp(vendor):
    assert _role_of(device("192.0.2.13", ports=(80,), vendor=vendor)) == "camera"


@pytest.mark.parametrize("role_name", ["CYBERARK-01", "CORP-PSM"])
def test_tier0_without_an_agent_is_found_for_vaults_and_jump_servers(role_name):
    devs = [device("192.0.2.14", ports=(3389,), netbios=role_name)]
    rs = load(CONFIG_RULES)
    assign_roles(devs, rs.roles)
    assert "tier0-no-agent" in [f["rule"] for f in evaluate(devs, rs.rules)]


def test_shipped_rules_name_no_client_distributor_or_org():
    # a client's own names belong in sites/<name>/rules.yml; camera makers (incl. regional ones)
    # are product knowledge
    text = CONFIG_RULES.read_text(encoding="utf-8").lower()
    for term in ("ed" + "spl", "en" + "rich", "172" + ".16."):   # concatenated: never whole in a tracked file
        assert term not in text, term



# --- NetExec facts (M5 Task 4) ---------------------------------------------------------------
def with_smb(d, **smb):
    return dict(d, smb={"domain": "corp.example", "os": "Windows", "smbv1": False,
                        "null_auth": False, "dc": False} | smb)


def test_smbv1_and_smb_dc_conditions():
    assert _check_when({"smbv1": "enabled", "smb_dc": True}) is None
    assert _check_when({"smbv1": "disabled", "smb_dc": False}) is None
    old = with_smb(device("192.0.2.13", ports=(445,)), smbv1=True)
    new = with_smb(device("192.0.2.11", ports=(445,)))
    unknown = device("192.0.2.12", ports=(445,))           # no smb.json record: neither state
    assert matches(old, {"smbv1": "enabled"}) and not matches(old, {"smbv1": "disabled"})
    assert matches(new, {"smbv1": "disabled"}) and not matches(new, {"smbv1": "enabled"})
    assert not matches(unknown, {"smbv1": "enabled"}) and not matches(unknown, {"smbv1": "disabled"})
    dc = with_smb(device("192.0.2.10", ports=(445,)), dc=True)
    assert matches(dc, {"smb_dc": True}) and not matches(new, {"smb_dc": True})
    assert not matches(unknown, {"smb_dc": False})


def test_shipped_rules_flag_smbv1_and_name_a_dc_from_nxc():
    rs = load(CONFIG_RULES)
    dc = with_smb(device("192.0.2.10", ports=(445,)), dc=True)    # no 53/88/389 seen
    old = with_smb(device("192.0.2.13", ports=(445,)), smbv1=True)
    devs = [dc, old]
    assign_roles(devs, rs.roles)
    assert dc["role"] == "domain-controller" and old["role"] == "windows"
    smbv1 = next(f for f in evaluate(devs, rs.rules) if f["rule"] == "smbv1-enabled")
    assert smbv1["severity"] == "high" and smbv1["devices"] == [{"id": "192.0.2.13", "name": ""}]


# --- testssl.sh issues (M5 Task 6) -----------------------------------------------------------
def with_tls(d, *issues):
    return dict(d, tls_issues=[{"port": 443, "id": i, "kind": k, "severity": s, "finding": "",
                                "cve": ""} for i, k, s in issues])


def test_tls_conditions():
    assert _check_when({"tls_ids_any": ["SSLv3"], "tls_severity_at_least": "high"}) is None
    for bad in ({"tls_ids_any": []}, {"tls_ids_any": "SSLv3"}, {"tls_severity_at_least": "HIGH"},
                {"tls_severity_at_least": "info"}):
        assert _check_when(bad) is not None
    d = with_tls(device("192.0.2.5", ports=(443,)), ("TLS1", "protocol", "LOW"),
                 ("BREACH", "vulnerability", "MEDIUM"))
    assert matches(d, {"tls_ids_any": ["SSLv3", "TLS1"]}) and not matches(d, {"tls_ids_any": ["RC4"]})
    assert matches(d, {"tls_severity_at_least": "medium"})
    assert not matches(d, {"tls_severity_at_least": "high"})
    # a protocol row's severity is not a vulnerability: SSLv3 offered alone is the legacy rule's
    sslv3 = with_tls(device("192.0.2.6", ports=(443,)), ("SSLv3", "protocol", "HIGH"))
    assert not matches(sslv3, {"tls_severity_at_least": "high"})
    assert not matches(device("192.0.2.7", ports=(443,)), {"tls_ids_any": ["TLS1"]})   # unchecked


def test_shipped_tls_rules():
    rs = load(CONFIG_RULES)
    old = with_tls(device("192.0.2.5", ports=(443,)), ("TLS1_1", "protocol", "LOW"))
    weak = with_tls(device("192.0.2.6", ports=(443,)), ("RC4", "vulnerability", "CRITICAL"))
    devs = [old, weak]
    assign_roles(devs, rs.roles)
    found = {f["rule"]: f for f in evaluate(devs, rs.rules)}
    assert found["tls-legacy-protocol"]["severity"] == "medium"
    assert [d["id"] for d in found["tls-legacy-protocol"]["devices"]] == ["192.0.2.5"]
    assert found["tls-known-weakness"]["severity"] == "high"
    assert [d["id"] for d in found["tls-known-weakness"]["devices"]] == ["192.0.2.6"]


# --- ssh-audit (M5 Task 7) -------------------------------------------------------------------
def test_ssh_fail_condition_and_rule():
    assert _check_when({"ssh_fail": "any"}) is None
    assert _check_when({"ssh_fail": True}) is not None and _check_when({"ssh_fail": "all"}) is not None
    weak = dict(device("192.0.2.5", ports=(22,)), ssh=[
        {"port": 22, "software": "", "fail": ["ssh-rsa"], "warn": 0, "cves": ["CVE-2021-41617"]}])
    clean = dict(device("192.0.2.6", ports=(22,)), ssh=[
        {"port": 22, "software": "", "fail": [], "warn": 2, "cves": ["CVE-2021-41617"]}])
    unchecked = device("192.0.2.7", ports=(22,))
    assert matches(weak, {"ssh_fail": "any"})
    assert not matches(clean, {"ssh_fail": "any"}) and not matches(unchecked, {"ssh_fail": "any"})
    rs = load(CONFIG_RULES)
    devs = [weak, clean, unchecked]
    assign_roles(devs, rs.roles)
    found = evaluate(devs, rs.rules)
    rule = next(f for f in found if f["rule"] == "ssh-weak-algorithms")
    assert rule["severity"] == "low" and [d["id"] for d in rule["devices"]] == ["192.0.2.5"]
    # banner-based CVEs are recorded, never a finding of their own (spec §8a confidence)
    assert not any("CVE" in f["title"] or "cve" in f["rule"] for f in found)


# --- a CDN edge is labelled as an edge (Task 9) ----------------------------------------------

CDN_EDGE_PORTS = (2052, 2053, 8880)          # three of config/ports.yml's `cdn` preset


def edge_device(id="192.0.2.20", ports=CDN_EDGE_PORTS):
    """A device the run labelled as a CDN's edge: its own record says so (inventory.build), and the
    ports it answers on are that CDN's proxy ports rather than an origin's."""
    return dict(device(id, ports=ports), cdn="cloudflare", cdn_names=["app.example.com"])


def test_a_cdn_edge_port_raises_nothing_by_itself():
    """No rule ships for an edge and none fires on its proxy ports alone: the report's line is the
    whole of the finding, not a severity a CDN's own port list would earn."""
    devs = [edge_device()]
    rs = load(CONFIG_RULES)
    assign_roles(devs, rs.roles)
    findings = evaluate(devs, rs.rules)
    assert [f["rule"] for f in findings if f["severity"] != "info"] == []
    assert [f["rule"] for f in findings
            if any(str(p) in json.dumps(f) for p in CDN_EDGE_PORTS)] == []


def test_no_shipped_rule_keys_on_the_cdn_preset_ports():
    """The ports a site adds because a name sits behind a CDN (config/ports.yml's one preset) are
    no rule's and no role's trigger: a site that scans them is not penalised for scanning them."""
    rs = load(CONFIG_RULES)
    keyed = {p for when in (*(r.when for r in rs.rules), *(r.when for r in rs.roles))
             for key in ("ports_all", "ports_any") for p in when.get(key) or []}
    preset = yaml.safe_load(CONFIG_PORTS.read_text(encoding="utf-8"))["presets"]["cdn"]
    assert keyed & set(preset) == set()
