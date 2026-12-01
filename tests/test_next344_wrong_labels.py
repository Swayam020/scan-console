"""NEXT 344 (1 Dec laptop final QA P1 #4; pen brief + design ruling 1 Dec): two wrong role labels, roles only (no fragile
signature, no probe).
(a) A VMware ESXi host read `linux` (SSH): role `esxi-host`, "VMware ESXi host", first when the hypervisor read confirmed an
    ESXi host (rules.is_esxi), else on 902 + 443 with nmap's ESXi httpd product and no 5480 (vCenter's VAMI: its TLS match
    prints the same product). Server class; coverage lists it host by host (no agent installs on ESXi).
(b) A Mac read `printer` (631, IPP printer sharing): the printer role now needs 515 or 9100, or 631 on a printer maker's card.
    A Mac is role `apple-computer`, "Apple computer (Mac)", on 631 + 5000 + 7000 (CUPS sharing plus the AirPlay Receiver pair)
    with an Apple card or every MAC private (332's reading); endpoint class, NOT listed host by host (a Mac takes an agent).
    Likely rules: `apple-mac` "Apple computer (Mac)" on 631 + 7000, `ipp-only` "Printer or print server (IPP)" on 631; 5000 +
    7000 without 631 stays `apple-airplay` (an Apple TV does AirPlay too).
Addresses RFC 5737; MACs invented."""
import re
from pathlib import Path

import pytest

from scanengine import earlier_roles, likely_roles, report
from scanengine.rules import assign_roles, load
from test_rules import CONFIG_RULES, device

FEED_JS = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "feed.js"
LIKELY = Path(__file__).resolve().parents[1] / "config" / "likely-roles.yml"
PRIVATE = "da:a1:19:00:00:01"
GLOBAL = "3c:22:fb:00:00:03"
ESXI_HV = {"verdict": "confirmed", "kinds": ["vmware"], "why": "",
           "product": {"api_type": "HostAgent", "product_line": "embeddedEsx"}}
ESXI_HTTPD = "VMware ESXi Server httpd"


def _dev(ports=(), vendor="", macs=(GLOBAL,), hv=None, products=None):
    d = device("192.0.2.90", ports=ports, vendor=vendor)
    d["macs"] = list(macs)
    for p in d["ports"]:
        p["product"] = (products or {}).get(p["port"], "")
    if hv is not None:
        d["hypervisor"] = hv
    return d


def _role(**kw):
    d = _dev(**kw)
    assign_roles([d], load(CONFIG_RULES).roles)
    return d["role"]


def _likely(**kw):
    d = _dev(**kw)
    d["role"] = "unknown"
    rules, errors = likely_roles.load(LIKELY)
    assert not errors
    likely_roles.assign([d], rules, judged=True, auto_fragile={}, site_fragile=())
    return (d.get("role_likely") or {}).get("rule")


# --- the pen's two 1 Dec shapes ----------------------------------------------------------------------------------------------

def test_pin_the_dell_esxi_host_the_hypervisor_read_confirmed():
    assert _role(ports=(22, 80, 443, 902, 8000, 8300, 9080), vendor="Dell Inc.", hv=ESXI_HV) == "esxi-host"


def test_pin_the_private_mac_ipp_airplay_device_is_a_mac():
    assert _role(ports=(631, 5000, 7000), macs=(PRIVATE,)) == "apple-computer"


# --- (a) ESXi ----------------------------------------------------------------------------------------------------------------

def test_without_the_read_nmaps_esxi_product_on_902_and_443_names_it():
    assert _role(ports=(22, 443, 902), products={443: ESXI_HTTPD, 902: "VMware Authentication Daemon"}) == "esxi-host"
    assert _role(ports=(443, 902), products={443: "VMware ESX Server httpd"}) == "esxi-host"      # the older ESX wording
    assert _role(ports=(80, 902), products={80: ESXI_HTTPD}) == "esxi-host"                       # the httpd on 80


@pytest.mark.parametrize("kw, want", [
    ({"ports": (22, 443, 902, 5480), "products": {443: ESXI_HTTPD}}, "linux"),                      # vCenter (VAMI 5480)
    ({"ports": (443, 902), "products": {902: "VMware Authentication Daemon"}}, "unknown"),          # Workstation on a PC
    ({"ports": (22, 443), "products": {443: ESXI_HTTPD}}, "linux"),                                 # no 902
    ({"ports": (22, 443, 902)}, "linux"),                                                           # no ESXi product
    ({"ports": (22, 443, 902), "hv": {**ESXI_HV, "verdict": "kept"}}, "linux"),                     # not confirmed
    ({"ports": (22, 443, 902), "hv": {**ESXI_HV, "product": {"api_type": "HostAgent", "product_line": "ws"}}}, "linux"),
], ids=["vcenter", "workstation", "no-902", "no-product", "hv-kept", "hv-workstation"])
def test_not_an_esxi_host(kw, want):
    assert _role(**kw) == want


def test_a_confirmed_read_wins_over_every_later_rule():
    assert _role(ports=(22, 443, 445, 631, 5480), hv=ESXI_HV) == "esxi-host"


# --- (b) printer ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kw", [
    {"ports": (9100,)}, {"ports": (515,)}, {"ports": (631, 9100)},
    {"ports": (631,), "vendor": "Brother Industries, LTD."}, {"ports": (631, 80, 443), "vendor": "HP Inc."},
    {"ports": (631,), "vendor": "KYOCERA Document Solutions Inc."},
], ids=["9100", "515", "631+9100", "631-brother", "631-hpinc", "631-kyocera"])
def test_still_a_printer(kw):
    assert _role(**kw) == "printer"


@pytest.mark.parametrize("kw, want", [
    ({"ports": (631,)}, "unknown"),                                    # IPP alone: no maker named
    ({"ports": (631,), "vendor": "Hewlett Packard Enterprise"}, "unknown"),
    ({"ports": (22, 631)}, "linux"),                                   # a Linux CUPS box
    ({"ports": (631, 445)}, "windows"),
], ids=["631-alone", "631-hpe", "cups-linux", "631-windows"])
def test_ipp_alone_no_longer_makes_a_printer(kw, want):
    assert _role(**kw) == want


def test_an_ipp_only_device_gets_the_likely_print_label():
    assert _likely(ports=(631,)) == "ipp-only"
    assert _likely(ports=(631, 80, 443)) == "ipp-only"
    rules = {r.id: r for r in likely_roles.load(LIKELY)[0]}
    assert rules["ipp-only"].label == "Printer or print server (IPP)"


# --- (b) Mac ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kw", [
    {"ports": (631, 5000, 7000), "vendor": "Apple, Inc."},
    {"ports": (22, 445, 631, 5000, 5900, 7000), "vendor": "Apple, Inc."},    # remote login, file and screen sharing
    {"ports": (631, 5000, 7000, 49152), "macs": (PRIVATE, "f2:00:00:00:00:02")},
], ids=["apple", "apple-sharing", "two-private"])
def test_a_mac(kw):
    assert _role(**kw) == "apple-computer"


@pytest.mark.parametrize("kw, role, likely", [
    ({"ports": (631, 5000, 7000)}, "unknown", "apple-mac"),                                  # a global card no rule names
    ({"ports": (631, 5000, 7000), "macs": (PRIVATE, GLOBAL)}, "unknown", "apple-mac"),        # not every MAC private
    ({"ports": (631, 5000, 7000), "macs": ()}, "unknown", "apple-mac"),                       # no MAC
    ({"ports": (631, 7000), "macs": (PRIVATE,)}, "unknown", "apple-mac"),                     # no 5000
    ({"ports": (5000, 7000), "vendor": "Apple, Inc."}, "unknown", "apple-airplay"),           # no 631: Mac or Apple TV
    ({"ports": (631, 5000, 7000), "vendor": "Applied Materials"}, "unknown", "apple-mac"),
    ({"ports": (631, 7000), "vendor": "Apple, Inc."}, "unknown", "apple-mac"),                # Apple card, no 5000
    ({"ports": (631, 5000, 7000), "vendor": "Pineapple Systems"}, "unknown", "apple-mac"),    # name not anchored at the start
], ids=["global", "mixed-macs", "no-macs", "no-5000", "no-631", "applied", "apple-card-no-5000", "pineapple"])
def test_not_confirmed_a_mac(kw, role, likely):
    assert _role(**kw) == role
    assert _likely(**kw) == likely


def test_the_likely_mac_label():
    rules = {r.id: r for r in likely_roles.load(LIKELY)[0]}
    ids = [r.id for r in likely_roles.load(LIKELY)[0]]
    assert rules["apple-mac"].label == "Apple computer (Mac)"
    assert ids.index("apple-mac") + 1 == ids.index("ipp-only") < ids.index("apple-airplay")


# --- placement and what the roles mean to the rest of the product ---------------------------------------------------------

def test_rule_order():
    roles = [r.role for r in load(CONFIG_RULES).roles]
    first = {r: roles.index(r) for r in ("jump-server", "esxi-host", "camera", "printer", "apple-computer", "windows", "linux")}
    assert first["jump-server"] < first["esxi-host"] < first["camera"] < first["printer"] < first["apple-computer"]
    assert first["apple-computer"] < first["windows"] < first["linux"]
    esxi = [r for r in load(CONFIG_RULES).roles if r.role == "esxi-host"]
    assert [r.when for r in esxi][0] == {"hypervisor_esxi": True}
    assert esxi[1].when["ports_any"] == [902] and esxi[1].when["ports_none"] == [5480]
    # 443 is named by no role, so the unclassified page still asks about it on an unknown device (unclassified._nobody_mentions)
    assert not any(443 in r.when.get(k, []) for r in load(CONFIG_RULES).roles for k in ("ports_all", "ports_any"))


def _js_list(name):
    m = re.search(rf"const {name} = \[([^\]]*)\]", FEED_JS.read_text())
    return tuple(re.findall(r"'([^']+)'", m.group(1)))


def test_words_and_classes_in_python_and_js():
    js = FEED_JS.read_text()
    for role, label in (("esxi-host", "VMware ESXi host"), ("apple-computer", "Apple computer (Mac)")):
        assert earlier_roles.ROLE_LABEL[role] == label
        assert f"'{role}': '{label}'" in js
    assert "esxi-host" in likely_roles.SERVER_ROLES and likely_roles.SERVER_ROLES == _js_list("SERVER_ROLES")
    assert "apple-computer" in likely_roles.ENDPOINT_ROLES and likely_roles.ENDPOINT_ROLES == _js_list("ENDPOINT_ROLES")
    assert likely_roles.class_word("esxi-host", _dev()) == likely_roles.CLASS_WORD["server"]
    assert likely_roles.class_word("apple-computer", _dev()) == likely_roles.CLASS_WORD["endpoint"]


def test_coverage_lists_an_esxi_host_by_itself_and_a_mac_under_its_role():
    assert "esxi-host" in report.OTHER_ROLES and "apple-computer" not in report.OTHER_ROLES


def test_no_finding_rule_or_fragile_signature_reads_them():
    rs = load(CONFIG_RULES)
    for role in ("esxi-host", "apple-computer"):
        assert not any(role in (r.when.get("role_in") or []) for r in rs.rules), role
        assert role not in CONFIG_RULES.read_text().split("\nfragile:")[1], role


def test_the_live_hints_cheap_pretest_skips_only_a_true_hypervisor_rule_without_a_record():
    """likely_roles._role_hit (NEXT 275 hints) skips a `hypervisor_esxi: true` rule on a device with no hypervisor record
    (rules.matches would refuse it; RED 12's cap), never a `false` one, which holds without a record."""
    from scanengine.rules import RoleRule
    d = _dev(ports=(22,))
    d["names"] = {"netbios": None, "rdp": None, "tls": []}
    hit = likely_roles._role_hit(d, [RoleRule("x", {"hypervisor_esxi": False}), RoleRule("y", {"ports_any": [22]})])
    assert hit.role == "x"
    assert likely_roles._role_hit(d, [RoleRule("x", {"hypervisor_esxi": True}), RoleRule("y", {"ports_any": [22]})]).role == "y"
    d["hypervisor"] = ESXI_HV
    assert likely_roles._role_hit(d, [RoleRule("x", {"hypervisor_esxi": True}), RoleRule("y", {"ports_any": [22]})]).role == "x"
