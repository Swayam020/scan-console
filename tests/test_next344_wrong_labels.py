"""NEXT 344 (1 Dec laptop final QA P1 #4; pen brief + design ruling 1 Dec): two wrong role labels, roles only (no fragile
signature, no probe).
(a) A VMware ESXi host read `linux` (SSH): role `esxi-host`, "VMware ESXi host", first when the hypervisor read confirmed an
    ESXi host (rules.is_esxi), else 902 with nmap's ESXi httpd product (any port), else ports 902 + 443 (the fragile signature's pair), never with 5480
    (vCenter's VAMI), 135, 445 or 3389. Server class; coverage lists it host by host (no agent installs on ESXi).
(b) A Mac read `printer` (631, IPP printer sharing): the printer role now needs 515 or 9100, or 631 on a printer maker's card.
    A Mac is role `apple-computer`, "Apple computer (Mac)", on 631 + 5000 + 7000 (CUPS sharing plus the AirPlay Receiver pair)
    with an Apple card or every MAC private (332's reading); endpoint class, NOT listed host by host (a Mac takes an agent).
    Likely rules: `apple-mac` "Apple computer (Mac)" on 631 + 7000 with an Apple card, `ipp-only` "Printer or print server
    (IPP)" on 631; 5000 + 7000 without 631 stays `apple-airplay` (an Apple TV does AirPlay too) on an Apple card.
    NEXT 535: those two Apple likely labels need the Apple card, as NEXT 494's AirTunes-header rules do. Any other card
    (non-Apple, missing, private MAC) gets no Apple word: 631 + 7000 falls to `ipp-only`, 5000 + 7000 to the neutral
    `airplay-receiver-ports` "AirPlay receiver".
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
    ({"ports": (443, 902, 445), "products": {902: "VMware Authentication Daemon"}}, "windows"),     # Workstation on Windows
    ({"ports": (22, 135, 443, 902)}, "linux"),                                                      # 135 blocks the ports rule
    ({"ports": (22, 443, 902, 3389)}, "windows"),                                                   # RDP: a PC
    ({"ports": (22, 443), "products": {443: ESXI_HTTPD}}, "linux"),                                 # no 902
    ({"ports": (22, 902)}, "linux"),                                                                # no 443, no product
    ({"ports": (22, 902), "hv": {**ESXI_HV, "verdict": "kept"}}, "linux"),                          # not confirmed
    ({"ports": (22, 902), "hv": {**ESXI_HV, "product": {"api_type": "HostAgent", "product_line": "ws"}}}, "linux"),
    ({"ports": (22, 427, 443)}, "linux"),                                                           # SLP is not VMware-only
], ids=["vcenter", "workstation", "rpc", "rdp", "no-902", "no-443-no-product", "hv-kept", "hv-workstation", "slp"])
def test_not_an_esxi_host(kw, want):
    assert _role(**kw) == want


def test_office_shape_read_off_no_products_is_esxi():
    d = _dev(ports=(22, 80, 443, 902, 8000, 8300, 9080), vendor="Dell Inc.", hv={**ESXI_HV, "verdict": "kept", "why": "check-off"})
    assign_roles([d], load(CONFIG_RULES).roles)
    assert d["role"] == "esxi-host"


@pytest.mark.parametrize("prod", ["VMware ESX 3.5 Server httpd", "VMware ESX 4.0 Server httpd", "VMware ESXi 4.1 Server httpd", "VMware ESXi Web UI"])
def test_the_older_and_ui_product_names(prod):
    assert _role(ports=(80, 902), products={80: prod}) == "esxi-host"


def test_the_ports_rule_ties_to_the_fragile_signature():
    import yaml
    cfg = yaml.safe_load(Path(CONFIG_RULES).read_text())
    sig = next(f for f in cfg["fragile"] if f["id"] == "hypervisor-esxi-auth")["when"]["ports_all"]
    w = next(r for r in cfg["roles"] if r["role"] == "esxi-host" and "ports_all" in r["when"])["when"]
    assert sorted(sig) == sorted(w["ports_all"] + w["ports_any"])


def test_printer_maker_regex_ties_to_the_fragile_signature():
    import yaml
    cfg = yaml.safe_load(Path(CONFIG_RULES).read_text())
    sig = next(f for f in cfg["fragile"] if f["id"] == "printer-maker")["when"]["vendor_regex"]
    role = next(r for r in cfg["roles"] if r["role"] == "printer" and "vendor_regex" in r["when"])["when"]["vendor_regex"]
    assert sig == role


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
    # NEXT 535: a non-Apple, missing or private-MAC card no longer gets an Apple likely word (494's rule): 631 + 7000 falls
    # to the neutral ipp-only guess, 5000 + 7000 to the neutral airplay-receiver-ports guess. Apple cards keep the labels.
    ({"ports": (631, 5000, 7000)}, "unknown", "ipp-only"),                                     # a global card no rule names
    ({"ports": (631, 5000, 7000), "macs": (PRIVATE, GLOBAL)}, "unknown", "ipp-only"),          # not every MAC private
    ({"ports": (631, 5000, 7000), "macs": ()}, "unknown", "ipp-only"),                         # no MAC
    ({"ports": (631, 7000), "macs": (PRIVATE,)}, "unknown", "ipp-only"),                       # no 5000; private MAC is no Apple evidence
    ({"ports": (5000, 7000), "vendor": "Apple, Inc."}, "unknown", "apple-airplay"),            # no 631: Mac or Apple TV (Apple card)
    ({"ports": (631, 5000, 7000), "vendor": "Applied Materials"}, "unknown", "ipp-only"),
    ({"ports": (631, 7000), "vendor": "Apple, Inc."}, "unknown", "apple-mac"),                 # Apple card, no 5000: likely only
    ({"ports": (631, 5000, 7000), "vendor": "Pineapple Systems"}, "unknown", "ipp-only"),     # name not anchored at the start
], ids=["global", "mixed-macs", "no-macs", "no-5000", "no-631", "applied", "apple-card-no-5000", "pineapple"])
def test_not_confirmed_a_mac(kw, role, likely):
    assert _role(**kw) == role
    assert _likely(**kw) == likely


def test_the_likely_mac_label():
    rules = {r.id: r for r in likely_roles.load(LIKELY)[0]}
    ids = [r.id for r in likely_roles.load(LIKELY)[0]]
    assert rules["apple-mac"].label == "Apple computer (Mac)"
    assert rules["airplay-receiver-ports"].label == "AirPlay receiver"
    assert ids.index("apple-mac") + 1 == ids.index("ipp-only") < ids.index("apple-airplay")
    # NEXT 535: the Apple-card rules sit above the neutral fallbacks they feed (first match wins); the 631 pair falls
    # to ipp-only, the 5000 + 7000 pair to airplay-receiver-ports.
    assert ids.index("apple-airplay") + 1 == ids.index("airplay-receiver-ports")
    assert next(r for r in likely_roles.load(LIKELY)[0] if r.id == "apple-mac").when["vendor_any"] == ["Apple"]
    assert next(r for r in likely_roles.load(LIKELY)[0] if r.id == "apple-airplay").when["vendor_any"] == ["Apple"]
    assert "vendor_any" not in next(r for r in likely_roles.load(LIKELY)[0] if r.id == "airplay-receiver-ports").when
    assert "vendor_any" not in next(r for r in likely_roles.load(LIKELY)[0] if r.id == "ipp-only").when


# --- placement and what the roles mean to the rest of the product ---------------------------------------------------------

def test_rule_order():
    roles = [r.role for r in load(CONFIG_RULES).roles]
    first = {r: roles.index(r) for r in ("jump-server", "esxi-host", "camera", "printer", "apple-computer", "windows", "linux")}
    assert first["jump-server"] < first["esxi-host"] < first["camera"] < first["printer"] < first["apple-computer"]
    assert first["apple-computer"] < first["windows"] < first["linux"]
    esxi = [r for r in load(CONFIG_RULES).roles if r.role == "esxi-host"]
    assert [r.when for r in esxi][0] == {"hypervisor_esxi": True}
    assert esxi[1].when["ports_any"] == [902] and esxi[1].when["ports_none"] == [5480]
    assert esxi[2].when["ports_all"] == [902] and esxi[2].when["ports_any"] == [443]
    # the pen accepted (1 Dec): this one rule names 443, so the unclassified page stops asking about 443 (unclassified._nobody_mentions);
    # 902 sits in ports_all alone so _one_port_short offers no esxi-host to an unknown device with 443 (test below)
    naming = [r.role for r in load(CONFIG_RULES).roles if any(443 in r.when.get(k, []) for k in ("ports_all", "ports_any"))]
    assert naming == ["esxi-host"]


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


def test_no_esxi_offer_on_an_unknown_device_with_443():
    from scanengine import unclassified
    for ports in ((80, 443), (443,), (443, 8443)):
        d = _dev(ports=ports, vendor="American Power Conversion Corp")
        assign_roles([d], load(CONFIG_RULES).roles)
        assert d["role"] == "unknown"
        assert not [x for x in unclassified.suggest(d, load(CONFIG_RULES).roles) if x["role"] == "esxi-host"]
