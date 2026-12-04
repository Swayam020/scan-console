"""NEXT 494: three role rules that read only what the scan already has (open ports, the card maker) and add no probe.

(a) ports 135 + 2179 = a Windows Hyper-V host: role windows. Pen Q2: no hypervisor note, and nothing is written to the
    `hypervisor` record or to `evidence`; role windows is the whole of it.
(b) AirPlay 7000 or 7070, with or without 5000, on an Apple card or an all-private MAC = the existing Apple device role
    `apple-computer` (pen Q1: no apple-tv role now; likely-roles.yml's apple-airplay label is where an Apple TV stays a guess).
(c) a card maker that only makes network gear (the NEXT 308 / NEXT 315 lists) = a LIKELY network-equipment label
    (role_likely), never a firm role (pen Q3). It reads the maker name alone, so a closed-port or fragile device is named
    from data already collected. The fragile flag and every probe plan stay exactly as they were: the likely table is
    labels only (role stays unknown), and no stage reads it.

Every more specific role keeps winning (camera, printer, windows, linux and the earlier ones are all ahead). Made-up
192.0.2.x devices, RFC 5737; invented MACs. No network, no scans."""
import copy
from pathlib import Path

import pytest
from test_rules import CONFIG_RULES, device

from scanengine import likely_roles, tiers
from scanengine.rules import assign_roles, load

RS = load(CONFIG_RULES)
PRIVATE = "da:a1:19:00:00:01"          # locally administered
PRIVATE_2 = "f2:00:00:00:00:02"
GLOBAL = "3c:22:fb:00:00:03"
APPLE = "Apple, Inc."


def dev(ports=(), vendor="", macs=(GLOBAL,), unconfirmed=(), udp=(), fragile=False, **kw):
    d = device("192.0.2.94", ports=ports, vendor=vendor, **kw)
    d["role"] = "unknown"                 # analyse's word for a device no role rule named
    d["macs"] = list(macs)
    for p in d["ports"]:
        if p["port"] in unconfirmed:
            p["unconfirmed"] = True
    d["ports"] += [{"port": p, "proto": "udp", "service": "", "product": ""} for p in udp]
    d["fragile"] = fragile
    return d


def role_of(d):
    assign_roles([d], RS.roles)
    return d["role"]


def role(ports=(), vendor="", macs=(GLOBAL,), **kw):
    return role_of(dev(ports, vendor, macs, **kw))


# --- (a) Hyper-V host -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("ports", [(135, 2179), (135, 2179, 5800, 5900), (135, 2179, 445), (135, 2179, 3389)],
                         ids=["pair", "vnc", "smb", "rdp"])
def test_hyperv_pair_is_windows(ports):
    assert role(ports, "Intel Corporate") == "windows"


@pytest.mark.parametrize("ports", [(135,), (2179,), (135, 445), (135, 3389), ()],
                         ids=["rpc", "vmrdp", "rpc-smb", "rpc-rdp", "none"])
def test_one_of_the_pair_is_not_enough(ports):
    assert role(ports, "Intel Corporate") != "windows" or 445 in ports or 3389 in ports


def test_the_pair_with_a_camera_or_printer_port_keeps_the_more_specific_role():
    assert role((135, 2179, 554), "Intel Corporate") == "camera"
    assert role((135, 2179, 9100), "Intel Corporate") == "printer"
    assert role((135, 2179, 631), "Brother Industries, LTD.") == "printer"


def test_an_unconfirmed_hyperv_port_is_marked_as_the_one_the_role_leans_on():
    d = dev((135, 2179), "Intel Corporate", unconfirmed=(2179,))
    assign_roles([d], RS.roles)
    assert (d["role"], d["role_confirmed"], d["role_unconfirmed_ports"]) == ("windows", "unknown", [2179])


def test_the_hyperv_rule_reads_the_same_ports_as_a_role_rule_not_a_probe():
    when = next(r.when for r in RS.roles if r.role == "windows" and r.when.get("ports_all") == [135, 2179])
    assert set(when) == {"ports_all"}


def test_a_fragile_hyperv_host_is_labelled_and_keeps_the_fragile_flag():
    d = dev((135, 2179), "Intel Corporate", fragile=True)
    before = copy.deepcopy(d)
    assign_roles([d], RS.roles)
    assert d["role"] == "windows" and d["fragile"] is True
    assert {k for k in d if d[k] != before[k]} <= {"role", "role_confirmed", "role_unconfirmed_ports"}


# --- (b) AirPlay ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("ports", [(7000,), (7070,), (5000, 7000), (5000, 7070), (7000, 7070), (5000, 7000, 7070)],
                         ids=["7000", "7070", "5000+7000", "5000+7070", "both", "all"])
def test_airplay_on_an_apple_card_is_the_existing_apple_computer_role(ports):
    assert role(ports, APPLE) == "apple-computer"


@pytest.mark.parametrize("ports", [(7000,), (7070,), (5000, 7000), (5000, 7070)])
@pytest.mark.parametrize("macs", [(PRIVATE,), (PRIVATE, PRIVATE_2), ("da-a1-19-00-00-01",), ("DAA119000001",)],
                         ids=["private", "two-private", "dashes", "bare"])
def test_airplay_on_a_private_mac_is_the_existing_apple_computer_role(ports, macs):
    assert role(ports, "", macs) == "apple-computer"


@pytest.mark.parametrize("ports", [(7000,), (7070,), (5000, 7000), (5000, 7070)])
@pytest.mark.parametrize("vendor, macs", [
    ("", (GLOBAL,)), ("Applied Materials", (GLOBAL,)), ("Pineapple Systems", (GLOBAL,)),
    ("", (GLOBAL, PRIVATE)), ("", ()), ("", ("da:a1:19",)),
], ids=["no-card", "applied", "pineapple", "mixed-macs", "no-macs", "torn-mac"])
def test_airplay_without_an_apple_card_or_all_private_mac_is_not_confirmed(ports, vendor, macs):
    assert role(ports, vendor, macs) != "apple-computer"


@pytest.mark.parametrize("ports", [(62078, 7000), (62078, 7070), (62078, 49152, 7000)],
                         ids=["lockdown-7000", "lockdown-7070", "ios-and-airplay"])
def test_the_iphone_lockdown_port_is_left_to_the_ios_shape(ports):
    """62078 + 7000/7070 is not the iOS shape (NEXT 332) and not a confirmed Mac: the role stays unknown (the likely
    table's apple-mobile label is the guess for 62078)."""
    assert role(ports, APPLE) == "unknown"


def test_the_existing_mac_rule_still_wins_first():
    assert role((631, 5000, 7000), APPLE) == "apple-computer"
    assert role((22, 445, 631, 5000, 5900, 7000), APPLE) == "apple-computer"


def test_a_camera_or_printer_with_an_airplay_port_keeps_its_role():
    assert role((554, 7000), APPLE) == "camera"
    assert role((9100, 7000), APPLE) == "printer"
    assert role((631, 7070), "Brother Industries, LTD.") == "printer"


def test_an_apple_card_with_airplay_and_windows_or_ssh_ports_is_still_a_mac():
    """The Apple rules sit before windows and linux, as NEXT 344 put them: an Apple card doing AirPlay and file sharing
    (445) or Remote Login (22) is a Mac, not a Windows or Linux box."""
    assert role((445, 7000), APPLE) == "apple-computer"
    assert role((22, 7000), APPLE) == "apple-computer"


def test_airplay_on_a_fragile_device_labels_it_and_leaves_the_fragile_flag():
    d = dev((5000, 7070), APPLE, fragile=True)
    before = copy.deepcopy(d)
    assign_roles([d], RS.roles)
    assert d["role"] == "apple-computer" and d["fragile"] is True
    assert {k for k in d if d[k] != before[k]} <= {"role", "role_confirmed", "role_unconfirmed_ports"}


def test_an_unconfirmed_airplay_port_is_marked_as_the_one_the_role_leans_on():
    d = dev((5000, 7070), APPLE, unconfirmed=(7070,))
    assign_roles([d], RS.roles)
    assert (d["role"], d["role_confirmed"], d["role_unconfirmed_ports"]) == ("apple-computer", "unknown", [7070])


def test_no_new_apple_role_is_invented():
    assert {r.role for r in RS.roles if r.role.startswith("apple")} == {"apple-computer", "apple-mobile"}


# --- (c) vendor-only network devices: a LIKELY role, never a firm role (pen Q3) ------------------------------------------

LIKELY_TABLE = Path(__file__).resolve().parents[1] / "config" / "likely-roles.yml"
NETWORK_308 = ["Palo Alto Networks", "Ruckus Wireless", "Cambium Networks Limited", "Cisco Meraki", "Juniper Networks",
               "Mist Systems, Inc.", "Ubiquiti Inc", "Routerboard.com", "Fortinet, Inc.", "Extreme Networks, Inc.",
               "Mimosa Networks", "Sophos Ltd", "SonicWALL", "WatchGuard Technologies, Inc.",
               "Check Point Software Technologies Ltd.", "Barracuda Networks, Inc.", "Arista Networks",
               "Peplink International Ltd.", "DrayTek Corp.", "Zyxel Communications Corporation", "CradlePoint, Inc",
               "Stormshield", "TELTONIKA NETWORKS UAB", "UAB TELTONIKA NETWORKS", "Arista Network, Inc.",
               "Pepwave Limited", "PePWave Ltd"]
NETWORK_315 = ["Cisco Systems, Inc", "Cisco Systems Inc", "NETGEAR"]


def likely_rules():
    rules, errors = likely_roles.load(LIKELY_TABLE)
    assert errors == []
    return rules


def likely_of(d, *, judged=True, auto=None, site=()):
    likely_roles.assign([d], likely_rules(), judged=judged, auto_fragile=auto, site_fragile=site)
    return d.get("role_likely")


@pytest.mark.parametrize("vendor", NETWORK_308 + NETWORK_315)
def test_condition_1_a_vendor_only_match_is_a_likely_role_and_never_a_firm_role(vendor):
    """Pen Q3 condition 1: a maker-only match stays a LIKELY role (role_likely), never a firm `role`."""
    d = dev((), vendor)
    assert role_of(d) == "unknown"                     # no firm role for a maker alone
    hit = likely_of(d)
    assert hit is not None and hit["rule"] == "network-gear"
    assert d["role"] == "unknown"                     # the label never writes role


@pytest.mark.parametrize("vendor", ["Juniper Networks", "Cisco Systems, Inc"])
def test_condition_1_the_why_says_it_rests_on_the_maker_name_alone(vendor):
    hit = likely_of(dev((), vendor))
    assert hit["why"].startswith("the maker name alone")
    assert "no open port is needed" in hit["why"]


@pytest.mark.parametrize("vendor", ["Juniper Networks", "Cisco Systems, Inc"])
def test_condition_2_a_fragile_vendor_only_match_is_labelled_with_no_probe_change(vendor):
    """Pen Q3 condition 2: a fragile device gets the maker-name label; its fragile flag and probe plan are untouched."""
    d = dev((), vendor, fragile=True)
    before = copy.deepcopy(d)
    hit = likely_of(d, auto={"192.0.2.94": {"signature": "network-maker", "signatures": ["network-maker"]}})
    assert hit is not None and hit["rule"] == "network-gear"
    assert d["fragile"] is True
    assert {k for k in d if k not in before or d[k] != before[k]} == {"role_likely"}   # nothing else moves
    # the guard's probe plan is a function of ports and the fragile judgement, not of role_likely:
    rows = {"192.0.2.94": [{"port": 80, "proto": "tcp", "service": "", "product": ""}]}
    assert tiers.read_plan(rows, RS) == (("192.0.2.94", 80, "http"),)
    assert tiers.read_plan({"192.0.2.94": []}, RS) == ()


def test_condition_2_the_rule_adds_no_probe_and_no_firm_role_for_a_fragile_device():
    """Every stage reads scope.is_fragile, not role or role_likely; the likely rule is not imported by any stage."""
    import ast
    from pathlib import Path as P
    root = P(__file__).resolve().parents[1]
    for path in (root / "scanengine" / "stages").glob("*.py"):
        tree = ast.parse(path.read_text())
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        assert "role_likely" not in names | attrs, path.name
    assert likely_of(dev((), "Juniper Networks", fragile=True)) is None    # no judgement map: S4 holds
    assert likely_of(dev((), "Juniper Networks", fragile=True), auto={}) is None


@pytest.mark.parametrize("vendor", NETWORK_308)
def test_the_likely_rule_fires_with_no_port_open(vendor):
    assert likely_of(dev((), vendor))["rule"] == "network-gear"


@pytest.mark.parametrize("vendor", NETWORK_308)
@pytest.mark.parametrize("ports", [(80,), (80, 443)], ids=["web", "web-tls"])
def test_the_likely_rule_fires_with_web_ports(vendor, ports):
    assert likely_of(dev(ports, vendor))["rule"] == "network-gear"


@pytest.mark.parametrize("vendor", NETWORK_315)
@pytest.mark.parametrize("ports", [(), (80,), (80, 443)], ids=["none", "web", "web-tls"])
def test_cisco_systems_and_netgear_are_likely_with_no_server_port(vendor, ports):
    assert likely_of(dev(ports, vendor))["rule"] == "network-gear"


@pytest.mark.parametrize("vendor", NETWORK_315)
@pytest.mark.parametrize("port", [111, 2049, 3306, 5432, 1433, 6379, 27017])
def test_the_firm_server_port_exclusion_is_unchanged_by_the_likely_label(vendor, port):
    """NEXT 315's server-port exclusion is a firm role rule and stays exactly as it was: with SSH the box is linux, and
    a likely label never lands on a device a firm role named. The likely table has no ports_none (labels only)."""
    d = dev((22, port), vendor)
    assert role_of(d) == "linux"
    assert likely_of(d) is None


@pytest.mark.parametrize("vendor", NETWORK_308)
def test_a_network_maker_with_ssh_is_not_called_likely_network_gear(vendor):
    """A device a firm role names gets no likely label at all (likely_roles.assign only on role unknown)."""
    d = dev((22,), vendor)
    assert role_of(d) == "network-device"
    assert likely_of(d) is None


def test_an_earlier_specific_role_wins_over_the_likely_rule():
    assert role((554,), "Juniper Networks") == "camera"
    assert role((9100,), "Juniper Networks") == "printer"
    assert role((445,), "Juniper Networks") == "windows"
    assert role((22,), "Juniper Networks") == "network-device"      # NEXT 308 (with SSH)


@pytest.mark.parametrize("vendor", ["Intel Corporate", "ASUSTek COMPUTER INC.", "TP-LINK TECHNOLOGIES CO.,LTD.",
                                    "Hewlett Packard Enterprise", "", "Unknown vendor", None,
                                    "Realtek Semiconductor", "Qualcomm Inc."])
def test_a_maker_no_network_rule_names_is_not_labelled(vendor):
    hit = likely_of(dev((), vendor))
    assert hit is None or hit["rule"] not in ("network-gear", "network-gear-cisco-netgear")


def test_the_new_maker_names_keep_whole_word_boundaries():
    """The new names are whole words (likely_roles._vendor_re), so a maker that merely contains one is not network gear.
    (The table's pre-NEXT 494 `Juniper` / `Cisco` words already catch Juniper Systems / Cisco SPVTG; that is unchanged
    and not what this pins.)"""
    for vendor in ("WatchGuard Video", "UAB \"Teltonika Telematics\"", "Opportunity Systems", "Mist Systemsless"):
        hit = likely_of(dev((), vendor))
        assert hit is None or hit["rule"] != "network-gear", vendor
    # and each new name does match its own registry spelling
    for vendor in ("WatchGuard Technologies, Inc.", "UAB TELTONIKA NETWORKS", "Arista Networks"):
        assert likely_of(dev((), vendor))["rule"] == "network-gear", vendor


def test_the_likely_rule_is_maker_only_and_keeps_the_network_maker_fragile_lift():
    rule = next(r for r in likely_rules() if r.id == "network-gear")
    assert set(rule.when) == {"vendor_any"}                     # no port condition: no probe evidence
    assert rule.fragile_ok == ("network-maker",)                # NEXT 300's lift, the only one
    assert "maker name alone" in rule.why
    assert "judgement:" in rule.source
    assert rule.label.startswith("Network equipment")


def test_every_next_308_and_315_maker_is_in_the_likely_list():
    """The list is the NEXT 308 / NEXT 315 maker names (pen Q3); it must keep covering them as whole words."""
    words = set(next(r for r in likely_rules() if r.id == "network-gear").when["vendor_any"])
    for name in ("Juniper", "Cisco", "Palo Alto", "Extreme Networks", "Netgear", "Mist Systems",
                 "Cambium Networks", "Mimosa Networks", "WatchGuard Technologies", "Check Point Software",
                 "Barracuda Networks", "Arista Networks", "Teltonika Networks"):
        assert name in words, name


def test_the_likely_rule_does_not_change_a_fragile_devices_role_or_plan():
    d = dev((), "Juniper Networks", fragile=True)
    before = copy.deepcopy(d)
    likely_of(d, auto={"192.0.2.94": {"signature": "network-maker", "signatures": ["network-maker"]}})
    assert d["role"] == "unknown" and d["fragile"] is True
    assert {k for k in d if k not in before or d[k] != before[k]} == {"role_likely"}
    assert "role_likely" not in before

