"""NEXT 494: identification rules that read only what the scan already has (open ports, the card maker, TLS certificate
names, a web Server header) and add no probe.

(a) ports 135 + 2179 = a Windows Hyper-V host: role windows. Pen Q2: no hypervisor note, and nothing is written to the
    `hypervisor` record or to `evidence`; role windows is the whole of it.
(b) AirPlay is a LIKELY label only (pen Q1 revised): an Apple card with 7000 or 7070, with or without 5000, and a web
    Server header "AirTunes/<version>". Never a firm "Apple computer (Mac)" and never a private-MAC branch: a private
    (locally administered) MAC is not Apple evidence (Android, Windows and VMs use them too). 7070 with a remote-desktop
    certificate (D2: AnyDesk) is not AirPlay. An Apple TV or HomePod speaks AirPlay too, so the label says
    "Apple Mac or Apple TV (AirPlay)".
(c) a card maker that only makes network gear (the NEXT 308 / NEXT 315 lists) = a LIKELY network-equipment label
    (role_likely), never a firm role (pen Q3). It reads the maker name alone, so a closed-port or fragile device is named
    from data already collected. The fragile flag and every probe plan stay exactly as they were: the likely table is
    labels only (role stays unknown), and no stage reads it.

Tiers: the new windows rule sits after the network-device rules, so the network-device judgement the tiers read
(tiers.py:284) is the same as on base for every shape, pinned by a base-vs-head table. The role itself can change
(unknown/linux -> windows); the network-device result cannot, because of the order.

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


@pytest.mark.parametrize("ports, want", [
    ((135,), "unknown"), ((2179,), "unknown"), ((135, 445), "windows"), ((135, 3389), "windows"), ((), "unknown"),
], ids=["rpc", "vmrdp", "rpc-smb", "rpc-rdp", "none"])
def test_one_of_the_pair_is_not_enough(ports, want):
    """Nit fix: the exact role per row (the old `or` accepted too much)."""
    assert role(ports, "Intel Corporate") == want


def test_the_pair_with_a_camera_or_printer_port_keeps_the_more_specific_role():
    assert role((135, 2179, 554), "Intel Corporate") == "camera"
    assert role((135, 2179, 9100), "Intel Corporate") == "printer"
    assert role((135, 2179, 631), "Brother Industries, LTD.") == "printer"


def test_an_unconfirmed_hyperv_port_is_marked_as_the_one_the_role_leans_on():
    d = dev((135, 2179), "Intel Corporate", unconfirmed=(2179,))
    assign_roles([d], RS.roles)
    assert (d["role"], d["role_confirmed"], d["role_unconfirmed_ports"]) == ("windows", "unknown", [2179])


def test_the_hyperv_rule_reads_the_same_ports_as_a_role_rule_not_a_probe():
    """The role rule's only positive condition is the port pair (plus the network-maker exclusion, no probe data)."""
    when = next(r.when for r in RS.roles if r.role == "windows" and r.when.get("ports_all") == [135, 2179])
    assert set(when) == {"ports_all", "vendor_not_regex"}
    assert when["ports_all"] == [135, 2179]


def test_a_fragile_hyperv_host_is_labelled_and_keeps_the_fragile_flag():
    d = dev((135, 2179), "Intel Corporate", fragile=True)
    before = copy.deepcopy(d)
    assign_roles([d], RS.roles)
    assert d["role"] == "windows" and d["fragile"] is True
    assert {k for k in d if d[k] != before[k]} <= {"role", "role_confirmed", "role_unconfirmed_ports"}


def test_next508s_hyperv_limit_sentence_is_true_with_these_rules():
    """Review r2 MF2/n2: 2179 with 135 open is the firm "Windows computer"; 2179 alone is the likely "Windows Hyper-V
    host". The client sentence (report.py HYPERV_LIMIT, twin in pages/scope.js) must state both."""
    from scanengine.report import HYPERV_LIMIT
    both = dev((135, 2179), "Intel Corporate")
    assert role_of(both) == "windows" and likely_of(both) is None
    hit = likely_of(dev((2179,), "Intel Corporate"))
    assert hit is not None and hit["rule"] == "hyperv-host" and hit["label"] == "Windows Hyper-V host"
    assert "as a Windows computer when 135 is open too" in HYPERV_LIMIT
    assert "else labelled a likely Windows Hyper-V host" in HYPERV_LIMIT
    assert "Hyper-V hosts are recognised" not in HYPERV_LIMIT


def test_a_firm_hyperv_role_has_no_likely_detail_field():
    """Review M3: the role model has a firm role and, only for role=unknown, role_likely. A firm windows Hyper-V host has
    nowhere to carry the more specific "Hyper-V" likely detail (likely_roles.assign skips a named role, and roles.likely_role
    reads a guess only on an unknown device), and this item adds no field: role windows is the whole of (a)."""
    d = dev((135, 2179), "Intel Corporate")
    assert role_of(d) == "windows"
    assert likely_of(d) is None
    assert "role_likely" not in d


# --- (b) AirPlay: LIKELY only (pen Q1 revised) -----------------------------------------------------------------------

@pytest.mark.parametrize("ports", [(7000,), (7070,), (5000, 7000), (5000, 7070), (7000, 7070), (5000, 7000, 7070)],
                         ids=["7000", "7070", "5000+7000", "5000+7070", "both", "all"])
def test_airplay_on_an_apple_card_is_never_a_firm_role(ports):
    """AirPlay is a LIKELY label only (Q1 revised): an Apple card never gets a firm apple-computer role from it."""
    assert role(ports, APPLE) != "apple-computer"


@pytest.mark.parametrize("ports, rule", [
    ((5000, 7000), "apple-airplay"), ((7000,), "apple-airplay-card"), ((7070,), "apple-airplay-7070"),
    ((5000, 7070), "apple-airplay-7070"), ((7000, 7070), "apple-airplay-card"),
    ((5000, 7000, 7070), "apple-airplay"),
], ids=["5000+7000", "7000", "7070", "5000+7070", "both", "all"])
def test_airplay_on_an_apple_card_is_likely_mac_or_apple_tv(ports, rule):
    hit = likely_of(dev(ports, APPLE))
    assert hit is not None and hit["rule"] == rule
    assert hit["label"] == "Apple Mac or Apple TV (AirPlay)"


@pytest.mark.parametrize("ports", [(7000,), (7070,), (5000, 7070), (22, 7000)],
                         ids=["7000", "7070", "5000+7070", "linux-ssh"])
@pytest.mark.parametrize("macs", [(PRIVATE,), (PRIVATE, PRIVATE_2), ("da-a1-19-00-00-01",), ("DAA119000001",)],
                         ids=["private", "two-private", "dashes", "bare"])
def test_a_private_mac_is_not_apple_evidence(ports, macs):
    """Q1 revised: a private (locally administered) MAC is not Apple evidence (Android, Windows and VMs use them too).

    (NEXT 535: the 5000+7000 pair now needs the Apple card too; a private-MAC card gets the neutral "AirPlay receiver"
    label from airplay-receiver-ports, never an Apple word.)"""
    d = dev(ports, "", macs)
    assert role_of(d) != "apple-computer"
    hit = likely_of(d)
    assert hit is None or hit["rule"] not in ("apple-airplay", "apple-airplay-card", "apple-airplay-7070", "apple-airplay-header")


def test_linux_with_ssh_and_7000_on_a_private_mac_is_not_apple():
    """The review's exact false-positive shape: a Linux VM (52:54:00) with SSH and Cassandra's 7000."""
    d = dev((22, 7000), "", ("52:54:00:12:34:56",))
    assert role_of(d) == "linux"
    assert likely_of(d) is None


@pytest.mark.parametrize("ports", [(7000,), (7070,), (5000, 7070)])
@pytest.mark.parametrize("vendor, macs", [
    ("", (GLOBAL,)), ("Applied Materials", (GLOBAL,)), ("Pineapple Systems", (GLOBAL,)),
    ("", (GLOBAL, PRIVATE)), ("", ()), ("", ("da:a1:19",)),
], ids=["no-card", "applied", "pineapple", "mixed-macs", "no-macs", "torn-mac"])
def test_airplay_without_an_apple_card_is_not_confirmed(ports, vendor, macs):
    """7000 or 7070 alone needs Apple's card; a non-Apple card gets no AirPlay label. (NEXT 535: the 5000+7000 pair
    needs the Apple card too; its neutral fallback is asserted below.)"""
    assert role(ports, vendor, macs) != "apple-computer"
    hit = likely_of(dev(ports, vendor, macs))
    assert hit is None or hit["rule"] not in ("apple-airplay", "apple-airplay-card", "apple-airplay-7070", "apple-airplay-header")


def test_the_airplay_pair_is_apple_only_on_an_apple_card_and_neutral_otherwise():
    """NEXT 535: the 5000+7000 pair gives an Apple word only on an Apple card; any other card gets the neutral
    "AirPlay receiver" label (NEXT 494's rule), still a likely label and never a firm role."""
    hit = likely_of(dev((5000, 7000), APPLE))
    assert hit is not None and hit["rule"] == "apple-airplay"
    assert hit["label"] == "Apple Mac or Apple TV (AirPlay)"
    assert "its card was made by Apple" in hit["why"]
    for vendor, macs in (("", (GLOBAL,)), ("", (PRIVATE,)), ("Intel Corporate", (GLOBAL,)),
                         ("Hon Hai Precision Ind. Co.,Ltd.", (GLOBAL,))):
        hit = likely_of(dev((5000, 7000), vendor, macs))
        assert hit is not None and hit["rule"] == "airplay-receiver-ports", (vendor, macs)
        assert hit["label"] == "AirPlay receiver"
        # review MF1's wording: a blank or randomized card shows no maker, so no vendor claim
        assert hit["why"].endswith("its network card does not show Apple as the maker")
        assert role(dev((5000, 7000), vendor, macs)) != "apple-computer"


@pytest.mark.parametrize("ports", [(62078, 7000), (62078, 7070), (62078, 49152, 7000)],
                         ids=["lockdown-7000", "lockdown-7070", "ios-and-airplay"])
def test_the_iphone_lockdown_port_is_left_to_the_ios_shape(ports):
    """62078 + 7000/7070 is not the iOS shape (NEXT 332): the role stays unknown (the likely
    table's apple-mobile label is the guess for 62078)."""
    assert role(ports, APPLE) == "unknown"


def test_the_existing_mac_rule_still_wins_first():
    assert role((631, 5000, 7000), APPLE) == "apple-computer"
    assert role((22, 445, 631, 5000, 5900, 7000), APPLE) == "apple-computer"


def test_a_camera_or_printer_with_an_airplay_port_keeps_its_role():
    assert role((554, 7000), APPLE) == "camera"
    assert role((9100, 7000), APPLE) == "printer"
    assert role((631, 7070), "Brother Industries, LTD.") == "printer"


def test_an_apple_card_with_airplay_and_windows_or_ssh_ports_keeps_the_apple_rules_role():
    """The Apple rules sit before windows and linux: 445 is windows (no AirPlay-specific firm rule); 22 + 7000 on an
    Apple card is not a firm apple-computer any more, so it falls to linux as it did on base."""
    assert role((445, 7000), APPLE) == "windows"
    assert role((22, 7000), APPLE) == "linux"
    assert likely_of(dev((22, 7000), APPLE))["rule"] == "apple-airplay-card"


def test_airplay_on_a_fragile_device_is_a_label_and_leaves_the_fragile_flag():
    """A likely label reads ports/maker already held; it never writes role, so a fragile device's flag and plan stay."""
    d = dev((5000, 7070), APPLE, fragile=True)
    before = copy.deepcopy(d)
    hit = likely_of(d)                     # judged: the caller's auto-fragile judgement is in place
    assert hit is not None and hit["rule"] in ("apple-airplay", "apple-airplay-card", "apple-airplay-7070")
    assert d["fragile"] is True
    assert {k for k in d if k not in before or d[k] != before[k]} == {"role_likely"}


def test_no_new_apple_role_is_invented():
    assert {r.role for r in RS.roles if r.role.startswith("apple")} == {"apple-computer", "apple-mobile"}


# --- (b2) D2: 7070 with a remote-desktop certificate is not AirPlay; an AirTunes Server header is -----------------------

def _tls(d, *names):
    d["names"]["tls"] = list(names)
    return d


def _http(d, *servers):
    d["http"] = [{"port": 5000, "url": "http://192.0.2.94:5000", "status": 200, "title": "", "webserver": s, "tech": []}
                 for s in servers]
    return d


@pytest.mark.parametrize("ports", [(7070,), (5000, 7070), (6000, 7070)],
                         ids=["7070", "5000+7070", "anydesk-with-6000"])
def test_7070_with_a_remote_desktop_certificate_is_not_airplay(ports):
    """D2(b): port 7070 plus a TLS certificate naming "AnyDesk Client" (often with 6000) is AnyDesk on a PC, not AirPlay.

    On a non-Apple card there is no Apple label at all. On an Apple card the pre-existing apple-vendor label still says
    the hardware is Apple's, but it is NOT the AirPlay label and never a firm apple-computer role."""
    for vendor in ("Intel Corporate", "", APPLE):
        d = _tls(dev(ports, vendor), "AnyDesk Client")
        assert role_of(d) != "apple-computer", vendor
        hit = likely_of(d)
        assert hit is None or hit["rule"] not in ("apple-airplay", "apple-airplay-card", "apple-airplay-7070", "apple-airplay-header"), (vendor, hit)
    d2 = _tls(dev(ports, "", (PRIVATE,)), "AnyDesk Client")
    assert likely_of(d2) is None


@pytest.mark.parametrize("cert", ["AnyDesk Client", "anydesk client", "ANYDESK CLIENT"])
def test_the_remote_desktop_certificate_match_is_case_insensitive(cert):
    for vendor in ("Intel Corporate", "", APPLE):
        d = _tls(dev((7070,), vendor), cert)
        hit = likely_of(d)
        assert hit is None or hit["rule"] not in ("apple-airplay", "apple-airplay-card", "apple-airplay-7070", "apple-airplay-header"), (vendor, hit)


def test_a_7070_device_with_a_different_certificate_is_still_airplay():
    """Only the remote-desktop names are refused; an ordinary certificate does not hide AirPlay."""
    d = _tls(dev((7070,), APPLE), "Living Room", "AirTunes 377.400.0")
    hit = likely_of(d)
    assert hit is not None and hit["rule"] in ("apple-airplay", "apple-airplay-card", "apple-airplay-7070")


def test_the_remote_desktop_refusal_is_scoped_to_the_7070_shape():
    """A 7070 AnyDesk certificate must not hide a 7000 AirPlay shape on the same device (scoped condition, not global)."""
    d = _tls(dev((7000, 7070), APPLE), "AnyDesk Client")
    hit = likely_of(d)
    assert hit is not None and hit["rule"] == "apple-airplay-card"
    d2 = _tls(dev((5000, 7000), APPLE), "AnyDesk Client")
    hit2 = likely_of(d2)
    assert hit2 is not None and hit2["rule"] == "apple-airplay"


@pytest.mark.parametrize("server", ["AirTunes/377.40.0", "AirTunes/366.79", "airtunes/105.1"])
def test_an_airtunes_server_header_on_an_apple_card_is_apple_evidence(server):
    """D2(a) + review M2: an AirTunes Server header on Apple's own card is LIKELY Apple Mac or Apple TV."""
    hit = likely_of(_http(dev((5000,), APPLE), server))
    assert hit is not None and hit["rule"] == "apple-airplay-header", (APPLE, server)
    assert hit["label"] == "Apple Mac or Apple TV (AirPlay)"


@pytest.mark.parametrize("server", ["AirTunes/377.40.0", "airtunes/105.1"])
@pytest.mark.parametrize("vendor", ["Intel Corporate", "", "Hon Hai Precision Ind. Co.,Ltd.", "Private MAC (randomized)"],
                         ids=["intel", "no-card", "other-maker", "randomized-mac"])
def test_an_airtunes_server_header_without_an_apple_card_is_a_neutral_receiver_label(server, vendor):
    """Review M2 (pen): a licensed AirPlay TV/speaker or AirPlay software on a PC answers with the same header, so a
    non-Apple or unknown card gets the neutral "AirPlay receiver" label, still LIKELY only, never Apple hardware."""
    d = _http(dev((5000,), vendor), server)
    hit = likely_of(d)
    assert hit is not None and hit["rule"] == "airplay-receiver-header", (vendor, server)
    assert hit["label"] == "AirPlay receiver"
    assert role_of(d) == "unknown"
    # review r2 MF1: a blank or randomized card shows no maker at all, so the client text must not claim a vendor
    assert "its card is not Apple's" not in hit["why"]
    assert hit["why"].endswith("its network card does not show Apple as the maker")


def test_the_apple_card_decides_which_airtunes_header_label_wins():
    """First match wins: the Apple-card rule is above the neutral one; a non-Apple card can only reach the neutral one."""
    rules = likely_rules()
    ids = [r.id for r in rules]
    assert ids.index("apple-airplay-header") < ids.index("airplay-receiver-header")
    assert next(r for r in rules if r.id == "apple-airplay-header").when["vendor_any"] == ["Apple"]
    assert "vendor_any" not in next(r for r in rules if r.id == "airplay-receiver-header").when


def test_a_non_airtunes_server_header_is_not_apple_evidence():
    d = _http(dev((5000,), ""), "Apache/2.4.58", "AirTunes-like-proxy")
    assert likely_of(d) is None
    # an AirTunes header with an Apple card labels once, on the first matching rule
    hit = likely_of(_http(dev((5000,), APPLE), "AirTunes/377.40.0"))
    assert hit["rule"] == "apple-airplay-header"


def test_an_airtunes_header_never_sets_a_firm_role():
    d = _http(dev((5000,), "Intel Corporate"), "AirTunes/377.40.0")
    assert role_of(d) == "unknown"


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


def test_mist_cradlepoint_stormshield_and_pepwave_stay_unlabelled_when_fragile():
    """Review minor 5: the new names that are not in the network-maker fragile signature stay unlabelled when fragile
    (S4, likely_roles._likely_hit): the network-gear rule's fragile_ok lift covers only the signature's makers."""
    import re
    cfg = (Path(__file__).resolve().parents[1] / "config" / "rules.yml").read_text()
    sig = next(s for s in load(CONFIG_RULES).fragile if s.id == "network-maker")
    for vendor in ("Mist Systems, Inc.", "CradlePoint, Inc", "Stormshield", "Pepwave Limited", "PePWave Ltd"):
        assert re.search(sig.when["vendor_regex"], vendor) is None, vendor
        d = dev((), vendor, fragile=True)
        # auto-fragile never records network-maker for these makers (the signature's regex does not match), so the
        # network-gear rule's fragile_ok lift never applies: no label for the fragile device, with or without the map.
        assert likely_of(d) is None                      # no judgement map: S4 holds
        assert likely_of(d, auto={}) is None             # judged, but no address has the signature
        assert likely_of(dev((), vendor)) is not None    # not fragile: the maker name labels


# --- the RECLASS fix: the tier role is identical to base for every shape ------------------------------------------------
# NEXT 343's tiers read the same config/rules.yml role list (tiers.py:280-302), so a new role rule placed ahead of the
# network-device rules would change a network-maker card's tier. The fix: the new windows (135+2179) rule sits AFTER the
# network-device rules, and AirPlay is a likely label (never a role), so tiers._role / _network_role / _earns / decide
# are identical on base and head. The table below runs on the BASE rules.yml, extracted by the test itself with
# `git show 5284f9c0:config/rules.yml` (no worktree, no network), and on head's.

BASE_SHA = "5284f9c0"


def base_ruleset(tmp_path):
    """The base ruleset: NEXT494_BASE_RULES (a file, for a `git archive` RED tree) or `git show` of BASE_SHA.

    Never the head config: the point is to compare the tier role on the base rule list with the head's."""
    import os
    import shutil
    import subprocess
    given = os.environ.get("NEXT494_BASE_RULES")
    if given:
        text = Path(given).read_text()
    else:
        if shutil.which("git") is None:
            pytest.skip("needs git or NEXT494_BASE_RULES")
        root = Path(__file__).resolve().parents[1]
        got = subprocess.run(["git", "-C", str(root), "show", f"{BASE_SHA}:config/rules.yml"],
                             capture_output=True, text=True)
        if got.returncode != 0:
            pytest.skip("the base sha is not in this checkout (set NEXT494_BASE_RULES)")
        text = got.stdout
    p = tmp_path / "base-rules.yml"
    p.write_text(text)
    return load(p)


def test_the_hyperv_ports_are_listed_by_the_profiles_the_comment_says():
    """Review minor 4: the comment's profile claim, checked against nmap-services (skipped when it is not installed).

    135 is in nmap's top 100 (every profile), 2179 in the top 1000 (standard; full with naabu lists every port), and
    not in the top 100 (quick's main list). No profile's extra_ports and no common_ports entry names 2179, so quick
    sees it only when the site's own ports: extra lists it; the rule adds no probe."""
    services = Path("/usr/share/nmap/nmap-services")
    if not services.is_file():
        pytest.skip("nmap-services is not on this host")
    rows = []
    for line in services.read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        _name, spec, freq = line.split()[:3]
        port, proto = spec.split("/")
        if proto == "tcp":
            rows.append((float(freq), int(port)))
    rows.sort(reverse=True)
    top = lambda n: {p for _, p in rows[:n]}
    assert 135 in top(100)
    assert 2179 in top(1000) and 2179 not in top(100)
    from scanengine import common_ports
    profiles = (Path(__file__).resolve().parents[1] / "config" / "profiles.yml").read_text()
    assert 2179 not in {p.port for p in common_ports.COMMON_PORTS}
    assert "2179" not in profiles


def _tier_view(rs, d, signatures=("network-maker",)):
    """(role, network_role, earns network, tier) as tiers itself judges the device on full and confirmed views."""
    return (tiers._role(d, rs),
            tiers._network_role(d, rs),
            tiers._earns("network", d, rs, False),
            tiers.decide(d, list(signatures), rs).tier)


def _tier_device(ports=(), vendor="", macs=(GLOBAL,), unconfirmed=(), ip="192.0.2.94", **kw):
    d = {"id": ip, "ips": [ip], "macs": list(macs), "vendor": vendor,
         "ports": [{"port": p, "proto": "tcp", "service": "", "product": ""} for p in ports]
                  + [{"port": p, "proto": "tcp", "service": "", "product": "", "unconfirmed": True}
                     for p in unconfirmed],
         "names": {"netbios": None, "rdp": None, "tls": []}, "hypervisor": None, "role": None, **kw}
    return d


@pytest.mark.parametrize("ports, vendor", [
    ((22, 135, 2179), "Juniper Networks"),          # the review's exact shape
    ((22, 135, 2179), "Cisco Systems, Inc"),
    ((22, 135, 2179), "Cisco Meraki"),
    ((22, 7000), "Juniper Networks"),
    ((22, 7000), "Cisco Systems, Inc"),
    ((7070,), "Juniper Networks"),
    ((22, 7000), "Apple, Inc."),
    ((7070,), "Apple, Inc."),
    ((), "Juniper Networks"),                        # vendor-only
    ((), "Cisco Systems, Inc"),
    ((), "Apple, Inc."),
], ids=["juniper-hyperv", "cisco-hyperv", "meraki-hyperv", "juniper-7000", "cisco-7000", "juniper-7070",
        "apple-7000", "apple-7070", "juniper-vendor", "cisco-vendor", "apple-vendor"])
def test_the_tier_role_is_identical_to_base(tmp_path, ports, vendor):
    base = base_ruleset(tmp_path)
    head = load(CONFIG_RULES)
    d = _tier_device(ports, vendor)
    assert _tier_view(head, d) == _tier_view(base, d), (_tier_view(base, d), _tier_view(head, d))


@pytest.mark.parametrize("ports, vendor, unconfirmed", [
    ((22, 135, 2179), "Juniper Networks", (3306,)),     # NEXT 315's server port, unconfirmed
    ((135, 2179), "Juniper Networks", (22,)),           # SSH unconfirmed: neither view is network-device
    ((22, 135, 2179), "Cisco Systems, Inc", (3306,)),
], ids=["juniper-unconfirmed-mysql", "juniper-unconfirmed-ssh", "cisco-unconfirmed-mysql"])
def test_the_tier_role_is_identical_to_base_with_an_unconfirmed_port(tmp_path, ports, vendor, unconfirmed):
    base = base_ruleset(tmp_path)
    head = load(CONFIG_RULES)
    d = _tier_device(ports, vendor, unconfirmed=unconfirmed)
    assert _tier_view(head, d) == _tier_view(base, d), (_tier_view(base, d), _tier_view(head, d))


def test_the_hyperv_rule_sits_after_the_network_device_rules_and_before_linux():
    """The structural reason the tier role cannot change: network-device rules come first."""
    roles = load(CONFIG_RULES).roles
    nd = [i for i, r in enumerate(roles) if r.role == "network-device"]
    hv = next(i for i, r in enumerate(roles) if r.when.get("ports_all") == [135, 2179])
    linux = next(i for i, r in enumerate(roles) if r.role == "linux")
    assert len(nd) == 2 and max(nd) < hv < linux
    # and no new AirPlay firm role exists at all
    assert not [r for r in roles if r.role == "apple-computer" and r.when.get("ports_any") in ([7000, 7070],)]
