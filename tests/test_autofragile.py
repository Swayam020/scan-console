"""scanengine.autofragile (Z0 task Z2): the classifier over a ports-stage run folder, and the
signature ports the ports stage lists. Pure functions: nothing in the pipeline calls them yet.

One fixture per built-in signature row, on-link and off-link; the fail-closed rules: a broken
signature, no OUI table with on-link hosts, a run folder that cannot be read all raise."""
import json
from pathlib import Path

import pytest
import yaml
from helpers import make_scope

from scanengine import autofragile, common_ports
from scanengine.autofragile import AutoFragileError, classify, extra_ports
from scanengine.rules import fragile_hit, load, load_layers

REPO = Path(__file__).resolve().parents[1]
CONFIG_RULES = REPO / "config" / "rules.yml"
PROFILES = yaml.safe_load((REPO / "config" / "profiles.yml").read_text())
SCOPE = make_scope(["192.0.2.0/24", "198.51.100.0/24"])
RULES = load(CONFIG_RULES)

# made-up OUIs (second hex digit 0: not locally administered) for real IEEE-style maker names
VENDORS = {
    "brother": "Brother Industries, LTD.", "hikvision": "Hangzhou Hikvision Digital Technology Co.,Ltd.",
    "dell": "Dell Inc.", "hpe": "Hewlett Packard Enterprise", "supermicro": "Super Micro Computer, Inc.",
    "apc": "American Power Conversion Corp", "yealink": "Yealink(Xiamen) Network Technology Co.,Ltd.",
    "ubiquiti": "Ubiquiti Inc", "intel": "Intel Corporate", "microsoft": "Microsoft Corporation",
    "acme-switch": "Acme Switching Systems Ltd",       # a switch maker no list names
    "tplink": "TP-LINK TECHNOLOGIES CO.,LTD.", "dlink": "D-Link International",
    "arcadyan": "Arcadyan Corporation", "sagemcom": "Sagemcom Broadband SAS",
    "asus": "ASUSTek COMPUTER INC.", "bosch": "Bosch Security Systems B.V.", "hpinc": "HP Inc.",
    "gigabyte": "GIGA-BYTE TECHNOLOGY CO.,LTD.", "realtek": "Realtek Semiconductor Corp.",
    "hp": "Hewlett Packard",
    "azurewave": "AzureWave Technology Inc.", "liteon": "Liteon Technology Corporation",
    "honhai": "Hon Hai Precision Ind. Co.,Ltd.",
    "rockwell": "Rockwell Automation", "gehc": "GE Healthcare",            # NEXT 343 T2
}
PREFIX = {key: f"0010{i:02X}" for i, key in enumerate(VENDORS)}
OUI = {PREFIX[k]: name for k, name in VENDORS.items()}
UNLISTED_MAC = "00:20:00:00:00:01"                      # an OUI the table does not hold


def mac(key: str, n: int = 1) -> str:
    p = PREFIX[key]
    return f"{p[0:2]}:{p[2:4]}:{p[4:6]}:00:00:{n:02x}"


def write_run(run_dir: Path, hosts: list[dict], ports: dict) -> Path:
    """hosts: {ip, mac?, family?}; ports: {ip: [port, or ("u", port) for an unconfirmed one]}."""
    rows = []
    for h in hosts:
        row = {"ip": h["ip"], "mac": h.get("mac", ""), "seen_by": "tcp+arp" if h.get("mac") else "tcp"}
        if "family" in h:
            row["ttl"] = {"unix-like": 64, "windows": 128, "network-device": 255, None: None}[h["family"]]
            row["os_family_guess"] = h["family"]
        rows.append(row)
    table = {}
    for h in hosts:
        table[h["ip"]] = [
            {"port": p[1], "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [],
             "scripts": {}, "cert_sha1": None, "unconfirmed": True} if isinstance(p, tuple)
            else {"port": p, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [],
                  "scripts": {}, "cert_sha1": None}
            for p in ports.get(h["ip"], [])]
    (run_dir / "hosts.json").write_text(json.dumps(rows))
    (run_dir / "ports.json").write_text(json.dumps(table))
    return run_dir


def one(tmp_path, ports, mac_="", family="unix-like", rules=RULES, oui=OUI):
    """Classify one host; its entry or None."""
    host = {"ip": "192.0.2.10", "mac": mac_}
    if family != "absent":
        host["family"] = family
    write_run(tmp_path, [host], {"192.0.2.10": ports})
    return classify(tmp_path, oui, SCOPE, rules, extra_only=()).get("192.0.2.10")


# --- one fixture per signature row ---------------------------------------------------------------
# (signature, ports, TTL family, on-link maker): port and TTL rows fire on- and off-link

PORT_ROWS = [
    ("printer-ports", [9100], "unix-like"), ("printer-ports", [515], "unix-like"),
    ("printer-ports", [631, 22], "unix-like"),
    ("camera-ports", [554], "unix-like"), ("camera-ports", [37777], "unix-like"),
    *[("ot-ics-ports", [p], "unix-like") for p in (502, 102, 44818, 20000, 2404, 1911, 4911, 9600,
                                                    789, 18245, 18246, 4840, 1962, 2455, 1217, 20547, 5094)],
    ("ot-ics-melsec", [5006, 5007], "unix-like"),
    *[("medical-ports", [p], "windows") for p in (104, 2575, 11112, 2761, 2762)],
    ("hypervisor-esxi-auth", [902, 443, 22], "unix-like"),
    ("hypervisor-esxi-slp", [427, 443], "unix-like"),
    ("hypervisor-vcenter", [5480, 22], "unix-like"),
    ("hypervisor-proxmox", [8006, 22], "unix-like"),
    ("network-bgp", [179, 22], "unix-like"),
    ("embedded-ttl", [22, 443], "network-device"),
    ("embedded-ttl", [], "network-device"),
    ("embedded-telnet", [23, 22], "unix-like"),
]


@pytest.mark.parametrize("sig,ports,family", PORT_ROWS)
def test_a_port_or_ttl_row_fires_off_link(tmp_path, sig, ports, family):
    got = one(tmp_path, ports, family=family)
    assert got is not None and got["signature"] == sig


@pytest.mark.parametrize("sig,ports,family", PORT_ROWS)
def test_a_port_or_ttl_row_fires_on_link_whatever_the_maker(tmp_path, sig, ports, family):
    got = one(tmp_path, ports, mac_=mac("intel"), family=family)
    assert got is not None and got["signature"] == sig


VENDOR_ROWS = [
    ("printer-maker", "brother", [80, 443]),
    ("printer-maker", "brother", [80]),
    ("camera-maker", "hikvision", [22, 80, 8000]),
    ("bmc-maker", "dell", [22, 443]),
    ("bmc-maker", "hpe", [443, 5900]),
    ("bmc-maker", "supermicro", [80, 443]),
    ("power-maker", "apc", [22, 80]),
    ("voip-maker", "yealink", [5060, 22, 80]),
    ("voip-maker", "yealink", [5061, 22]),
    ("network-maker", "ubiquiti", [22, 443]),
    ("network-maker", "ubiquiti", []),              # any ports or none
    ("embedded-unknown-maker", "unlisted", [80]),
    ("embedded-unknown-maker", "unlisted", [21, 8080]),
    ("embedded-unknown-maker", "unlisted", [53]),               # RZ-10: E gains 53, 8000, 8443
    ("embedded-unknown-maker", "unlisted", [8000, 8443]),
    ("network-maker", "tplink", [139, 445]),                    # RZ-9: 445 is no Windows evidence
    ("network-maker", "tplink", [53, 80, 139, 445]),
    ("network-maker", "arcadyan", [53, 80, 443]),               # RZ-10: ISP and consumer routers
    ("network-maker", "sagemcom", [53, 80, 443]),
    ("network-maker", "asus", [53, 80, 443]),
    ("camera-maker", "bosch", [80, 8000]),                      # no 554
    ("ot-maker", "rockwell", [80]),                             # NEXT 343 T2
    ("ot-maker", "rockwell", []),
    ("medical-maker", "gehc", [80, 443]),
    ("medical-maker", "gehc", []),
]


def mac_of(key):
    return UNLISTED_MAC if key == "unlisted" else mac(key)


@pytest.mark.parametrize("sig,maker,ports", VENDOR_ROWS)
def test_a_vendor_row_fires_on_link(tmp_path, sig, maker, ports):
    got = one(tmp_path, ports, mac_=mac_of(maker))
    assert got is not None and got["signature"] == sig


@pytest.mark.parametrize("sig,maker,ports", VENDOR_ROWS)
def test_a_vendor_row_is_silent_off_link(tmp_path, sig, maker, ports):
    """The same host with no MAC: no maker, so none of the vendor rows can fire (RZ-5)."""
    assert one(tmp_path, ports) is None


def test_every_built_in_signature_has_a_fixture():
    covered = {r[0] for r in PORT_ROWS} | {r[0] for r in VENDOR_ROWS}
    assert covered == {s.id for s in RULES.fragile}


# --- what must not fire ---------------------------------------------------------------------------

@pytest.mark.parametrize("ports,mac_", [([445, 3389, 135], ""), ([445, 3389], "intel"),
                                        ([22, 445], "microsoft"), ([22], ""), ([22, 80, 443], "")])
def test_a_general_purpose_host_is_not_fragile(tmp_path, ports, mac_):
    family = "windows" if 445 in ports else "unix-like"
    assert one(tmp_path, ports, mac_=mac(mac_) if mac_ else "", family=family) is None


def test_voip_ports_off_link_are_not_fragile(tmp_path):
    """PBXs listen on 5060/5061 too: the SIP ports need a phone maker's card."""
    assert one(tmp_path, [5060, 5061, 22]) is None
    assert one(tmp_path, [22, 443], mac_=mac("yealink")) is None


def test_a_known_pc_maker_with_web_only_is_not_embedded(tmp_path):
    assert one(tmp_path, [80], mac_=mac("microsoft")) is None
    assert one(tmp_path, [80, 443], mac_=mac("intel")) is None


def test_an_unknown_maker_needs_at_least_one_open_port(tmp_path):
    assert one(tmp_path, [], mac_=UNLISTED_MAC) is None
    assert one(tmp_path, [80, 22], mac_=UNLISTED_MAC) is None


def test_a_printer_maker_with_more_than_web_ports_is_not_a_printer_by_maker(tmp_path):
    assert one(tmp_path, [80, 22, 445], mac_=mac("brother"), family="windows") is None


# --- RZ-9: Windows RPC / RDP evidence keeps a network-maker NIC out ------------------------------

@pytest.mark.parametrize("maker,ports", [("tplink", [135, 445]), ("dlink", [3389]),
                                         ("tplink", [135, 139, 445, 3389])])
def test_a_network_maker_nic_showing_rpc_or_rdp_is_not_fragile(tmp_path, maker, ports):
    assert one(tmp_path, ports, mac_=mac(maker), family="windows") is None


@pytest.mark.parametrize("ports", [[445, ("u", 135)], [22, ("u", 3389)], [("u", 135), ("u", 3389)]])
def test_an_unconfirmed_rpc_or_rdp_port_never_removes_the_mark(tmp_path, ports):
    got = one(tmp_path, ports, mac_=mac("tplink"), family="windows")
    assert got is not None and got["signature"] == "network-maker"


def test_the_ports_none_ports_join_no_list():
    assert not set(autofragile.signature_ports(RULES)) & {135, 3389}


# --- RZ-10 / minor: the embedded not-list --------------------------------------------------------

def embedded_when():
    return next(s for s in RULES.fragile if s.id == "embedded-unknown-maker").when


@pytest.mark.parametrize("maker", ["gigabyte", "intel", "microsoft"])
def test_a_known_pc_maker_is_on_the_not_list(maker):
    d = {"ports": [{"port": 80, "proto": "tcp"}], "macs": ["m"], "vendor": VENDORS[maker]}
    assert fragile_hit(d, embedded_when()) is None


@pytest.mark.parametrize("vendor", ["ASUSTek COMPUTER INC.", "Hewlett Packard", "GIGABYTE x",
                                    "LCFC(HeFei) Electronics Technology co., ltd",
                                    "Hon Hai Precision Ind. Co.,Ltd.", "Liteon Technology Corporation",
                                    "AzureWave Technology Inc."])
def test_the_not_list_spelling(vendor):
    d = {"ports": [{"port": 80, "proto": "tcp"}], "macs": ["m"], "vendor": vendor}
    hit = fragile_hit(d, embedded_when())
    if vendor.startswith(("ASUSTek", "Hewlett", "Hon Hai", "Liteon", "AzureWave")):
        # asustek left the list; hewlett packard never on it; the chip makers left it (re-review 1)
        assert hit is not None
    else:
        assert hit is None


@pytest.mark.parametrize("ports,sig", [([80, 443], "printer-maker"), ([80], "printer-maker"),
                                       ([9100], "printer-ports"), ([9100, 80, 443], "printer-ports")])
def test_an_hp_inc_printer_stays_fragile(tmp_path, ports, sig):
    got = one(tmp_path, ports, mac_=mac("hpinc"))
    assert got is not None and got["signature"] == sig


# nmap's top 100 TCP ports (nmap-services frequency order, as `nmap --top-ports 100 -oG -` prints them
# in nmap 7.x; naabu's `-top-ports 100` is the same list). Every profile scans at least these.
NMAP_TOP_100 = {7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
                139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
                554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720,
                1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899,
                5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001,
                6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
                49153, 49154, 49155, 49156, 49157}


# NEXT 343 T2 r0 safety MUST-1, pen pick A (2 Dec): the one exception, an additive row whose ports are listed by no profile.
# Listing 5006/5007 showed ports main never showed, and an unknown maker with HTTPS + 5007 lost its embedded mark; unlisted,
# every device is judged as on main (the pair marks a device only when another listing finds both: full with naabu, a site
# extra). NEXT 418 (classify strips only the extra ports a signature does not name) may list them again.
UNLISTED_OUTSIDE_TOP_100 = {"ot-ics-melsec"}


def test_the_only_unlisted_row_outside_the_top_100_is_melsec():
    outside = {s.id for s in RULES.fragile if not s.list_ports
               and not {p for k in ("ports_any", "ports_all", "ports_only") for p in s.when.get(k, [])} <= NMAP_TOP_100}
    assert outside == UNLISTED_OUTSIDE_TOP_100
    melsec = next(s for s in RULES.fragile if s.id == "ot-ics-melsec")
    assert set(melsec.when) == {"ports_all"} and melsec.when["ports_all"] == [5006, 5007]     # additive only: a pair, no maker


def test_every_unlisted_rows_ports_are_in_nmaps_top_100():
    """A `list_ports: false` row's ports are not in the extra call: safe only while the top-N call
    of every profile (quick = 100) lists them."""
    assert len(NMAP_TOP_100) == 100
    unlisted = [s for s in RULES.fragile if not s.list_ports and s.id not in UNLISTED_OUTSIDE_TOP_100]
    assert unlisted
    for s in unlisted:
        named = {p for k in ("ports_any", "ports_all", "ports_only") for p in s.when.get(k, [])}
        assert named <= NMAP_TOP_100, (s.id, sorted(named - NMAP_TOP_100))


def test_every_profile_lists_at_least_the_top_100():
    for name, profile in PROFILES.items():
        top = profile.get("top_ports", 100)
        assert top == "full" or int(top) >= 100, name


# --- RZ-11: a truncated OUI table fails closed -----------------------------------------------------

def macs_run(tmp_path, first_octets, shared=False):
    hosts = [{"ip": f"192.0.2.{10 + i}", "family": "unix-like",
              "mac": f"{o:02x}:30:00:00:00:{0 if shared else i:02x}"} for i, o in enumerate(first_octets)]
    write_run(tmp_path, hosts, {h["ip"]: [22] for h in hosts})


def test_five_on_link_macs_no_maker_resolves_raises(tmp_path):
    macs_run(tmp_path, [0x00] * 5)
    with pytest.raises(AutoFragileError, match="OUI"):
        classify(tmp_path, OUI, SCOPE, RULES, extra_only=())


def test_four_unresolved_macs_are_judged(tmp_path):
    macs_run(tmp_path, [0x00] * 4)
    assert classify(tmp_path, OUI, SCOPE, RULES, extra_only=()) == {}       # unknown makers, but 22 is open


def test_one_resolving_mac_is_enough(tmp_path):
    macs_run(tmp_path, [0x00] * 5)
    hosts = json.loads((tmp_path / "hosts.json").read_text())
    hosts[0]["mac"] = mac("intel")
    (tmp_path / "hosts.json").write_text(json.dumps(hosts))
    classify(tmp_path, OUI, SCOPE, RULES, extra_only=())              # does not raise


def test_one_mac_on_five_addresses_is_one_mac(tmp_path):
    macs_run(tmp_path, [0x00] * 5, shared=True)
    classify(tmp_path, OUI, SCOPE, RULES, extra_only=())


@pytest.mark.parametrize("octets", [[0x02, 0x06, 0x0A, 0x0E, 0xF2],      # locally administered: randomised
                                    [0x00, 0x04, 0x08, 0x0C, 0x12]])     # four clear, one set
def test_randomised_macs_do_not_count(tmp_path, octets):
    macs_run(tmp_path, octets)
    classify(tmp_path, OUI, SCOPE, RULES, extra_only=())


def test_the_locally_administered_bit_is_the_one_checked(tmp_path):
    """0x04, 0x08, 0x0C and 0x10 set other bits of the first octet, never 0x02: not randomised."""
    macs_run(tmp_path, [0x00, 0x04, 0x08, 0x0C, 0x10])
    with pytest.raises(AutoFragileError, match="OUI"):
        classify(tmp_path, OUI, SCOPE, RULES, extra_only=())


# --- the cases the re-review named -----------------------------------------------------------------

def test_an_off_link_host_with_ttl_255_is_fragile(tmp_path):
    got = one(tmp_path, [80, 23], family="network-device")
    assert got["signature"] == "embedded-ttl" and "network-device" in got["why"]


def test_an_on_link_switch_with_an_unlisted_maker_and_ttl_255_is_fragile(tmp_path):
    """Re-review item 1: 22 + 443 keeps it out of the embedded maker row; the TTL row still fires."""
    got = one(tmp_path, [22, 443], mac_=mac("acme-switch"), family="network-device")
    assert got is not None and got["signature"] == "embedded-ttl"


@pytest.mark.parametrize("family", ["absent", None])
def test_no_ping_data_fires_no_ttl_row(tmp_path, family):
    assert one(tmp_path, [80, 23], family=family) is None
    assert one(tmp_path, [22, 443], family=family) is None


def test_telnet_needs_the_unix_like_ttl(tmp_path):
    assert one(tmp_path, [23, 22], family="windows") is None


def test_an_empty_vendor_counts_as_an_unknown_maker(tmp_path):
    """A MAC the lookup gives no maker for at all (not 12 hex digits) is still on-link."""
    got = one(tmp_path, [80], mac_="00:10")
    assert got is not None and got["signature"] == "embedded-unknown-maker"
    assert "unknown" in got["why"]


def test_a_randomized_mac_counts_as_an_unknown_maker(tmp_path):
    got = one(tmp_path, [443], mac_="02:00:00:00:00:01")
    assert got is not None and got["signature"] == "embedded-unknown-maker"


def test_two_addresses_with_one_mac_one_matched_are_both_fragile(tmp_path):
    shared = mac("intel")
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": shared, "family": "unix-like"},
                         {"ip": "192.0.2.11", "mac": shared, "family": "unix-like"},
                         {"ip": "192.0.2.12", "mac": mac("intel", 2), "family": "unix-like"}],
              {"192.0.2.10": [9100], "192.0.2.11": [22], "192.0.2.12": [22]})
    got = classify(tmp_path, OUI, SCOPE, RULES, extra_only=())
    assert set(got) == {"192.0.2.10", "192.0.2.11"}
    assert got["192.0.2.11"]["signature"] == "printer-ports"


def test_ttl_family_of_any_member_address_counts(tmp_path):
    shared = mac("intel")
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": shared, "family": "unix-like"},
                         {"ip": "192.0.2.11", "mac": shared, "family": "network-device"}],
              {"192.0.2.10": [22], "192.0.2.11": [22]})
    assert set(classify(tmp_path, OUI, SCOPE, RULES, extra_only=())) == {"192.0.2.10", "192.0.2.11"}


def test_ports_only_matches_on_the_confirmed_set(tmp_path):
    """An unconfirmed 3389 does not hide a printer maker showing a confirmed 80."""
    got = one(tmp_path, [80, ("u", 3389)], mac_=mac("brother"))
    assert got is not None and got["signature"] == "printer-maker"


def test_ports_only_matches_on_the_full_set(tmp_path):
    """The one open port is unconfirmed: it still counts (unconfirmed ports count)."""
    got = one(tmp_path, [("u", 80)], mac_=UNLISTED_MAC)
    assert got is not None and got["signature"] == "embedded-unknown-maker"
    assert "unconfirmed" in got["why"]


def test_an_unconfirmed_signature_port_counts(tmp_path):
    got = one(tmp_path, [("u", 502), 22])
    assert got is not None and got["signature"] == "ot-ics-ports"


def test_the_entry_shape(tmp_path):
    assert one(tmp_path, [502, 22]) == {"signature": "ot-ics-ports", "why": "TCP 502 open", "signatures": ["ot-ics-ports"]}


def test_a_run_with_no_live_host_classifies_nothing(tmp_path):
    write_run(tmp_path, [], {})
    assert classify(tmp_path, {}, SCOPE, RULES, extra_only=()) == {}


# --- fail closed -----------------------------------------------------------------------------------

def corrupt_copy(tmp_path) -> Path:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    doc = yaml.safe_load(CONFIG_RULES.read_text())
    doc["fragile"][4]["when"]["ports_any"] = ["502"]          # ot-ics-ports, now unreadable
    (cfg / "rules.yml").write_text(yaml.safe_dump(doc))
    return cfg / "rules.yml"


def test_a_corrupt_built_in_entry_raises(tmp_path):
    rules = load(corrupt_copy(tmp_path))
    assert rules.fragile_errors
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [22]})
    with pytest.raises(AutoFragileError, match="fragile"):
        classify(tmp_path, OUI, SCOPE, rules, extra_only=())


@pytest.mark.parametrize("site_doc", [
    {"fragile": [{"id": "lab", "when": {"ports_any": [70000]}}]},
    {"fragile": [{"id": "printer-ports", "when": {"ports_any": [1]}}]},       # replace
    {"disable": ["camera-maker"]},                                           # disable
    {"fragile": "none"},
    {"fragile": [{"id": "lab", "when": {"name_regex": "PLC"}}]},             # unknown before ports
])
def test_a_corrupt_site_entry_raises(tmp_path, site_doc):
    site = tmp_path / "site-rules.yml"
    site.write_text(json.dumps(site_doc))
    rules = load_layers(CONFIG_RULES, site)
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [22]})
    with pytest.raises(AutoFragileError):
        classify(tmp_path, OUI, SCOPE, rules, extra_only=())


def test_a_ruleset_with_no_built_in_signature_raises(tmp_path):
    empty = tmp_path / "rules.yml"
    empty.write_text("roles: []\n")
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [502]})
    with pytest.raises(AutoFragileError, match="built-in"):
        classify(tmp_path, OUI, SCOPE, load(empty), extra_only=())


@pytest.mark.parametrize("table", [{}, None])
def test_no_oui_table_with_on_link_hosts_raises(tmp_path, table):
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": mac("intel"), "family": "unix-like"}],
              {"192.0.2.10": [22]})
    with pytest.raises(AutoFragileError, match="OUI"):
        classify(tmp_path, table, SCOPE, RULES, extra_only=())


def test_no_oui_table_with_only_off_link_hosts_is_fine(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [502]})
    assert classify(tmp_path, {}, SCOPE, RULES, extra_only=())["192.0.2.10"]["signature"] == "ot-ics-ports"


@pytest.mark.parametrize("missing", ["hosts.json", "ports.json"])
def test_a_missing_run_file_raises(tmp_path, missing):
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [502]})
    (tmp_path / missing).unlink()
    with pytest.raises(AutoFragileError):
        classify(tmp_path, OUI, SCOPE, RULES, extra_only=())


@pytest.mark.parametrize("name,text", [("hosts.json", "{not json"), ("ports.json", "[1, 2]"),
                                       ("hosts.json", '{"ip": "192.0.2.10"}'),
                                       ("hosts.json", '[{"mac": ""}]'), ("hosts.json", '["192.0.2.10"]')])
def test_an_unreadable_run_file_raises(tmp_path, name, text):
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [502]})
    (tmp_path / name).write_text(text)
    with pytest.raises(AutoFragileError):
        classify(tmp_path, OUI, SCOPE, RULES, extra_only=())


def test_a_ports_entry_for_an_address_discover_never_listed_raises(tmp_path):
    """Every later stage reads ports.json: an address the classifier did not judge is not passed."""
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [22]})
    table = json.loads((tmp_path / "ports.json").read_text())
    table["192.0.2.99"] = table["192.0.2.10"]
    (tmp_path / "ports.json").write_text(json.dumps(table))
    with pytest.raises(AutoFragileError, match="192.0.2.99"):
        classify(tmp_path, OUI, SCOPE, RULES, extra_only=())


# --- a site layer ------------------------------------------------------------------------------------

def test_a_site_role_cannot_shadow_a_signature(tmp_path):
    site = tmp_path / "site-rules.yml"
    site.write_text(json.dumps({"roles": [{"role": "office-pc", "when": {"ports_any": [9100]}}]}))
    rules = load_layers(CONFIG_RULES, site)
    assert rules.roles[0].role == "office-pc"
    assert one(tmp_path, [9100], rules=rules)["signature"] == "printer-ports"


def test_a_site_signature_adds_hosts(tmp_path):
    site = tmp_path / "site-rules.yml"
    site.write_text(json.dumps({"fragile": [{"id": "site-lab-plc", "when": {"ports_any": [8888]}}]}))
    rules = load_layers(CONFIG_RULES, site)
    assert one(tmp_path, [8888, 22], rules=rules) == {"signature": "site-lab-plc", "why": "TCP 8888 open", "signatures": ["site-lab-plc"]}
    assert one(tmp_path, [9100], rules=rules)["signature"] == "printer-ports"


# --- extra_ports -------------------------------------------------------------------------------------

SIGNATURE_PORTS = {9100, 515, 631, 554, 37777, 502, 102, 44818, 20000, 2404, 1911, 4911, 9600, 789,
                   18245, 18246, 104, 2575, 11112, 902, 443, 427, 5480, 8006, 5060, 5061, 179,
                   4840, 1962, 2455, 1217, 20547, 5094, 2761, 2762}      # NEXT 343 T2: + 8 (MELSEC unlisted)


def test_the_signature_ports_are_the_designs_35():
    assert len(SIGNATURE_PORTS) == 35
    got = autofragile.signature_ports(RULES)
    assert len(got) == 35 and set(got) == SIGNATURE_PORTS


@pytest.mark.parametrize("naabu", [True, False])
def test_quick_lists_the_35(naabu):
    got = extra_ports(PROFILES["quick"], (), RULES, naabu)
    assert len(got) == 35 and set(got) == SIGNATURE_PORTS


@pytest.mark.parametrize("naabu", [True, False])
def test_standard_lists_its_ai_ports_and_the_35(naabu):
    got = extra_ports(PROFILES["standard"], (), RULES, naabu)
    assert got[:5] == [11434, 7860, 8188, 6274, 6333]
    assert got[5:47] == common_ports.ports()                       # FIX 1: the common service ports (42, item 340)
    assert set(got[47:]) == SIGNATURE_PORTS and len(got) == 82


def test_full_without_naabu_lists_the_35():
    """nmap caps `full` at the top 1000: the signature ports are not all in it."""
    got = extra_ports(PROFILES["full"], (), RULES, False)
    assert len(got) == 35 and set(got) == SIGNATURE_PORTS


def test_full_with_naabu_lists_none():
    assert extra_ports(PROFILES["full"], (8888,), RULES, True) == []


def test_site_extra_ports_join_once():
    got = extra_ports(PROFILES["quick"], (8888, 502, 8888), RULES, True)
    assert got[0] == 8888 and got.count(502) == 1 and got.count(8888) == 1
    assert len(got) == 36


def test_only_built_in_signatures_add_ports(tmp_path):
    site = tmp_path / "site-rules.yml"
    site.write_text(json.dumps({"fragile": [{"id": "site-lab-plc", "when": {"ports_any": [8888]}}]}))
    assert 8888 not in extra_ports(PROFILES["quick"], (), load_layers(CONFIG_RULES, site), True)


def test_no_udp_port_is_listed():
    assert not set(extra_ports(PROFILES["quick"], (), RULES, True)) & {47808, 623}


def test_a_corrupt_ruleset_gives_no_port_list(tmp_path):
    with pytest.raises(AutoFragileError):
        extra_ports(PROFILES["quick"], (), load(corrupt_copy(tmp_path)), True)


def test_a_corrupt_ruleset_raises_for_full_with_naabu_too(tmp_path):
    with pytest.raises(AutoFragileError):
        extra_ports(PROFILES["full"], (), load(corrupt_copy(tmp_path)), True)


def test_a_corrupt_ruleset_gives_no_signature_ports(tmp_path):
    with pytest.raises(AutoFragileError):
        autofragile.signature_ports(load(corrupt_copy(tmp_path)))


def test_a_ruleset_with_no_built_in_signature_gives_no_port_list(tmp_path):
    empty = tmp_path / "rules.yml"
    empty.write_text("roles: []\n")
    with pytest.raises(AutoFragileError):
        extra_ports(PROFILES["quick"], (), load(empty), True)


def test_shipped_signatures_name_no_client():
    text = CONFIG_RULES.read_text(encoding="utf-8").lower()
    for term in ("ed" + "spl", "172" + ".16.", "10" + ".0."):
        assert term not in text, term


# --- Z2 re-review 1 (pen fix): makers of embedded chips and printers never leave the not-list's side
@pytest.mark.parametrize("maker,ports", [("hpinc", [80, 443, 8080]), ("hpinc", [21, 80, 443]),
                                         ("realtek", [80, 8000]), ("azurewave", [80, 443]),
                                         ("liteon", [80]), ("honhai", [80, 8080])])
def test_a_chip_or_printer_maker_with_web_ports_only_stays_fragile(tmp_path, maker, ports):
    """HP Inc. is the printer maker; Realtek, AzureWave, Lite-On and Hon Hai make the NICs and
    modules inside cameras, DVRs and IoT gear: on the embedded not-list they would unmark them."""
    assert one(tmp_path, ports, mac_=mac(maker)) is not None


# --- extra_ports_or_why: the one list the ports stage scans and the estimate bills (Z3, Z4) --------

def test_or_why_is_extra_ports_on_a_good_ruleset():
    site_ports = (8888,)
    for name in ("quick", "standard", "full"):
        for naabu in (True, False):
            got = autofragile.extra_ports_or_why(PROFILES[name], site_ports, CONFIG_RULES.parent,
                                                 None, naabu)
            assert got == (extra_ports(PROFILES[name], site_ports, RULES, naabu), None)


def test_or_why_names_a_broken_site_file_and_keeps_the_profile_and_site_ports(tmp_path):
    site = tmp_path / "site-rules.yml"
    site.write_text(json.dumps({"fragile": [{"id": "printer-ports", "when": {"ports_any": [9100]}}]}))
    got, why = autofragile.extra_ports_or_why(PROFILES["standard"], (8888, 11434),
                                              CONFIG_RULES.parent, site, True)
    assert got == [11434, 7860, 8188, 6274, 6333, 8888]        # what the stage really scans
    assert why.startswith("AutoFragileError: ") and "printer-ports" in why and "built-in" in why


def test_or_why_names_an_unreadable_site_file(tmp_path):
    site = tmp_path / "site-rules.yml"
    site.write_text("fragile: [\n")                              # not YAML
    got, why = autofragile.extra_ports_or_why(PROFILES["quick"], (), CONFIG_RULES.parent, site, False)
    # Z2 review finding 6: load_layers makes it a fragile error, so classify and this list refuse it
    assert got == [] and why.startswith("AutoFragileError: ") and "not YAML" in why


def test_or_why_names_a_missing_rules_file(tmp_path):
    got, why = autofragile.extra_ports_or_why(PROFILES["quick"], (8888,), tmp_path, None, True)
    assert got == [8888] and why.startswith("FileNotFoundError: ") and "rules.yml" in why


def test_or_why_full_with_naabu_is_empty_good_or_broken(tmp_path):
    assert autofragile.extra_ports_or_why(PROFILES["full"], (8888,), CONFIG_RULES.parent, None,
                                          True) == ([], None)
    got, why = autofragile.extra_ports_or_why(PROFILES["full"], (8888,), corrupt_copy(tmp_path).parent,
                                              None, True)
    assert got == [] and why.startswith("AutoFragileError: ")


def test_or_why_full_without_naabu_broken_keeps_only_the_site_ports(tmp_path):
    got, why = autofragile.extra_ports_or_why(PROFILES["full"], (8888,), corrupt_copy(tmp_path).parent,
                                              None, False)
    assert got == [8888] and why


# --- 347: classify_strip_ports: the extra calls' list, plus the NodePort range where that call can run ----------

NODEPORTS = set(range(30000, 32768))


@pytest.mark.parametrize("name,naabu,ranged", [("quick", True, True), ("standard", True, True),
                                               ("quick", False, False), ("standard", False, False),
                                               ("full", False, False), ("full", True, None)],
                         ids=["quick-naabu", "standard-naabu", "quick-nmap", "standard-nmap", "full-nmap",
                              "full-naabu"])
def test_classify_strip_ports_adds_the_nodeport_range_only_where_the_call_can_run(name, naabu, ranged):
    """The NodePort call runs on the naabu path only and never for `full` with naabu (no extra list): the strip set is
    extra_ports there, and the range only joins where the call can happen (MF-3: `full` + naabu strips nothing)."""
    got = autofragile.classify_strip_ports(PROFILES[name], (8888,), RULES, naabu)
    base = extra_ports(PROFILES[name], (8888,), RULES, naabu)
    if ranged is None:
        assert got == base == []
    elif ranged:
        assert got[:len(base)] == base and set(got) - set(base) == NODEPORTS and len(got) == len(set(got))
    else:
        assert got == base and not set(got) & NODEPORTS


def test_classify_strip_ports_raises_on_a_broken_ruleset(tmp_path):
    with pytest.raises(AutoFragileError):
        autofragile.classify_strip_ports(PROFILES["standard"], (), load(corrupt_copy(tmp_path)), True)


def test_the_nodeport_constants_are_the_k8s_defaults():
    assert autofragile.NODEPORT_RANGE == (30000, 32767) and autofragile.K8S_TRIGGER == (6443, 10250)


@pytest.mark.parametrize("ports", [[443, 6443, 30080], [443, 30080]], ids=["with-6443", "nodeport-only"])
def test_an_unknown_maker_card_with_a_nodeport_stays_marked(tmp_path, ports):
    """347 T5 (S3): an unknown-maker card that answers the NodePort call is still judged without it: the strip set
    holds the range, so embedded-unknown-maker's ports_only sees {443} and marks it."""
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": UNLISTED_MAC, "family": "unix-like"}], {"192.0.2.10": ports})
    only = autofragile.classify_strip_ports(PROFILES["standard"], (), RULES, True)
    got = classify(tmp_path, OUI, SCOPE, RULES, extra_only=only).get("192.0.2.10")
    assert got is not None and got["signature"] == "embedded-unknown-maker"
    # `full` with naabu: every 30000-32767 port came from the top-N listing, so nothing is stripped (MF-3)
    full = autofragile.classify_strip_ports(PROFILES["full"], (), RULES, True)
    assert classify(tmp_path, OUI, SCOPE, RULES, extra_only=full).get("192.0.2.10") is None


@pytest.mark.parametrize("nodeports,words", [
    (range(30000, 32768), "6443 and 2768 NodePorts in 30000-32767"),
    ([30080], "6443 and 1 NodePort in 30000-32767"),
    ([], "6443")], ids=["all-open", "one", "none"])
def test_the_why_names_the_nodeport_range_not_every_port(tmp_path, nodeports, words):
    """r1 nit 6: a device with every NodePort open would list 2,768 numbers in its why (about 19.5 KB in run.json
    and the main report); the range is named once with its count, and the report still reads it as the suffix."""
    from scanengine.report import plain_fragile_reason
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": UNLISTED_MAC, "family": "unix-like"}],
              {"192.0.2.10": [443, 6443, *nodeports]})
    only = autofragile.classify_strip_ports(PROFILES["standard"], (), RULES, True)
    got = classify(tmp_path, OUI, SCOPE, RULES, extra_only=only)["192.0.2.10"]
    suffix = f"(judged without the extra-call ports {words})"
    assert got["signature"] == "embedded-unknown-maker" and got["why"].endswith(suffix) and len(got["why"]) < 300
    plain = plain_fragile_reason(got["why"])
    assert plain.endswith(" " + suffix) and plain.count("judged without") == 1 and plain_fragile_reason(plain) == plain


def test_a_ports_only_rule_with_nodeports_names_the_range(tmp_path):
    """C1 (r2): The bare view path (autofragile.py:150-152) uses stripped_words for the
    suffix when NodePorts are in extra_only but not all the match ports. The suffix must be
    "N NodePorts in 30000-32767", not a 2,768-port list (< 300 chars). If line 152 reverts
    to ', '.join(dropped), a device with all NodePorts open produces a why > 20000 chars."""
    from scanengine.report import plain_fragile_reason
    # Use network-bgp (ports_any=[179], ports_none=[6443, 10250, 2379, 2380]):
    # judged with [179, 6443, NodePorts] fails (6443 in ports_none)
    # bare with [179] succeeds (179 not in extra_only)
    # -> line 152 suffix uses stripped_words(dropped)
    cisco_mac = "c4:64:13:00:00:00"  # Cisco OUI for on_link matching
    nodeports = list(range(30000, 32768))  # every NodePort (2768 ports)
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": cisco_mac, "family": "network-device"}],
              {"192.0.2.10": [179, 6443, *nodeports]})
    # Custom extra_only: 6443 + NodePorts but NOT 179 (to exercise bare path)
    from scanengine.autofragile import NODEPORT_RANGE
    extra_only = [6443, *nodeports]
    got = classify(tmp_path, OUI, SCOPE, RULES, extra_only=extra_only)["192.0.2.10"]
    assert got["signature"] == "network-bgp"
    # The suffix must be compact, not the full port list (would be ~19.5 KB)
    assert len(got["why"]) < 300, f"why too long ({len(got)} chars), stripped_words path broken"
    # Must include the range form, not individual ports
    assert "2768 NodePorts in 30000-32767" in got["why"], "NodePort range not compacted"
    assert "30000, 30001," not in got["why"], "Individual NodePorts listed (not compact)"
