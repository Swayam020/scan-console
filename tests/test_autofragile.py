"""scanengine.autofragile (Z0 task Z2): the classifier over a ports-stage run folder, and the
signature ports the ports stage lists. Pure functions: nothing in the pipeline calls them yet.

One fixture per built-in signature row, on-link and off-link; the fail-closed rules: a broken
signature, no OUI table with on-link hosts, a run folder that cannot be read all raise."""
import json
from pathlib import Path

import pytest
import yaml
from helpers import make_scope

from scanengine import autofragile
from scanengine.autofragile import AutoFragileError, classify, extra_ports
from scanengine.rules import load, load_layers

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
    return classify(tmp_path, oui, SCOPE, rules).get("192.0.2.10")


# --- one fixture per signature row ---------------------------------------------------------------
# (signature, ports, TTL family, on-link maker): port and TTL rows fire on- and off-link

PORT_ROWS = [
    ("printer-ports", [9100], "unix-like"), ("printer-ports", [515], "unix-like"),
    ("printer-ports", [631, 22], "unix-like"),
    ("camera-ports", [554], "unix-like"), ("camera-ports", [37777], "unix-like"),
    *[("ot-ics-ports", [p], "unix-like") for p in (502, 102, 44818, 20000, 2404, 1911, 4911, 9600,
                                                    789, 18245, 18246)],
    *[("medical-ports", [p], "windows") for p in (104, 2575, 11112)],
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
    got = classify(tmp_path, OUI, SCOPE, RULES)
    assert set(got) == {"192.0.2.10", "192.0.2.11"}
    assert got["192.0.2.11"]["signature"] == "printer-ports"


def test_ttl_family_of_any_member_address_counts(tmp_path):
    shared = mac("intel")
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": shared, "family": "unix-like"},
                         {"ip": "192.0.2.11", "mac": shared, "family": "network-device"}],
              {"192.0.2.10": [22], "192.0.2.11": [22]})
    assert set(classify(tmp_path, OUI, SCOPE, RULES)) == {"192.0.2.10", "192.0.2.11"}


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
    assert one(tmp_path, [502, 22]) == {"signature": "ot-ics-ports", "why": "TCP 502 open"}


def test_a_run_with_no_live_host_classifies_nothing(tmp_path):
    write_run(tmp_path, [], {})
    assert classify(tmp_path, {}, SCOPE, RULES) == {}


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
        classify(tmp_path, OUI, SCOPE, rules)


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
        classify(tmp_path, OUI, SCOPE, rules)


def test_a_ruleset_with_no_built_in_signature_raises(tmp_path):
    empty = tmp_path / "rules.yml"
    empty.write_text("roles: []\n")
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [502]})
    with pytest.raises(AutoFragileError, match="built-in"):
        classify(tmp_path, OUI, SCOPE, load(empty))


@pytest.mark.parametrize("table", [{}, None])
def test_no_oui_table_with_on_link_hosts_raises(tmp_path, table):
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": mac("intel"), "family": "unix-like"}],
              {"192.0.2.10": [22]})
    with pytest.raises(AutoFragileError, match="OUI"):
        classify(tmp_path, table, SCOPE, RULES)


def test_no_oui_table_with_only_off_link_hosts_is_fine(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [502]})
    assert classify(tmp_path, {}, SCOPE, RULES)["192.0.2.10"]["signature"] == "ot-ics-ports"


@pytest.mark.parametrize("missing", ["hosts.json", "ports.json"])
def test_a_missing_run_file_raises(tmp_path, missing):
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [502]})
    (tmp_path / missing).unlink()
    with pytest.raises(AutoFragileError):
        classify(tmp_path, OUI, SCOPE, RULES)


@pytest.mark.parametrize("name,text", [("hosts.json", "{not json"), ("ports.json", "[1, 2]"),
                                       ("hosts.json", '{"ip": "192.0.2.10"}'),
                                       ("hosts.json", '[{"mac": ""}]'), ("hosts.json", '["192.0.2.10"]')])
def test_an_unreadable_run_file_raises(tmp_path, name, text):
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [502]})
    (tmp_path / name).write_text(text)
    with pytest.raises(AutoFragileError):
        classify(tmp_path, OUI, SCOPE, RULES)


def test_a_ports_entry_for_an_address_discover_never_listed_raises(tmp_path):
    """Every later stage reads ports.json: an address the classifier did not judge is not passed."""
    write_run(tmp_path, [{"ip": "192.0.2.10", "family": "unix-like"}], {"192.0.2.10": [22]})
    table = json.loads((tmp_path / "ports.json").read_text())
    table["192.0.2.99"] = table["192.0.2.10"]
    (tmp_path / "ports.json").write_text(json.dumps(table))
    with pytest.raises(AutoFragileError, match="192.0.2.99"):
        classify(tmp_path, OUI, SCOPE, RULES)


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
    assert one(tmp_path, [8888, 22], rules=rules) == {"signature": "site-lab-plc", "why": "TCP 8888 open"}
    assert one(tmp_path, [9100], rules=rules)["signature"] == "printer-ports"


# --- extra_ports -------------------------------------------------------------------------------------

SIGNATURE_PORTS = {9100, 515, 631, 554, 37777, 502, 102, 44818, 20000, 2404, 1911, 4911, 9600, 789,
                   18245, 18246, 104, 2575, 11112, 902, 443, 427, 5480, 8006, 5060, 5061, 179}


def test_the_signature_ports_are_the_designs_27():
    assert len(SIGNATURE_PORTS) == 27
    got = autofragile.signature_ports(RULES)
    assert len(got) == 27 and set(got) == SIGNATURE_PORTS


@pytest.mark.parametrize("naabu", [True, False])
def test_quick_lists_the_27(naabu):
    got = extra_ports(PROFILES["quick"], (), RULES, naabu)
    assert len(got) == 27 and set(got) == SIGNATURE_PORTS


@pytest.mark.parametrize("naabu", [True, False])
def test_standard_lists_its_ai_ports_and_the_27(naabu):
    got = extra_ports(PROFILES["standard"], (), RULES, naabu)
    assert got[:5] == [11434, 7860, 8188, 6274, 6333]
    assert set(got[5:]) == SIGNATURE_PORTS and len(got) == 32


def test_full_without_naabu_lists_the_27():
    """nmap caps `full` at the top 1000: the signature ports are not all in it."""
    got = extra_ports(PROFILES["full"], (), RULES, False)
    assert len(got) == 27 and set(got) == SIGNATURE_PORTS


def test_full_with_naabu_lists_none():
    assert extra_ports(PROFILES["full"], (8888,), RULES, True) == []


def test_site_extra_ports_join_once():
    got = extra_ports(PROFILES["quick"], (8888, 502, 8888), RULES, True)
    assert got[0] == 8888 and got.count(502) == 1 and got.count(8888) == 1
    assert len(got) == 28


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
