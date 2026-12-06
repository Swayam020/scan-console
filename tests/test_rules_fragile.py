"""The `fragile:` signature list in rules.yml (Z0 task Z2): its loader, its layering and its matcher.

A broken entry is reported in RuleSet.fragile_errors (and errors), never dropped silently; the
classifier refuses to run on any of them (tests/test_autofragile.py). A site may add signatures,
never disable, replace or shadow a built-in one."""
import json
from pathlib import Path

import pytest

from scanengine.rules import FRAGILE_CONDITIONS, fragile_hit, load, load_layers

CONFIG_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"
EXAMPLE_SITE_RULES = Path(__file__).resolve().parents[1] / "sites" / "example" / "rules.yml"

BUILTIN_IDS = ["printer-ports", "printer-maker", "camera-ports", "camera-maker", "ot-ics-ports",
               "ot-ics-melsec", "medical-ports", "medical-maker", "ot-maker", "hypervisor-esxi-auth", "hypervisor-esxi-slp", "hypervisor-vcenter",
               "hypervisor-proxmox", "bmc-maker", "power-maker", "voip-maker", "network-bgp",
               "network-maker", "embedded-ttl", "embedded-telnet", "embedded-unknown-maker"]


def write(tmp_path, name, doc) -> Path:
    f = tmp_path / name
    f.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    return f


def test_the_shipped_signatures_load_without_errors_and_all_are_built_in():
    rs = load(CONFIG_RULES)
    assert rs.errors == [] and rs.fragile_errors == []
    assert [s.id for s in rs.fragile] == BUILTIN_IDS
    assert all(s.builtin for s in rs.fragile)


def test_the_example_site_still_layers_without_errors():
    rs = load_layers(CONFIG_RULES, EXAMPLE_SITE_RULES)
    assert rs.errors == [] and rs.fragile_errors == []
    assert [s.id for s in rs.fragile] == BUILTIN_IDS


def test_no_udp_row_is_a_live_signature():
    """RZ-3: BACnet 47808/udp and IPMI 623/udp are not detectable until UDP exists."""
    for s in load(CONFIG_RULES).fragile:
        named = {p for k in ("ports_any", "ports_all", "ports_only") for p in s.when.get(k, [])}
        assert not named & {47808, 623}, s.id


def test_every_vendor_signature_is_written_on_link():
    for s in load(CONFIG_RULES).fragile:
        if {"vendor_regex", "vendor_not_regex"} & set(s.when):
            assert s.when.get("on_link") is True, s.id


# --- a broken entry, built-in or site, is an error -------------------------------------------------

GOOD = {"id": "ok-sig", "when": {"ports_any": [502]}}
BAD_ENTRIES = [
    ("not a mapping", "just text"),
    ("missing id", {"when": {"ports_any": [502]}}),
    ("empty id", {"id": "", "when": {"ports_any": [502]}}),
    ("id not a string", {"id": 7, "when": {"ports_any": [502]}}),
    ("missing when", {"id": "x"}),
    ("empty when", {"id": "x", "when": {}}),
    ("when not a mapping", {"id": "x", "when": [502]}),
    ("unknown key", {"id": "x", "when": {"ports_any": [502]}, "enabled": False}),
    ("unknown condition", {"id": "x", "when": {"bogus": 1}}),
    ("name before ports", {"id": "x", "when": {"name_regex": "PRN"}}),
    ("product before ports", {"id": "x", "when": {"product_regex": "JetDirect"}}),
    ("role before ports", {"id": "x", "when": {"role_in": ["printer"]}}),
    ("smb before ports", {"id": "x", "when": {"smbv1": "enabled"}}),
    ("tls before ports", {"id": "x", "when": {"tls_ids_any": ["SSLv3"]}}),
    ("ssh before ports", {"id": "x", "when": {"ssh_fail": "any"}}),
    ("wazuh before ports", {"id": "x", "when": {"wazuh": "absent"}}),
    ("vuln before ports", {"id": "x", "when": {"vuln_kev": True}}),
    ("bad port", {"id": "x", "when": {"ports_any": [70000]}}),
    ("port as text", {"id": "x", "when": {"ports_all": ["502"]}}),
    ("empty ports_only", {"id": "x", "when": {"ports_only": []}}),
    ("bad regex", {"id": "x", "when": {"on_link": True, "vendor_regex": "["}}),
    ("bad not-regex", {"id": "x", "when": {"on_link": True, "vendor_not_regex": "("}}),
    ("regex not text", {"id": "x", "when": {"on_link": True, "vendor_regex": 5}}),
    ("on_link not bool", {"id": "x", "when": {"on_link": "yes"}}),
    ("vendor off-link", {"id": "x", "when": {"on_link": False, "vendor_regex": "acme"}}),
    ("empty ports_none", {"id": "x", "when": {"ports_none": []}}),
    ("ports_none as text", {"id": "x", "when": {"ports_none": "135"}}),
    ("ttl family unknown", {"id": "x", "when": {"ttl_family": "printer"}}),
    ("ttl family empty", {"id": "x", "when": {"ttl_family": []}}),
    ("list_ports not bool", {"id": "x", "when": {"ports_any": [502]}, "list_ports": "no"}),
    # a blank id would be recorded as a blank signature, which a rebuild refuses (Z0 follow-up b)
    ("id blank", {"id": " ", "when": {"ports_any": [502]}}),
    ("id whitespace", {"id": "\t\n", "when": {"ports_any": [502]}}),
]


@pytest.mark.parametrize("why,entry", BAD_ENTRIES, ids=[b[0] for b in BAD_ENTRIES])
def test_a_broken_entry_is_a_fragile_error(tmp_path, why, entry):
    rs = load(write(tmp_path, "rules.yml", {"fragile": [GOOD, entry]}))
    assert len(rs.fragile_errors) == 1 and rs.fragile_errors[0].startswith("fragile[1]")
    assert rs.fragile_errors[0] in rs.errors          # shown where every rules problem is shown
    assert [s.id for s in rs.fragile] == ["ok-sig"]


@pytest.mark.parametrize("why,entry", BAD_ENTRIES, ids=[b[0] for b in BAD_ENTRIES])
def test_a_broken_site_entry_is_a_fragile_error(tmp_path, why, entry):
    site = write(tmp_path, "site.yml", {"fragile": [entry]})
    rs = load_layers(CONFIG_RULES, site)
    assert len(rs.fragile_errors) == 1 and rs.fragile_errors[0].startswith("site: fragile[0]")
    assert [s.id for s in rs.fragile] == BUILTIN_IDS


@pytest.mark.parametrize("value", ["off", {"printer-ports": False}, 5])
def test_a_fragile_key_that_is_not_a_list_is_an_error(tmp_path, value):
    assert load(write(tmp_path, "rules.yml", {"fragile": value})).fragile_errors
    assert load_layers(CONFIG_RULES, write(tmp_path, "s.yml", {"fragile": value})).fragile_errors


def test_a_duplicate_id_is_an_error(tmp_path):
    rs = load(write(tmp_path, "rules.yml", {"fragile": [GOOD, GOOD]}))
    assert len(rs.fragile_errors) == 1 and "duplicate" in rs.fragile_errors[0]


@pytest.mark.parametrize("text", ["- a\n- b\n", "just text\n"])
def test_a_site_file_that_is_not_a_mapping_is_a_fragile_error(tmp_path, text):
    """Its signatures, if it meant any, cannot be read: fail closed."""
    rs = load_layers(CONFIG_RULES, write(tmp_path, "site.yml", text))
    assert rs.fragile_errors and [s.id for s in rs.fragile] == BUILTIN_IDS


def test_a_default_file_that_is_not_a_mapping_is_a_fragile_error(tmp_path):
    assert load(write(tmp_path, "rules.yml", "- a\n")).fragile_errors


# --- the site layer adds, never removes ------------------------------------------------------------

def test_a_site_adds_signatures_after_the_built_in_ones(tmp_path):
    site = write(tmp_path, "site.yml", {"fragile": [{"id": "site-lab-plc", "when": {"ports_any": [8888]}}]})
    rs = load_layers(CONFIG_RULES, site)
    assert rs.fragile_errors == []
    assert [s.id for s in rs.fragile] == [*BUILTIN_IDS, "site-lab-plc"]
    assert rs.fragile[-1].builtin is False and all(s.builtin for s in rs.fragile[:-1])


def test_a_site_cannot_replace_a_built_in_signature(tmp_path):
    site = write(tmp_path, "site.yml", {"fragile": [{"id": "printer-ports", "when": {"ports_any": [1]}}]})
    rs = load_layers(CONFIG_RULES, site)
    assert len(rs.fragile_errors) == 1 and "built-in" in rs.fragile_errors[0]
    printer = [s for s in rs.fragile if s.id == "printer-ports"]
    assert len(printer) == 1 and printer[0].builtin and printer[0].when == {"ports_any": [9100, 515, 631]}


def test_a_site_cannot_disable_a_built_in_signature(tmp_path):
    site = write(tmp_path, "site.yml", {"disable": ["printer-ports"]})
    rs = load_layers(CONFIG_RULES, site)
    assert len(rs.fragile_errors) == 1 and "cannot be disabled" in rs.fragile_errors[0]
    assert [s.id for s in rs.fragile] == BUILTIN_IDS


def test_a_site_disable_that_is_not_a_list_is_a_fragile_error(tmp_path):
    """Unreadable: it might have named a signature."""
    rs = load_layers(CONFIG_RULES, write(tmp_path, "site.yml", {"disable": "printer-ports"}))
    assert rs.fragile_errors


def test_a_site_rule_disable_still_works_and_is_no_fragile_error(tmp_path):
    rs = load_layers(CONFIG_RULES, write(tmp_path, "site.yml", {"disable": ["vnc-exposed"]}))
    assert rs.fragile_errors == [] and "vnc-exposed" not in [r.id for r in rs.rules]


@pytest.mark.parametrize("key, value", [("on_link", True), ("ttl_family", "linux")])
def test_signature_conditions_are_not_role_or_rule_conditions(tmp_path, key, value):
    """on_link and ttl_family live in `fragile:` only (never a finding rule's). ports_only is also a role-rule condition
    since NEXT 332 (an iPhone's port shape; test_next332_apple_mobile.py), and vendor_not_regex since NEXT 494 r1 (the
    Hyper-V rule's network-maker exclusion, a string or a list of strings); both stay fragile conditions too."""
    rs = load(write(tmp_path, "rules.yml", {"roles": [{"role": "x", "when": {"ports_any": [80], key: value}}]}))
    assert rs.roles == [] and "unknown condition" in rs.errors[0]
    assert {"ports_only", "on_link", "ttl_family", "vendor_not_regex"} <= FRAGILE_CONDITIONS
    # the role rule's vendor_not_regex is accepted (string or list), and a fragile signature's is a single string only
    ok = load(write(tmp_path, "rules.yml", {"roles": [{"role": "x", "when": {"ports_any": [80], "vendor_not_regex": "x"}}]}))
    assert [r.role for r in ok.roles] == ["x"]
    ok_list = load(write(tmp_path, "rules.yml", {"roles": [{"role": "x", "when": {"ports_any": [80],
                                                                              "vendor_not_regex": ["x", "y"]}}]}))
    assert [r.role for r in ok_list.roles] == ["x"]
    bad = load(write(tmp_path, "rules.yml", {"fragile": [{"id": "x", "when": {"on_link": True,
                                                                              "vendor_not_regex": ["x", "y"]}}]}))
    assert bad.fragile == [] and "must be a string" in bad.fragile_errors[0]


# --- the matcher ---------------------------------------------------------------------------------

def dev(ports=(), macs=(), vendor="", families=(), unconfirmed=()):
    return {"id": "192.0.2.10", "ips": ["192.0.2.10"], "macs": list(macs), "vendor": vendor,
            "ttl_families": list(families),
            "ports": [{"port": p, "proto": "tcp", **({"unconfirmed": True} if p in unconfirmed else {})}
                      for p in (*ports, *unconfirmed)]}


def test_port_and_ttl_conditions_fire_on_every_host():
    assert fragile_hit(dev(ports=[502]), {"ports_any": [502]}) == "TCP 502 open"
    assert fragile_hit(dev(ports=[502], macs=["00:10:00:00:00:01"]), {"ports_any": [502]})
    assert fragile_hit(dev(families=["network-device"]), {"ttl_family": "network-device"})
    assert fragile_hit(dev(families=["network-device"], macs=["m"]), {"ttl_family": ["network-device"]})


def test_vendor_conditions_never_hold_off_link():
    """Off-link a host has no network card maker at all: neither form of the vendor test holds."""
    assert fragile_hit(dev(vendor=""), {"vendor_regex": ".*"}) is None
    assert fragile_hit(dev(vendor=""), {"vendor_not_regex": "dell"}) is None
    assert fragile_hit(dev(macs=["m"], vendor=""), {"vendor_regex": ".*"})
    assert fragile_hit(dev(macs=["m"], vendor=""), {"vendor_not_regex": "dell"})


def test_an_empty_vendor_on_link_is_an_unknown_maker():
    assert "unknown" in fragile_hit(dev(macs=["m"], vendor=""), {"vendor_not_regex": "(?i)dell"})
    assert fragile_hit(dev(macs=["m"], vendor="Dell Inc."), {"vendor_not_regex": "(?i)dell"}) is None


def test_ports_only_is_a_subset_and_holds_on_the_confirmed_or_the_full_set():
    when = {"ports_only": [80, 443], "ports_any": [80, 443]}
    assert fragile_hit(dev(ports=[80]), when)
    assert fragile_hit(dev(ports=[80, 22]), when) is None
    # the confirmed set alone matches; an unconfirmed 3389 does not stop it
    assert fragile_hit(dev(ports=[80], unconfirmed=[3389]), when)
    # only the full set matches: the one port is unconfirmed, and it counts
    assert fragile_hit(dev(unconfirmed=[80]), when)
    assert fragile_hit(dev(unconfirmed=[22]), when) is None


def test_ports_none_holds_on_the_confirmed_or_the_full_set():
    """RZ-9: an unconfirmed 135/3389 never removes a mark (the confirmed set lacks it)."""
    when = {"on_link": True, "vendor_regex": "Acme", "ports_none": [135, 3389]}
    on = {"macs": ["m"], "vendor": "Acme"}
    assert fragile_hit({**dev(ports=[445]), **on}, when)
    assert fragile_hit({**dev(ports=[445, 135]), **on}, when) is None
    assert fragile_hit({**dev(ports=[3389]), **on}, when) is None
    assert fragile_hit({**dev(ports=[445], unconfirmed=[135]), **on}, when)
    assert fragile_hit({**dev(unconfirmed=[3389]), **on}, when)
    assert "no confirmed TCP 135, 3389 open" in fragile_hit({**dev(ports=[445]), **on}, when)


def test_the_network_maker_row_carries_ports_none():
    sig = next(s for s in load(CONFIG_RULES).fragile if s.id == "network-maker")
    assert sig.when["ports_none"] == [135, 3389]


def test_ttl_unknown_fires_no_ttl_condition():
    assert fragile_hit(dev(ports=[23]), {"ttl_family": "unix-like", "ports_any": [23]}) is None
    assert fragile_hit(dev(), {"ttl_family": "network-device"}) is None


def test_the_reason_names_each_fact():
    why = fragile_hit(dev(ports=[23], families=["unix-like"]),
                      {"ttl_family": "unix-like", "ports_any": [23]})
    assert "TCP 23 open" in why and "unix-like" in why
    assert fragile_hit(dev(macs=["m"], vendor="Acme"), {"on_link": True, "vendor_regex": "Acme"}) \
        == "on the local network; network card maker 'Acme'"
    assert "unconfirmed" in fragile_hit(dev(unconfirmed=[502]), {"ports_any": [502]})
