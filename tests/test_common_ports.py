"""FIX 1 (Swayam 30 Nov "Send it now"; UNKNOWN-ENV-30N): the standard profile lists a curated set of common service ports
beyond nmap's top 1000, in five groups (SIEM/log agents and APIs, search/data clusters, container/orchestration,
management consoles and remote-access/sync services, AI/model servers). Each entry names its source. The list is general, never one network's.
It joins the ports stage's first extra call (the live hosts the site does not list fragile) and never the site-fragile
call, which is unchanged. The ports stage's own estimate (set when the stage starts, after discovery) bills it
through the same helper; no figure shown before Start includes ports (NEXT 272).
Synthetic RFC 5737 addresses only."""
from pathlib import Path

import pytest

import test_ports_site_fragile as tpsf
from scanengine import autofragile, common_ports, rules
from scanengine.engagement import ProfileError, load_profiles, validate_profile

CONFIG = Path(__file__).resolve().parents[1] / "config"
PROFILES = load_profiles(CONFIG / "profiles.yml")
RULESET = rules.load_layers(CONFIG / "rules.yml", None)
SIG = autofragile.signature_ports(RULESET)
COMMON = common_ports.ports()
NMAP_SERVICES = Path("/usr/share/nmap/nmap-services")


def nmap_top(n=1000):
    rows = []
    for line in NMAP_SERVICES.read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        name, spec, freq = line.split()[:3]
        port, proto = spec.split("/")
        if proto == "tcp":
            rows.append((float(freq), int(port)))
    rows.sort(reverse=True)
    return {p for _, p in rows[:n]}, {p: f for f, p in rows}


# --- the list itself -------------------------------------------------------------------------------------------------

def test_every_entry_names_its_port_group_service_and_source():
    assert COMMON and len(COMMON) == len(set(COMMON)) <= common_ports.MAX
    for e in common_ports.COMMON_PORTS:
        assert type(e.port) is int and 1 <= e.port <= 65535
        assert e.group in common_ports.GROUPS and e.service.strip() and e.source.strip()
        assert e.proto == "tcp"                     # the ports stage lists TCP only (514/udp: not here, see the module)


def test_every_group_has_ports():
    assert {e.group for e in common_ports.COMMON_PORTS} == set(common_ports.GROUPS)
    assert set(common_ports.GROUPS) == {"siem", "data", "containers", "management", "ai"}


@pytest.mark.skipif(not NMAP_SERVICES.is_file(), reason="nmap-services is not on this host")
def test_no_entry_is_more_common_than_the_last_of_nmaps_top_1000():
    """Ties with the 1000th port's frequency are allowed (nmap's order among ties is its own; a port listed twice costs
    one probe, never a missed one)."""
    top, freq = nmap_top()
    floor = min(freq[p] for p in top)
    for e in common_ports.COMMON_PORTS:
        assert freq.get(e.port, 0.0) <= floor, e


def test_no_entry_repeats_a_signature_port_or_the_profiles_own_extra_ports():
    assert not set(COMMON) & set(SIG)
    assert not set(COMMON) & set(PROFILES["standard"]["extra_ports"])


def test_the_list_is_general_and_carries_no_port_seen_only_on_one_network():
    # 8890 was open on one office host (run 20261130_120518) and is no product's documented default: not listed
    assert 8890 not in COMMON
    for e in common_ports.COMMON_PORTS:
        assert "office" not in e.source.lower() and "120518" not in e.source


@pytest.mark.parametrize("port, group", [(1514, "siem"), (1515, "siem"), (55000, "siem"), (8220, "siem"), (9997, "siem"),
                                         (9300, "data"), (27017, "data"), (6379, "data"), (9092, "data"),
                                         (2375, "containers"), (6443, "containers"), (10250, "containers"),
                                         (8834, "management"), (9443, "management"), (8501, "ai"), (19530, "ai"),
                                         (33060, "data"), (1716, "management"), (7680, "management"),
                                         (9993, "management")])                     # item 340
def test_the_list_holds_the_common_defaults_of_several_vendors(port, group):
    assert next(e.group for e in common_ports.COMMON_PORTS if e.port == port) == group


# item 340: each added port's source names its product's documented default
ADDED_340 = [(33060, "MySQL"), (1716, "KDE Connect"), (7680, "Delivery Optimization"), (9993, "ZeroTier")]


@pytest.mark.parametrize("port, product", ADDED_340)
def test_item_340_each_added_port_names_its_products_documented_default(port, product):
    e = next(e for e in common_ports.COMMON_PORTS if e.port == port)
    assert product in e.source and str(port) in e.source and product in e.service and e.nmap_freq == 0.0


@pytest.mark.parametrize("port", [8890, 5040])
def test_a_port_no_product_documents_as_its_default_is_not_listed(port):
    """8890: one office host only. 5040 (Windows CDPSvc): no product document names it its default (item 340)."""
    assert port not in COMMON


@pytest.mark.parametrize("path", ["scanengine/stages/ports.py", "config/profiles.yml"])
def test_the_count_the_docs_state_is_the_lists_length(path):
    text = (CONFIG.parent / path).read_text()
    assert f" {len(common_ports.COMMON_PORTS)} documented" in text and len(common_ports.COMMON_PORTS) == 42


# --- the profile -------------------------------------------------------------------------------------------------------

def test_standard_asks_for_the_common_ports_and_quick_and_full_do_not():
    assert PROFILES["standard"].get("common_ports") is True
    assert not PROFILES["quick"].get("common_ports") and not PROFILES["full"].get("common_ports")


@pytest.mark.parametrize("value", ["yes", "true", 1, [1514]])
def test_a_common_ports_value_that_is_not_true_or_false_is_a_profile_error(value):
    with pytest.raises(ProfileError, match="common_ports"):
        validate_profile("x", {"stages": [], "common_ports": value})


def test_common_ports_false_is_accepted():
    assert validate_profile("x", {"stages": [], "common_ports": False})["common_ports"] is False


# --- where the list goes -------------------------------------------------------------------------------------------------

def test_the_first_extra_call_lists_the_profiles_then_the_common_then_the_signature_ports():
    got = autofragile.extra_ports(PROFILES["standard"], (), RULESET, True)
    assert got == list(dict.fromkeys([*PROFILES["standard"]["extra_ports"], *COMMON, *SIG]))


def test_a_site_fragile_host_never_gets_the_common_ports():
    """The site-fragile call's list (own_extra_ports) is exactly today's: the profile's and the site's ports."""
    assert autofragile.own_extra_ports(PROFILES["standard"], (502,), True) == [*PROFILES["standard"]["extra_ports"], 502]


def test_a_broken_ruleset_lists_no_common_port(tmp_path):
    """Then one call covers every live address, the site-fragile ones too: only today's list (fail closed)."""
    (tmp_path / "rules.yml").write_text("fragile: [\n")
    got, why = autofragile.extra_ports_or_why(PROFILES["standard"], (), tmp_path, None, True)
    assert why and not set(got) & set(COMMON)


@pytest.mark.parametrize("name", ["quick", "full"])
def test_quick_and_full_get_no_common_port(name):
    assert not set(autofragile.extra_ports(PROFILES[name], (), RULESET, False)) & set(COMMON)


# --- the ports stage, through the fake tools (DQ1's fixture) ----------------------------------------------------------

A, B, C, D = tpsf.A, tpsf.B, tpsf.C, tpsf.D              # C and D: the site's fragile hosts
VENDORS = [(A, 1514), (A, 9300), (B, 6379), (B, 10250), (B, 2375), (C, 1514), (D, 27017)]   # Wazuh, OpenSearch, Redis,
                                                                                          # kubelet, Docker, MongoDB


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_common_ports_open_on_other_hosts_are_listed_and_never_on_site_fragile_ones(tmp_path, monkeypatch, naabu):
    monkeypatch.setattr(tpsf, "WORLD", [*tpsf.WORLD, *VENDORS])
    tpsf.setup(tmp_path)
    guard = tpsf.world_guard(tmp_path)
    result = tpsf.run(tmp_path, guard, PROFILES["standard"], naabu=naabu)
    table = tpsf.saved(tmp_path)
    assert {1514, 9300} <= set(table[A]) and {6379, 10250, 2375} <= set(table[B])
    assert 1514 not in table.get(C, []) and 27017 not in table.get(D, [])
    for tool, args in guard.calls:
        if set(tpsf.listed(args)) & set(COMMON):
            assert not {C, D} & set(tpsf.hosts_of(args)), (tool, args)
    assert result.state == "done"


# --- the ports stage's own estimate bills it ---------------------------------------------------------------------------------------

def test_the_estimate_bills_the_common_ports_on_every_live_host():
    from scanengine import estimate
    from scanengine.intensity import TODAY
    base = {"hosts": 100, "ports": 1000, "naabu": True}
    today = len(autofragile.own_extra_ports(PROFILES["standard"], (), True)) + len(SIG)
    now = len(autofragile.extra_ports(PROFILES["standard"], (), RULESET, True))
    assert now == today + len(COMMON)
    assert estimate.estimate("ports", {**base, "extra": now}, TODAY) > estimate.estimate("ports", {**base, "extra": today}, TODAY)


# --- item 340: the likely-roles labels a newly listed port can take away (labels only) ---------------------------------

def _likely(ports, vendor, macs):
    from scanengine import likely_roles
    table, errors = likely_roles.load(CONFIG / "likely-roles.yml")
    assert errors == []
    d = {"id": "192.0.2.50", "ips": ["192.0.2.50"], "macs": list(macs), "vendor": vendor, "role": "unknown", "fragile": False,
         "ports": [{"port": p, "proto": "tcp"} for p in ports]}
    likely_roles.assign([d], table, judged=True)
    return (d.get("role_likely") or {}).get("rule")


VMWARE = ((), "VMware, Inc.", ("00:50:56:11:22:33",), "vmware-guest")
PRIVATE_MAC = ((49152,), "Private MAC (randomized)", ("da:11:22:33:44:55",), "personal-private-mac")


@pytest.mark.parametrize("port", [p for p, _ in ADDED_340])
@pytest.mark.parametrize("ports, vendor, macs, rule", [VMWARE, PRIVATE_MAC], ids=["vmware-guest", "personal-private-mac"])
def test_item_340_a_newly_listed_port_that_answers_takes_the_ports_only_label_away(ports, vendor, macs, rule, port):
    """Spec 340 (v2 MF-3): standard now lists the port, so a device where it answers no longer fits the row's ports_only.
    A label only: role, fragile set and probe plan never read it (tests/test_next270_likely_roles.py)."""
    assert port in COMMON
    assert _likely(ports, vendor, macs) == rule
    assert _likely([*ports, port], vendor, macs) != rule


@pytest.mark.parametrize("port", [p for p, _ in ADDED_340])
@pytest.mark.parametrize("vendor, mac", [("Apple, Inc.", "00:11:22:33:44:55"), ("Private MAC (randomized)", "da:11:22:33:44:55")],
                         ids=["apple-card", "private-mac"])
def test_item_340_a_newly_listed_port_that_answers_takes_the_confirmed_apple_mobile_role_away(vendor, mac, port):
    """rules.yml:72/:74 (roles, ports_only [62078, 49152]): accepted, a label only (r1 review MINOR 2; no stage, guard or
    tier reads this role)."""
    import test_next332_apple_mobile as tam
    def role(ports):
        return tam._role(ports=ports, macs=(mac,), vendor=vendor)["role"]
    assert port in COMMON and role((62078, 49152)) == "apple-mobile"
    assert role((62078, 49152, port)) != "apple-mobile"


def test_item_340_pc_maker_keeps_its_label_with_7680_listed():
    assert 7680 in COMMON and _likely([445, 7680], "Dell Inc.", ("00:11:22:33:44:55",)) == "pc-maker"
