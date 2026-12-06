"""NEXT 315 (pen 1 Dec): plain "Cisco Systems" and NETGEAR cards with SSH read `network-device`, but never when the box also
answers on a server port: a Cisco UCS server or a ReadyNAS must not drop out of "server without an agent". Role rules get the
`ports_none` condition (until now only fragile signatures had it), and a second network-device rule, directly after NEXT 308's
and before `linux`, names the two makers with port 22 and none of the server ports 111, 2049, 3306, 5432, 1433, 6379, 27017
and 445. NEXT 308's own rule is unchanged.

Design choices (named for the pen):
- `ports_none` is a role-rule condition only: a finding rule refuses it, because a finding's unconfirmed-port marking reads
  only positive port conditions (rules._unconfirmed_ports).
- The full port set chooses the role, unconfirmed ports included, as for every role rule: an unconfirmed server port keeps the
  box `linux` (the side that never hides a server), with `role_confirmed` network-device and the blocking port marked.
- A port of any protocol counts (an NFS or rpcbind answer over UDP is a server too).
- The console's Stop-in-versions hold does not cover it (feedview SAFE_CONDITIONS): ports are never held.
- The Unclassified page offers network-device only where pasting the rule would give the device that role.
Vendor strings are the IEEE registry's own spellings; addresses RFC 5737."""
import pytest

from scanengine import unclassified
from scanengine.rules import assign_roles, evaluate, load, load_layers, matches
from test_rules import CONFIG_RULES, device, rules_file

SERVER_PORTS = [111, 2049, 3306, 5432, 1433, 6379, 27017, 445]


def _dev(vendor, ports=(22,), unconfirmed=(), udp=(), **kw):
    d = device("192.0.2.60", ports=ports, vendor=vendor, **kw)
    for p in d["ports"]:
        if p["port"] in unconfirmed:
            p["unconfirmed"] = True
    d["ports"] += [{"port": p, "proto": "udp", "service": "", "product": ""} for p in udp]
    return d


def _role(vendor, ports=(22,), **kw):
    d = _dev(vendor, ports, **kw)
    assign_roles([d], load(CONFIG_RULES).roles)
    return d["role"]


# --- the pen's three pins -------------------------------------------------------------------

def test_pin_a_ucs_like_cisco_with_ssh_and_rpcbind_stays_linux():
    assert _role("Cisco Systems, Inc", (22, 111)) == "linux"


def test_pin_a_cisco_with_ssh_only_is_network_gear():
    assert _role("Cisco Systems, Inc") == "network-device"


def test_pin_a_readynas_like_netgear_with_ssh_and_nfs_stays_linux():
    assert _role("NETGEAR", (22, 2049)) == "linux"


# --- the rest of the rule --------------------------------------------------------------------

@pytest.mark.parametrize("vendor", ["Cisco Systems, Inc", "Cisco Systems Inc", "NETGEAR"])
def test_both_makers_in_every_registry_spelling_read_network_gear_on_ssh_alone(vendor):
    assert _role(vendor) == "network-device"


@pytest.mark.parametrize("port", SERVER_PORTS)
@pytest.mark.parametrize("vendor", ["Cisco Systems, Inc", "NETGEAR"])
def test_any_server_port_keeps_them_off_network_gear(vendor, port):
    assert _role(vendor, (22, port)) == ("windows" if port == 445 else "linux")


@pytest.mark.parametrize("vendor", ["Cisco SPVTG", "Cisco-Linksys, LLC", "Intel Corporate", ""])
def test_other_cisco_registrants_and_others_stay_linux(vendor):
    assert _role(vendor) == "linux"


def test_nothing_else_moves_for_the_two_makers():
    assert _role("NETGEAR", (5060,)) == "unknown"
    assert _role("NETGEAR", ()) == "unknown"
    assert _role("Cisco Systems, Inc", (22, 554)) == "camera"
    assert _role("Cisco Systems, Inc", (22, 3389)) == "windows"
    assert _role("Cisco Systems, Inc", (22,), netbios="BASTION-01") == "jump-server"


def test_308s_makers_are_unchanged_by_the_server_ports():
    """NEXT 308's rule has no ports_none: a Palo Alto with 22 and 3306 still reads network gear, as on main."""
    assert _role("Palo Alto Networks", (22, 3306)) == "network-device"


def test_the_rules_sit_before_the_hyperv_windows_rule_and_linux_and_308s_is_unchanged():
    rs = load(CONFIG_RULES).roles
    nd = [i for i, r in enumerate(rs) if r.role == "network-device"]
    # NEXT 494 r1: the Hyper-V windows rule is between the network-device rules and linux, so a network-maker + SSH box
    # keeps its network-device role (the tier role, tiers.py:280-302) exactly as on base
    assert len(nd) == 2 and nd[1] == nd[0] + 1
    assert rs[nd[1] + 1].role == "windows" and rs[nd[1] + 1].when["ports_all"] == [135, 2179]
    assert rs[nd[1] + 2].role == "linux"
    first, second = rs[nd[0]].when, rs[nd[1]].when
    assert set(first) == {"vendor_regex", "ports_any"}
    assert set(second) == {"vendor_regex", "ports_any", "ports_none"}
    assert second["ports_any"] == [22] and second["ports_none"] == SERVER_PORTS
    assert second["vendor_regex"] == r"(?i)\b(cisco systems|netgear)\b"


def test_a_udp_server_port_counts():
    assert _role("NETGEAR", (22,), udp=(2049,)) == "linux"


def test_an_unconfirmed_server_port_keeps_linux_and_marks_that_port():
    d = _dev("Cisco Systems, Inc", (22, 111), unconfirmed=(111,))
    assign_roles([d], load(CONFIG_RULES).roles)
    assert (d["role"], d.get("role_confirmed"), d.get("role_unconfirmed_ports")) == ("linux", "network-device", [111])


def test_only_the_blocking_unconfirmed_port_is_marked():
    """Not every unconfirmed port the device has (assign_roles' fallback): the one the passed-over rule refused."""
    d = _dev("NETGEAR", (22, 80, 2049), unconfirmed=(80, 2049))
    assign_roles([d], load(CONFIG_RULES).roles)
    assert (d["role"], d.get("role_confirmed"), d.get("role_unconfirmed_ports")) == ("linux", "network-device", [2049])


def test_a_ports_none_port_of_a_rule_after_the_chosen_one_is_not_marked():
    """Review 445296d0 SHOULD-1: windows rests on the unconfirmed 3389 alone; the network-device rule comes after it, so its
    server port played no part in the choice."""
    d = _dev("Cisco Systems, Inc", (22, 111, 3389), unconfirmed=(111, 3389))
    assign_roles([d], load(CONFIG_RULES).roles)
    assert (d["role"], d.get("role_confirmed"), d.get("role_unconfirmed_ports")) == ("windows", "network-device", [3389])


def test_an_unconfirmed_ssh_port_is_marked_as_for_linux():
    d = _dev("Cisco Systems, Inc", (22, 80), unconfirmed=(22,))
    assign_roles([d], load(CONFIG_RULES).roles)
    assert (d["role"], d.get("role_confirmed"), d.get("role_unconfirmed_ports")) == ("network-device", "unknown", [22])


def test_no_server_agent_finding_on_a_cisco_switch_but_still_on_a_ucs():
    stale = {"name": "old-agent", "status": "disconnected"}
    rs = load(CONFIG_RULES)

    def found(ports):
        d = _dev("Cisco Systems, Inc", ports, wazuh=stale)
        assign_roles([d], rs.roles)
        return {f["rule"] for f in evaluate([d], rs.rules)}
    assert "agent-not-reporting" not in found((22,))
    assert "agent-not-reporting" in found((22, 111))


# --- the condition --------------------------------------------------------------------------

def test_matches_reads_ports_none():
    assert matches(_dev("x", (22,)), {"ports_none": [111]})
    assert not matches(_dev("x", (22, 111)), {"ports_none": [111]})


@pytest.mark.parametrize("bad", ["[]", "111", "['111']", "[70000]"])
def test_a_bad_ports_none_is_refused(tmp_path, bad):
    rs = load(rules_file(tmp_path, "r.yml", f"roles:\n  - role: x\n    when: {{ports_any: [22], ports_none: {bad}}}\n"))
    assert rs.roles == [] and "ports_none" in rs.errors[0]


def test_a_finding_rule_refuses_ports_none(tmp_path):
    rs = load(rules_file(tmp_path, "r.yml", "rules:\n  - id: r1\n    severity: low\n    title: t\n"
                                           "    when: {ports_any: [22], ports_none: [111]}\n    action: a\n"))
    assert rs.rules == [] and "ports_none" in rs.errors[0] and "role" in rs.errors[0]


def test_a_site_role_rule_may_use_it(tmp_path):
    site = rules_file(tmp_path, "site.yml", "roles:\n  - role: printer\n    when: {ports_any: [22], ports_none: [80]}\n")
    d = _dev("Intel Corporate", (22,))
    assign_roles([d], load_layers(CONFIG_RULES, site).roles)
    assert d["role"] == "printer"


def test_the_console_does_not_hold_it_in_a_stop():
    from app import feedview
    assert "ports_none" in feedview.SAFE_CONDITIONS and "ports_none" not in feedview.HELD_CONDITIONS


# --- the Unclassified page ------------------------------------------------------------------

def _offers(vendor, ports, role):
    d = _dev(vendor, ports)
    d["role"] = role
    return [s["role"] for s in unclassified.suggest(d, load(CONFIG_RULES).roles)]


def test_unclassified_never_offers_network_gear_to_a_box_with_a_server_port():
    assert "network-device" not in _offers("Cisco Systems, Inc", (22, 111), "linux")
    assert "network-device" not in _offers("NETGEAR", (22, 2049), "linux")
    assert "network-device" not in _offers("Cisco Systems, Inc", (22, 445), "windows")    # 445 is one of them too
    assert "network-device" in _offers("Cisco Systems, Inc", (22,), "linux")              # a site said linux: it may differ
