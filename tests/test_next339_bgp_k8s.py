"""NEXT 339 (laptop full-port QA, 1 Dec; ui-4's design, pen-approved 1 Dec): Calico on a Kubernetes node opens BGP 179,
so `network-bgp` marked the node fragile and it got no version, web or TLS probe (an anonymous Kubernetes API on 6443 and
Prometheus on 9090 were missed). network-bgp now holds only when none of the Kubernetes API (6443), kubelet (10250) or etcd
(2379, 2380) ports is open: a router runs none of them. Everything else with 179 stays fragile: a Linux FRR/bird router
(22 + 179), 179 alone, a 179 node whose Kubernetes ports were filtered or not listed, and a node another signature marks.
9090 and the NodePorts are not in the list (NEXT 347). Adding ports_none changes no port list (signature_ports reads
ports_any / ports_all only). Only a confirmed TCP port takes the mark away (fix round, review 09e37174 MUST-FIX 1: ports_none
reads the confirmed ports in both of fragile_hit's views, RZ-9), never an unconfirmed or a UDP one.

Accepted edges (the pen's ruling on review 09e37174 MINOR 3): a host with 179 and one of the four open is not fragile unless
another signature holds: a SONiC switch with its kubelet on, on a card no maker list names (SONiC answers ping with TTL 64, so
embedded-ttl never fires), and a Linux router that runs or forwards one of the four. A site restores the mark with a site
signature {ports_any: [179]}. Pinned below as accepted behaviour, not as a goal.

Profiles: 179 is in nmap's top 100, so every profile lists it. The four Kubernetes ports are in no top-N list (nmap-services
frequency 0.0). `quick`, and `full` without naabu, list them only when the site's `ports: extra` names one; otherwise such a
node shows 179 without them and stays fragile.
`standard` lists them in its extra call (common_ports); `full` with naabu lists every port and has no extra call. Under
`standard`, classify judges each device as listed AND without every port the extra call sends (FIX 1 MUST-1). 179 is a
signature port, so it is in that call too and the second view has no 179: network-bgp cannot hold there either, and the
node is not fragile. Pinned through the pipeline's own call: should the second view ever keep 179, these tests go red.
That is an exception to FIX 1 MUST-1 ("no extra-call port takes a mark away"), for network-bgp's ports_none only: an
invariant test below fails if any other built-in signature's ports_none names a port only an extra call lists.
Synthetic RFC 5737 addresses; made-up OUIs."""
import json

import pytest
import yaml

import test_autofragile as ta
from scanengine import autofragile, common_ports, hvread
from scanengine.rules import load, load_layers
from test_l98_js_modules_parse import needs_node

K8S = [6443, 10250, 2379, 2380]
IP = "192.0.2.10"


def entry(tmp_path, ports, mac_="", family="unix-like", extra_only=(), rules=None, oui=None):
    ta.write_run(tmp_path, [{"ip": IP, "mac": mac_, "family": family}], {IP: ports})
    return autofragile.classify(tmp_path, oui or ta.OUI, ta.SCOPE, rules or ta.RULES, extra_only=extra_only).get(IP)


def standard_only():
    """The extra-call ports the pipeline strips under `standard` with naabu (pipeline._classified_with)."""
    return autofragile.extra_ports(ta.PROFILES["standard"], (), ta.RULES, True)


def bgp():
    return next(s for s in ta.RULES.fragile if s.id == "network-bgp")


def test_the_network_bgp_row_is_exactly_179_without_the_kubernetes_ports():
    assert bgp().when == {"ports_any": [179], "ports_none": K8S} and bgp().builtin and bgp().list_ports


# --- a Kubernetes node is not a router -------------------------------------------------------------------------------

@pytest.mark.parametrize("k8s", K8S)
@pytest.mark.parametrize("mac_", ["", ta.mac("intel")], ids=["off-link", "on-link"])
def test_179_with_a_kubernetes_port_is_not_fragile(tmp_path, k8s, mac_):
    assert entry(tmp_path, [179, k8s], mac_=mac_) is None


@pytest.mark.parametrize("k8s", K8S)
def test_a_node_with_ssh_too_is_not_fragile(tmp_path, k8s):
    assert entry(tmp_path, [22, 179, k8s]) is None


# --- every other 179 stays fragile (fail-safe) -----------------------------------------------------------------------

@pytest.mark.parametrize("ports", [[179, 22], [179], [179, 22, 80, 443], [179, 9090], [179, 30080]],
                         ids=["frr-bird-router", "179-alone", "router-web-ui", "9090-is-not-k8s", "nodeport-is-not-k8s"])
def test_every_other_179_host_stays_fragile_through_network_bgp(tmp_path, ports):
    got = entry(tmp_path, ports)
    assert got is not None and got["signature"] == "network-bgp" and got["signatures"] == ["network-bgp"]
    assert got["why"] == "TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open"


WHY = "TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open"


@pytest.mark.parametrize("listing", [(), "standard"], ids=["no-extra-call", "standard"])
@pytest.mark.parametrize("k8s", K8S)
def test_an_unconfirmed_kubernetes_port_never_removes_the_mark(tmp_path, k8s, listing):
    got = entry(tmp_path, [179, ("u", k8s)], extra_only=standard_only() if listing else ())
    assert got is not None and got["signature"] == "network-bgp"
    assert got["why"] == WHY                                                           # the confirmed view matched


@pytest.mark.parametrize("listing", [(), "standard"], ids=["no-extra-call", "standard"])
@pytest.mark.parametrize("shape", ["both", "both-with-22"])
@pytest.mark.parametrize("k8s", K8S)
def test_179_and_the_kubernetes_port_both_unconfirmed_stay_fragile(tmp_path, k8s, shape, listing):
    """Review 09e37174 MUST-FIX 1 (probe F4c): a failed confirmation group marks every port of the address unconfirmed
    (stages/ports.py), so this is the usual unconfirmed shape. The confirmed view has no 179; the full view has it (an
    unconfirmed port counts), and its ports_none reads the confirmed ports only, where no Kubernetes port is."""
    ports = [("u", 179), ("u", k8s)] if shape == "both" else [22, ("u", 179), ("u", k8s)]
    got = entry(tmp_path, ports, extra_only=standard_only() if listing else ())
    assert got is not None and got["signature"] == "network-bgp"
    assert got["why"] == WHY + " (an unconfirmed port counts)"


@pytest.mark.parametrize("k8s", K8S)
def test_a_confirmed_kubernetes_port_with_an_unconfirmed_179_is_not_fragile(tmp_path, k8s):
    """Probe F4b: the confirmed view has no 179, so network-bgp fails there; the full view has 179 (it counts, unconfirmed)
    and a CONFIRMED Kubernetes port, which is the evidence the rule takes: not fragile. Only a confirmed port takes the
    mark away, and this one is confirmed."""
    assert entry(tmp_path, [22, ("u", 179), k8s]) is None
    assert entry(tmp_path, [("u", 179), k8s], extra_only=standard_only()) is None


@pytest.mark.parametrize("listing", [(), "standard"], ids=["no-extra-call", "standard"])
def test_two_addresses_of_one_device_an_unconfirmed_pair_on_one_keeps_both_fragile(tmp_path, listing):
    """Probe F4d: one MAC, 192.0.2.10 with 179 and 10250 both unconfirmed (a failed group), 192.0.2.11 with 22/80/443
    confirmed. inventory merges them into one device; before the fix neither address was fragile, and .11's confirmed
    ports reached -sV, web, TLS and SSH."""
    other = "192.0.2.11"
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac("intel"), "family": "unix-like"},
                            {"ip": other, "mac": ta.mac("intel"), "family": "unix-like"}],
                 {IP: [("u", 179), ("u", 10250)], other: [22, 80, 443]})
    got = autofragile.classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=standard_only() if listing else ())
    assert set(got) == {IP, other}
    assert all(got[ip]["signature"] == "network-bgp" for ip in (IP, other))


@pytest.mark.parametrize("k8s", K8S[:2])
def test_a_udp_kubernetes_port_never_removes_the_mark(tmp_path, k8s):
    """Review 09e37174 NIT 7 (probe F5): signatures read TCP only (rules._tcp_open; RZ-3), so a UDP 6443 or 10250, once a
    UDP pass exists, takes nothing away."""
    ta.write_run(tmp_path, [{"ip": IP, "mac": "", "family": "unix-like"}], {IP: [22, 179]})
    table = json.loads((tmp_path / "ports.json").read_text())
    table[IP].append({**table[IP][0], "port": k8s, "proto": "udp"})
    (tmp_path / "ports.json").write_text(json.dumps(table))
    got = autofragile.classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=()).get(IP)
    assert got is not None and got["signature"] == "network-bgp" and got["why"] == WHY


def test_179_with_a_kubernetes_port_and_a_network_makers_card_stays_fragile_through_network_maker(tmp_path):
    got = entry(tmp_path, [179, 6443], mac_=ta.mac("ubiquiti"))
    assert got is not None and got["signature"] == "network-maker" and "network-bgp" not in got["signatures"]


def test_179_with_a_kubernetes_port_and_a_routers_ttl_stays_fragile_through_embedded_ttl(tmp_path):
    got = entry(tmp_path, [179, 6443], family="network-device")
    assert got is not None and got["signature"] == "embedded-ttl" and "network-bgp" not in got["signatures"]


def test_the_sonic_switch_edge_stays_fragile_only_through_network_maker(tmp_path):
    """The accepted edge (rules.yml comment): a white-box SONiC switch with its kubelet on (10250 + 179) loses network-bgp
    and is fragile only when network-maker names its card's maker. SONiC answers ping with TTL 64, so embedded-ttl never
    holds for it."""
    assert entry(tmp_path, [22, 179, 10250], mac_=ta.mac("acme-switch")) is None      # a maker no list names: not fragile
    assert entry(tmp_path, [22, 179, 10250], mac_=ta.mac("ubiquiti"))["signature"] == "network-maker"


def test_a_router_answering_with_ttl_255_stays_fragile_through_embedded_ttl(tmp_path):
    assert entry(tmp_path, [22, 179, 10250], family="network-device")["signature"] == "embedded-ttl"


# --- accepted edges (pen ruling, review 09e37174 MINOR 3): pinned as they are -------------------------------------------

SONIC_OUI = {**ta.OUI, "0020A1": "Mellanox Technologies, Inc.", "0020A2": "Celestica Inc."}


@pytest.mark.parametrize("listing", [(), "standard"], ids=["no-extra-call", "standard"])
@pytest.mark.parametrize("mac_", ["00:20:a1:00:00:01", "00:20:a2:00:00:01"], ids=["mellanox", "celestica"])
def test_f3_sonic_with_its_kubelet_on_a_card_no_list_names_is_not_fragile(tmp_path, mac_, listing):
    """Accepted: network-maker lists Edgecore/Accton, Arista, Cisco and Juniper, not these; TTL 64 is not a router's."""
    assert entry(tmp_path, [22, 179, 10250], mac_=mac_, oui=SONIC_OUI,
                 extra_only=standard_only() if listing else ()) is None


def test_f3_sonic_on_a_dell_card(tmp_path):
    """bmc-maker's ports_only leaves out 179 and 10250, so with no extra call (full with naabu) the Dell switch is not
    fragile. Under `standard` both are extra-call ports, and FIX 1's view without them leaves 22 alone: bmc-maker holds."""
    assert entry(tmp_path, [22, 179, 10250], mac_=ta.mac("dell")) is None
    got = entry(tmp_path, [22, 179, 10250], mac_=ta.mac("dell"), extra_only=standard_only())
    assert got["signature"] == "bmc-maker" and got["why"].endswith("(judged without the extra-call ports 179, 10250)")


@pytest.mark.parametrize("k8s", K8S)
def test_f2_a_linux_router_running_or_forwarding_a_kubernetes_port_is_not_fragile(tmp_path, k8s):
    """Accepted: an off-link FRR/BIRD router (TTL 64) with one of the four open looks like a Kubernetes node."""
    assert entry(tmp_path, [22, 179, k8s]) is None
    assert entry(tmp_path, [22, 179, k8s], extra_only=standard_only()) is None


def test_f7_quick_with_a_site_extra_naming_one_of_the_four_spares_the_host(tmp_path):
    """Accepted: `quick` lists 6443 when the site's `ports: extra` names it, and the host is judged on it."""
    only = autofragile.extra_ports(ta.PROFILES["quick"], (6443,), ta.RULES, True)
    assert 6443 in only and 6443 in autofragile.extra_call_only_ports(ta.PROFILES["quick"], (6443,), True)
    assert entry(tmp_path, [22, 179, 6443], extra_only=only) is None


@pytest.mark.parametrize("listing", [(), "standard"], ids=["no-extra-call", "standard"])
def test_a_site_signature_on_179_restores_the_mark(tmp_path, listing):
    site = tmp_path / "site-rules.yml"
    site.write_text(json.dumps({"fragile": [{"id": "site-bgp", "when": {"ports_any": [179]}}]}))
    rules = load_layers(ta.CONFIG_RULES, site)
    assert not rules.fragile_errors
    got = entry(tmp_path, [22, 179, 6443], rules=rules, extra_only=standard_only() if listing else ())
    assert got is not None and got["signature"] == "site-bgp" and got["why"] == "TCP 179 open"


# --- the FIX 1 exception stays narrow (review 09e37174 MUST-FIX 2) -------------------------------------------------------

@pytest.mark.parametrize("naabu", [True, False])
@pytest.mark.parametrize("profile", sorted(ta.PROFILES))
def test_only_network_bgps_kubernetes_ports_are_ports_none_ports_an_extra_call_alone_lists(profile, naabu):
    """FIX 1 MUST-1: no port only an extra call lists (signature ports included) takes a mark away. NEXT 339 makes one
    exception, network-bgp's four ports. Any other built-in ports_none port that only an extra call lists would be a silent
    fail-open: this goes red. Conservative: a top-101..1000 port under standard is flagged too (none is today)."""
    only = set(autofragile.extra_ports(ta.PROFILES[profile], (), ta.RULES, naabu)) - ta.NMAP_TOP_100
    got = {(s.id, p) for s in ta.RULES.fragile if s.builtin for p in s.when.get("ports_none", []) if p in only}
    allowed = {("network-bgp", p) for p in K8S}
    assert got <= allowed
    if profile == "standard":
        assert got == allowed


def test_every_other_builtin_ports_none_port_is_in_the_top_100():
    """A site's `ports: extra` can list any port, so outside nmap's top 100 (which every profile's main call lists)
    only network-bgp's four may be a ports_none port (NEXT 339, decisions-log)."""
    got = {(s.id, p) for s in ta.RULES.fragile if s.builtin
           for p in s.when.get("ports_none", []) if p not in ta.NMAP_TOP_100}
    assert got <= {("network-bgp", p) for p in K8S}


# --- a second-order effect: the hypervisor read (review 09e37174 MINOR 5) ------------------------------------------------

@pytest.mark.parametrize("ports, sig", [([22, 179, 6443, 8006], "hypervisor-proxmox"),
                                        ([179, 10250, 902, 443], "hypervisor-esxi-auth"),
                                        ([179, 2379, 5480], "hypervisor-vcenter")])
def test_179_with_a_kubernetes_port_and_a_hypervisor_signature_now_qualifies_for_the_hypervisor_read(tmp_path, ports, sig):
    """judged_devices' `signatures` is what guard.hv_plan and pipeline `readable` read: a device is a candidate only when
    every signature is a hypervisor one. Without network-bgp in the list, such a device now is (the read still needs the
    site's hypervisor_read: true and reads confirmed ports only)."""
    ta.write_run(tmp_path, [{"ip": IP, "mac": "", "family": "unix-like"}], {IP: ports})
    [(ips, got)] = autofragile.judged_devices(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=standard_only())
    assert ips == (IP,) and got["signatures"] == [sig]
    assert all(s in hvread.HYPERVISOR_SIGNATURES for s in autofragile.recorded_signatures(got))
    ta.write_run(tmp_path, [{"ip": IP, "mac": "", "family": "unix-like"}], {IP: [p for p in ports if p not in K8S]})
    [(_, before)] = autofragile.judged_devices(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=standard_only())
    assert "network-bgp" in before["signatures"]                        # without the Kubernetes port: no read, as before


# --- no port list changes ---------------------------------------------------------------------------------------------

def _without_the_edit(tmp_path):
    """config/rules.yml as it was before NEXT 339: network-bgp with ports_any [179] alone."""
    doc = yaml.safe_load(ta.CONFIG_RULES.read_text())
    row = next(s for s in doc["fragile"] if s["id"] == "network-bgp")
    assert row["when"].pop("ports_none") == K8S
    path = tmp_path / "rules-before.yml"
    path.write_text(json.dumps(doc))
    return load(path)


def test_signature_ports_are_unchanged_by_the_edit(tmp_path):
    before = _without_the_edit(tmp_path)
    assert not before.fragile_errors
    assert autofragile.signature_ports(ta.RULES) == autofragile.signature_ports(before)
    assert set(autofragile.signature_ports(ta.RULES)) == ta.SIGNATURE_PORTS and not set(K8S) & ta.SIGNATURE_PORTS


@pytest.mark.parametrize("profile", ["quick", "standard", "full"])
@pytest.mark.parametrize("naabu", [True, False])
def test_every_profiles_extra_list_is_unchanged_by_the_edit(tmp_path, profile, naabu):
    before = _without_the_edit(tmp_path)
    prof = ta.PROFILES[profile]
    assert autofragile.extra_ports(prof, (), ta.RULES, naabu) == autofragile.extra_ports(prof, (), before, naabu)


# --- which profiles list the Kubernetes ports, and what classify then does ---------------------------------------------

def test_179_is_in_every_profile_and_the_kubernetes_ports_in_no_top_n_list():
    assert 179 in ta.NMAP_TOP_100 and not set(K8S) & ta.NMAP_TOP_100
    freq = {e.port: e.nmap_freq for e in common_ports.COMMON_PORTS}
    assert all(freq[p] == 0.0 for p in K8S)          # listed by common_ports only because no top-1000 list has them


def test_quick_and_full_without_naabu_list_them_only_through_a_site_extra(tmp_path):
    for profile, naabu in (("quick", True), ("quick", False), ("full", False)):
        assert not set(K8S) & set(autofragile.extra_ports(ta.PROFILES[profile], (), ta.RULES, naabu))
    got = entry(tmp_path, [22, 179])                  # what such a scan of a Kubernetes node sees
    assert got is not None and got["signature"] == "network-bgp"


@pytest.mark.parametrize("k8s", K8S)
def test_standard_lists_them_in_the_extra_call_and_the_node_is_not_fragile(tmp_path, k8s):
    """The listed view has the Kubernetes port open; the view without the extra call's ports has no 179 either (179 is a
    signature port, so the extra call sends it), so network-bgp holds in neither view."""
    only = autofragile.extra_ports(ta.PROFILES["standard"], (), ta.RULES, True)
    assert k8s in only and 179 in only
    assert entry(tmp_path, [22, 179, k8s], extra_only=only) is None
    got = entry(tmp_path, [22, 179], extra_only=only)            # a router under standard: still marked
    assert got is not None and got["signature"] == "network-bgp" and "without the extra-call ports" not in got["why"]


def test_the_pipelines_standard_classify_spares_the_node_and_keeps_the_router(tmp_path):
    from dataclasses import replace
    from helpers import FakeGuard, make_ctx, tool_infos
    from scanengine import pipeline
    from scanengine.engagement import load_profiles
    node, router = "192.0.2.10", "192.0.2.11"
    ta.write_run(tmp_path, [{"ip": node, "mac": "", "family": "unix-like"}, {"ip": router, "mac": "", "family": "unix-like"}],
                 {node: [22, 179, 6443, 10250], router: [22, 179]})
    standard = load_profiles(ta.CONFIG_RULES.parent / "profiles.yml")["standard"]
    ctx = replace(make_ctx(tmp_path, guard=FakeGuard(tmp_path), profile=standard, tools=tool_infos("nmap", "naabu")),
                  config_dir=ta.CONFIG_RULES.parent)
    found, why = pipeline._classified(ctx, ta.OUI)
    assert why is None and set(found) == {router} and found[router]["signature"] == "network-bgp"


@pytest.mark.parametrize("k8s", K8S)
def test_full_with_naabu_has_no_extra_call_so_the_node_is_not_fragile(tmp_path, k8s):
    only = autofragile.extra_ports(ta.PROFILES["full"], (), ta.RULES, True)
    assert only == []
    assert entry(tmp_path, [22, 179, k8s], extra_only=only) is None


# --- the words still say router, BGP, 179 ----------------------------------------------------------------------------

@needs_node
def test_the_console_words_for_the_new_why_still_name_179():
    from test_ui_settings_fragile_why_node import _why
    got = _why([["network-bgp", "TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open"],
                ["network-bgp", "TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open (an unconfirmed port counts)"]])
    assert got[0] == {"type": "Likely router", "why": "Routing port open, BGP (TCP 179)", "fallback": False}
    assert got[1]["why"] == "Routing port open, BGP (TCP 179; a port not confirmed)"
