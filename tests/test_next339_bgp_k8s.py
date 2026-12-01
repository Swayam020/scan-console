"""NEXT 339 (laptop full-port QA, 1 Dec; ui-4's design, pen-approved 1 Dec): Calico on a Kubernetes node opens BGP 179,
so `network-bgp` marked the node fragile and it got no version, web or TLS probe (an anonymous Kubernetes API on 6443 and
Prometheus on 9090 were missed). network-bgp now holds only when none of the Kubernetes API (6443), kubelet (10250) or etcd
(2379, 2380) ports is open: a router runs none of them. Everything else with 179 stays fragile: a Linux FRR/bird router
(22 + 179), 179 alone, a 179 node whose Kubernetes ports were filtered or not listed, and a node another signature marks.
9090 and the NodePorts are not in the list (NEXT 347). Adding ports_none changes no port list (signature_ports reads
ports_any / ports_all only).

Profiles: 179 is in nmap's top 100, so every profile lists it. The four Kubernetes ports are in no top-N list (nmap-services
frequency 0.0). `quick`, and `full` without naabu, never list them: such a node shows 179 without them and stays fragile.
`standard` lists them in its extra call (common_ports); `full` with naabu lists every port and has no extra call. Under
`standard`, classify judges each device as listed AND without every port the extra call sends (FIX 1 MUST-1). 179 is a
signature port, so it is in that call too and the second view has no 179: network-bgp cannot hold there either, and the
node is not fragile. Pinned through the pipeline's own call: should the second view ever keep 179, these tests go red.
Synthetic RFC 5737 addresses; made-up OUIs."""
import json

import pytest
import yaml

import test_autofragile as ta
from scanengine import autofragile, common_ports
from scanengine.rules import load
from test_l98_js_modules_parse import needs_node

K8S = [6443, 10250, 2379, 2380]
IP = "192.0.2.10"


def entry(tmp_path, ports, mac_="", family="unix-like", extra_only=()):
    ta.write_run(tmp_path, [{"ip": IP, "mac": mac_, "family": family}], {IP: ports})
    return autofragile.classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=extra_only).get(IP)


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
    assert got["why"] == "TCP 179 open; no TCP 6443, 10250, 2379, 2380 open"


@pytest.mark.parametrize("k8s", K8S)
def test_an_unconfirmed_kubernetes_port_never_removes_the_mark(tmp_path, k8s):
    got = entry(tmp_path, [179, ("u", k8s)])
    assert got is not None and got["signature"] == "network-bgp"
    assert got["why"] == "TCP 179 open; no TCP 6443, 10250, 2379, 2380 open"        # the confirmed view matched


def test_179_with_a_kubernetes_port_and_a_network_makers_card_stays_fragile_through_network_maker(tmp_path):
    got = entry(tmp_path, [179, 6443], mac_=ta.mac("ubiquiti"))
    assert got is not None and got["signature"] == "network-maker" and "network-bgp" not in got["signatures"]


def test_179_with_a_kubernetes_port_and_a_routers_ttl_stays_fragile_through_embedded_ttl(tmp_path):
    got = entry(tmp_path, [179, 6443], family="network-device")
    assert got is not None and got["signature"] == "embedded-ttl" and "network-bgp" not in got["signatures"]


def test_the_sonic_switch_edge_stays_fragile_only_through_another_signature(tmp_path):
    """The accepted edge (rules.yml comment): a white-box SONiC switch with its kubelet on (10250 + 179) loses network-bgp
    and is fragile only through network-maker (its card's maker) or embedded-ttl (its ping TTL)."""
    assert entry(tmp_path, [22, 179, 10250], mac_=ta.mac("acme-switch")) is None      # a maker no list names: not fragile
    assert entry(tmp_path, [22, 179, 10250], mac_=ta.mac("ubiquiti"))["signature"] == "network-maker"
    assert entry(tmp_path, [22, 179, 10250], family="network-device")["signature"] == "embedded-ttl"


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


def test_quick_and_full_without_naabu_never_list_them_so_the_node_stays_fragile(tmp_path):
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
    got = _why([["network-bgp", "TCP 179 open; no TCP 6443, 10250, 2379, 2380 open"],
                ["network-bgp", "TCP 179 open; no TCP 6443, 10250, 2379, 2380 open (an unconfirmed port counts)"]])
    assert got[0] == {"type": "Likely router", "why": "Routing port open, BGP (TCP 179)", "fallback": False}
    assert got[1]["why"] == "Routing port open, BGP (TCP 179; a port not confirmed)"
