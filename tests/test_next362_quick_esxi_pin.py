"""NEXT 362 (pen 1 Dec 16:37, closed as already done; test-only pin): a `quick` run reaches the VMware ports the ESXi
label and the fragile call need, with no time cost: the signature-port call lists 902, 443 and 5480 with or without naabu,
and on exactly what a quick run sees (no versions stage on a fragile host, so no product) a 902 + 443 host is
`esxi-host` and fragile by hypervisor-esxi-auth, while 5480 (vCenter's VAMI) makes it neither an ESXi host nor anything
but fragile by hypervisor-vcenter. Ports only: addresses RFC 5737."""
import pytest

from scanengine.autofragile import extra_ports
from scanengine.rules import assign_roles, load
from test_autofragile import PROFILES, RULES, one
from test_rules import CONFIG_RULES, device


def _role(ports):
    d = device("192.0.2.90", ports=ports)
    assign_roles([d], load(CONFIG_RULES).roles)
    return d["role"]


@pytest.mark.parametrize("naabu", [True, False])
def test_quick_asks_for_the_vmware_ports(naabu):
    assert {902, 443, 5480} <= set(extra_ports(PROFILES["quick"], (), RULES, naabu))


def test_quick_902_and_443_is_an_esxi_host_and_fragile(tmp_path):
    assert _role((443, 902)) == "esxi-host"
    assert one(tmp_path, [902, 443])["signature"] == "hypervisor-esxi-auth"


def test_quick_with_5480_is_not_an_esxi_host_but_still_fragile(tmp_path):
    assert _role((443, 902, 5480)) != "esxi-host"
    assert "hypervisor-vcenter" in one(tmp_path, [902, 443, 5480])["signatures"]
