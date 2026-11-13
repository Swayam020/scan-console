"""The dashboard's address map: every address a run found, laid out on its /24 as a 16 × 16 grid.

A cell is one address. It names the device the address belongs to (a merged device's second
address links to the same device), the worst severity of the findings naming that device, its
three-state agent and whether it is fragile. Addresses that are not IPv4, and inventory entries
that are not devices, are left off rather than guessed at. RFC 5737 addresses only.
"""
from pathlib import Path

from app.addrmap import address_map
from app.rundata import RunData

DEV_A = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "role": "printer", "vendor": "Acme",
         "names": {"netbios": None, "rdp": None, "tls": []}, "wazuh": None,
         "wazuh_checked": True, "fragile": True}
DEV_B = {"id": "192.0.2.11", "ips": ["192.0.2.11", "192.0.2.250"], "role": "windows",
         "names": {"netbios": "PC-B", "rdp": None, "tls": []}, "wazuh": {"id": "007"},
         "wazuh_checked": True}
DEV_C = {"id": "198.51.100.7", "ips": ["198.51.100.7"], "role": "server"}
FINDINGS = [{"rule": "r1", "severity": "high", "title": "T1", "devices": [{"id": "192.0.2.11"}]},
            {"rule": "r2", "severity": "low", "title": "T2",
             "devices": [{"id": "192.0.2.11"}, {"id": "192.0.2.10"}]}]


def run(devices, findings=()):
    return RunData(site="lab", run_id="20261112_140000", dir=Path("/nowhere"), state={},
                   devices=list(devices), findings=list(findings))


def cell(block, last_octet):
    return block["rows"][last_octet // 16]["cells"][last_octet % 16]


def test_one_block_per_slash_24_in_address_order():
    got = address_map(run([DEV_C, DEV_A, DEV_B], FINDINGS))
    assert [b["network"] for b in got["blocks"]] == ["192.0.2.0/24", "198.51.100.0/24"]
    assert got["more"] == 0
    block = got["blocks"][0]
    assert block["base"] == "192.0.2."
    assert [r["start"] for r in block["rows"]] == list(range(0, 256, 16))
    assert all(len(r["cells"]) == 16 for r in block["rows"])


def test_a_cell_carries_its_device_worst_severity_agent_and_fragility():
    block = address_map(run([DEV_A, DEV_B], FINDINGS))["blocks"][0]
    a, b = cell(block, 10), cell(block, 11)
    assert (a["ip"], a["device"], a["worst"], a["agent"], a["fragile"]) == (
        "192.0.2.10", "192.0.2.10", "low", "no", True)
    assert (b["worst"], b["agent"], b["fragile"], b["label"]) == ("high", "yes", False, "PC-B")
    assert a["label"] == "Acme"                         # no name: the vendor says what it is
    assert cell(block, 12) is None                      # no reply: an empty cell


def test_a_merged_devices_second_address_links_to_the_same_device():
    second = cell(address_map(run([DEV_B], FINDINGS))["blocks"][0], 250)
    assert (second["ip"], second["device"], second["worst"]) == ("192.0.2.250", "192.0.2.11", "high")


def test_a_device_nothing_flagged_has_no_worst_and_an_unchecked_agent_says_so():
    c = cell(address_map(run([DEV_C]))["blocks"][0], 7)
    assert (c["worst"], c["agent"], c["label"]) == (None, "not-checked", "server")


def test_blocks_past_the_limit_are_counted_not_drawn():
    devices = [{"id": f"10.{n}.0.1", "ips": [f"10.{n}.0.1"]} for n in range(6)]
    got = address_map(run(devices), limit=4)
    assert len(got["blocks"]) == 4 and got["more"] == 2


def test_what_is_not_an_ipv4_address_or_not_a_device_is_left_off():
    odd = [{"id": "x", "ips": ["2001:db8::1", "not-an-ip", 7, "192.0.2.300"]}, "junk",
           {"ips": ["192.0.2.5"]}, {"id": "192.0.2.6", "ips": "192.0.2.6"}]
    assert address_map(run(odd)) == {"blocks": [], "more": 0}
