"""hvcheck round 5b (the automated security review of ce233025): read_kinds drops the vmware kind of a device whose only
VMware sign is SLP, so {slp, proxmox} gets one 8006 read. That read must never clear the device: its VMware evidence
(427 + 443) was never checked, so a clear would deep-probe a possible ESXi host. Such a device is kept ("slp-kind"),
counted as read; a confirm still stands (it stays fragile either way). Fakes only; RFC 5737 addresses."""
from scanengine import hvwords
from scanengine.guard import HvDevice
from scanengine.hvread import Verdict
import test_hvcheck_round4 as r4
import test_hvcheck_step3_handoff as s3

MIXED = "192.0.2.54"
SIGS = ("hypervisor-esxi-slp", "hypervisor-proxmox")
MIXED_DEV = HvDevice(ips=(MIXED,), signatures=SIGS, reads=((MIXED, 8006, "proxmox"),))


def run(tmp_path, monkeypatch, verdict):
    monkeypatch.setattr(r4, "SLP_HOSTS", [*s3.HOSTS, {"ip": MIXED, "family": "unix-like"}])
    monkeypatch.setattr(r4, "SLP_PORTS", {**s3.PORTS, MIXED: [427, 443, 8006]})
    g = s3.HvGuard(s3.runs(tmp_path), plan=[*s3.PLAN, MIXED_DEV], reads={(MIXED, "proxmox"): verdict})
    state, ctx, blocked = r4.hand_off(tmp_path, g)
    return g, state, blocked


def test_a_clear_on_the_proxmox_read_alone_never_clears_a_device_with_slp(tmp_path, monkeypatch):
    g, state, blocked = run(tmp_path, monkeypatch, Verdict("cleared", "negative"))
    assert blocked is None
    assert ("read", MIXED, "proxmox") in g.events and ("read", MIXED, "vmware") not in g.events
    assert state.hypervisor[MIXED]["verdict"] == "kept" and state.hypervisor[MIXED]["why"] == "slp-kind"
    assert MIXED in state.auto_fragile
    assert state.hypervisor[s3.ESXI]["verdict"] == "cleared"         # a device with no dropped kind still clears


def test_a_confirm_on_the_proxmox_read_still_stands(tmp_path, monkeypatch):
    confirmed = Verdict("confirmed", "pve_tag", {"status": 200}, {"name": "Proxmox VE", "version": "8.2"})
    g, state, blocked = run(tmp_path, monkeypatch, confirmed)
    assert state.hypervisor[MIXED]["verdict"] == "confirmed" and MIXED in state.auto_fragile


def test_slp_kind_reads_as_read_and_says_why():
    hv = {"verdict": "kept", "why": "slp-kind", "kinds": ["proxmox"], "device": [MIXED]}
    assert hvwords._was_read(hv) == "read"
    line = hvwords.device_line(hv, [427, 443, 8006], {})
    assert "SLP" in line and "left alone to be safe" in line
