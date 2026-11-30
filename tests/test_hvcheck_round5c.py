"""hvcheck round 5c (the pen, 30 Nov: 5b made general): a combined "cleared" stands only when every kind the device's
hypervisor signatures name has at least one read in device.reads. Otherwise it is kept: why "slp-kind" when every unread
kind is one read_kinds dropped (SLP its only sign), else "kind-unread" (e.g. vmware + proxmox with 443 not confirmed
open: only the 8006 read). A confirm on any read still stands. Fakes only; RFC 5737 addresses."""
import pytest

from scanengine import hvwords
from scanengine.guard import HvDevice
from scanengine.hvread import Verdict
import test_hvcheck_round4 as r4
import test_hvcheck_step3_handoff as s3

MIXED = "192.0.2.55"
CLEAR = Verdict("cleared", "negative")
CONFIRMED = {"proxmox": Verdict("confirmed", "pve_tag", {"status": 200}, {"name": "Proxmox VE", "version": "8.2"}),
             "vmware": s3.CONFIRMED}
AUTH_PVE = ("hypervisor-esxi-auth", "hypervisor-proxmox")
SLP_PVE = ("hypervisor-esxi-slp", "hypervisor-proxmox")
ONLY_8006 = ((MIXED, 8006, "proxmox"),)
BOTH = ((MIXED, 443, "vmware"), (MIXED, 8006, "proxmox"))


def run(tmp_path, monkeypatch, sigs, reads, ports, verdicts):
    monkeypatch.setattr(r4, "SLP_HOSTS", [*s3.HOSTS, {"ip": MIXED, "family": "unix-like"}])
    monkeypatch.setattr(r4, "SLP_PORTS", {**s3.PORTS, MIXED: ports})
    g = s3.HvGuard(s3.runs(tmp_path), plan=[*s3.PLAN, HvDevice(ips=(MIXED,), signatures=sigs, reads=reads)],
                   reads={(MIXED, k): v for k, v in verdicts.items()})
    state, ctx, blocked = r4.hand_off(tmp_path, g)
    assert blocked is None
    return g, state


def test_slp_and_proxmox_cleared_on_8006_is_kept_slp_kind(tmp_path, monkeypatch):
    g, state = run(tmp_path, monkeypatch, SLP_PVE, ONLY_8006, [427, 443, 8006], {"proxmox": CLEAR})
    assert (state.hypervisor[MIXED]["verdict"], state.hypervisor[MIXED]["why"]) == ("kept", "slp-kind")
    assert MIXED in state.auto_fragile


def test_auth_and_proxmox_with_443_unconfirmed_cleared_on_8006_is_kept_kind_unread(tmp_path, monkeypatch):
    g, state = run(tmp_path, monkeypatch, AUTH_PVE, ONLY_8006, [902, ("u", 443), 8006], {"proxmox": CLEAR})
    assert ("read", MIXED, "vmware") not in g.events
    assert (state.hypervisor[MIXED]["verdict"], state.hypervisor[MIXED]["why"]) == ("kept", "kind-unread")
    assert MIXED in state.auto_fragile


def test_both_kinds_read_and_both_clear_is_cleared(tmp_path, monkeypatch):
    g, state = run(tmp_path, monkeypatch, AUTH_PVE, BOTH, [902, 443, 8006], {"vmware": CLEAR, "proxmox": CLEAR})
    assert state.hypervisor[MIXED]["verdict"] == "cleared" and MIXED not in state.auto_fragile


@pytest.mark.parametrize("sigs, reads, kind", [(AUTH_PVE, BOTH, "vmware"), (AUTH_PVE, BOTH, "proxmox"),
                                               (AUTH_PVE, ONLY_8006, "proxmox"), (SLP_PVE, ONLY_8006, "proxmox")])
def test_a_confirm_on_either_read_stands(tmp_path, monkeypatch, sigs, reads, kind):
    verdicts = {k: CLEAR for _, _, k in reads} | {kind: CONFIRMED[kind]}
    g, state = run(tmp_path, monkeypatch, sigs, reads, [902, 427, 443, 8006], verdicts)
    assert state.hypervisor[MIXED]["verdict"] == "confirmed" and MIXED in state.auto_fragile


def test_kind_unread_reads_as_read_and_has_its_own_words():
    hv = {"verdict": "kept", "why": "kind-unread", "kinds": ["proxmox"], "device": [MIXED]}
    assert hvwords._was_read(hv) == "read"
    line = hvwords.device_line(hv, [902, 8006], {})
    # round 5d: an old record without unread_kinds gets the general words (tests/test_hvcheck_round5d.py names the kind)
    assert "its ports also matched another hypervisor kind" in line and "could not rule that kind out" in line
