"""hvcheck round 5d: the three optional items of the critical review of 56ba5213 (APPROVED; the pen's rulings, 30 Nov).

1. kind-unread end to end through the REAL guard and hand-off (hvwire.exchange faked, no socket): 443 unconfirmed means
   the plan holds only the 8006 read, and its clear is kept "kind-unread". Also a two-address device, unread-address
   taking precedence over kind-unread, and direct unit tests of unread_kinds and dropped_kinds.
2. Words: slp-kind has one "so"; kind-unread names the kind that was not read (from the record's `unread_kinds`) and
   does not assume a single answer.
3. [J] ruling: the backstop looks for the VMware-wide markers (envoy) on every cleared device. It can only add keeps.
Fakes only; RFC 5737 addresses; MAC from the documentation block 00:00:5e:00:53:xx.
"""
import re
from dataclasses import replace

from helpers import make_ctx, make_scope
from scanengine import guard as guard_mod
from scanengine import hvread, hvwords, inventory, pipeline
from scanengine.grammar import Ctx
from scanengine.guard import Guard
from scanengine.run import RunState, StageState
from test_autofragile import OUI
from test_hvcheck_fixround import TWO_A, TWO_B, _cleared_state
from test_hvcheck_step2_guard import NGINX
import test_hvcheck_step3_handoff as s3

MIXED, SIB = "192.0.2.56", "192.0.2.57"
MAC = "00:00:5e:00:53:77"                       # a maker the test vendor table does not know
AUTH_PVE = ("hypervisor-esxi-auth", "hypervisor-proxmox")


def real_hand_off(tmp_path, monkeypatch, hosts, ports):
    """The real Guard plans from the run folder and does the reads; only the wire is faked (every read: nginx 404)."""
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    s3.write_run(run, hosts, ports)
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {},
              hv_sources=s3.sources(tmp_path))
    wire = []

    def fake(ip, port, request, **kw):
        wire.append((ip, port))
        return NGINX
    monkeypatch.setattr(guard_mod.hvwire, "exchange", fake)
    ctx = replace(make_ctx(run, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=s3.ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(), "versions": StageState()})
    state.stages["ports"].state = "done"
    blocked = pipeline._hand_off(state, ctx, OUI, state.stages["ports"])
    assert blocked is None
    return state, wire


# --- 1. end to end through the real guard ---------------------------------------------------------------------------------

def test_443_unconfirmed_gives_an_8006_only_read_and_a_kind_unread_keep(tmp_path, monkeypatch):
    state, wire = real_hand_off(tmp_path, monkeypatch, [{"ip": MIXED, "family": "unix-like"}],
                                {MIXED: [902, ("u", 443), 8006]})
    assert wire == [(MIXED, 8006)]                                    # no /sdk read: 443 was not confirmed open
    rec = state.hypervisor[MIXED]
    assert (rec["verdict"], rec["why"], rec["unread_kinds"]) == ("kept", "kind-unread", ["vmware"])
    assert MIXED in state.auto_fragile


def test_a_two_address_device_with_both_addresses_read_but_one_kind_unread_is_kept(tmp_path, monkeypatch):
    hosts = [{"ip": MIXED, "mac": MAC, "family": "unix-like"}, {"ip": SIB, "mac": MAC, "family": "unix-like"}]
    state, wire = real_hand_off(tmp_path, monkeypatch, hosts, {MIXED: [8006], SIB: [902, ("u", 443), 8006]})
    assert sorted(wire) == [(MIXED, 8006), (SIB, 8006)]
    for ip in (MIXED, SIB):
        assert (state.hypervisor[ip]["verdict"], state.hypervisor[ip]["why"]) == ("kept", "kind-unread")
        assert ip in state.auto_fragile


def test_an_address_with_no_read_is_unread_address_before_kind_unread(tmp_path, monkeypatch):
    hosts = [{"ip": MIXED, "mac": MAC, "family": "unix-like"}, {"ip": SIB, "mac": MAC, "family": "unix-like"}]
    state, wire = real_hand_off(tmp_path, monkeypatch, hosts, {MIXED: [902, ("u", 443)], SIB: [8006]})
    assert wire == [(SIB, 8006)]
    for ip in (MIXED, SIB):
        assert (state.hypervisor[ip]["verdict"], state.hypervisor[ip]["why"]) == ("kept", "unread-address")
        assert ip in state.auto_fragile


def test_unread_kinds_and_dropped_kinds():
    both = ((MIXED, 443, "vmware"), (MIXED, 8006, "proxmox"))
    assert hvread.unread_kinds(AUTH_PVE, both) == set()
    assert hvread.unread_kinds(AUTH_PVE, ((MIXED, 8006, "proxmox"),)) == {"vmware"}
    assert hvread.unread_kinds(AUTH_PVE, ((MIXED, 443, "vmware"),)) == {"proxmox"}
    assert hvread.unread_kinds(AUTH_PVE, ()) == {"vmware", "proxmox"}
    assert hvread.unread_kinds(("hypervisor-esxi-slp", "hypervisor-proxmox"), ((MIXED, 8006, "proxmox"),)) == {"vmware"}
    assert hvread.unread_kinds(("printer-maker", "hypervisor-proxmox"), ((MIXED, 8006, "proxmox"),)) == set()
    assert hvread.unread_kinds(AUTH_PVE, [("bad",), None, (MIXED, 8006, "proxmox")]) == {"vmware"}   # junk is no read
    assert hvread.dropped_kinds(("hypervisor-esxi-slp", "hypervisor-proxmox")) == {"vmware"}
    assert hvread.dropped_kinds(("hypervisor-esxi-slp", "hypervisor-esxi-auth")) == set()
    assert hvread.dropped_kinds(("hypervisor-esxi-slp",)) == {"vmware"}
    assert hvread.dropped_kinds(AUTH_PVE) == set() and hvread.dropped_kinds(()) == set()


# --- 2. words ------------------------------------------------------------------------------------------------------------

def line(why, **extra):
    return hvwords.device_line({"verdict": "kept", "why": why, "kinds": ["proxmox"], "device": [MIXED], **extra},
                               [427, 443, 8006], {})


def test_slp_kind_says_so_once():
    text = line("slp-kind")
    assert len(re.findall(r"\bso\b", text)) == 1 and "could not rule VMware out" in text


def test_kind_unread_names_the_kind_that_was_not_read():
    vm = line("kind-unread", unread_kinds=["vmware"])
    assert "could not rule VMware out" in vm and "its answer on one port" not in vm
    pve = hvwords.device_line({"verdict": "kept", "why": "kind-unread", "kinds": ["vmware"], "device": [MIXED],
                               "unread_kinds": ["proxmox"]}, [902, 443, 8006], {})
    assert "could not rule Proxmox out" in pve
    for text in (vm, pve):
        assert len(re.findall(r"\bso\b", text)) == 1 and "one port" not in text


def test_kind_unread_without_the_field_names_no_kind():
    """An older record (or one whose field is junk) gets the general words, never a guessed product."""
    for extra in ({}, {"unread_kinds": "vmware"}, {"unread_kinds": ["esx<script>"]}):
        text = line("kind-unread", **extra)
        assert "VMware" not in text and "Proxmox" not in text and "<script>" not in text
        assert "another hypervisor kind" in text


def test_the_inventory_carries_unread_kinds_to_the_device():
    rec = {MIXED: {"verdict": "kept", "why": "kind-unread", "kinds": ["proxmox"], "device": [MIXED],
                   "unread_kinds": ["vmware"]}}
    assert inventory.hypervisor_of(rec, [MIXED])["unread_kinds"] == ["vmware"]
    rec[MIXED]["unread_kinds"] = "vmware"
    assert "unread_kinds" not in inventory.hypervisor_of(rec, [MIXED])


# --- 3. the backstop looks for envoy on every cleared device ----------------------------------------------------------------

def test_the_backstop_keeps_a_cleared_proxmox_only_device_whose_version_record_says_envoy(tmp_path):
    state, ctx = _cleared_state(tmp_path, {TWO_A: {"ports": [{"port": 8006, "proto": "tcp", "product": "envoy"}]},
                                           TWO_B: {"ports": [{"port": 8006, "proto": "tcp", "product": "nginx"}]}})
    for ip in (TWO_A, TWO_B):
        state.hypervisor[ip]["kinds"] = ["proxmox"]
    assert pipeline._backstop(state, ctx, state.stages["versions"]) is None
    assert {state.hypervisor[ip]["why"] for ip in (TWO_A, TWO_B)} == {"backstop-marker"}
    assert TWO_A in state.auto_fragile and TWO_B in state.auto_fragile


def test_markers_for_holds_the_vmware_wide_markers_for_every_kind():
    for kinds in ((), ["proxmox"], ["vmware"], ["vmware", "proxmox"], None):
        assert set(hvread.VMWARE_EXTRA_MARKERS) <= set(hvread.markers_for(kinds))
        assert set(hvread.MARKERS) <= set(hvread.markers_for(kinds))
