"""hvcheck round 5 (the pen's rulings on the round 4 review 37800b3f, 30 Nov):

S1: per kind. When a device's only VMware signature is hypervisor-esxi-slp, the vmware kind is dropped: no /sdk POST.
    Its other kinds (Proxmox on 8006) are still read. {slp, proxmox} = one 8006 read.
S2: the backstop knows the VMware-wide markers (envoy); since round 5d for every cleared device (Proxmox-only too).
NIT-1: a device kept on a marker is said to carry "a marker hypervisor products use"; envoy is a proxy, not a product.
NIT-2: VCENTER_MARKERS is VMWARE_EXTRA_MARKERS.
NIT-3: a try whose only candidates are slp-only leaves no state.hypervisor that hides a later try's check-off record.
NIT-4: the pipeline's own `<= readable` filter is pinned with a plan that ignores exclude.
Fakes only; RFC 5737 addresses; hand-written answers."""
import json

from helpers import make_scope
from scanengine import hvread, hvwords, pipeline
from scanengine.grammar import Ctx
from scanengine.guard import Guard
import test_hvcheck_step3_handoff as s3
import test_hvcheck_round4 as r4
from test_hvcheck_fixround import TWO_A, TWO_B, _cleared_state, _port

MIXED = "192.0.2.54"


# --- S1 ------------------------------------------------------------------------------------------------------------------

def test_slp_and_proxmox_gets_one_8006_read_and_no_sdk(tmp_path):
    run = r4.routed_run(tmp_path, {MIXED: [427, 443, 8006], r4.ROUTED_ESXI: [902, 443]})
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {},
              hv_sources=s3.sources(tmp_path))
    g.hold_handoff()
    plan = {d.ips: d for d in g.hv_plan()}
    assert plan[(MIXED,)].reads == ((MIXED, 8006, "proxmox"),)
    assert plan[(r4.ROUTED_ESXI,)].reads == ((r4.ROUTED_ESXI, 443, "vmware"),)


def test_read_kinds_drops_vmware_only_when_slp_is_its_only_vmware_signature():
    assert hvread.read_kinds(("hypervisor-esxi-slp", "hypervisor-proxmox")) == {"proxmox"}
    assert hvread.read_kinds(("hypervisor-esxi-slp", "hypervisor-esxi-auth")) == {"vmware"}
    assert hvread.read_kinds(("hypervisor-esxi-slp", "hypervisor-vcenter")) == {"vmware"}
    assert hvread.read_kinds(("hypervisor-esxi-slp",)) == set()
    assert hvread.slp_only(("hypervisor-esxi-slp",)) and not hvread.slp_only(("hypervisor-esxi-slp", "hypervisor-proxmox"))


# --- S2 ------------------------------------------------------------------------------------------------------------------

def test_the_backstop_keeps_a_cleared_vmware_device_whose_version_record_says_envoy(tmp_path):
    state, ctx = _cleared_state(tmp_path, {TWO_A: _port("envoy"), TWO_B: _port()})
    assert pipeline._backstop(state, ctx, state.stages["versions"]) is None
    assert {state.hypervisor[ip]["why"] for ip in (TWO_A, TWO_B)} == {"backstop-marker"}
    assert TWO_A in state.auto_fragile and TWO_B in state.auto_fragile


def test_the_backstop_takes_envoy_for_a_proxmox_only_device_too(tmp_path):
    """Re-pinned in round 5d (the pen's ruling on review 56ba5213 [J]): the backstop looks for envoy on every cleared
    device; a marker can only keep one. Was: a Proxmox-only device stayed cleared."""
    state, ctx = _cleared_state(tmp_path, {TWO_A: {"ports": [{"port": 8006, "proto": "tcp", "product": "envoy"}]},
                                           TWO_B: {"ports": [{"port": 8006, "proto": "tcp", "product": "nginx"}]}})
    for ip in (TWO_A, TWO_B):
        state.hypervisor[ip]["kinds"] = ["proxmox"]
    assert pipeline._backstop(state, ctx, state.stages["versions"]) is None
    assert {state.hypervisor[ip]["verdict"] for ip in (TWO_A, TWO_B)} == {"kept"}


# --- NIT-1, NIT-2 --------------------------------------------------------------------------------------------------------

def test_a_marker_keep_says_a_marker_hypervisor_products_use():
    line = hvwords.device_line({"verdict": "kept", "why": "marker", "kinds": ["vmware"], "device": [TWO_A]}, [902, 443], {})
    assert "carries a marker hypervisor products use" in line and "mentions a hypervisor product" not in line


def test_the_vmware_wide_markers_have_their_own_name():
    assert hvread.VMWARE_EXTRA_MARKERS == ("envoy",) and not hasattr(hvread, "VCENTER_MARKERS")


# --- NIT-3 ---------------------------------------------------------------------------------------------------------------

def test_a_later_try_after_an_slp_only_try_still_records_check_off(tmp_path):
    from dataclasses import replace
    from helpers import make_ctx
    from scanengine.run import RunState, StageState
    from test_autofragile import OUI
    g = s3.HvGuard(s3.runs(tmp_path), plan=s3.PLAN)
    g.hv_on = False
    run = g.run_dir
    ctx = replace(make_ctx(run, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=s3.ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(), "versions": StageState()})
    stage = state.stages["ports"]
    stage.state = "done"
    s3.write_run(run, [{"ip": r4.PRINTER, "family": "unix-like"}], {r4.PRINTER: [427, 443, 80]})   # try 1: slp only
    pipeline._hand_off(state, ctx, OUI, stage)
    assert state.hypervisor == {r4.PRINTER: {"verdict": "kept", "kinds": ["vmware"], "why": "slp-only",
                                             "device": [r4.PRINTER]}}
    s3.write_run(run, r4.SLP_HOSTS, r4.SLP_PORTS)                                                   # try 2: more hosts
    pipeline._hand_off(state, ctx, OUI, stage)
    assert state.hypervisor[s3.ESXI]["why"] == "check-off"
    assert state.hypervisor[r4.PRINTER]["why"] == "slp-only"
    assert not [e for e in g.events if isinstance(e, tuple)]


# --- NIT-4 ---------------------------------------------------------------------------------------------------------------

def test_the_pipelines_own_readable_filter_stops_a_plan_that_ignores_exclude(tmp_path):
    g = s3.HvGuard(s3.runs(tmp_path), plan=lambda: [*s3.PLAN, r4.slp_dev(r4.PRINTER)])     # a callable plan: exclude ignored
    state, ctx, blocked = r4.hand_off(tmp_path, g)
    assert blocked is None and r4.slp_dev(r4.PRINTER) in g.last
    assert not [e for e in g.events if isinstance(e, tuple) and e[1] == r4.PRINTER]
    assert state.hypervisor[r4.PRINTER]["why"] == "slp-only" and r4.PRINTER in state.auto_fragile
