"""HYPERVISOR-CHECK-30N step 2c (plan v4 §2 gate, §10 §2 MUSTs/SHOULDs): the guard is the only door to a hypervisor read.

- `Guard.hold_handoff()` sets the hand-off flag: from then until a successful `widen_scope`, every tool call (`vet`, `call`,
  the re-vet after a slot, `vet_siem`) is refused; only `hvread` may reach a host. A refused widen leaves it set.
- `Guard.hv_plan(exclude)` computes the candidates ITSELF from the run folder (hosts.json, ports.json,
  through autofragile's own device judgement), once per guard, only while the flag is held. A candidate is a device whose
  every recorded signature is a built-in hypervisor one, every address in scope, none denied, none fragile (the site list or
  an already recorded auto entry), none in `exclude`. Its reads: every address with the kind's port CONFIRMED open.
- `Guard.hvread(ip, port, kind)` vets (Stop, window, flag, planned, one try per (address, kind), scope again), audits
  ALLOWED with the request's sha256, sends exactly `hvread.request_bytes` once through hvwire, audits RESULT with the
  verdict, and returns (answer, verdict). Stop shuts a read's socket down.
The wire is a fake here (`hvwire.exchange` monkeypatched): no socket is opened. Documentation addresses only."""
import hashlib
import json
import threading

import pytest

from helpers import ECHO, make_scope
from scanengine import guard as guard_mod
from scanengine import hvread
from scanengine.grammar import Ctx, Grammar, Refused, target_ip
from scanengine.guard import HANDOFF_REFUSAL, Guard, HvSources, Stopped, WindowEnded
from scanengine.hvread import Answer
from test_autofragile import CONFIG_RULES, OUI, mac, write_run
# hv5e rebase §3: the run's profile the guard strips by (FIX 1); the stages these tests run use standard
STANDARD = __import__("scanengine.engagement", fromlist=["load_profiles"]).load_profiles(
    __import__("pathlib").Path(__file__).resolve().parents[1] / "config" / "profiles.yml")["standard"]

ESXI, PVE, CAMHV, VC_UNCONF, GENERAL = "192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.30"
SIB_A, SIB_B, LISTED = "192.0.2.20", "192.0.2.50", "192.0.2.51"          # SIB_B and LISTED are on the site's fragile list
TWO_A, TWO_B = "192.0.2.40", "192.0.2.41"                                   # one ESXi device, two addresses, both 443
# hv5e rebase (FIX 1): the MAC pairs are a maker no rule names (acme-switch). A Dell pair on [902, 443] is now also
# bmc-maker in FIX 1's stripped view (902 and 443 are both signature ports, so both are stripped), so never a read candidate: test_hv5e_rebase pins that
HOSTS = [{"ip": ESXI, "family": "unix-like"}, {"ip": PVE, "family": "unix-like"}, {"ip": CAMHV, "family": "unix-like"},
         {"ip": VC_UNCONF, "family": "unix-like"}, {"ip": GENERAL, "family": "unix-like"},
         {"ip": SIB_A, "mac": mac("acme-switch", 1), "family": "unix-like"}, {"ip": SIB_B, "mac": mac("acme-switch", 1), "family": "unix-like"},
         {"ip": LISTED, "family": "unix-like"},
         {"ip": TWO_A, "mac": mac("acme-switch", 2), "family": "unix-like"}, {"ip": TWO_B, "mac": mac("acme-switch", 2), "family": "unix-like"}]
PORTS = {ESXI: [902, 443], PVE: [8006, 22], CAMHV: [554, 902, 443], VC_UNCONF: [5480, ("u", 443)], GENERAL: [22, 80],
         SIB_A: [902, 443], SIB_B: [902, 443], LISTED: [902, 443], TWO_A: [902, 443], TWO_B: [902, 443]}
CERT = b"0\x82 CN=login.example.test"
NGINX = Answer(error=None, version=11, status=404, reason="Not Found", headers=(("Server", "nginx"), ("Content-Type", "text/html")),
               body=b"<html>404</html>", cert_der=CERT, bytes_read=200, writes=1)


def hv_sources(tmp_path):
    """The guard loads these itself (step 3, S2): the product rules.yml and test_autofragile's made-up vendor table."""
    csv = tmp_path / "oui.csv"
    if not csv.exists():
        csv.write_text("Registry,Assignment,Organization Name\n" + "".join(f'MA-L,{k},"{v}"\n' for k, v in OUI.items()))
    return HvSources(rules=CONFIG_RULES, site_rules=None, oui=csv, profile=STANDARD, ports_extra=())


@pytest.fixture
def g(tmp_path, monkeypatch):
    run = tmp_path / "run"
    run.mkdir()
    write_run(run, HOSTS, PORTS)
    scope = make_scope(["192.0.2.0/24"], deny=["192.0.2.200/32"], fragile=["192.0.2.50/31"])
    guard = Guard(Ctx(scope, run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {"echoer": ECHO},
                  {"echoer": Grammar(positional=target_ip)},
                  hv_sources=hv_sources(tmp_path))
    guard.wire = []

    def fake(ip, port, request, **kw):
        guard.wire.append((ip, port, request, kw))
        return guard.answer if hasattr(guard, "answer") else NGINX
    monkeypatch.setattr(guard_mod.hvwire, "exchange", fake)
    return guard


def audit(tmp_path):
    return [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]


def planned(g, exclude=frozenset()):
    g.hold_handoff()
    return {d.ips: d for d in g.hv_plan(exclude)}


# --- the hand-off flag ---------------------------------------------------------------------------------------------
def test_the_flag_refuses_every_tool_call_and_is_audited(g, tmp_path):
    g.vet("echoer", [ESXI])                                         # allowed before
    g.hold_handoff()
    with pytest.raises(Refused, match="hand-off"):
        g.vet("echoer", [ESXI])
    with pytest.raises(Refused, match="hand-off"):
        g.call("echoer", [ESXI], "e.log")
    with pytest.raises(Refused, match="hand-off"):
        g.vet_siem(["198.51.100.9", "status"])
    refused = [r for r in audit(tmp_path) if r["result"] == "REFUSED"]
    assert len(refused) == 3 and all(r["reason"] == HANDOFF_REFUSAL for r in refused)
    assert any(r["result"] == "HELD" for r in audit(tmp_path))


def test_a_successful_widen_lifts_the_flag_and_a_refused_one_keeps_it(g):
    g.hold_handoff()
    bad = make_scope(["192.0.2.0/25"])                              # allow differs: refused
    with pytest.raises(Refused):
        g.widen_scope(bad)
    with pytest.raises(Refused, match="hand-off"):
        g.vet("echoer", [ESXI])
    g.widen_scope(g.ctx.scope.with_auto_fragile([CAMHV]))
    g.vet("echoer", [ESXI])


# --- the plan: the guard's own candidates --------------------------------------------------------------------------
def test_the_plan_holds_only_hypervisor_only_devices_with_confirmed_ports(g):
    p = planned(g)
    assert set(p) == {(ESXI,), (PVE,), (VC_UNCONF,), (TWO_A, TWO_B)}, p
    assert p[(ESXI,)].reads == ((ESXI, 443, "vmware"),)
    assert p[(PVE,)].reads == ((PVE, 8006, "proxmox"),)
    assert p[(VC_UNCONF,)].reads == ()                              # 443 unconfirmed: no read, stays fragile
    assert p[(TWO_A, TWO_B)].reads == ((TWO_A, 443, "vmware"), (TWO_B, 443, "vmware"))
    assert p[(ESXI,)].signatures == ("hypervisor-esxi-auth",)


def test_a_camera_and_hypervisor_device_a_listed_one_and_a_listed_sibling_are_never_planned(g):
    p = planned(g)
    flat = {ip for ips in p for ip in ips}
    assert not flat & {CAMHV, LISTED, SIB_A, SIB_B, GENERAL}


def test_an_excluded_or_already_fragile_address_is_never_planned(g, tmp_path):
    p = planned(g, exclude=frozenset({PVE}))
    assert (PVE,) not in p
    g2 = Guard(Ctx(g.ctx.scope.with_auto_fragile([ESXI]), g.ctx.run_dir, tmp_path / "tpl"), tmp_path / "a2.jsonl", {}, hv_sources=hv_sources(tmp_path))
    g2.hold_handoff()
    assert all(ESXI not in d.ips for d in g2.hv_plan())


def test_the_plan_needs_the_flag_runs_once_and_fails_closed_when_classify_fails(g, tmp_path):
    with pytest.raises(Refused, match="hand-off"):
        g.hv_plan()
    g.hold_handoff()
    g.hv_plan()
    with pytest.raises(Refused, match="once"):
        g.hv_plan()
    (g.ctx.run_dir / "ports.json").write_text("not json")
    g3 = Guard(Ctx(g.ctx.scope, g.ctx.run_dir, tmp_path / "tpl"), tmp_path / "a3.jsonl", {}, hv_sources=hv_sources(tmp_path))
    g3.hold_handoff()
    with pytest.raises(Refused, match="classif"):
        g3.hv_plan()
    with pytest.raises(Refused):
        g3.hvread(ESXI, 443, "vmware")
    assert any(r.get("tool") == "hvread" and r["result"] == "REFUSED" for r in
               [json.loads(l) for l in (tmp_path / "a3.jsonl").read_text().splitlines()])


# --- the read ------------------------------------------------------------------------------------------------------
def test_an_allowed_read_sends_the_one_request_and_audits_both_lines(g, tmp_path):
    planned(g)
    answer, verdict = g.hvread(ESXI, 443, "vmware")
    assert verdict.verdict == "cleared" and answer is NGINX
    (ip, port, request, kw), = g.wire
    assert (ip, port, request) == (ESXI, 443, hvread.request_bytes("vmware", ESXI, 443))
    assert kw["wall_s"] <= 10.0 and callable(kw["register"])
    lines = [r for r in audit(tmp_path) if r.get("tool") == "hvread"]
    assert [r["result"] for r in lines] == ["PLANNED", "ALLOWED", "RESULT"]
    assert {tuple(d["ips"]) for d in lines[0]["devices"]} == {(ESXI,), (PVE,), (VC_UNCONF,), (TWO_A, TWO_B)}
    lines = lines[1:]
    assert lines[0]["request_sha256"] == hashlib.sha256(request).hexdigest()
    assert (lines[0]["ip"], lines[0]["port"], lines[0]["kind"]) == (ESXI, 443, "vmware")
    assert lines[1]["verdict"] == "cleared" and lines[1]["evidence"]["server"] == "nginx"


@pytest.mark.parametrize("ip, port, kind, why", [
    (CAMHV, 443, "vmware", "not a planned read"),
    (LISTED, 443, "vmware", "not a planned read"),
    (SIB_A, 443, "vmware", "not a planned read"),
    (VC_UNCONF, 443, "vmware", "not a planned read"),          # an unconfirmed 443
    (ESXI, 8006, "proxmox", "not a planned read"),             # a wrong kind for this device
    (ESXI, 8443, "vmware", "not a planned read"),              # a wrong (kind, port)
    ("192.0.2.200", 443, "vmware", "not a planned read"),      # denied
    ("198.51.100.5", 443, "vmware", "not a planned read"),     # out of scope
    ("192.0.2.010", 443, "vmware", "not a planned read"),      # not a canonical literal
])
def test_anything_unplanned_is_refused_and_audited_and_never_reaches_the_wire(g, tmp_path, ip, port, kind, why):
    planned(g)
    with pytest.raises(Refused, match=why):
        g.hvread(ip, port, kind)
    assert g.wire == []
    assert audit(tmp_path)[-1]["result"] == "REFUSED" and audit(tmp_path)[-1]["tool"] == "hvread"


def test_one_try_per_address_and_kind_even_after_an_error(g):
    planned(g)
    g.answer = Answer(error="timeout")
    assert g.hvread(ESXI, 443, "vmware")[1].verdict == "kept"
    with pytest.raises(Refused, match="one try"):
        g.hvread(ESXI, 443, "vmware")
    assert len(g.wire) == 1


def test_no_read_without_the_flag_or_the_plan(g):
    with pytest.raises(Refused, match="hand-off"):
        g.hvread(ESXI, 443, "vmware")
    g.hold_handoff()
    with pytest.raises(Refused, match="plan"):
        g.hvread(ESXI, 443, "vmware")
    assert g.wire == []


def test_no_read_after_the_widen(g):
    planned(g)
    g.widen_scope(g.ctx.scope.with_auto_fragile([CAMHV]))
    with pytest.raises(Refused, match="hand-off"):
        g.hvread(ESXI, 443, "vmware")


def test_after_a_stop_no_read_starts(g, tmp_path):
    planned(g)
    g.stop()
    with pytest.raises(Stopped):
        g.hvread(ESXI, 443, "vmware")
    assert g.wire == []


def test_past_the_window_no_read_starts(g):
    from datetime import datetime, timedelta, timezone
    planned(g)
    g.not_after = datetime.now(timezone.utc) - timedelta(seconds=1)
    with pytest.raises(WindowEnded):
        g.hvread(ESXI, 443, "vmware")
    assert g.wire == []


def test_the_wall_is_capped_by_the_window(g):
    from datetime import datetime, timedelta, timezone
    planned(g)
    g.not_after = datetime.now(timezone.utc) + timedelta(seconds=3)
    g.hvread(ESXI, 443, "vmware")
    assert g.wire[0][3]["wall_s"] <= 3.0


def test_a_stop_during_a_read_shuts_its_socket_and_the_read_raises_stopped(g, monkeypatch):
    planned(g)
    shut = []

    class Sock:
        def shutdown(self, how):
            shut.append(how)

    def slow(ip, port, request, register, unregister, **kw):
        s = Sock()
        register(s)
        g.stop()                                                     # Stop arrives mid-read
        unregister(s)
        return Answer(error="no_http", writes=1)
    monkeypatch.setattr(guard_mod.hvwire, "exchange", slow)
    with pytest.raises(Stopped):
        g.hvread(ESXI, 443, "vmware")
    assert shut


def test_a_socket_registered_after_a_stop_is_shut_and_told_to_stop(g):
    """review de5fe250 M1: register answers False after a Stop, so hvwire never connects (tested in the wire tests)."""
    class Sock:
        def shutdown(self, how):
            shut.append(how)
    shut = []
    assert g._hv_register(Sock()) is True and not shut
    g.stop()
    assert g._hv_register(Sock()) is False and shut


def test_a_stop_after_the_vet_and_before_the_connect_reaches_no_host(g, monkeypatch):
    planned(g)

    def wire(ip, port, request, register, unregister, **kw):
        g.stop()                                                     # Stop lands between the ALLOWED line and the connect
        assert register(object()) is False
        return Answer(error="stopped")
    monkeypatch.setattr(guard_mod.hvwire, "exchange", wire)
    with pytest.raises(Stopped):
        g.hvread(ESXI, 443, "vmware")


# --- review de5fe250 S3: no widen while a read is in flight; the plan dies with the widen ----------------------------------
def test_a_widen_during_a_read_is_refused_and_keeps_the_flag(g, monkeypatch):
    planned(g)
    seen = []

    def wire(ip, port, request, **kw):
        with pytest.raises(Refused, match="in flight"):
            g.widen_scope(g.ctx.scope.with_auto_fragile([CAMHV]))
        seen.append(g._handoff)
        return NGINX
    monkeypatch.setattr(guard_mod.hvwire, "exchange", wire)
    g.hvread(ESXI, 443, "vmware")
    assert seen == [True]
    g.widen_scope(g.ctx.scope.with_auto_fragile([CAMHV]))
    assert g._hv_plan is None and g._handoff is False


# --- review de5fe250 S4: at most HV_MAX_READS at once, never two on one device --------------------------------------------
def test_two_reads_on_one_device_never_run_at_once(g, monkeypatch):
    planned(g)
    inner = []

    def wire(ip, port, request, **kw):
        if ip == TWO_A:
            with pytest.raises(Refused, match="in flight"):
                g.hvread(TWO_B, 443, "vmware")
            inner.append("refused")
        return NGINX
    monkeypatch.setattr(guard_mod.hvwire, "exchange", wire)
    g.hvread(TWO_A, 443, "vmware")
    assert inner == ["refused"]
    g.hvread(TWO_B, 443, "vmware")                                   # not tried by the refusal: it may run now


def test_no_more_than_the_cap_at_once(g, monkeypatch):
    planned(g)
    monkeypatch.setattr(guard_mod, "HV_MAX_READS", 1)
    inner = []

    def wire(ip, port, request, **kw):
        if ip == ESXI:
            with pytest.raises(Refused, match="at once"):
                g.hvread(PVE, 8006, "proxmox")
            inner.append("refused")
        return NGINX
    monkeypatch.setattr(guard_mod.hvwire, "exchange", wire)
    g.hvread(ESXI, 443, "vmware")
    assert inner == ["refused"]
    _, v = g.hvread(PVE, 8006, "proxmox")                            # review 9db41eb5 NIT-2: not a try, it runs now
    assert v.verdict == "cleared"


def test_a_stop_after_the_first_check_is_caught_under_the_lock(g, tmp_path, monkeypatch):
    """review 9db41eb5 SHOULD-2: a Stop between _still_running and the locked vet is refused there: no wire, no try."""
    planned(g)

    def late(tool, args):
        g.stop()
        return None
    monkeypatch.setattr(g, "_still_running", late)
    with pytest.raises(Stopped):
        g.hvread(ESXI, 443, "vmware")
    assert g.wire == [] and g._hv_tried == set() and g._hv_busy == set()
    last = audit(tmp_path)[-1]
    assert (last["result"], last["tool"], last["reason"]) == ("REFUSED", "hvread", "run was stopped")


def test_reads_on_distinct_devices_may_run_at_once(g):
    planned(g)
    out = []
    ts = [threading.Thread(target=lambda a=a: out.append(g.hvread(*a)[1].verdict))
          for a in ((ESXI, 443, "vmware"), (PVE, 8006, "proxmox"), (TWO_A, 443, "vmware"))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert len(out) == 3 and set(out) == {"cleared"}                # the fake answers nginx 404 to each
    assert len(g.wire) == 3
