"""NEXT 343 T3 (spec v6 §2.1, §2.5, §5.2, §5.4; I12, I13, I17, I19): `Guard.lightread(ip, port, kind)`, the guard's door to
the light reads, built like hvread. The real Guard with a fake wire (`lightwire.read` monkeypatched): no socket here.

Refused (audited, the wire never reached) when: FRAGILE_TIERS_ON is not True (read at call time); the run is stopped or its
window ended; the hand-off is held; the arguments are not an IPv4 literal, a port and a read kind; the guard has no light
plan (`_light_plan` is None on main: T7a fills it, these tests set it); the read is not on the plan; the plan's entry
cannot be read; the port is a never-port (the fixed list, the OT/medical ports, the device's own printing ports); the
(port, kind) pair is off the read table; the device's tier is leave_alone or not a tier; an address of the device is
denied, on the site's fragile list or not auto-fragile; its first light read got no answer at all (N10); the tls kind is
disabled; an http read on a tls-then-http port comes before that port's tls read; the read was tried already (no retry);
a read of the same device is in flight. Reads to one device run one at a time, at least 0.5 s apart (fake clock here).
Every read is audited (ALLOWED, RESULT) and kept guard-side in `_light_reads`; Stop shuts in-flight sockets.
Documentation addresses only."""
import ast
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from helpers import ECHO, make_scope
from scanengine import guard as guard_mod
from scanengine import lightwire, tiers
from scanengine.grammar import Ctx, Grammar, Refused, target_ip
from scanengine.guard import Guard, LightDevice, Stopped, TierDevice, WindowEnded
from scanengine.lightwire import LightAnswer

REPO = Path(__file__).resolve().parents[1]
A, B = "192.0.2.10", "192.0.2.11"                 # one device, two addresses
C = "192.0.2.20"                                  # a second device
LEAVE = "192.0.2.30"                              # a leave_alone device
DENIED = "192.0.2.200"                            # on scope.deny
SITE = "192.0.2.50"                               # on the site's scope.fragile
PLAIN = "192.0.2.40"                              # in scope, never judged fragile

D1 = LightDevice(ips=(A, B), tier="truly_fragile",
                 reads=((A, 22, "ssh"), (A, 443, "tls"), (A, 443, "http"), (B, 80, "http"), (B, 8443, "tls"),
                        (B, 8443, "http")))
D2 = LightDevice(ips=(C,), tier="embedded", reads=((C, 22, "ssh"), (C, 636, "tls")))
DL = LightDevice(ips=(LEAVE,), tier="leave_alone", reads=((LEAVE, 22, "ssh"),))


def ok(kind, **kw):
    return LightAnswer(kind=kind, error=None, answered=True, **kw)


def silent(kind):
    return LightAnswer(kind=kind, error="timeout", answered=False)


def make_guard(tmp_path, not_after=None):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    scope = make_scope(["192.0.2.0/24"], deny=["192.0.2.200/32"], fragile=["192.0.2.50/32"])
    scope = scope.with_auto_fragile([A, B, C, LEAVE, DENIED, SITE])
    return Guard(Ctx(scope, run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {"echoer": ECHO},
                 {"echoer": Grammar(positional=target_ip)}, not_after=not_after)


@pytest.fixture
def clock(monkeypatch):
    state = {"t": 1000.0, "waits": [], "on_wait": None}
    monkeypatch.setattr(guard_mod, "_light_now", lambda: state["t"])

    def wait(event, seconds):
        state["waits"].append(round(seconds, 6))
        if state["on_wait"]:
            state["on_wait"]()
        state["t"] += seconds
        return event.is_set()
    monkeypatch.setattr(guard_mod, "_light_wait", wait)
    return state


@pytest.fixture
def wire(monkeypatch):
    state = {"calls": [], "answers": {}, "hook": None}

    def fake(ip, port, kind, **kw):
        state["calls"].append((ip, port, kind, kw))
        if state["hook"]:
            got = state["hook"](ip, port, kind, kw)
            if got is not None:
                return got
        return state["answers"].get((ip, port, kind), ok(kind))
    monkeypatch.setattr(guard_mod.lightwire, "read", fake)
    return state


@pytest.fixture
def g(tmp_path, monkeypatch, clock, wire):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path)
    plan(guard, D1, D2, DL)
    return guard


def plan(guard, *devices):
    """The light plan, and (T7a-2: the doors read the current tier from the tier plan) one tier-plan entry and build
    decision per device:
    a light-read tier (embedded, truly_fragile) stands as infrastructure there, so these door tests keep testing the
    door; leave_alone and an unknown tier stay as given."""
    guard._light_plan = {r: d for d in devices for r in d.reads}
    guard._tier_plan = {d.ips: TierDevice(d.ips, tiers.INFRASTRUCTURE if d.tier in tiers.TIERS[:3] else d.tier,
                                          "test", None, 3, None, None)
                        for d in devices if type(d.ips) is tuple}
    guard._tier_base = {ips: tiers.Decision(e.tier, 3, "test", False) for ips, e in guard._tier_plan.items()
                        if e.tier in tiers.TIERS}      # the build's decision the after-read re-judge starts from
    guard._tier_mode = "slow-deep"                      # and the build's mode (the write path fails closed without one)
    guard._tier_reads = {ips: () for ips in guard._tier_plan}         # and the build's per-device read index
    for d in devices:
        if type(d) is LightDevice and type(d.ips) is tuple and type(d.reads) is tuple:
            guard._tier_reads[d.ips] = d.reads


def audit(tmp_path):
    return [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]


def refused(g, tmp_path, wire, args, match, exc=Refused):
    before = len(wire["calls"])
    with pytest.raises(exc, match=match):
        g.lightread(*args)
    assert len(wire["calls"]) == before                       # the wire was never reached
    last = audit(tmp_path)[-1]
    assert (last["result"], last["tool"]) == ("REFUSED", "lightread"), last
    return last


# --- shadow mode (I5, §5.4) ---------------------------------------------------------------------------------------------

def test_while_fragile_tiers_are_off_a_planned_read_is_refused(tmp_path, monkeypatch, clock, wire):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)          # on since T11: shadow mode is tested by patching it off
    guard = make_guard(tmp_path)
    plan(guard, D1)
    last = refused(guard, tmp_path, wire, (A, 22, "ssh"), "off")
    assert "shadow" in last["reason"] or "off" in last["reason"]


@pytest.mark.parametrize("value", [1, "yes", None, False])
def test_the_flag_must_be_exactly_true(tmp_path, monkeypatch, clock, wire, value):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", value)
    guard = make_guard(tmp_path)
    plan(guard, D1)
    refused(guard, tmp_path, wire, (A, 22, "ssh"), "off")


def test_the_flag_is_read_at_call_time(g, monkeypatch, wire):
    g.lightread(A, 22, "ssh")
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    with pytest.raises(Refused, match="off"):
        g.lightread(A, 443, "tls")
    assert len(wire["calls"]) == 1


# --- a planned read -----------------------------------------------------------------------------------------------------

def test_a_planned_read_is_audited_made_once_and_kept(g, tmp_path, wire):
    wire["answers"][(A, 22, "ssh")] = ok("ssh", banner=b"SSH-2.0-x\r\n", bytes_read=11)
    got = g.lightread(A, 22, "ssh")
    assert got.banner == b"SSH-2.0-x\r\n"
    ((ip, port, kind, kw),) = wire["calls"]
    assert (ip, port, kind, kw["https"]) == (A, 22, "ssh", False)
    assert callable(kw["register"]) and callable(kw["unregister"]) and kw["wall_s"] <= lightwire.WALL_S
    assert g._light_reads[(A, 22, "ssh")] is got
    lines = [r for r in audit(tmp_path) if r["tool"] == "lightread"]
    assert [r["result"] for r in lines] == ["ALLOWED", "RESULT"]
    assert (lines[0]["ip"], lines[0]["port"], lines[0]["kind"]) == (A, 22, "ssh")
    assert lines[1]["error"] is None and lines[1]["answered"] is True


def test_the_result_line_names_the_certificate_by_hash_not_by_bytes(g, tmp_path, wire):
    wire["answers"][(A, 443, "tls")] = ok("tls", protocol="TLSv1", cipher=("AES128-SHA", "TLSv1.0", 128),
                                          cert_der=b"0\x82\x01\x02der")
    g.lightread(A, 443, "tls")
    last = audit(tmp_path)[-1]
    assert last["result"] == "RESULT" and last["protocol"] == "TLSv1"
    assert len(last["cert_sha256"]) == 64 and "der" not in json.dumps(last)


def test_no_retry_a_read_is_tried_once(g, tmp_path, wire):
    g.lightread(A, 22, "ssh")
    refused(g, tmp_path, wire, (A, 22, "ssh"), "one try")


# --- the plan ------------------------------------------------------------------------------------------------------------

def test_the_light_plan_is_none_on_a_new_guard(tmp_path):
    assert make_guard(tmp_path)._light_plan is None


def test_with_no_plan_every_read_is_refused(g, tmp_path, wire):
    g._light_plan = None
    refused(g, tmp_path, wire, (A, 22, "ssh"), "no light-read plan")


def test_a_read_off_the_plan_is_refused(g, tmp_path, wire):
    refused(g, tmp_path, wire, (A, 8080, "http"), "not a planned read")
    refused(g, tmp_path, wire, (PLAIN, 22, "ssh"), "auto-fragile")         # r1 NIT-2: the target's scope first
    refused(g, tmp_path, wire, (C, 636, "http"), "not a planned read")


@pytest.mark.parametrize("entry", [
    "not a device",
    LightDevice(ips=(A,), tier="truly_fragile", reads=()),                       # the read is not among its reads
    LightDevice(ips=(C,), tier="truly_fragile", reads=((A, 22, "ssh"),)),       # the address is not one of its own
    LightDevice(ips=[A], tier="truly_fragile", reads=((A, 22, "ssh"),)),        # not a tuple of addresses
    LightDevice(ips=(A,), tier="truly_fragile", reads=((A, 22, "ssh"),), never=None),
], ids=["not-a-device", "read-not-listed", "address-not-its-own", "ips-not-tuple", "never-unreadable"])
def test_a_plan_entry_that_cannot_be_read_is_refused(g, tmp_path, wire, entry):
    g._light_plan = {(A, 22, "ssh"): entry}
    refused(g, tmp_path, wire, (A, 22, "ssh"), "plan")


def test_a_leave_alone_device_is_refused(g, tmp_path, wire):
    refused(g, tmp_path, wire, (LEAVE, 22, "ssh"), "leave_alone")


@pytest.mark.parametrize("tier", ["deep", "", None, "LEAVE_ALONE", "infrastructure "])
def test_a_tier_that_is_not_one_is_refused(g, tmp_path, wire, tier):
    plan(g, LightDevice(ips=(C,), tier=tier, reads=((C, 22, "ssh"),)))
    refused(g, tmp_path, wire, (C, 22, "ssh"), "tier")


# --- never-ports and the table (I12, I19) ----------------------------------------------------------------------------

@pytest.mark.parametrize("port, kind", [(9100, "http"), (631, "http"), (515, "ssh"), (23, "ssh"), (161, "ssh"),
                                        (162, "http"), (554, "http"), (502, "http"), (104, "tls"), (5006, "http")])
def test_a_never_port_is_refused_even_when_planned(g, tmp_path, wire, port, kind):
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, port, kind),)))
    refused(g, tmp_path, wire, (C, port, kind), "never")


def test_a_port_the_device_names_for_printing_is_refused(g, tmp_path, wire):
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 443, "tls"),), never=frozenset({443})))
    refused(g, tmp_path, wire, (C, 443, "tls"), "never")


@pytest.mark.parametrize("port, kind", [(636, "http"), (993, "http"), (8080, "tls"), (80, "tls"), (8081, "http"),
                                        (8008, "tls"), (3389, "tls")])
def test_a_pair_off_the_read_table_is_refused_even_when_planned(g, tmp_path, wire, port, kind):
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, port, kind),)))
    refused(g, tmp_path, wire, (C, port, kind), "read table")


def test_8008_http_and_ssh_on_a_named_port_pass_the_table(g, wire):
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 8008, "http"), (C, 2222, "ssh")),
                        ssh_named=frozenset({2222})))
    g.lightread(C, 8008, "http")
    g.lightread(C, 2222, "ssh")
    assert [c[:3] for c in wire["calls"]] == [(C, 8008, "http"), (C, 2222, "ssh")]


# --- arguments ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("args", [("example.com", 22, "ssh"), ("192.0.2.010", 22, "ssh"), (" 192.0.2.10", 22, "ssh"),
                                  (A, "22", "ssh"), (A, True, "ssh"), (A, 22.0, "ssh"), (A, 0, "ssh"),
                                  (A, 65536, "ssh"), (A, 443, "https"), (A, 443, None), ([A], 22, "ssh"),
                                  (None, 22, "ssh")], ids=repr)
def test_a_read_that_is_not_an_address_port_and_kind_is_refused(g, tmp_path, wire, args):
    refused(g, tmp_path, wire, args, "not a light read")


# --- scope at the door -------------------------------------------------------------------------------------------------

def test_a_denied_address_of_the_device_is_refused(g, tmp_path, wire):
    plan(g, LightDevice(ips=(C, DENIED), tier="embedded", reads=((C, 22, "ssh"),)))
    refused(g, tmp_path, wire, (C, 22, "ssh"), "not allowed")


def test_a_site_fragile_address_is_left_alone(g, tmp_path, wire):
    """I13: the site's scope.fragile means leave_alone, whatever the plan says."""
    plan(g, LightDevice(ips=(SITE,), tier="embedded", reads=((SITE, 22, "ssh"),)))
    refused(g, tmp_path, wire, (SITE, 22, "ssh"), "scope.fragile")


def test_an_address_the_scanner_never_judged_fragile_is_refused(g, tmp_path, wire):
    plan(g, LightDevice(ips=(PLAIN,), tier="embedded", reads=((PLAIN, 22, "ssh"),)))
    refused(g, tmp_path, wire, (PLAIN, 22, "ssh"), "auto-fragile")


def test_during_the_hand_off_no_light_read_runs(g, tmp_path, wire):
    g.hold_handoff()
    refused(g, tmp_path, wire, (A, 22, "ssh"), "hand-off")


# --- N10: no answer at all on the first read -------------------------------------------------------------------------

def test_a_first_read_with_no_answer_skips_the_devices_other_reads(g, tmp_path, wire):
    wire["answers"][(A, 22, "ssh")] = silent("ssh")
    assert g.lightread(A, 22, "ssh").answered is False
    refused(g, tmp_path, wire, (A, 443, "tls"), "no answer")
    refused(g, tmp_path, wire, (B, 80, "http"), "no answer")                 # its other address too
    g.lightread(C, 22, "ssh")                                                # another device is untouched


def test_only_the_first_read_decides(g, wire):
    g.lightread(A, 22, "ssh")
    wire["answers"][(A, 443, "tls")] = silent("tls")
    g.lightread(A, 443, "tls")
    g.lightread(A, 443, "http")
    assert len(wire["calls"]) == 3


# --- tls: disabled, and http after tls ----------------------------------------------------------------------------------

def test_with_the_tls_kind_disabled_tls_and_https_ports_are_refused(g, tmp_path, wire, monkeypatch):
    monkeypatch.setattr(guard_mod.lightwire, "_PIN", None)
    refused(g, tmp_path, wire, (A, 443, "tls"), "tls kind is disabled")
    refused(g, tmp_path, wire, (A, 443, "http"), "tls kind is disabled")     # a tls-then-http port gets no read
    g.lightread(A, 22, "ssh")
    g.lightread(B, 80, "http")                                               # an http-only port still reads
    assert wire["calls"][-1][3]["https"] is False


def test_http_on_a_tls_then_http_port_waits_for_its_tls_read(g, tmp_path, wire):
    refused(g, tmp_path, wire, (A, 443, "http"), "tls read of this port comes first")
    g.lightread(A, 443, "tls")
    g.lightread(A, 443, "http")                                              # the refusal was not a try
    assert wire["calls"][-1][:3] == (A, 443, "http") and wire["calls"][-1][3]["https"] is True


def test_a_failed_tls_read_gives_plain_http(g, wire):
    wire["answers"][(B, 8443, "tls")] = LightAnswer(kind="tls", error="tls", answered=True)
    g.lightread(B, 8443, "tls")
    g.lightread(B, 8443, "http")
    assert wire["calls"][-1][3]["https"] is False


def test_an_http_only_port_is_plain_http(g, wire):
    g.lightread(B, 80, "http")
    assert wire["calls"][-1][3]["https"] is False


# --- one at a time per device, 0.5 s apart (§2.5, Q2) ------------------------------------------------------------------

def test_two_reads_of_one_device_never_run_at_once(g, tmp_path, wire):
    inner = []

    def hook(ip, port, kind, kw):
        if (ip, port) == (A, 22):
            with pytest.raises(Refused, match="in flight"):
                g.lightread(B, 80, "http")
            inner.append("refused")
    wire["hook"] = hook
    g.lightread(A, 22, "ssh")
    assert inner == ["refused"]
    g.lightread(B, 80, "http")                                               # not tried by the refusal
    assert [c[:3] for c in wire["calls"]] == [(A, 22, "ssh"), (B, 80, "http")]


def test_reads_of_one_device_are_at_least_half_a_second_apart(g, clock, wire):
    g.lightread(A, 22, "ssh")
    assert clock["waits"] == []
    g.lightread(A, 443, "tls")
    assert clock["waits"] == [0.5]


def test_the_gap_runs_from_the_end_of_the_last_read(g, clock, wire):
    def slow(ip, port, kind, kw):
        clock["t"] += 3.0                                                    # a read that took 3 s
    wire["hook"] = slow
    g.lightread(A, 22, "ssh")
    g.lightread(A, 443, "tls")
    assert clock["waits"] == [0.5]


def test_no_wait_once_the_gap_has_passed_or_on_another_device(g, clock, wire):
    g.lightread(A, 22, "ssh")
    g.lightread(C, 22, "ssh")
    assert clock["waits"] == []
    clock["t"] += 0.2
    g.lightread(A, 443, "tls")
    assert clock["waits"] == [0.3]
    clock["t"] += 0.7
    g.lightread(A, 443, "http")
    assert clock["waits"] == [0.3]


def test_the_gap_constant_is_half_a_second():
    assert guard_mod.LIGHT_GAP_S == 0.5


def test_reads_of_distinct_devices_may_run_at_once(g, wire):
    out = []
    ts = [threading.Thread(target=lambda a=a: out.append(g.lightread(*a).error))
          for a in ((A, 22, "ssh"), (C, 22, "ssh"))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert out == [None, None]


# --- Stop and the window (I17, §5.2) ---------------------------------------------------------------------------------

def test_after_stop_every_read_is_refused(g, tmp_path, wire):
    g.stop()
    last = refused(g, tmp_path, wire, (A, 22, "ssh"), "stopped", exc=Stopped)
    assert last["reason"] == "run was stopped"


def test_a_stop_during_the_gap_reaches_no_host(g, tmp_path, clock, wire):
    g.lightread(A, 22, "ssh")
    clock["on_wait"] = g.stop
    with pytest.raises(Stopped):
        g.lightread(A, 443, "tls")
    assert len(wire["calls"]) == 1
    assert g._light_busy == set()


def test_stop_wakes_a_waiting_read(g):
    assert not g._light_halt.is_set()
    g.stop()
    assert g._light_halt.is_set()


def test_stop_shuts_an_in_flight_read_and_the_result_is_still_audited(g, tmp_path, wire):
    shut = []

    class Sock:
        def shutdown(self, how):
            shut.append(how)

    def hook(ip, port, kind, kw):
        s = Sock()
        assert kw["register"](s) is True
        g.stop()
        kw["unregister"](s)
        return LightAnswer(kind=kind, error="reset", answered=False)
    wire["hook"] = hook
    with pytest.raises(Stopped):
        g.lightread(A, 22, "ssh")
    assert shut
    results = [r for r in audit(tmp_path) if r["result"] == "RESULT"]
    assert results and results[-1]["error"] == "stopped"
    assert g._light_busy == set() and g._light_socks == set()


def test_a_socket_registered_after_a_stop_is_shut_and_told_to_stop(g):
    shut = []

    class Sock:
        def shutdown(self, how):
            shut.append(how)
    assert g._light_register(Sock()) is True and not shut
    g.stop()
    assert g._light_register(Sock()) is False and shut


def test_a_stop_after_the_first_check_is_caught_under_the_lock(g, tmp_path, wire, monkeypatch):
    def late(tool, args):
        g.stop()
        return None
    monkeypatch.setattr(g, "_still_running", late)
    with pytest.raises(Stopped):
        g.lightread(A, 22, "ssh")
    assert wire["calls"] == [] and g._light_tried == set() and g._light_busy == set()


def test_after_the_window_ends_every_read_is_refused(tmp_path, monkeypatch, clock, wire):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path, not_after=datetime.now(timezone.utc) - timedelta(seconds=1))
    plan(guard, D1)
    refused(guard, tmp_path, wire, (A, 22, "ssh"), "window", exc=WindowEnded)


def test_a_window_that_ends_during_the_read_raises_after_the_result_line(tmp_path, monkeypatch, clock, wire):
    """Mutant G18 (ui-3, 5ca85cc5): the window ending mid-read marks the answer stopped AND raises WindowEnded."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path, not_after=datetime.now(timezone.utc) + timedelta(seconds=30))
    plan(guard, D1)

    def hook(ip, port, kind, kw):
        monkeypatch.setattr(guard, "window_left", lambda: 0.0)
        return LightAnswer(kind=kind, error=None, answered=True, banner=b"SSH-2.0-x\r\n")
    wire["hook"] = hook
    with pytest.raises(WindowEnded):
        guard.lightread(A, 22, "ssh")
    results = [r for r in audit(tmp_path) if r["result"] == "RESULT"]
    assert results and results[-1]["error"] == "stopped"
    assert guard._light_reads[(A, 22, "ssh")].error == "stopped" and guard._light_busy == set()


def test_the_wall_is_capped_by_the_window_left(tmp_path, monkeypatch, clock, wire):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path, not_after=datetime.now(timezone.utc) + timedelta(seconds=3))
    plan(guard, D1)
    guard.lightread(A, 22, "ssh")
    assert 0 < wire["calls"][0][3]["wall_s"] <= 3


# --- static pins ---------------------------------------------------------------------------------------------------------

def _wire_refs(path: Path) -> set[str]:
    """Every way a file reaches lightwire: an import (any form), an attribute named lightwire, a string argument naming
    it (import_module, __import__, getattr). Comments and docstrings are not code."""
    tree = ast.parse(path.read_text())
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names if "lightwire" in a.name}
        elif isinstance(node, ast.ImportFrom):
            if "lightwire" in (node.module or "") or any("lightwire" in a.name for a in node.names):
                out.add(f"from {node.module}")
        elif isinstance(node, ast.Attribute) and node.attr == "lightwire":
            out.add("attribute")
        elif isinstance(node, ast.Call):
            out |= {f"string {a.value}" for a in [*node.args, *(k.value for k in node.keywords)]
                    if isinstance(a, ast.Constant) and isinstance(a.value, str) and "lightwire" in a.value}
    return out


def test_only_the_guard_imports_lightwire():
    users = sorted(p.relative_to(REPO).as_posix() for d in ("scanengine", "app") for p in (REPO / d).rglob("*.py")
                   if p.name != "lightwire.py" and _wire_refs(p))
    assert users == ["scanengine/guard.py"]


@pytest.mark.parametrize("src", ["import scanengine.lightwire\n", "from scanengine import lightwire\n",
                                 "from scanengine.lightwire import read\n", "from . import lightwire\n",
                                 "import importlib\nimportlib.import_module('scanengine.lightwire')\n",
                                 "__import__('scanengine.lightwire')\n", "def f(g):\n    return g.lightwire.read\n",
                                 "def f(g):\n    return getattr(g, 'lightwire')\n"])
def test_the_lightwire_pin_sees_every_way_in(tmp_path, src):
    p = tmp_path / "m.py"
    p.write_text(src)
    assert _wire_refs(p)


def test_lightwire_imports_nothing_from_the_engine():
    tree = ast.parse((REPO / "scanengine" / "lightwire.py").read_text())
    mods = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | \
        {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any(m.startswith("scanengine") or m == "" for m in mods), mods


def _light_plan_writes(path: Path) -> list[tuple]:
    """Each place a file sets `_light_plan`: an assignment (plain, annotated, augmented, in a tuple), a setattr or
    __dict__/vars() key naming it, or the name as a string anywhere else. (class, function, value) per hit."""
    tree = ast.parse(path.read_text())
    hits = []

    def walk(node, cls=None, fn=None):
        for child in ast.iter_child_nodes(node):
            c, f = cls, fn
            if isinstance(child, ast.ClassDef):
                c = child.name
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                f = child.name
            targets = []
            if isinstance(child, ast.Assign):
                targets = child.targets
            elif isinstance(child, (ast.AnnAssign, ast.AugAssign)):
                targets = [child.target]
            for t in targets:
                for n in ast.walk(t):
                    if isinstance(n, ast.Attribute) and n.attr == "_light_plan":
                        value = child.value
                        hits.append((c, f, "None" if isinstance(value, ast.Constant) and value.value is None
                                     else type(child).__name__ + ":" + ast.dump(value)[:40]))
            if isinstance(child, ast.Constant) and child.value == "_light_plan":
                hits.append((c, f, "string"))
            walk(child, c, f)
    walk(tree)
    return hits


def test_only_guard_init_and_the_tier_build_set_the_light_plan():
    """Q3, lifted by T7a-1: __init__ sets it to None, and Guard.tier_plan_build alone sets it, once, to the plan it built
    (its local `light`); nothing else in scanengine or app writes it, in any form the pin sees."""
    found = {}
    for d in ("scanengine", "app"):
        for p in (REPO / d).rglob("*.py"):
            hits = _light_plan_writes(p)
            if hits:
                found[p.relative_to(REPO).as_posix()] = hits
    assert found == {"scanengine/guard.py": [("Guard", "__init__", "None"),
                                             ("Guard", "tier_plan_build", "Assign:" + ast.dump(ast.Name("light"))[:40])]}, \
        found


@pytest.mark.parametrize("src", ["class G:\n    def f(self):\n        self._light_plan = {}\n",
                                 "def f(g):\n    setattr(g, '_light_plan', {})\n",
                                 "def f(g):\n    g.__dict__['_light_plan'] = {}\n",
                                 "def f(g):\n    g._light_plan: dict = {}\n",
                                 "def f(g):\n    g._light_plan |= {}\n",
                                 "def f(g, h):\n    g._light_plan, h.x = {}, 1\n"])
def test_the_light_plan_pin_sees_every_write(tmp_path, src):
    p = tmp_path / "m.py"
    p.write_text(src)
    assert _light_plan_writes(p)


# --- added with the code commit: plan entries that share an address, a wire that raises --------------------------------

def test_two_plan_entries_sharing_an_address_share_the_gap_the_busy_mark_and_n10(g, tmp_path, clock, wire):
    """A malformed plan (two devices naming one address) must not open a second read on that address at once, nor
    skip the gap, nor escape N10: the guard keeps these per address."""
    x = LightDevice(ips=(A,), tier="truly_fragile", reads=((A, 22, "ssh"),))
    y = LightDevice(ips=(A, B), tier="truly_fragile", reads=((A, 80, "http"), (B, 80, "http")))
    plan(g, x, y)
    inner = []

    def hook(ip, port, kind, kw):
        if port == 22:
            with pytest.raises(Refused, match="in flight"):
                g.lightread(A, 80, "http")
            inner.append("refused")
    wire["hook"] = hook
    g.lightread(A, 22, "ssh")
    assert inner == ["refused"]
    g.lightread(B, 80, "http")
    assert clock["waits"] == [0.5]                                           # B's device holds A: the gap applies


def test_n10_follows_an_address_into_another_plan_entry(g, tmp_path, wire):
    x = LightDevice(ips=(A,), tier="truly_fragile", reads=((A, 22, "ssh"),))
    y = LightDevice(ips=(A, B), tier="truly_fragile", reads=((B, 80, "http"),))
    plan(g, x, y)
    wire["answers"][(A, 22, "ssh")] = silent("ssh")
    g.lightread(A, 22, "ssh")
    refused(g, tmp_path, wire, (B, 80, "http"), "no answer")


def test_a_wire_that_raises_is_recorded_as_no_answer(g, tmp_path, wire):
    def hook(ip, port, kind, kw):
        raise RuntimeError("boom")
    wire["hook"] = hook
    got = g.lightread(A, 22, "ssh")
    assert (got.error, got.answered) == ("error", False)
    assert audit(tmp_path)[-1]["result"] == "RESULT" and g._light_busy == set()


@pytest.mark.parametrize("ips", [("example.com",), ("192.0.2.010",), ()])
def test_a_plan_entry_whose_addresses_are_not_literals_is_refused(g, tmp_path, wire, ips):
    g._light_plan = {(A, 22, "ssh"): LightDevice(ips=ips, tier="truly_fragile", reads=((A, 22, "ssh"),))}
    refused(g, tmp_path, wire, (A, 22, "ssh"), "plan")


# --- r1 (safety r0 36158915) ---------------------------------------------------------------------------------------------

def test_http_alone_on_a_tls_then_http_port_is_refused_tls_first(g, tmp_path, wire):
    """MINOR-2: tls-before-http comes from the frozen table, not the plan entry: a mis-shaped plan with http only on 443
    gets no plain http."""
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 443, "http"),)))
    refused(g, tmp_path, wire, (C, 443, "http"), "tls read of this port comes first")


def test_http_alone_on_a_tls_then_http_port_is_refused_while_tls_is_disabled(g, tmp_path, wire, monkeypatch):
    monkeypatch.setattr(guard_mod.lightwire, "_PIN", None)
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 8443, "http"),)))
    refused(g, tmp_path, wire, (C, 8443, "http"), "tls kind is disabled")


def test_ssh_on_a_port_not_named_ssh_is_refused_even_when_planned(g, tmp_path, wire):
    """Pen ruling: the table's ssh gate is 22 or a port the device's ports.json names exactly ssh (ssh_named)."""
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 2222, "ssh"),)))
    refused(g, tmp_path, wire, (C, 2222, "ssh"), "read table")
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 2222, "ssh"),), ssh_named=frozenset({2200})))
    refused(g, tmp_path, wire, (C, 2222, "ssh"), "read table")


def test_a_never_port_wins_over_ssh_named(g, tmp_path, wire):
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 23, "ssh"),), ssh_named=frozenset({23})))
    refused(g, tmp_path, wire, (C, 23, "ssh"), "never")


@pytest.mark.parametrize("named", [{2222}, frozenset({"2222"}), frozenset({True}), frozenset({0}), None],
                         ids=["set", "str", "bool", "zero", "none"])
def test_an_ssh_named_that_cannot_be_read_is_refused(g, tmp_path, wire, named):
    plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 22, "ssh"),), ssh_named=named))
    refused(g, tmp_path, wire, (C, 22, "ssh"), "plan")


class _LyingStr(str):
    def __eq__(self, other):
        return True

    __hash__ = str.__hash__


def test_a_str_subclass_target_is_refused(g, tmp_path, wire):
    """NIT-2: X1, an address whose __eq__ lies, never matches a plan entry."""
    refused(g, tmp_path, wire, (_LyingStr("192.0.2.20"), 22, "ssh"), "not a light read")


@pytest.mark.parametrize("target, match", [(DENIED, "not allowed"), (SITE, "scope.fragile"), (PLAIN, "auto-fragile")])
def test_the_target_address_itself_is_checked_against_scope(g, tmp_path, wire, target, match):
    """NIT-2: scope binds the target as well as its device: checked before the plan is read, so even with no plan
    the reason names the scope."""
    g._light_plan = None
    refused(g, tmp_path, wire, (target, 22, "ssh"), match)


def _exchange_refs(path: Path) -> list[tuple]:
    """Each reference to Guard._light_exchange (attribute, name, or a string naming it): (class, function) per hit."""
    tree = ast.parse(path.read_text())
    hits = []

    def walk(node, cls=None, fn=None):
        for child in ast.iter_child_nodes(node):
            c, f = cls, fn
            if isinstance(child, ast.ClassDef):
                c = child.name
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                f = child.name
            if (isinstance(child, ast.Attribute) and child.attr == "_light_exchange"
                    or isinstance(child, ast.Name) and child.id == "_light_exchange"
                    or isinstance(child, ast.Constant) and isinstance(child.value, str)
                    and "_light_exchange" in child.value and not _docstring(node, child)):
                hits.append((c, f))
            walk(child, c, f)
    walk(tree)
    return hits


def _docstring(parent, node) -> bool:
    body = getattr(parent, "body", None)
    return bool(body) and isinstance(body[0], ast.Expr) and body[0].value is node


def test_only_guard_lightread_calls_light_exchange():
    """NIT-1: _light_exchange skips the flag, the plan, scope and never-ports: only lightread may reach it. (sys.modules
    and vars() routes are left for T7a.)"""
    found = {}
    for d in ("scanengine", "app"):
        for p in (REPO / d).rglob("*.py"):
            hits = _exchange_refs(p)
            if hits:
                found[p.relative_to(REPO).as_posix()] = hits
    assert found == {"scanengine/guard.py": [("Guard", "lightread")]}, found


@pytest.mark.parametrize("src", ["def f(g):\n    g._light_exchange(1, 2, 3, 4, 5)\n",
                                 "def f(g):\n    return getattr(g, '_light_exchange')\n",
                                 "from scanengine.guard import Guard\nx = Guard._light_exchange\n"])
def test_the_light_exchange_pin_sees_each_way_in(tmp_path, src):
    p = tmp_path / "m.py"
    p.write_text(src)
    assert _exchange_refs(p)
