"""NEXT 624c1 (self-fixing scans part c1: the quiet gate; spec 2026-12-06 §3, §5, §9 tests 2c/3b/4, §13 r3-m2).

The five quiet gate points, on the real Guard: `Guard.call` (`_call(..., quiet_gate=True)`: after `_vet_args`
returns and before the slot, and again after `_vet_again` returns), `Guard.vet`, `hvread`, `loginread`, and
`_tier_gate` after its own checks and before the tier health check (D2). A gate refusal is `QuietRefused`; it is
raised before any socket, process or tool call; an unreadable quiet set fails closed; every existing refusal wins
(m2: the gate sits after the checks); hvread, loginread and `_tier_refuse` keep its type (r3-m1); the tier path's
own health checks, baseline, final check, `_health_ping`, `_vet_args` and lightread are never gated (D2, r3-m2);
a quiet refusal never records a busy device, a hypervisor try or the one login try (r3-m2).

Still inert: the gate reads only what `Guard.quiet` grew, and no production code calls that door yet (624c2 is its
caller). Offline: echo and fake ping scripts in tmp_path, fake wires, documentation addresses only.
"""
import ast
import inspect
import json

import pytest

from helpers import ECHO, join_all, make_scope
from scanengine import guard as guard_mod
from scanengine import healthjudge as hj
from scanengine import loginwire
from scanengine.grammar import Ctx, Grammar, GRAMMARS, Refused, target_ip
from scanengine.guard import HANDOFF_REFUSAL, Guard, QuietRefused
from scanengine.intensity import TODAY
from scanengine.scope import NameMap
from test_guard import (WAIT_S, audit_lines, count_popens, ctx,  # noqa: F401  (ctx: fixture)
                        queued_call, sleeper_guard, write_targets)
from test_guard_fragile import ANY
from test_hvcheck_step2_guard import (ESXI, TWO_A, TWO_B, audit as hv_audit,  # noqa: F401
                                      g as hv_guard, planned as hv_planned)
from test_next343_t5_health import PING_ARGS, clock, real, wire  # noqa: F401  (clock, wire: fixtures `real` needs)
from test_next343_t7b_door import (PAN, T1, audit as t7b_audit, make as t7b_make, nuclei_runs,  # noqa: F401
                                   ready as t7b_ready, wire as t7b_wire, wire_calls)
from test_next409_login import _row, _table

IP = "192.0.2.10"


def audit(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]


# --- test 2c: the gate on Guard.call and Guard.vet ----------------------------------------------------------------

def test_2c_a_call_queued_before_a_mark_is_refused_after_its_wait(ctx, tmp_path, monkeypatch):
    """A call that passed the gate, waited for its slot and got it is gated again after `_vet_again` (point 1's
    second half): the mark landed while it waited, so it is refused with `QuietRefused` before Popen."""
    g = sleeper_guard(ctx, tmp_path)
    started = count_popens(monkeypatch)
    held = g.budget.acquire("sleeper", frozenset({"192.0.2.5"}), None)      # a running call's slot
    t, outcome = queued_call(g, ["-s", "0", "192.0.2.5"])
    try:
        assert g.quiet("192.0.2.5", "no_answer") is True                    # the mark lands during the wait
    finally:
        g.budget.release(held)
    join_all([t], WAIT_S)
    assert type(outcome.get("error")) is QuietRefused
    assert started == []                                                    # after the wait, before Popen
    assert g.budget.running("sleeper") == 0                                 # the slot went back
    last = audit_lines(tmp_path)[-1]
    assert (last["result"], last["tool"]) == ("REFUSED", "sleeper") and "quiet" in last["reason"]
    assert g.quiet_set() == frozenset({"192.0.2.5"})                        # the gate removed nothing


def test_2c_a_range_overlapping_a_quiet_address_is_refused(ctx, tmp_path, monkeypatch):
    """As #10 refuses a deep range over a fragile network, the gate refuses a range holding a quiet address. The
    refusal is before the slot (point 1's first half): acquire is never reached."""
    g = Guard(ctx, tmp_path / "audit.jsonl", {"anything": ECHO}, ANY)
    g.vet("anything", ["192.0.2.5"])                                        # names the address for the quiet door
    assert g.quiet("192.0.2.5", "no_answer") is True
    started = count_popens(monkeypatch)
    acquired = []
    acquire = g.budget.acquire
    monkeypatch.setattr(g.budget, "acquire", lambda *a, **k: acquired.append(a) or acquire(*a, **k))
    with pytest.raises(QuietRefused, match="192.0.2.5"):
        g.call("anything", ["192.0.2.0/24"], "a.log")
    assert acquired == [] and started == []                                 # refused before the slot, no process
    last = audit_lines(tmp_path)[-1]
    assert (last["result"], last["tool"]) == ("REFUSED", "anything") and "quiet" in last["reason"]


def test_2c_an_unreadable_quiet_set_fails_closed(ctx, tmp_path, monkeypatch):
    """The gate fails closed: a quiet set that cannot be read refuses the call (it is never read as none quiet)."""
    g = Guard(ctx, tmp_path / "audit.jsonl", {"anything": ECHO}, ANY)

    def unreadable():
        raise RuntimeError("the set cannot be read")
    monkeypatch.setattr(g, "quiet_set", unreadable)
    started = count_popens(monkeypatch)
    with pytest.raises(QuietRefused, match="quiet set could not be read"):
        g.call("anything", ["192.0.2.5"], "a.log")
    assert started == []
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


# --- test 3b: the raise sites and the kept type -------------------------------------------------------------------

def _tree():
    return ast.parse(inspect.getsource(guard_mod))


def _func(tree, name):
    found = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(found) == 1, name
    return found[0]


def _gate_calls(node):
    out = [n for n in ast.walk(node) if isinstance(n, ast.Call) and (
        isinstance(n.func, ast.Attribute) and n.func.attr == "_quiet_gate"
        or isinstance(n.func, ast.Name) and n.func.id == "_quiet_gate")]
    return sorted(out, key=lambda n: n.lineno)


def _line(node, attr):
    lines = [n.lineno for n in ast.walk(node) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and n.func.attr == attr]
    assert len(lines) == 1, attr
    return lines[0]


def _inside_quiet_gate_if(call, func):
    parent = {child: node for node in ast.walk(func) for child in ast.iter_child_nodes(node)}
    node = call
    while node in parent:
        node = parent[node]
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "quiet_gate":
            return True
    return False


def test_3b_the_five_gate_points_are_pinned():
    """The gate exists at the five points and nowhere else; the order is the spec's (§5, m2)."""
    tree = _tree()
    # point 1: `_call`, twice (after `_vet_args`, after `_vet_again`), each only when the caller asked
    call = _func(tree, "_call")
    gates = _gate_calls(call)
    assert len(gates) == 2
    assert all(_inside_quiet_gate_if(g, call) for g in gates)
    assert _line(call, "_vet_args") < gates[0].lineno < _line(call, "acquire")
    assert _line(call, "_vet_again") < gates[1].lineno < _line(call, "_audit_allowed")
    # `call` is the one door that asks for the gate; `_call`'s default is off (the tier and the listener paths)
    assert inspect.signature(Guard._call).parameters["quiet_gate"].default is False
    asked = [k for n in ast.walk(_func(tree, "call")) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and n.func.attr == "_call" for k in n.keywords]
    assert any(k.arg == "quiet_gate" and isinstance(k.value, ast.Constant) and k.value.value is True
               for k in asked)
    # point 2: `Guard.vet`, after `_vet_args` returns and before the ALLOWED line
    vet = _func(tree, "vet")
    (gate,) = _gate_calls(vet)
    assert _line(vet, "_vet_args") < gate.lineno < _line(vet, "_audit_allowed")
    # point 3 and 4: both doors, after every check, before the request is built and the try is recorded
    for name, door in (("hvread", "hvread"), ("loginread", "loginread")):
        fn = _func(tree, name)
        (gate,) = _gate_calls(fn)
        assert gate.lineno < _line(fn, "request_bytes"), name
        assert any(isinstance(n, ast.Try) and gate.lineno < n.end_lineno for n in ast.walk(fn)), name
    # point 5: `_tier_gate`, after its last check, before the return (the tier health check is sent by the caller)
    tier = _func(tree, "_tier_gate")
    (gate,) = _gate_calls(tier)
    returns = [n.lineno for n in ast.walk(tier) if isinstance(n, ast.Return)]
    assert _line(tier, "_health_pair_vet") < gate.lineno < min(returns)
    # and no other function gates
    holders = sorted(n.name for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and _gate_calls(n))
    assert holders == ["_call", "_tier_gate", "hvread", "loginread", "vet"]
    # never gated (D2, r3-m2): the quiet set is read by the gate points only
    for name in ("_vet_args", "_health_ping", "_health_gate", "_health_once", "_health_wire",
                 "baseline", "health", "final_check", "lightread"):
        fn = _func(tree, name)
        assert not _gate_calls(fn), name
        assert not [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == "QuietRefused"], name
    assert issubclass(QuietRefused, Refused)


def test_3b_the_hvread_door_keeps_quiet_refused(hv_guard, tmp_path):
    """Point 3: a planned hypervisor read of a quiet device is refused with the type kept (m1). r3-m2: the refusal
    comes before the try is recorded, so the device is not left busy and the one try is not burned."""
    g = hv_guard
    g.vet("echoer", ["192.0.2.10"])                                         # names the address before the hold
    plan = hv_planned(g)
    assert plan[("192.0.2.10",)].reads == (("192.0.2.10", 443, "vmware"),)
    assert g.quiet("192.0.2.10", "no_answer") is True
    with pytest.raises(QuietRefused):
        g.hvread("192.0.2.10", 443, "vmware")
    assert g.wire == []                                                     # no wire call
    assert g._hv_busy == set()                                              # r3-m2: no device left busy
    assert ("192.0.2.10", "vmware") not in g._hv_tried                      # r3-m2: the try was not recorded
    lines = [r for r in hv_audit(tmp_path) if r.get("tool") == guard_mod.HVREAD]
    assert lines[-1]["result"] == "REFUSED" and "quiet" in lines[-1]["reason"]
    assert not [r for r in lines if r["result"] == "ALLOWED"]               # the wire was never asked


def test_3b_the_loginread_door_keeps_quiet_refused(tmp_path, monkeypatch):
    """Point 4, the same type and the same r3-m2 ordering: the one login try is never burned by a quiet refusal."""
    run = tmp_path / "run"
    run.mkdir()
    g = Guard(Ctx(make_scope(["192.0.2.0/24"], fragile=["192.0.2.99/32"]), run, tmp_path / "tpl"),
              tmp_path / "audit.jsonl", {"echoer": ECHO}, {"echoer": Grammar(positional=target_ip)})
    g.login_table = _table([_row()])
    g.vet("echoer", [IP])
    assert g.quiet(IP, "no_answer") is True
    calls = []
    monkeypatch.setattr(loginwire, "exchange_plain",
                        lambda *a, **k: calls.append(a) or pytest.fail("no login request may be sent"))
    with pytest.raises(QuietRefused):
        g.loginread(IP, 80, "http", _row())
    assert calls == [] and g._login_tried == set()                          # r3-m2: the one try is not burned
    last = audit_lines(tmp_path)[-1]
    assert (last["result"], last["tool"]) == ("REFUSED", guard_mod.LOGINREAD) and "quiet" in last["reason"]


def test_3b_the_tier_refuse_keeps_quiet_refused(tmp_path):
    """Point 5's audit helper keeps the cause's type (m1); a plain reason stays a plain `Refused`."""
    run = tmp_path / "run"
    run.mkdir()
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {})
    reason = "192.0.2.5: the device is quiet: no further checks"
    with pytest.raises(QuietRefused, match="the device is quiet"):
        g._tier_refuse(["a"], reason, QuietRefused(reason))
    last = audit_lines(tmp_path)[-1]
    assert (last["result"], last["tool"], last["reason"]) == ("REFUSED", guard_mod.TIERNUCLEI, reason)
    with pytest.raises(Refused) as plain:
        g._tier_refuse(["a"], "some other reason")
    assert type(plain.value) is Refused


# --- test 4: the tier path ----------------------------------------------------------------------------------------

def test_4a_a_quiet_addresss_health_doors_still_run(real, tmp_path, clock, wire):
    """D2: the tier path's own health doors — baseline, health, the final check and its ping — are never gated, so a
    quiet address's checks run (they are not LOST because of the gate). The ping goes through the real `_call`."""
    g = real(0)
    g.vet("ping", PING_ARGS + ["192.0.2.10"])                               # names the address
    assert g.quiet("192.0.2.10", "no_answer") is True
    assert g.baseline("192.0.2.10", 22) is not None                         # not gated
    assert g.health("192.0.2.10", 22) == hj.PASS                            # not gated
    g._deep_step_ended("192.0.2.10", 22)
    got = g.final_check("192.0.2.10")
    assert got.verdict == hj.ANSWERING and got.ping == hj.ANSWERED          # the final check ran, ping included
    assert g._health_stopped == set()
    pings = [r for r in audit(tmp_path) if r["tool"] == "ping"]
    assert pings[-1]["result"] == "ALLOWED" and pings[-1]["args"] == PING_ARGS + ["192.0.2.10"]
    assert g.quiet_set() == frozenset({"192.0.2.10"})                       # no health door touched the set


def test_4b_a_quiet_address_at_the_tier_door_is_refused_before_any_health_check(tmp_path, t7b_wire):
    """D2: `tiernuclei` on a quiet address raises `QuietRefused` at the door's first `_tier_gate`, audited, with no
    health check sent and no nuclei started; the door keeps the type (m1)."""
    g = wire_calls(t7b_make(tmp_path))
    t7b_ready(g, PAN)                                                       # built, light reads done, baselined
    g.vet("ping", PING_ARGS + [PAN])                                        # names the address
    assert g.quiet(PAN, "no_answer") is True
    before = len(t7b_audit(tmp_path))
    with pytest.raises(QuietRefused) as got:
        g.tiernuclei(PAN, 443, [T1])
    assert type(got.value) is QuietRefused
    assert nuclei_runs(g) == [] and g._tier_runs == 0                       # no nuclei started
    lines = t7b_audit(tmp_path)[before:]
    assert not [r for r in lines if r.get("tool") == "health" and r.get("step") == "check"]
    last = [r for r in t7b_audit(tmp_path) if r.get("tool") == guard_mod.TIERNUCLEI][-1]
    assert last["result"] == "REFUSED" and "quiet" in last["reason"]
    assert g.quiet_set() == frozenset({PAN})


# --- MUST-FIX 1: the gate on the real tools' argument shapes (test 2c, probes A1-A6) ----------------------------

TOOLS = ("nuclei", "naabu", "testssl", "testssl-mass", "nmap", "httpx", "ping")

# (tool, argv, the quiet address the call names through `_call_ips`) — the shapes the review lists (A1-A4).
TOOL_SHAPES = {
    "naabu_quiet_last": ("naabu", ["-host", "192.0.2.5,192.0.2.9"], "192.0.2.9"),
    "naabu_quiet_first": ("naabu", ["-host", "192.0.2.5,192.0.2.9"], "192.0.2.5"),
    "nuclei_two_urls": ("nuclei", ["-u", "http://192.0.2.5:80", "-u", "http://192.0.2.9:80", "-as"], "192.0.2.9"),
    "httpx_host_header_name": ("httpx", ["-u", "http://192.0.2.3:443", "-H", "Host: app.example.com",
                                        "-sni", "app.example.com", "-json", "-o", "httpx.jsonl"], "192.0.2.3"),
    "testssl_pinned_name": ("testssl", ["--ip", "192.0.2.3", "app.example.com:443"], "192.0.2.3"),
}


def real_guard(tmp_path, fragile=(), names=()):
    """A real Guard with the default grammars and fake tool paths; `app.example.com` resolves to 192.0.2.3 when a
    shape names it. Nothing here starts a process (the caller's `no_popen` fixture makes Popen raise)."""
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    c = Ctx(make_scope(["192.0.2.0/24"], fragile=list(fragile)), run, tmp_path / "tpl",
            names=NameMap(tuple(names)))
    return Guard(c, tmp_path / "audit.jsonl", {t: "/bin/true" for t in TOOLS}, intensity=TODAY)


def mark(g, ip):
    """Name `ip` with a shallow nmap vet (also for a fragile address) and then mark it quiet through the real door."""
    g.vet("nmap", ["-sn", "-n", ip])
    assert g.quiet(ip, "no_answer") is True


@pytest.fixture
def no_popen(monkeypatch):
    """Every Popen records its call and raises: any call the gate should have refused fails the test loudly."""
    seen = []

    def popen(*a, **k):
        seen.append(a)
        raise RuntimeError("probe: Popen reached")
    monkeypatch.setattr(guard_mod.subprocess, "Popen", popen)
    return seen


@pytest.mark.parametrize("case", sorted(TOOL_SHAPES))
def test_2c_a_call_refuses_a_quiet_address_in_each_real_grammar_shape(tmp_path, no_popen, case):
    """MUST-FIX 1 (A1-A4; M14, M14b, M25): the gate reads every address through `_call_ips`, so a quiet address is
    refused whichever host it is (the first or last of a naabu comma list, the second of two nuclei -u URLs) and
    however the call names it (an httpx Host-header name, a pinned testssl name: the --ip pin). The refusal names the
    quiet address itself, not a raw target: 0 Popen, REFUSED line with "quiet", set unchanged."""
    tool, argv, quiet = TOOL_SHAPES[case]
    g = real_guard(tmp_path, names=(("app.example.com", ("192.0.2.3",)),))
    mark(g, quiet)
    before = g.quiet_set()
    with pytest.raises(QuietRefused) as got:
        g.call(tool, list(argv), "p.log")
    assert type(got.value) is QuietRefused
    assert no_popen == []
    last = audit_lines(tmp_path)[-1]
    assert last["result"] == "REFUSED"
    # the quiet address ITSELF is what the gate found (gating a raw URL/name target would refuse another way)
    assert f"{quiet}: the device is quiet" in last["reason"], last["reason"]
    assert g.quiet_set() == before


def test_2c_a_mass_file_with_the_quiet_address_on_line_two_is_refused(tmp_path, no_popen):
    """MUST-FIX 1 (A6; M14, M14b): testssl-mass reads its targets from a file, `_call_ips` reads the file's line
    targets, so a quiet address on line 2 (neither first nor last) is refused before Popen."""
    g = real_guard(tmp_path)
    mark(g, "192.0.2.9")
    path = write_targets(g.ctx, "192.0.2.5:443", "192.0.2.9:443", "192.0.2.6:443")
    with pytest.raises(QuietRefused) as got:
        g.call("testssl-mass", ["--quiet", "--file", path, "--mode", "parallel"], "tls/testssl-mass.log")
    assert type(got.value) is QuietRefused and no_popen == []
    assert "192.0.2.9: the device is quiet" in audit_lines(tmp_path)[-1]["reason"]


def test_3b_the_hvread_gate_reads_every_address_of_the_device(hv_guard, tmp_path):
    """MUST-FIX 1 (A8; M15): a two-address device (TWO_A, TWO_B) with only the OTHER address (TWO_B) quiet is refused
    when reading TWO_A: the gate reads `device.ips`, not the single read address."""
    g = hv_guard
    g.vet("echoer", [TWO_B])                         # name TWO_B before the hand-off hold
    plan = hv_planned(g)
    assert (TWO_A, TWO_B) in plan
    assert plan[(TWO_A, TWO_B)].reads == ((TWO_A, 443, "vmware"), (TWO_B, 443, "vmware"))
    assert g.quiet(TWO_B, "no_answer") is True       # only the OTHER address is quiet
    with pytest.raises(QuietRefused):
        g.hvread(TWO_A, 443, "vmware")
    assert g.wire == [] and g._hv_busy == set() and (TWO_A, "vmware") not in g._hv_tried


def test_3b_the_tier_gate_reads_the_devices_full_address_list():
    """MUST-FIX 1 (M16): `_tier_gate` gates the device's whole address tuple (`device_ips = device.ips`), not the
    call's single ip, so a two-address device with only the other address quiet is refused at the tier door."""
    tier = _func(_tree(), "_tier_gate")
    assigns = [n for n in ast.walk(tier) if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "device_ips" for t in n.targets)]
    assert len(assigns) == 1
    assert isinstance(assigns[0].value, ast.Attribute) and assigns[0].value.attr == "ips"
    (gate,) = _gate_calls(tier)
    assert len(gate.args) == 1 and isinstance(gate.args[0], ast.Name) and gate.args[0].id == "device_ips"


# --- MUST-FIX 2: the tier door's after-slot gate (test 4b, probes A9/A10; M32, M33) -----------------------------

def test_4b_a_mark_during_the_health_check_is_refused_at_the_call_vet(tmp_path, t7b_wire):
    """MUST-FIX 2 (A9; M33): the mark lands inside the door's own health check, after the door's gates, so the next
    gate is `_call`'s first `_tier_vet`. A gate skipped when own=True would let the call out. QuietRefused, no
    nuclei run, the slot is free, the audit has a REFUSED line naming "quiet"."""
    g = wire_calls(t7b_make(tmp_path))
    t7b_ready(g, PAN)
    g.vet("ping", PING_ARGS + [PAN])                 # name PAN
    real_once = g._health_once

    def once(*a, **k):
        got = real_once(*a, **k)
        assert g.quiet(PAN, "no_answer") is True     # the mark lands during the health check
        return got
    g._health_once = once
    with pytest.raises(QuietRefused) as got:
        g.tiernuclei(PAN, 443, [T1])
    assert type(got.value) is QuietRefused
    assert nuclei_runs(g) == [] and g.budget.running("nuclei") == 0
    refused = [r for r in t7b_audit(tmp_path) if r.get("result") == "REFUSED"]
    assert refused and "quiet" in refused[-1]["reason"]


def test_4b_a_mark_during_the_slot_wait_is_refused_at_the_vet_again(tmp_path, t7b_wire):
    """MUST-FIX 2 (A10; M32, M33): the mark lands in `budget.acquire`, after the before-slot `_tier_vet`, so the next
    gate is the after-slot `_vet_again` -> `_tier_vet`; a retyped refusal there would lose QuietRefused."""
    g = wire_calls(t7b_make(tmp_path))
    t7b_ready(g, PAN)
    g.vet("ping", PING_ARGS + [PAN])
    real_acq = g.budget.acquire

    def acquire(*a, **k):
        slot = real_acq(*a, **k)
        assert g.quiet(PAN, "no_answer") is True     # the mark lands during the slot wait
        return slot
    g.budget.acquire = acquire
    with pytest.raises(QuietRefused) as got:
        g.tiernuclei(PAN, 443, [T1])
    assert type(got.value) is QuietRefused
    assert nuclei_runs(g) == [] and g.budget.running("nuclei") == 0   # the slot went back
    refused = [r for r in t7b_audit(tmp_path) if r.get("result") == "REFUSED"]
    assert refused and "quiet" in refused[-1]["reason"]


# --- MINOR 1: every existing refusal wins (m2; M17, M18) --------------------------------------------------------

def test_3b_call_lets_the_fragile_refusal_win(tmp_path, no_popen):
    """MINOR 1 (B1): a target both quiet and fragile gets the plain fragile refusal (m2), not QuietRefused."""
    g = real_guard(tmp_path, fragile=["192.0.2.50/32"])
    mark(g, "192.0.2.50")
    with pytest.raises(Refused) as got:
        g.call("nmap", ["-sV", "-p", "80", "192.0.2.50"], "p.log")
    assert type(got.value) is Refused and "fragile" in str(got.value)
    assert no_popen == []


def test_3b_call_lets_the_handoff_refusal_win(tmp_path, no_popen):
    """MINOR 1 (B2): a quiet target with the hand-off held gets HANDOFF_REFUSAL (m2), not QuietRefused."""
    g = real_guard(tmp_path)
    mark(g, "192.0.2.9")
    g.hold_handoff()
    with pytest.raises(Refused) as got:
        g.call("naabu", ["-host", "192.0.2.9"], "p.log")
    assert type(got.value) is Refused and str(got.value) == HANDOFF_REFUSAL
    assert no_popen == []


def test_3b_hvread_refuses_an_already_tried_device_before_the_quiet_gate(hv_guard):
    """MINOR 1 (B4; M17): a device already read AND quiet gets "one try only" (m2), not QuietRefused: the gate is
    after the tried check, so moving it first fails this. No second wire call."""
    g = hv_guard
    g.vet("echoer", [ESXI])
    hv_planned(g)
    g.hvread(ESXI, 443, "vmware")                    # the one try (fake wire)
    n = len(g.wire)
    assert g.quiet(ESXI, "no_answer") is True
    with pytest.raises(Refused) as got:
        g.hvread(ESXI, 443, "vmware")
    assert type(got.value) is Refused and "one try only" in str(got.value)
    assert len(g.wire) == n


def _login_guard(tmp_path, fragile=()):
    run = tmp_path / "run"
    run.mkdir()
    g = Guard(Ctx(make_scope(["192.0.2.0/24"], fragile=list(fragile)), run, tmp_path / "tpl"),
              tmp_path / "audit.jsonl", {"echoer": ECHO, "ping": "/bin/true"},
              {"echoer": Grammar(positional=target_ip), "ping": GRAMMARS["ping"]})
    g.login_table = _table([_row()])
    return g


def test_3b_loginread_refuses_the_handoff_before_the_quiet_gate(tmp_path, monkeypatch):
    """MINOR 1 (B5; M18): a quiet address with the hand-off held gets HANDOFF_REFUSAL (m2), not QuietRefused: the
    gate is after the hand-off check."""
    g = _login_guard(tmp_path)
    g.vet("echoer", ["192.0.2.10"])
    assert g.quiet("192.0.2.10", "no_answer") is True
    g.hold_handoff()
    monkeypatch.setattr(loginwire, "exchange_plain", lambda *a, **k: pytest.fail("no request may be sent"))
    with pytest.raises(Refused) as got:
        g.loginread("192.0.2.10", 80, "http", _row())
    assert type(got.value) is Refused and str(got.value) == HANDOFF_REFUSAL


def test_3b_loginread_lets_the_fragile_refusal_win(tmp_path, monkeypatch):
    """MINOR 1 (B6; M18): a quiet address that is also fragile gets the plain fragile refusal (m2), not QuietRefused."""
    g = _login_guard(tmp_path, fragile=["192.0.2.99/32"])
    g.vet("ping", PING_ARGS + ["192.0.2.99"])        # a shallow call names the fragile address
    assert g.quiet("192.0.2.99", "no_answer") is True
    monkeypatch.setattr(loginwire, "exchange_plain", lambda *a, **k: pytest.fail("no request may be sent"))
    with pytest.raises(Refused) as got:
        g.loginread("192.0.2.99", 80, "http", _row())
    assert type(got.value) is Refused and "fragile" in str(got.value)


# --- MINOR 2: every QuietRefused is constructed only by the gate (M23) -------------------------------------------

def test_3b_every_quiet_refused_raise_site_is_the_gate():
    """MINOR 2 (M23): a `QuietRefused(...)` is constructed only inside `_quiet_gate`; every other bare name is the
    class def, an `isinstance` second argument, or a `raise`d cause. Retyping another refusal (the fragile refusal)
    as QuietRefused fails this."""
    tree = _tree()
    gate = _func(tree, "_quiet_gate")
    gate_sites = {n.lineno for n in ast.walk(gate) if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Name) and n.func.id == "QuietRefused"}
    assert gate_sites, "the gate must construct a QuietRefused"
    all_sites = {n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == "QuietRefused"}
    assert all_sites == gate_sites, sorted(all_sites ^ gate_sites)
    # every other `QuietRefused` Name is the gate's constructor or the second arg of an isinstance() check
    gate_names = {id(n) for n in ast.walk(gate) if isinstance(n, ast.Name) and n.id == "QuietRefused"}
    isinstance_args = {id(n.args[1]) for n in ast.walk(tree) if isinstance(n, ast.Call)
                       and isinstance(n.func, ast.Name) and n.func.id == "isinstance" and len(n.args) == 2}
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and n.id == "QuietRefused":
            assert id(n) in gate_names or id(n) in isinstance_args, n.lineno


# --- MINOR 3: a behavioural Guard.vet case (probe A7; M26, M29) -------------------------------------------------

def test_3b_vet_refuses_a_quiet_address_and_audits_it(tmp_path):
    """MINOR 3 (A7; M26, M29): `Guard.vet` gates a quiet address with QuietRefused, audits a REFUSED line naming
    "quiet", and writes no ALLOWED line. Moving the gate outside the audited try (no line) or retyping it fails."""
    g = real_guard(tmp_path)
    mark(g, "192.0.2.9")
    before = len(audit_lines(tmp_path))
    with pytest.raises(QuietRefused) as got:
        g.vet("naabu", ["-host", "192.0.2.9"])
    assert type(got.value) is QuietRefused
    lines = audit_lines(tmp_path)[before:]
    refused = [r for r in lines if r["result"] == "REFUSED"]
    assert refused and "quiet" in refused[-1]["reason"]
    assert not [r for r in lines if r["result"] == "ALLOWED"]


# --- NIT 1: a target the gate cannot read fails closed -----------------------------------------------------------

@pytest.mark.parametrize("hosts", [
    "192.0.2.9",                 # a bare string: iterated char by char, not an address list
    ["app.example.com"],         # a name
    ["192.0.2.7/24"],            # a network with host bits set: not a strict range
    ["192.0.2.1-20"],            # a dash range
    ["192.0.2.09"],              # a leading-zero dotted quad
    [""],                        # empty
    [None],                      # a non-str element
    [5],                         # a non-str element
    5,                           # not iterable at all
])
def test_2c_a_target_the_gate_cannot_read_is_refused(tmp_path, hosts):
    """NIT 1: with a non-empty quiet set the gate fails closed on a target it cannot read (a bare string, a name, a
    non-canonical range, an empty or non-str entry, a non-iterable), never skips it and lets the call probe."""
    g = real_guard(tmp_path)
    mark(g, "192.0.2.9")                             # a non-empty set; none of the inputs is 192.0.2.9 itself
    with pytest.raises(QuietRefused):
        g._quiet_gate(hosts)


# --- NIT 4: the Q1 condition (the _self_fix_lock blocks) -------------------------------------------------------

def _lock_name(with_node):
    for item in with_node.items:
        e = item.context_expr
        if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name) and e.value.id == "self" \
                and "lock" in e.attr.lower():
            return e.attr
    return None


def test_3b_the_self_fix_lock_blocks_take_no_other_lock_and_write_no_audit():
    """NIT 4 / Q1: `_self_fix_lock` is a leaf. No block that holds it takes another lock, writes an audit line, or
    calls a method that (transitively) reaches either. The gate reads the quiet set under it; this pins the condition
    the Q1 ruling rests on."""
    tree = _tree()
    guard = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Guard")
    methods = {f.name: f for f in guard.body if isinstance(f, ast.FunctionDef)}

    def self_method_calls(node):
        return {n.func.attr for n in ast.walk(node) if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                and n.func.value.id == "self"}

    def direct_locks(fn):
        locks = {_lock_name(w) for w in ast.walk(fn) if isinstance(w, ast.With) and _lock_name(w)}
        if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
               and ast.unparse(n.func).startswith("self.budget.") for n in ast.walk(fn)):
            locks.add("budget")
        return locks

    def direct_audit(fn):
        return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr in ("_audit", "audit_self_fix") and isinstance(n.func.value, ast.Name)
                   and n.func.value.id == "self" for n in ast.walk(fn))

    memo_locks, memo_audit = {}, {}

    def reach_locks(name, seen=()):
        if name in memo_locks:
            return memo_locks[name]
        if name in seen or name not in methods:
            return set()
        got = direct_locks(methods[name])
        for c in self_method_calls(methods[name]):
            got |= reach_locks(c, seen + (name,))
        memo_locks[name] = got
        return got

    def reach_audit(name, seen=()):
        if name in memo_audit:
            return memo_audit[name]
        if name in seen or name not in methods:
            return False
        got = direct_audit(methods[name]) or any(reach_audit(c, seen + (name,))
                                                 for c in self_method_calls(methods[name]))
        memo_audit[name] = got
        return got

    blocks = 0
    for mname, fn in methods.items():
        for w in ast.walk(fn):
            if not (isinstance(w, ast.With) and _lock_name(w) == "_self_fix_lock"):
                continue
            blocks += 1
            for node in w.body:
                for inner in ast.walk(node):
                    if isinstance(inner, ast.With) and _lock_name(inner):
                        pytest.fail(f"{mname}:{w.lineno}: takes {_lock_name(inner)} under _self_fix_lock")
                    if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) \
                            and inner.func.attr in ("_audit", "audit_self_fix") \
                            and isinstance(inner.func.value, ast.Name) and inner.func.value.id == "self":
                        pytest.fail(f"{mname}:{w.lineno}: audits under _self_fix_lock")
            for c in self_method_calls(w):
                assert reach_locks(c) == set(), (mname, w.lineno, c, reach_locks(c))
                assert not reach_audit(c), (mname, w.lineno, c)
    assert blocks >= 7, blocks                        # the doors and the gate's reader, as the review lists them
