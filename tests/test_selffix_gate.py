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
from scanengine.grammar import Ctx, Grammar, Refused, target_ip
from scanengine.guard import Guard, QuietRefused
from test_guard import (WAIT_S, audit_lines, count_popens, ctx,  # noqa: F401  (ctx: fixture)
                        queued_call, sleeper_guard)
from test_guard_fragile import ANY
from test_hvcheck_step2_guard import audit as hv_audit, g as hv_guard, planned as hv_planned  # noqa: F401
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
