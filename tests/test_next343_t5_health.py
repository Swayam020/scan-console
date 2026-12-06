"""NEXT 343 T5 (spec v6 §3, §2.5, §5.2; I5, I8, I17; design note briefs/next343-t5-design-ui3.md + the pen's 343-T5-DESIGN
changes): the guard's health doors, `Guard.baseline(ip, port)`, `Guard.health(ip, port)` and `Guard.final_check(ip)`,
on the real Guard with a fake wire (`lightwire.check` monkeypatched) and a fake ping (`Guard._call` on the instance),
except where a test says it runs the real call path.

- Gate (every door): FRAGILE_TIERS_ON exactly True, not stopped, window open, hand-off not held, an IPv4 literal and a
  port, the target and every device address allowed / not on the site's scope.fragile / auto-fragile, the guard's own
  light plan holding the port for one device, a readable tier that is not leave_alone, no never-port, no N10 device,
  the tls kind ready for a tls or https check, no read or check of the device in flight; baseline and health also refuse
  any address of a health-stopped device (final_check is exempt from that set, not from the rest).
- The kind comes from the guard's plan, never the caller: http if (ip, port, http) is planned (https iff that port's tls
  light read was clean), else tls, else ssh; baseline records the (kind, https) pair it used and health and final_check
  use exactly that pair (pen NEW 1).
- baseline: only after a clean light read of that kind (an unclean one records "skipped: no baseline"); 2 fresh checks
  (the light read is no sample), 0.5 s apart, the larger is the baseline; one `ping -c 1 -W 1 -n` per address; once per
  (ip, port). A failed sample: "skipped: no baseline" and the device joins the stopped set as "stopped answering at
  baseline" (pen NEW 2).
- health: one check against the baseline; FAILED / SLOW / a judge exception / a judge answer that is no verdict -> the
  device joins the grow-only stopped set ("stopped answering" / "stopped: device slowed down"), audited.
- final_check: only for a device with a deep step (`_deep_step_ended`), 10 s after the last; under one 30 s wall: one
  check per deep-probed port, then one ping, unless the baseline ping got no answer ("ping not sent: no answer at
  baseline"); anything the wall cuts is "not checked: time". The wall includes the ping family's slot wait.
Documentation addresses only."""
import ast
import inspect
import json
import os
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from helpers import make_scope
from scanengine import guard as guard_mod
from scanengine import healthjudge as hj
from scanengine import lightwire, tiers
from scanengine.grammar import Ctx, Refused
from scanengine.guard import Guard, LightDevice, Stopped, TierDevice, WindowEnded
from scanengine.lightwire import CheckAnswer, LightAnswer

REPO = Path(__file__).resolve().parents[1]
A, B = "192.0.2.10", "192.0.2.11"                 # one device, two addresses
C = "192.0.2.20"                                  # a second device
LEAVE = "192.0.2.30"
DENIED = "192.0.2.200"
SITE = "192.0.2.50"
PLAIN = "192.0.2.40"

D1 = LightDevice(ips=(A, B), tier="truly_fragile",
                 reads=((A, 22, "ssh"), (A, 443, "tls"), (A, 443, "http"), (B, 80, "http"), (B, 636, "tls")))
D2 = LightDevice(ips=(C,), tier="embedded", reads=((C, 22, "ssh"), (C, 8443, "tls")))
DL = LightDevice(ips=(LEAVE,), tier="leave_alone", reads=((LEAVE, 22, "ssh"),))
PING_ARGS = ["-c", "1", "-W", "1", "-n"]


def lok(kind, scheme=None):
    return LightAnswer(kind=kind, error=None, answered=True, seconds=4.0,
                       scheme=scheme if scheme else ("http" if kind == "http" else None))


def cok(kind, s=0.02, scheme=None):
    return CheckAnswer(kind=kind, ok=True, error=None, seconds=s, scheme=scheme)


def cbad(kind, error="timeout"):
    return CheckAnswer(kind=kind, ok=False, error=error, seconds=10.0)


def make_guard(tmp_path, not_after=None, tool_paths=None):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    scope = make_scope(["192.0.2.0/24"], deny=["192.0.2.200/32"], fragile=["192.0.2.50/32"])
    scope = scope.with_auto_fragile([A, B, C, LEAVE, DENIED, SITE])
    return Guard(Ctx(scope, run, tmp_path / "tpl"), tmp_path / "audit.jsonl", tool_paths or {}, not_after=not_after)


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
    guard._tier_index = {ip: ips for ips in guard._tier_plan for ip in ips}     # and its address index (NEXT 460)


def lights(guard, **over):
    """The guard's own light-read record, as lightread leaves it: every planned read clean unless `over` says."""
    reads = {(A, 22, "ssh"): lok("ssh"), (A, 443, "tls"): lok("tls"), (A, 443, "http"): lok("http", "https"),
             (B, 80, "http"): lok("http"), (B, 636, "tls"): lok("tls"), (C, 22, "ssh"): lok("ssh"),
             (C, 8443, "tls"): lok("tls")}
    for k, v in over.items():
        reads[k] = v
    guard._light_reads = {k: v for k, v in reads.items() if v is not None}
    guard._light_tried = set(guard._light_reads)
    for k, v in guard._light_reads.items():
        guard._light_first.setdefault(k[0], v.answered is True)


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
    """lightwire.check faked: answers[(ip, port)] is a list consumed in order (default: a clean 20 ms answer)."""
    state = {"calls": [], "answers": {}, "hook": None, "reads": []}

    def fake(ip, port, kind, **kw):
        state["calls"].append((ip, port, kind, kw))
        if state["hook"]:
            got = state["hook"](ip, port, kind, kw)
            if got is not None:
                return got
        queue = state["answers"].get((ip, port))
        if queue:
            return queue.pop(0)
        return cok(kind, scheme=("https" if kw.get("https") else "http") if kind == "http" else None)
    monkeypatch.setattr(guard_mod.lightwire, "check", fake)

    def no_read(*a, **k):
        state["reads"].append(a)
        return LightAnswer(kind=a[2], error=None, answered=True)       # T7a-2: an answer of another kind is unreadable
    monkeypatch.setattr(guard_mod.lightwire, "read", no_read)
    return state


@pytest.fixture
def pings(monkeypatch):
    """Guard._call faked per guard (see `g`): the ping's rc, or an exception to raise."""
    return {"calls": [], "rc": 0, "raise": None, "hook": None}


def fake_call(guard, state):
    def call(tool, args, log_name, timeout=None, *, exclusive=False, wall_s=None):
        state["calls"].append({"tool": tool, "args": list(args), "log": log_name, "timeout": timeout, "wall_s": wall_s})
        if state["hook"]:
            state["hook"]()
        if state["raise"] is not None:
            raise state["raise"]
        return state["rc"]
    guard._call = call


@pytest.fixture
def g(tmp_path, monkeypatch, clock, wire, pings):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path)
    plan(guard, D1, D2, DL)
    lights(guard)
    fake_call(guard, pings)
    return guard


def audit(tmp_path):
    return [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]


def health_lines(tmp_path):
    return [r for r in audit(tmp_path) if r["tool"] == "health"]


def refused(g, tmp_path, wire, door, args, match, exc=Refused):
    before = len(wire["calls"])
    with pytest.raises(exc, match=match):
        getattr(g, door)(*args)
    assert len(wire["calls"]) == before                       # the wire was never reached
    last = audit(tmp_path)[-1]
    assert (last["result"], last["tool"]) == ("REFUSED", "health"), last
    return last


def based(g, *pairs):
    for ip, port in pairs:
        assert g.baseline(ip, port) is not None


# --- shadow mode (I5) ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("door, args", [("baseline", (A, 22)), ("health", (A, 22)), ("final_check", (A,))])
@pytest.mark.parametrize("value", [False, 1, "yes", None])
def test_while_fragile_tiers_are_off_every_door_is_refused(tmp_path, monkeypatch, clock, wire, pings, door, args, value):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", value)
    guard = make_guard(tmp_path)
    plan(guard, D1)
    lights(guard)
    fake_call(guard, pings)
    last = refused(guard, tmp_path, wire, door, args, "off")
    assert "shadow" in last["reason"]
    assert pings["calls"] == []


def test_the_shadow_pin_still_holds():
    assert tiers.FRAGILE_TIERS_ON is False


# --- baseline ------------------------------------------------------------------------------------------------------------

def test_a_baseline_is_two_fresh_checks_half_a_second_apart_and_one_ping(g, tmp_path, clock, wire, pings):
    wire["answers"][(A, 22)] = [cok("ssh", 0.03), cok("ssh", 0.07)]
    got = g.baseline(A, 22)
    assert (got.kind, got.https, got.seconds) == ("ssh", False, 0.07)
    assert [c[:3] for c in wire["calls"]] == [(A, 22, "ssh"), (A, 22, "ssh")]
    assert all(c[3]["https"] is False for c in wire["calls"])
    assert wire["reads"] == []                                     # no light read is made: no sample is borrowed
    assert clock["waits"][0] == 0.5                                # the second sample waits out the gap
    ((ping,),) = [[p] for p in pings["calls"]]
    assert ping["tool"] == "ping" and ping["args"] == PING_ARGS + [A] and ping["wall_s"] is None
    assert g._baseline[(A, 22)] is got and g._ping_base[A] is True
    lines = health_lines(tmp_path)
    assert [r["result"] for r in lines] == ["ALLOWED", "RESULT", "ALLOWED", "RESULT", "BASELINE"]
    assert lines[-1]["baseline"] == 0.07 and lines[-1]["ping"] == "answered" and lines[-1]["kind"] == "ssh"


def test_the_light_read_is_no_sample(g, wire):
    """Pen (a): the light read took 4 s; the baseline is the 2 fresh checks alone."""
    wire["answers"][(A, 22)] = [cok("ssh", 0.01), cok("ssh", 0.02)]
    assert g.baseline(A, 22).seconds == 0.02
    assert len(wire["calls"]) == 2


def test_each_sample_registers_its_sockets_and_is_capped_by_the_wall(g, wire):
    g.baseline(A, 22)
    for c in wire["calls"]:
        assert callable(c[3]["register"]) and callable(c[3]["unregister"]) and c[3]["wall_s"] <= lightwire.WALL_S


def test_a_baseline_is_made_once_per_address_and_port(g, tmp_path, wire):
    based(g, (A, 22))
    refused(g, tmp_path, wire, "baseline", (A, 22), "one baseline only")


def test_the_ping_is_sent_once_per_address(g, wire, pings):
    based(g, (A, 22), (A, 443))
    assert [p["args"][-1] for p in pings["calls"]] == [A]
    based(g, (B, 80))
    assert [p["args"][-1] for p in pings["calls"]] == [A, B]


def test_a_ping_with_no_answer_is_recorded_and_the_baseline_kept(g, pings):
    pings["rc"] = 1
    assert g.baseline(A, 22) is not None
    assert g._ping_base[A] is False


def test_a_refused_ping_counts_as_no_answer(g, pings):
    pings["raise"] = Refused("tool 'ping' is not installed")
    assert g.baseline(A, 22) is not None
    assert g._ping_base[A] is False


def test_a_ping_that_times_out_counts_as_no_answer(g, pings):
    import subprocess
    pings["raise"] = subprocess.TimeoutExpired(["ping"], 5)
    assert g.baseline(A, 22) is not None
    assert g._ping_base[A] is False


def test_a_stop_during_the_ping_raises_stopped(g, pings):
    pings["raise"] = Stopped("run was stopped")
    with pytest.raises(Stopped):
        g.baseline(A, 22)
    assert (A, 22) not in g._baseline and g._light_busy == set()


def test_no_light_read_of_the_port_yet_is_refused_and_no_skip_recorded(g, tmp_path, wire):
    del g._light_reads[(A, 22, "ssh")]
    refused(g, tmp_path, wire, "baseline", (A, 22), "no light read of this port yet")
    assert (A, 22) not in g._baseline_skip


@pytest.mark.parametrize("bad", [LightAnswer(kind="ssh", error="timeout", answered=False),
                                 LightAnswer(kind="ssh", error="incomplete", answered=True),
                                 LightAnswer(kind="ssh", error=None, answered=False), "not an answer"], ids=repr)
def test_an_unclean_light_read_records_skipped_no_baseline(g, tmp_path, wire, pings, bad):
    g._light_reads[(A, 22, "ssh")] = bad
    refused(g, tmp_path, wire, "baseline", (A, 22), "skipped: no baseline")
    assert g._baseline_skip[(A, 22)] == "skipped: no baseline"
    assert pings["calls"] == [] and (A, 22) not in g._baseline


@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("bad", [cbad("ssh", "timeout"), cbad("ssh", "refused"), cbad("ssh", "wrong_kind")], ids=repr)
def test_a_failed_sample_skips_the_port_and_stops_the_device(g, tmp_path, wire, pings, which, bad):
    """Pen NEW 2: either sample failing after a clean light read: "skipped: no baseline" AND the device joins the
    grow-only stopped set as "stopped answering at baseline" (audited); no ping; no deep step on any port after."""
    queue = [cok("ssh"), cok("ssh")]
    queue[which] = bad
    wire["answers"][(A, 22)] = queue
    assert g.baseline(A, 22) is None
    assert len(wire["calls"]) == which + 1                          # a failed first sample takes no second one
    assert pings["calls"] == []
    assert g._baseline_skip[(A, 22)] == "skipped: no baseline" and (A, 22) not in g._baseline
    assert {A, B} <= g._health_stopped
    assert g._health_why[A]["reason"] == "stopped answering at baseline"
    stops = [r for r in health_lines(tmp_path) if r["result"] == "STOPPED"]
    assert stops and stops[-1]["reason"] == "stopped answering at baseline" and stops[-1]["device"] == [A, B]
    refused(g, tmp_path, wire, "baseline", (A, 443), "health-stopped")
    refused(g, tmp_path, wire, "baseline", (B, 80), "health-stopped")


def test_a_sample_the_judge_cannot_read_stops_the_device(g, wire, monkeypatch):
    def boom(samples):
        raise RuntimeError("judge")
    monkeypatch.setattr(guard_mod.healthjudge, "baseline", boom)
    assert g.baseline(A, 22) is None
    assert A in g._health_stopped and g._baseline_skip[(A, 22)] == "skipped: no baseline"


def test_a_baseline_the_judge_returns_as_no_number_stops_the_device(g, monkeypatch):
    monkeypatch.setattr(guard_mod.healthjudge, "baseline", lambda samples: "0.1")
    assert g.baseline(A, 22) is None
    assert A in g._health_stopped


# --- the kind, from the plan, fixed at baseline (pen NEW 1) ---------------------------------------------------------------

@pytest.mark.parametrize("ip, port, kind, https", [
    (A, 22, "ssh", False), (A, 443, "http", True), (B, 80, "http", False), (B, 636, "tls", False),
    (C, 8443, "tls", False), (C, 22, "ssh", False)])
def test_the_kind_comes_from_the_plan(g, wire, ip, port, kind, https):
    got = g.baseline(ip, port)
    assert (got.kind, got.https) == (kind, https)
    assert {(c[2], c[3]["https"]) for c in wire["calls"]} == {(kind, https)}


def test_no_door_takes_a_kind_from_the_caller():
    for name in ("baseline", "health"):
        assert list(inspect.signature(getattr(Guard, name)).parameters) == ["self", "ip", "port"]
    assert list(inspect.signature(Guard.final_check).parameters) == ["self", "ip"]


def test_a_failed_tls_read_on_443_gives_a_plain_http_baseline(g, wire):
    g._light_reads[(A, 443, "tls")] = LightAnswer(kind="tls", error="tls", answered=True)
    g._light_reads[(A, 443, "http")] = lok("http", "http")
    got = g.baseline(A, 443)
    assert (got.kind, got.https) == ("http", False)


@pytest.mark.parametrize("change", ["tls-read-now-clean", "http-dropped-from-plan"])
def test_health_and_final_check_use_the_recorded_pair_never_a_re_derived_one(g, wire, change):
    """Pen NEW 1, the port-443 case: its tls read failed but http is planned, so the baseline is plain http. Whatever
    the guard's records say later, health and final_check check exactly (http, plain): a re-derived https or tls check
    would get the wrong kind of answer, FAILED, and stop the device falsely."""
    g._light_reads[(A, 443, "tls")] = LightAnswer(kind="tls", error="tls", answered=True)
    g._light_reads[(A, 443, "http")] = lok("http", "http")
    based(g, (A, 443))
    if change == "tls-read-now-clean":
        g._light_reads[(A, 443, "tls")] = lok("tls")
    else:
        plan(g, LightDevice(ips=(A, B), tier="truly_fragile", reads=((A, 22, "ssh"), (A, 443, "tls"), (B, 80, "http"),
                                                                     (B, 636, "tls"))), D2, DL)
    wire["calls"].clear()
    assert g.health(A, 443) == hj.PASS
    g._deep_step_ended(A, 443)
    g.final_check(A)
    assert [(c[2], c[3]["https"]) for c in wire["calls"]] == [("http", False), ("http", False)]


def test_an_http_light_read_whose_scheme_is_not_the_planned_one_gives_no_baseline(g, tmp_path, wire):
    g._light_reads[(A, 443, "http")] = lok("http", "http")              # tls was clean: https expected
    refused(g, tmp_path, wire, "baseline", (A, 443), "skipped: no baseline")
    assert g._baseline_skip[(A, 443)] == "skipped: no baseline"


def test_an_https_port_whose_http_read_failed_gets_no_tls_fallback(g, tmp_path, wire):
    g._light_reads[(A, 443, "http")] = LightAnswer(kind="http", error="garbage", answered=True, scheme="https")
    refused(g, tmp_path, wire, "baseline", (A, 443), "skipped: no baseline")


# --- health --------------------------------------------------------------------------------------------------------------

def test_health_without_a_baseline_is_refused(g, tmp_path, wire):
    refused(g, tmp_path, wire, "health", (A, 22), "no baseline")


def test_health_after_a_skipped_baseline_is_refused(g, tmp_path, wire):
    g._light_reads[(A, 22, "ssh")] = LightAnswer(kind="ssh", error="timeout", answered=False)
    with pytest.raises(Refused):
        g.baseline(A, 22)
    refused(g, tmp_path, wire, "health", (A, 22), "no baseline")


def test_a_passing_check_is_kept_guard_side_and_audited(g, tmp_path, clock, wire):
    wire["answers"][(A, 22)] = [cok("ssh", 0.02), cok("ssh", 0.03), cok("ssh", 0.05)]
    based(g, (A, 22))
    clock["t"] = 2000.0
    assert g.health(A, 22) == hj.PASS
    assert g._health_last[(A, 22)] == (2000.0, hj.PASS, 0.05)
    assert g._health_stopped == set()
    last = health_lines(tmp_path)[-1]
    assert (last["result"], last["step"], last["verdict"], last["baseline"]) == ("RESULT", "check", "pass", 0.03)


def test_every_check_is_one_wire_call_with_the_recorded_pair(g, wire):
    based(g, (A, 443))
    wire["calls"].clear()
    g.health(A, 443)
    g.health(A, 443)
    assert [(c[:3], c[3]["https"]) for c in wire["calls"]] == [((A, 443, "http"), True)] * 2


def test_a_slow_check_stops_the_device(g, tmp_path, clock, wire):
    wire["answers"][(A, 22)] = [cok("ssh", 0.25), cok("ssh", 0.25), cok("ssh", 0.76)]
    based(g, (A, 22))
    assert g.health(A, 22) == hj.SLOW
    assert {A, B} <= g._health_stopped
    why = g._health_why[A]
    assert why["reason"] == "stopped: device slowed down" and why["baseline"] == 0.25 and why["seconds"] == 0.76
    assert why["seen"] == clock["t"]
    stop = [r for r in health_lines(tmp_path) if r["result"] == "STOPPED"][-1]
    assert stop["reason"] == "stopped: device slowed down" and stop["device"] == [A, B] and stop["baseline"] == 0.25


@pytest.mark.parametrize("bad", [cbad("ssh", "timeout"), cbad("ssh", "refused"), cbad("ssh", "wrong_kind"),
                                 "not an answer", None], ids=repr)
def test_a_failed_check_stops_the_device(g, wire, bad):
    based(g, (A, 22))
    wire["answers"][(A, 22)] = [bad]
    assert g.health(A, 22) == hj.FAILED
    assert {A, B} <= g._health_stopped and g._health_why[B]["reason"] == "stopped answering"


def test_a_wire_that_raises_is_a_failed_check(g, wire):
    based(g, (A, 22))

    def boom(*a):
        raise RuntimeError("boom")
    wire["hook"] = boom
    assert g.health(A, 22) == hj.FAILED
    assert A in g._health_stopped


def test_a_judge_exception_stops_the_device(g, wire, monkeypatch):
    based(g, (A, 22))

    def boom(base, check):
        raise RuntimeError("judge")
    monkeypatch.setattr(guard_mod.healthjudge, "verdict", boom)
    assert g.health(A, 22) == hj.FAILED
    assert A in g._health_stopped and g._health_last[(A, 22)][1] == hj.FAILED


@pytest.mark.parametrize("odd", ["PASS", None, "ok", 1])
def test_a_judge_answer_that_is_no_verdict_stops_the_device(g, monkeypatch, odd):
    based(g, (A, 22))
    monkeypatch.setattr(guard_mod.healthjudge, "verdict", lambda base, check: odd)
    assert g.health(A, 22) == hj.FAILED
    assert A in g._health_stopped


def test_the_stop_is_sticky_on_every_door_and_address(g, tmp_path, wire):
    based(g, (A, 22), (A, 443))
    wire["answers"][(A, 22)] = [cbad("ssh")]
    g.health(A, 22)
    refused(g, tmp_path, wire, "health", (A, 22), "health-stopped")
    refused(g, tmp_path, wire, "health", (A, 443), "health-stopped")
    refused(g, tmp_path, wire, "baseline", (B, 80), "health-stopped")
    before = len(wire["reads"])
    with pytest.raises(Refused, match="health-stopped"):
        g.lightread(B, 636, "tls")
    assert len(wire["reads"]) == before
    last = audit(tmp_path)[-1]
    assert (last["result"], last["tool"]) == ("REFUSED", "lightread")
    based(g, (C, 22))                                               # another device is untouched
    assert g.health(C, 22) == hj.PASS


def test_the_stopped_set_only_grows(g, wire):
    based(g, (A, 22), (C, 22))
    wire["answers"][(A, 22)] = [cbad("ssh")]
    g.health(A, 22)
    first = dict(g._health_why)
    wire["answers"][(C, 22)] = [cok("ssh", 5.0)]
    g.health(C, 22)
    assert {A, B, C} <= g._health_stopped
    assert g._health_why[A] == first[A]                              # the first record is kept


def _mid_check(g, door):
    """Arrange `door` on (A, 22) (final_check: after a deep step there) so its next wire call is the one under test;
    returns the door's call."""
    if door == "baseline":
        return lambda: g.baseline(A, 22)
    based(g, (A, 22))
    if door == "health":
        return lambda: g.health(A, 22)
    g._deep_step_ended(A, 22)
    return lambda: g.final_check(A)


def _no_device_stop(g, tmp_path, door):
    """A Stop or window end mid-check (r1 S2, mutants M1, M3): the run is over, not the device. No device stop, no
    "skipped: no baseline", no new baseline, no FinalRecord, no STOPPED / BASELINE-skip / FINAL line, the slot
    released."""
    assert g._health_stopped == set() and g._health_why == {}
    assert (A, 22) not in g._baseline_skip and ((A, 22) in g._baseline) is (door != "baseline")
    assert (A, B) not in g._final and g._light_busy == set()
    lines = health_lines(tmp_path)
    assert not [r for r in lines if r["result"] in ("STOPPED", "FINAL") or r.get("reason") == "skipped: no baseline"]
    results = [r for r in lines if r["result"] == "RESULT"]
    assert results[-1]["error"] == "stopped"


@pytest.mark.parametrize("door", ["baseline", "health", "final_check"])
def test_a_stop_during_a_check_shuts_the_socket_and_records_no_device_stop(g, tmp_path, wire, door):
    call = _mid_check(g, door)
    shut = []

    class Sock:
        def shutdown(self, how):
            shut.append(how)

    def hook(ip, port, kind, kw):
        s = Sock()
        assert kw["register"](s) is True
        g.stop()
        kw["unregister"](s)
        return cbad(kind, "closed")
    wire["hook"] = hook
    with pytest.raises(Stopped) as got:
        call()
    assert got.type is Stopped
    assert shut and g._light_socks == set()
    _no_device_stop(g, tmp_path, door)                               # a Stop is no device's fault


@pytest.mark.parametrize("door", ["baseline", "health", "final_check"])
def test_a_window_that_ends_during_a_check_raises_window_ended(tmp_path, monkeypatch, clock, wire, pings, door):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path, not_after=datetime.now(timezone.utc) + timedelta(seconds=30))
    plan(guard, D1)
    lights(guard)
    fake_call(guard, pings)
    call = _mid_check(guard, door)

    def hook(ip, port, kind, kw):
        monkeypatch.setattr(guard, "window_left", lambda: 0.0)
        return cbad(kind, "timeout")
    wire["hook"] = hook
    with pytest.raises(WindowEnded):
        call()
    _no_device_stop(guard, tmp_path, door)


def test_the_check_wall_is_capped_by_the_window(tmp_path, monkeypatch, clock, wire, pings):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path, not_after=datetime.now(timezone.utc) + timedelta(seconds=3))
    plan(guard, D1)
    lights(guard)
    fake_call(guard, pings)
    based(guard, (A, 22))
    assert all(0 < c[3]["wall_s"] <= 3 for c in wire["calls"])


# --- gate refusals: each its own test, on baseline and on health -----------------------------------------------------------

def _set_up(g, case, monkeypatch):
    """Arrange one refusal case; returns (door args, match, exception)."""
    if case == "not-ipv4":
        return ("example.com", 22), "not a health check", Refused
    if case == "leading-zero":
        return ("192.0.2.010", 22), "not a health check", Refused
    if case == "port-str":
        return (A, "22"), "not a health check", Refused
    if case == "port-bool":
        return (A, True), "not a health check", Refused
    if case == "port-zero":
        return (A, 0), "not a health check", Refused
    if case == "hand-off":
        g.hold_handoff()
        return (A, 22), "hand-off", Refused
    if case == "no-plan":
        g._light_plan = None
        return (A, 22), "no light-read plan", Refused
    if case == "not-planned":
        return (A, 8080), "not a planned port", Refused
    if case == "denied-target":
        return (DENIED, 22), "not allowed", Refused
    if case == "site-fragile-target":
        return (SITE, 22), "scope.fragile", Refused
    if case == "not-auto-fragile":
        return (PLAIN, 22), "auto-fragile", Refused
    if case == "denied-device-address":
        plan(g, LightDevice(ips=(C, DENIED), tier="embedded", reads=((C, 22, "ssh"),)))
        return (C, 22), "not allowed", Refused
    if case == "leave-alone":
        return (LEAVE, 22), "leave_alone", Refused
    if case == "bad-tier":
        plan(g, LightDevice(ips=(C,), tier="deep", reads=((C, 22, "ssh"),)))
        return (C, 22), "no tier the guard knows", Refused
    if case == "never-port":
        plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 9100, "http"),)))
        return (C, 9100), "never-port", Refused
    if case == "device-never-port":
        plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 443, "tls"),), never=frozenset({443})))
        return (C, 443), "never-port", Refused
    if case == "off-table":
        plan(g, LightDevice(ips=(C,), tier="embedded", reads=((C, 2222, "ssh"),)))
        g._light_tried.add((C, 2222, "ssh"))            # T7a-2 Q3: its one planned read was tried
        return (C, 2222), "read table", Refused
    if case == "entry-unreadable":
        g._light_plan = {(C, 22, "ssh"): "not a device"}
        return (C, 22), "cannot be read", Refused
    if case == "two-devices":
        x = LightDevice(ips=(C,), tier="embedded", reads=((C, 443, "tls"),))
        y = LightDevice(ips=(C,), tier="embedded", reads=((C, 443, "http"),))
        g._light_plan = {(C, 443, "tls"): x, (C, 443, "http"): y}
        return (C, 443), "cannot be read", Refused
    if case == "n10":
        g._light_first[C] = False
        return (C, 22), "no answer at all", Refused
    if case == "tls-disabled":
        monkeypatch.setattr(guard_mod.lightwire, "_PIN", None)
        return (C, 8443), "tls kind is disabled", Refused
    if case == "https-disabled":
        monkeypatch.setattr(guard_mod.lightwire, "_PIN", None)
        return (A, 443), "tls kind is disabled", Refused
    if case == "stopped":
        g.stop()
        return (A, 22), "stopped", Stopped
    if case == "health-stopped":
        g._health_stopped.add(B)
        return (A, 22), "health-stopped", Refused
    raise AssertionError(case)


CASES = ["not-ipv4", "leading-zero", "port-str", "port-bool", "port-zero", "hand-off", "no-plan", "not-planned",
         "denied-target", "site-fragile-target", "not-auto-fragile", "denied-device-address", "leave-alone", "bad-tier",
         "never-port", "device-never-port", "off-table", "entry-unreadable", "two-devices", "n10", "tls-disabled",
         "https-disabled", "stopped", "health-stopped"]


@pytest.mark.parametrize("case", CASES)
def test_baseline_refuses(g, tmp_path, wire, pings, monkeypatch, case):
    args, match, exc = _set_up(g, case, monkeypatch)
    refused(g, tmp_path, wire, "baseline", args, match, exc)
    assert pings["calls"] == [] and g._baseline == {}


@pytest.mark.parametrize("case", CASES)
def test_health_refuses(g, tmp_path, wire, pings, monkeypatch, case):
    based(g, (A, 22), (A, 443), (C, 22), (C, 8443))
    g._baseline.update({(ip, port): g._baseline[(A, 22)] for ip, port in
                        ((C, 443), (C, 9100), (C, 2222), (LEAVE, 22), (DENIED, 22), (SITE, 22), (PLAIN, 22),
                         (A, 8080), ("example.com", 22))})
    wire["calls"].clear()
    args, match, exc = _set_up(g, case, monkeypatch)
    refused(g, tmp_path, wire, "health", args, match, exc)


def test_after_the_window_ends_every_door_is_refused(tmp_path, monkeypatch, clock, wire, pings):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path, not_after=datetime.now(timezone.utc) - timedelta(seconds=1))
    plan(guard, D1)
    lights(guard)
    fake_call(guard, pings)
    for door, args in (("baseline", (A, 22)), ("health", (A, 22)), ("final_check", (A,))):
        refused(guard, tmp_path, wire, door, args, "window", WindowEnded)


def test_a_stop_after_the_first_check_is_caught_under_the_lock(g, wire, monkeypatch):
    def late(tool, args):
        g.stop()
        return None
    monkeypatch.setattr(g, "_still_running", late)
    with pytest.raises(Stopped):
        g.baseline(A, 22)
    assert wire["calls"] == [] and g._baseline_tried == set() and g._light_busy == set()


# --- one connection per device, 0.5 s apart, shared with lightread (§2.5; pen (c)) -----------------------------------------

def test_t7b_lock_replaces_the_shared_in_flight_set_and_gap(g, clock, wire):
    """Pen 343-T5 (c), kept only while shadow: T5's health doors share lightread's per-address in-flight set
    (`_light_busy`) and its 0.5 s gap (`_light_last`, LIGHT_GAP_S), so a check and a read of one device never overlap
    and start at least 0.5 s apart. T7b's cross-family per-device lock (spec §2.5, N3: "check + step under one hold")
    REPLACES this shared set and gap for every door, deep calls included; until then this test pins the sharing."""
    g._light_tried.discard((C, 8443, "tls"))
    g._light_reads.pop((C, 8443, "tls"))
    g.lightread(C, 8443, "tls")                                     # a read ends at t
    clock["waits"].clear()
    g.baseline(C, 22)                                               # the first sample waits the gap after it
    assert clock["waits"][0] == 0.5
    assert guard_mod.LIGHT_GAP_S == 0.5


def test_a_read_after_a_check_waits_the_gap(g, clock, wire):
    based(g, (A, 22))
    g._light_tried.discard((B, 636, "tls"))
    clock["waits"].clear()
    g.lightread(B, 636, "tls")
    assert clock["waits"] == [0.5]


def test_a_check_and_a_read_of_one_device_never_overlap(g, tmp_path, wire):
    based(g, (A, 22))
    inner = []

    def hook(ip, port, kind, kw):
        g._light_tried.discard((B, 636, "tls"))        # T7a-2 Q3: the check waits for every read, so untried only here
        with pytest.raises(Refused, match="in flight"):
            g.lightread(B, 636, "tls")
        with pytest.raises(Refused, match="in flight"):
            g.health(A, 22)
        inner.append("refused")
    wire["hook"] = hook
    g.health(A, 22)
    assert inner == ["refused"]


def test_a_check_is_refused_while_a_read_of_its_device_is_in_flight(g, tmp_path, wire, monkeypatch):
    based(g, (A, 22))
    g._light_tried.discard((B, 636, "tls"))
    inner = []

    def read(ip, port, kind, **kw):
        wire["reads"].append((ip, port, kind))
        with pytest.raises(Refused, match="in flight"):
            g.health(A, 22)
        with pytest.raises(Refused, match="in flight"):
            g.final_check(A)
        inner.append("refused")
        return LightAnswer(kind=kind, error=None, answered=True)
    monkeypatch.setattr(guard_mod.lightwire, "read", read)
    g._deep_step_ended(A, 22)
    g.lightread(B, 636, "tls")
    assert inner == ["refused"]


def test_checks_of_distinct_devices_may_run_at_once(g, wire):
    based(g, (A, 22), (C, 22))
    out = []
    ts = [threading.Thread(target=lambda a=a: out.append(g.health(*a))) for a in ((A, 22), (C, 22))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert out == [hj.PASS, hj.PASS]


# --- final check ----------------------------------------------------------------------------------------------------------

def test_a_final_check_needs_a_deep_step(g, tmp_path, wire):
    based(g, (A, 22))
    refused(g, tmp_path, wire, "final_check", (A,), "no deep step")


def test_the_final_check_waits_10_s_after_the_last_step_then_checks_each_port_and_pings(g, tmp_path, clock, wire,
                                                                                       pings):
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    clock["t"] += 4.0
    g._deep_step_ended(A, 443)
    wire["calls"].clear()
    pings["calls"].clear()
    clock["waits"].clear()
    got = g.final_check(A)
    assert clock["waits"][0] == 10.0
    assert [(c[:3], c[3]["https"]) for c in wire["calls"]] == [((A, 22, "ssh"), False), ((A, 443, "http"), True)]
    assert [p["args"] for p in pings["calls"]] == [PING_ARGS + [A]]
    assert 0 < pings["calls"][0]["wall_s"] <= hj.FINAL_WALL_S
    assert got.verdict == hj.ANSWERING and got.ping == hj.ANSWERED
    assert dict(got.ports) == {(A, 22): hj.PASS, (A, 443): hj.PASS}
    assert g._final[(A, B)] is got
    final = [r for r in health_lines(tmp_path) if r["result"] == "FINAL"][-1]
    assert final["verdict"] == "answering" and final["ping"] == "answered"


def test_a_final_check_in_an_open_window_keeps_its_record(tmp_path, monkeypatch, clock, wire, pings):
    """r2 critical S2: production always has a window end (authority.py); a clean final check inside an open window
    keeps its record and writes its FINAL line (the record check must not read an open window as over)."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path, not_after=datetime.now(timezone.utc) + timedelta(hours=1))
    plan(guard, D1, D2, DL)
    lights(guard)
    fake_call(guard, pings)
    based(guard, (A, 22))
    guard._deep_step_ended(A, 22)
    got = guard.final_check(A)
    assert got.verdict == hj.ANSWERING
    assert guard._final[(A, B)] is got
    assert [r for r in health_lines(tmp_path) if r["result"] == "FINAL"][-1]["verdict"] == "answering"


def test_a_partial_wait_counts_from_the_last_step(g, clock, wire):
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    clock["t"] += 7.0
    clock["waits"].clear()
    g.final_check(A)
    assert clock["waits"][0] == 3.0


def test_every_port_lost_and_the_ping_lost_is_stopped_answering_entirely(g, wire, pings):
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    wire["answers"][(A, 22)] = [cbad("ssh")]
    wire["answers"][(A, 443)] = [cbad("http", "refused")]
    pings["rc"] = 1
    got = g.final_check(A)
    assert got.verdict == hj.ENTIRELY and got.ping == hj.LOST


def test_one_port_answering_is_answering(g, wire, pings):
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    wire["answers"][(A, 22)] = [cbad("ssh")]
    pings["rc"] = 1
    assert g.final_check(A).verdict == hj.ANSWERING


def test_a_slow_answer_at_the_final_check_still_answers(g, wire, pings):
    wire["answers"][(A, 22)] = [cok("ssh", 0.01), cok("ssh", 0.01), cok("ssh", 3.0)]
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    pings["rc"] = 1
    got = g.final_check(A)
    assert dict(got.ports) == {(A, 22): hj.SLOW} and got.verdict == hj.ANSWERING


def test_the_ping_is_not_sent_when_the_baseline_ping_got_no_answer(g, tmp_path, wire, pings):
    """Pen (b): recorded as "ping not sent: no answer at baseline", never as lost; the verdict rests on the ports."""
    pings["rc"] = 1
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    pings["calls"].clear()
    wire["answers"][(A, 22)] = [cbad("ssh")]
    got = g.final_check(A)
    assert pings["calls"] == []
    assert got.ping == hj.PING_NOT_SENT and got.verdict == hj.ENTIRELY
    final = [r for r in health_lines(tmp_path) if r["result"] == "FINAL"][-1]
    assert final["ping"] == "ping not sent: no answer at baseline"


def test_an_address_with_no_baseline_ping_gets_no_final_ping(g, tmp_path, wire, pings):
    """r1 (safety r0 N5): an address never pinged at baseline has its own label, not "no answer at baseline"; the
    verdict still reads it as lost."""
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    del g._ping_base[A]
    pings["calls"].clear()
    wire["answers"][(A, 22)] = [cbad("ssh")]
    got = g.final_check(A)
    assert got.ping == hj.PING_NO_BASELINE == "ping not sent: no baseline ping" and pings["calls"] == []
    assert got.verdict == hj.ENTIRELY
    final = [r for r in health_lines(tmp_path) if r["result"] == "FINAL"][-1]
    assert final["ping"] == "ping not sent: no baseline ping"


def test_a_deep_port_with_no_baseline_is_lost_without_a_check(g, wire, pings):
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)                                   # no baseline on 443
    wire["calls"].clear()
    got = g.final_check(A)
    assert dict(got.ports) == {(A, 22): hj.PASS, (A, 443): hj.FAILED}
    assert [c[:2] for c in wire["calls"]] == [(A, 22)]


def test_the_wall_cuts_ports_and_the_ping_as_not_checked_time(g, clock, wire, pings):
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    wire["calls"].clear()
    pings["calls"].clear()

    def slow(ip, port, kind, kw):
        clock["t"] += 30.0                                       # the first check eats the whole wall
        return cbad(kind)
    wire["hook"] = slow
    got = g.final_check(A)
    assert dict(got.ports) == {(A, 22): hj.FAILED, (A, 443): hj.NOT_CHECKED}
    assert got.ping == hj.NOT_CHECKED and pings["calls"] == []
    assert got.verdict == hj.ENTIRELY


def test_each_final_check_wall_is_capped_by_what_is_left(g, clock, wire, pings):
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    wire["calls"].clear()
    pings["calls"].clear()

    def slow(ip, port, kind, kw):
        if port == 22:
            clock["t"] += 25.0
    wire["hook"] = slow
    g.final_check(A)
    assert wire["calls"][0][3]["wall_s"] == lightwire.WALL_S
    assert 0 < wire["calls"][1][3]["wall_s"] <= 5.0 - 0.5 + 1e-9    # the gap came first
    assert 0 < pings["calls"][0]["wall_s"] < wire["calls"][1][3]["wall_s"] + 1e-9


def test_a_gap_that_would_end_past_the_wall_leaves_the_port_not_checked(g, clock, wire, pings):
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    wire["calls"].clear()

    def slow(ip, port, kind, kw):
        clock["t"] += 29.7
    wire["hook"] = slow
    got = g.final_check(A)
    assert dict(got.ports)[(A, 443)] == hj.NOT_CHECKED and len(wire["calls"]) == 1


def test_the_final_check_is_exempt_from_the_stopped_set(g, wire):
    based(g, (A, 22))
    wire["answers"][(A, 22)] = [cbad("ssh")]
    g.health(A, 22)
    g._deep_step_ended(A, 22)
    assert A in g._health_stopped
    assert g.final_check(A).verdict in (hj.ANSWERING, hj.ENTIRELY)


def test_a_final_check_runs_once_per_device(g, tmp_path, wire):
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    g.final_check(A)
    refused(g, tmp_path, wire, "final_check", (B,), "one final check only")


def test_a_final_check_on_another_address_of_the_device_reads_the_same_record(g, wire, pings):
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    pings["calls"].clear()
    got = g.final_check(B)
    assert dict(got.ports) == {(A, 22): hj.PASS}
    assert got.ping == hj.PING_NO_BASELINE and pings["calls"] == []   # B had no baseline ping (r1 N5)
    assert g._final[(A, B)] is got


def test_a_stop_during_the_10_s_wait_reaches_no_host(g, clock, wire, pings):
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    wire["calls"].clear()
    pings["calls"].clear()
    clock["on_wait"] = g.stop
    with pytest.raises(Stopped):
        g.final_check(A)
    assert wire["calls"] == [] and pings["calls"] == [] and g._light_busy == set()
    assert (A, B) not in g._final


def test_a_stop_during_a_final_check_shuts_it(g, wire, pings):
    based(g, (A, 22))
    g._deep_step_ended(A, 22)

    def hook(ip, port, kind, kw):
        g.stop()
        return cbad(kind, "closed")
    wire["hook"] = hook
    with pytest.raises(Stopped):
        g.final_check(A)
    assert g._light_busy == set() and (A, B) not in g._final


@pytest.mark.parametrize("case", ["hand-off", "denied-device-address", "site-fragile-target", "not-auto-fragile",
                                  "no-plan", "bad-tier", "entry-unreadable", "stopped", "n10", "two-devices"])
def test_final_check_refuses(g, tmp_path, wire, pings, monkeypatch, case):
    based(g, (A, 22), (C, 22))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(C, 22)
    wire["calls"].clear()
    args, match, exc = _set_up(g, case, monkeypatch)
    refused(g, tmp_path, wire, "final_check", args[:1], match, exc)


def test_a_final_check_on_a_device_capped_to_leave_alone_still_runs(g, wire):
    """[J] A device that had deep steps keeps its final check after a cap to leave_alone (§5.3): the check is the
    guard's own look at whether the device survived (I17: a final check on a dead device ends at the wall)."""
    based(g, (C, 22))
    g._deep_step_ended(C, 22)
    plan(g, D1, LightDevice(ips=(C,), tier="leave_alone", reads=D2.reads), DL)
    assert g.final_check(C).verdict == hj.ANSWERING


def test_deep_step_ended_off_the_plan_is_refused(g):
    with pytest.raises(Refused):
        g._deep_step_ended(PLAIN, 22)
    assert g._deep_ports == {}


def test_deep_step_ended_records_the_device_and_the_time(g, clock):
    g._deep_step_ended(B, 80)
    clock["t"] += 2
    g._deep_step_ended(A, 22)
    assert g._deep_ports[(A, B)] == {(B, 80), (A, 22)} and g._deep_end[(A, B)] == clock["t"]


# --- the real call path for the ping ----------------------------------------------------------------------------------

def _fake_ping(tmp_path, rc):
    script = tmp_path / f"fakeping{rc}"
    script.write_text(f"#!/bin/sh\nexit {rc}\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


@pytest.fixture
def real(tmp_path, monkeypatch, clock, wire):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)

    def make(rc=0):
        guard = make_guard(tmp_path, tool_paths={"ping": _fake_ping(tmp_path, rc)})
        plan(guard, D1, D2, DL)
        lights(guard)
        return guard
    return make


def test_the_baseline_ping_goes_through_the_guards_own_call(real, tmp_path):
    guard = real(0)
    guard.baseline(A, 22)
    assert guard._ping_base[A] is True
    ping = [r for r in audit(tmp_path) if r["tool"] == "ping"]
    assert ping and ping[-1]["result"] == "ALLOWED" and ping[-1]["args"] == PING_ARGS + [A]
    assert os.path.isfile(tmp_path / "run" / guard_mod.HEALTH_PING_LOG)


def test_a_ping_exit_1_is_no_answer_through_the_real_call(real):
    guard = real(1)
    guard.baseline(A, 22)
    assert guard._ping_base[A] is False


def test_the_wall_includes_the_wait_for_the_one_ping_slot(real, clock, wire, tmp_path):
    """§3: the 30 s wall includes the one-slot ping family's wait (Guard.call's deadline). Another ping holds the slot;
    the final check's ping waits only what is left of the wall, then is "not checked: time"."""
    guard = real(0)
    guard.baseline(A, 22)
    guard._deep_step_ended(A, 22)

    def eat(ip, port, kind, kw):
        clock["t"] += hj.FINAL_WALL_S - 1.0                       # after the ping's 0.5 s gap, 0.5 s of wall is left
    wire["hook"] = eat
    held = guard.budget.acquire("ping", frozenset({"192.0.2.99"}), None)
    try:
        t0 = time.monotonic()
        got = guard.final_check(A)
        waited = time.monotonic() - t0
    finally:
        guard.budget.release(held)
    assert got.ping == hj.NOT_CHECKED
    assert 0.4 <= waited < 10.0                                    # it waited for the slot, up to the wall (r1 N2)
    last = [r for r in audit(tmp_path) if r["tool"] == "ping"][-1]
    assert last["result"] == "REFUSED" and "wall" in last["reason"]


def test_a_wall_already_spent_sends_no_ping(real, clock, wire, tmp_path):
    guard = real(0)
    guard.baseline(A, 22)
    guard._deep_step_ended(A, 22)
    before = len([r for r in audit(tmp_path) if r["tool"] == "ping"])

    def eat(ip, port, kind, kw):
        clock["t"] += hj.FINAL_WALL_S + 1
    wire["hook"] = eat
    assert guard.final_check(A).ping == hj.NOT_CHECKED
    assert len([r for r in audit(tmp_path) if r["tool"] == "ping"]) == before


def test_a_stage_call_keeps_its_signature():
    """The wall is the guard's own (Guard._call): Guard.call takes no wall from a stage."""
    assert "wall_s" not in inspect.signature(Guard.call).parameters


# --- audit lines and static pins ----------------------------------------------------------------------------------------

HEALTH_KEYS = {"ts", "run", "result", "tool", "args", "reason", "step", "sample", "ip", "port", "kind", "scheme", "error",
               "ok", "seconds", "verdict", "baseline", "ping", "device", "ports", "seen", "bytes_read", "writes"}


def test_health_audit_lines_carry_only_their_fields(g, tmp_path, wire, pings):
    based(g, (A, 22), (A, 443))
    g.health(A, 22)
    wire["answers"][(A, 443)] = [cbad("http")]
    g.health(A, 443)
    g._deep_step_ended(A, 22)
    g.final_check(A)
    for r in health_lines(tmp_path):
        assert set(r) <= HEALTH_KEYS, set(r) - HEALTH_KEYS
        text = json.dumps(r)
        assert "SSH-" not in text and "BEGIN CERT" not in text


def _refs(path: Path, name: str) -> list[tuple]:
    tree = ast.parse(path.read_text())
    hits = []

    def walk(node, cls=None, fn=None):
        for child in ast.iter_child_nodes(node):
            c, f = cls, fn
            if isinstance(child, ast.ClassDef):
                c = child.name
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                f = child.name
            if (isinstance(child, ast.Attribute) and child.attr == name
                    or isinstance(child, ast.Name) and child.id == name
                    or isinstance(child, ast.Constant) and isinstance(child.value, str) and name in child.value
                    and not (isinstance(node, ast.Expr))):
                hits.append((c, f))
            walk(child, c, f)
    walk(tree)
    return hits


def test_nothing_but_the_guard_records_a_deep_step_and_t5_has_no_caller():
    """T7b calls `_deep_step_ended` from its deep-call path (the tier nuclei door), and nothing else does."""
    found = {}
    for d in ("scanengine", "app"):
        for p in (REPO / d).rglob("*.py"):
            hits = _refs(p, "_deep_step_ended")
            if hits:
                found[p.relative_to(REPO).as_posix()] = hits
    assert found == {"scanengine/guard.py": [("Guard", "tiernuclei")]}, found


def test_only_the_guard_calls_lightwire_check():
    found = {}
    for d in ("scanengine", "app"):
        for p in (REPO / d).rglob("*.py"):
            if p.name == "lightwire.py":
                continue
            tree = ast.parse(p.read_text())
            if any(isinstance(n, ast.Attribute) and n.attr == "check" and isinstance(n.value, ast.Name)
                   and n.value.id == "lightwire" for n in ast.walk(tree)):
                found[p.relative_to(REPO).as_posix()] = True
    assert set(found) <= {"scanengine/guard.py"}, found


def test_the_guard_doc_describes_the_health_doors():
    doc = guard_mod.__doc__
    assert "NEXT 343 T5" in doc and "final_check" in doc and "baseline" in doc


# --- mutant pins (briefs/next343-t5-mutants-*.txt) --------------------------------------------------------------------

@pytest.mark.parametrize("record", [
    guard_mod.HealthBaseline(kind="tls", https=True, seconds=0.02, samples=()),
    guard_mod.HealthBaseline(kind="ping", https=False, seconds=0.02, samples=()),
    guard_mod.HealthBaseline(kind="ssh", https=1, seconds=0.02, samples=()),
    guard_mod.HealthBaseline(kind="ssh", https=False, seconds=float("nan"), samples=()),
    guard_mod.HealthBaseline(kind="ssh", https=False, seconds=-1.0, samples=()),
    ("ssh", False, 0.02),
], ids=["https-on-tls", "unknown-kind", "https-not-bool", "nan", "negative", "tuple"])
def test_a_baseline_record_that_cannot_be_read_refuses_the_check(g, tmp_path, wire, record):
    g._baseline[(A, 22)] = record
    refused(g, tmp_path, wire, "health", (A, 22), "baseline record cannot be read")


def test_a_final_check_never_contacts_a_port_that_became_a_never_port(g, wire):
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    plan(g, LightDevice(ips=(A, B), tier="truly_fragile", reads=D1.reads, never=frozenset({443})), D2, DL)
    wire["calls"].clear()
    got = g.final_check(A)
    assert dict(got.ports) == {(A, 22): hj.PASS, (A, 443): hj.FAILED}
    assert [c[:2] for c in wire["calls"]] == [(A, 22)]


def _sleepy_ping(tmp_path, seconds):
    script = tmp_path / "sleepyping"
    script.write_text(f"#!/bin/sh\nsleep {seconds}\nexit 0\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def test_a_slot_granted_at_or_past_the_wall_starts_no_tool(tmp_path, monkeypatch, clock):
    """Guard._call's wall: a slot free at once but the wall already spent: refused (audited), no tool started."""
    guard = make_guard(tmp_path, tool_paths={"ping": _fake_ping(tmp_path, 0)})
    with pytest.raises(guard_mod._WallReached):
        guard._call("ping", PING_ARGS + [A], guard_mod.HEALTH_PING_LOG, None, wall_s=0.0)
    lines = [r for r in audit(tmp_path) if r["tool"] == "ping"]
    assert [r["result"] for r in lines] == ["REFUSED"] and "wall" in lines[0]["reason"]
    assert not (tmp_path / "run" / "tool-pgids").exists()


def test_the_wall_caps_a_tools_timeout(tmp_path, monkeypatch, clock):
    """Guard._call's wall also bounds the tool's run, with no timeout of its own: a ping that hangs ends at the wall.
    The bound is load-tolerant (r1 N2): without the wall the tool runs its 30 s and exits 0."""
    import subprocess
    guard = make_guard(tmp_path, tool_paths={"ping": _sleepy_ping(tmp_path, 30)})
    t0 = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        guard._call("ping", PING_ARGS + [A], guard_mod.HEALTH_PING_LOG, None, wall_s=0.5)
    assert time.monotonic() - t0 < 15.0


def test_a_hung_final_ping_cut_by_the_wall_is_not_checked_time(tmp_path, monkeypatch, clock, wire):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    guard = make_guard(tmp_path, tool_paths={"ping": _fake_ping(tmp_path, 0)})
    plan(guard, D1, D2, DL)
    lights(guard)
    guard.baseline(A, 22)
    guard._deep_step_ended(A, 22)
    guard.tool_paths["ping"] = _sleepy_ping(tmp_path, 30)
    monkeypatch.setattr(guard_mod, "HEALTH_PING_TIMEOUT_S", 60.0)  # r2 critical S1: only the wall may cut the ping

    def eat(ip, port, kind, kw):
        clock["t"] += hj.FINAL_WALL_S - 1.5                       # 1 s of wall left after the ping's gap
    wire["hook"] = eat
    t0 = time.monotonic()
    assert guard.final_check(A).ping == hj.NOT_CHECKED
    assert time.monotonic() - t0 < 15.0                            # load-tolerant (r1 N2): the ping alone runs 30 s


def test_only_the_guard_reaches_its_walled_call():
    """`Guard._call`'s wall_s is the guard's own (the final check's ping); no stage or app code calls `_call`."""
    found = []
    for d in ("scanengine", "app"):
        for p in (REPO / d).rglob("*.py"):
            if p.name == "guard.py" and p.parent.name == "scanengine":
                continue
            tree = ast.parse(p.read_text())
            if any(isinstance(n, ast.Attribute) and n.attr == "_call" for n in ast.walk(tree)) or any(
                    isinstance(n, ast.Constant) and n.value == "_call" for n in ast.walk(tree)):
                found.append(p.relative_to(REPO).as_posix())
    assert found == [], found


def test_a_gap_past_the_wall_is_never_waited(g, clock, wire, pings):
    """Mutant C7: the final check gives up a request whose 0.5 s gap would end past the wall without waiting it, so the
    check never runs past its 30 s."""
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    clock["waits"].clear()

    def slow(ip, port, kind, kw):
        clock["t"] += 29.7
    wire["hook"] = slow
    got = g.final_check(A)
    assert clock["waits"] == [10.0]
    assert dict(got.ports)[(A, 443)] == hj.NOT_CHECKED and got.ping == hj.NOT_CHECKED


def test_a_device_keeps_its_first_stop_record(g, tmp_path):
    """Mutant S3: the stopped set's record is the first one. Every door refuses a stopped device, so a second stop of
    the same address cannot come through them; the record is pinned on _health_stop_record itself (r1: the stop is
    recorded before its audit line, so it has no line of its own)."""
    with g._lock:
        g._health_stop_record(D1, A, 22, guard_mod.STOPPED_SLOW, 0.1, 0.5, 1.0)
        g._health_stop_record(D1, A, 443, guard_mod.STOPPED_SILENT, 0.1, 10.0, 2.0)
    assert g._health_why[A]["reason"] == guard_mod.STOPPED_SLOW and g._health_why[B]["port"] == 22
    assert g._health_stopped == {A, B}


def test_the_baseline_ping_waits_out_the_gap_after_the_second_sample(g, clock, wire, pings):
    """Mutant C2: the ping is one more contact with the device; it keeps the 0.5 s gap like the samples ([J])."""
    seen = []
    pings["hook"] = lambda: seen.append((list(clock["waits"]), clock["t"]))
    g.baseline(A, 22)
    assert clock["waits"] == [0.5, 0.5]
    ((waits, at),) = seen
    assert waits == [0.5, 0.5] and at == 1001.0                    # both gaps were waited before the ping went


# --- r1 (safety review r0 of 7b547bf7: S1, S2, N1, N2, N4, N5) ----------------------------------------------------------

def _audit_fails_once(g, monkeypatch, match):
    """g._audit raises OSError (ENOSPC) once, on the first line `match` accepts; every other line is written."""
    real = g._audit
    hit = []

    def audit_(record):
        if not hit and match(record):
            hit.append(dict(record))
            raise OSError(28, "No space left on device")
        return real(record)
    monkeypatch.setattr(g, "_audit", audit_)
    return hit


def _every_later_door_is_refused(g, tmp_path, wire, pings):
    """After a health stop of D1: health, baseline and lightread on either address are refused, no wire contact."""
    wire["calls"].clear()
    wire["reads"].clear()
    pings["calls"].clear()
    g._light_tried.discard((B, 636, "tls"))
    refused(g, tmp_path, wire, "health", (A, 443), "health-stopped")
    refused(g, tmp_path, wire, "health", (B, 80), "health-stopped")
    refused(g, tmp_path, wire, "baseline", (B, 80), "health-stopped")
    refused(g, tmp_path, wire, "baseline", (A, 443), "health-stopped")
    with pytest.raises(Refused, match="health-stopped"):
        g.lightread(B, 636, "tls")
    assert wire["calls"] == [] and wire["reads"] == [] and pings["calls"] == []


@pytest.mark.parametrize("case", ["failed", "slow", "unjudged"])
@pytest.mark.parametrize("line", ["RESULT", "STOPPED"])
def test_a_health_stop_never_waits_on_its_audit_lines(g, tmp_path, wire, pings, monkeypatch, case, line):
    """S1: the device joins the stopped set (with its record) under the lock BEFORE the check's RESULT line or its
    STOPPED line is written, so a failed audit write (ENOSPC, EIO) cannot lose the stop."""
    based(g, (A, 22), (A, 443))
    reason = {"failed": guard_mod.STOPPED_SILENT, "slow": guard_mod.STOPPED_SLOW,
              "unjudged": guard_mod.STOPPED_UNJUDGED}[case]
    wire["answers"][(A, 22)] = [cbad("ssh") if case == "failed" else cok("ssh", 3.0 if case == "slow" else 0.02)]
    if case == "unjudged":
        monkeypatch.setattr(guard_mod.healthjudge, "verdict", lambda *a: 1 / 0)
    hit = _audit_fails_once(g, monkeypatch, lambda r: r.get("result") == line and r.get("tool") == "health")
    with pytest.raises(OSError):
        g.health(A, 22)
    assert hit and hit[0]["result"] == line
    assert g._health_stopped >= {A, B}
    assert g._health_why[A]["reason"] == reason and g._health_why[B]["port"] == 22
    assert g._health_last[(A, 22)][1] == (hj.SLOW if case == "slow" else hj.FAILED)
    assert g._light_busy == set()
    _every_later_door_is_refused(g, tmp_path, wire, pings)


@pytest.mark.parametrize("case", ["sample-1-result", "sample-2-result", "baseline-line", "stopped-line",
                                  "judge-no-number-baseline-line", "judge-no-number-stopped-line"])
def test_a_stop_at_baseline_never_waits_on_its_audit_lines(g, tmp_path, wire, pings, monkeypatch, case):
    """S1: a failed baseline sample records "skipped: no baseline" and the device's stop under the lock BEFORE the
    sample's RESULT line, the BASELINE line or the STOPPED line is written; so does a baseline the judge gives as no
    number after two clean samples (the stop then comes after the loop, before the BASELINE line)."""
    if case.startswith("judge-no-number"):
        monkeypatch.setattr(guard_mod.healthjudge, "baseline", lambda samples: "0.1")
    else:
        wire["answers"][(A, 22)] = [cok("ssh"), cbad("ssh")] if case == "sample-2-result" else [cbad("ssh")]
    match = {"sample-1-result": lambda r: r.get("result") == "RESULT" and r.get("sample") == 1,
             "sample-2-result": lambda r: r.get("result") == "RESULT" and r.get("sample") == 2,
             "baseline-line": lambda r: r.get("result") == "BASELINE",
             "stopped-line": lambda r: r.get("result") == "STOPPED",
             "judge-no-number-baseline-line": lambda r: r.get("result") == "BASELINE",
             "judge-no-number-stopped-line": lambda r: r.get("result") == "STOPPED"}[case]
    hit = _audit_fails_once(g, monkeypatch, lambda r: r.get("tool") == "health" and match(r))
    with pytest.raises(OSError):
        g.baseline(A, 22)
    assert hit
    assert g._health_stopped >= {A, B} and g._health_why[A]["reason"] == guard_mod.STOPPED_AT_BASELINE
    assert g._baseline_skip[(A, 22)] == guard_mod.SKIPPED_NO_BASELINE and (A, 22) not in g._baseline
    assert g._light_busy == set()
    _every_later_door_is_refused(g, tmp_path, wire, pings)


@pytest.mark.parametrize("first", ["failed", "pass"])
def test_a_final_verdict_never_waits_on_an_audit_line(g, tmp_path, wire, pings, monkeypatch, first):
    """S1 for the final check [J]: an audit write that fails mid-check still leaves the device's FinalRecord, the
    checks done so far kept, every port and the ping not yet done "not checked: internal error" (lost). T7b B4: the record's verdict says
    "not checked: internal error" (never "stopped answering"), and the run-wide stop counts it as a device that stopped
    answering entirely. The error still propagates; no second final check."""
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    wire["calls"].clear()
    pings["calls"].clear()
    wire["answers"][(A, 22)] = [cbad("ssh") if first == "failed" else cok("ssh")]
    hit = _audit_fails_once(g, monkeypatch, lambda r: r.get("tool") == "health" and r.get("result") == "RESULT"
                            and r.get("step") == "final")
    with pytest.raises(OSError):
        g.final_check(A)
    assert hit and [c[:2] for c in wire["calls"]] == [(A, 22)] and pings["calls"] == []
    got = g._final[(A, B)]
    assert dict(got.ports) == {(A, 22): hj.FAILED if first == "failed" else hj.PASS, (A, 443): hj.NOT_CHECKED_ERROR}
    assert got.ping == hj.NOT_CHECKED_ERROR
    assert got.verdict == hj.NOT_CHECKED_ERROR                # T7b B4, whatever the checks done before the error said
    assert g._light_busy == set()
    refused(g, tmp_path, wire, "final_check", (B,), "one final check only")


def test_the_final_check_holds_the_in_flight_slot_during_its_wait_and_its_checks(g, tmp_path, clock, wire, pings):
    """S2, pen ruling (c): final_check holds the device's in-flight slot from its 10 s wait to its end, so no light
    read, baseline or health check of the device overlaps it (mutant R3)."""
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    g._light_tried.discard((B, 636, "tls"))
    wire["reads"].clear()
    seen = []

    def inside(where):
        for door, args in (("lightread", (B, 636, "tls")), ("health", (A, 22)), ("baseline", (A, 443)),
                           ("baseline", (B, 80))):
            with pytest.raises(Refused, match="in flight"):
                getattr(g, door)(*args)
        seen.append(where)

    clock["on_wait"] = lambda: None if seen else inside("wait")

    def hook(ip, port, kind, kw):
        if seen == ["wait"]:
            inside("check")
    wire["hook"] = hook
    g.final_check(A)
    assert seen == ["wait", "check"] and wire["reads"] == []


@pytest.mark.parametrize("before", ["lightread", "health"])
def test_a_health_check_waits_the_gap_after_the_devices_last_read_or_check(g, clock, wire, before):
    """S2, §2.5: health waits 0.5 s after the device's last read or check ended (mutant R10)."""
    based(g, (A, 22), (A, 443))
    if before == "lightread":
        g._light_tried.discard((B, 636, "tls"))
        g.lightread(B, 636, "tls")
    else:
        g.health(A, 443)
    clock["waits"].clear()
    assert g.health(A, 22) == hj.PASS
    assert clock["waits"] == [0.5]


@pytest.mark.parametrize("over", ["stop", "window"])
def test_a_stop_during_the_wait_raises_stopped_even_with_nothing_to_contact(g, tmp_path, clock, wire, pings,
                                                                           monkeypatch, over):
    """N1 (mutant C11): a Stop (or the window's end) during the 10 s wait, a deep port with no baseline and a baseline
    ping that got no answer: the final check is refused after the wait, audited (REFUSED, its reason), raises Stopped /
    WindowEnded and records nothing (no FinalRecord, no FINAL line). r2: the refusal line is the pin, since the
    record's own check would also stop it."""
    pings["rc"] = 1
    based(g, (A, 22))
    assert g._ping_base[A] is False
    g._deep_step_ended(A, 443)                                     # no baseline on 443
    wire["calls"].clear()
    pings["calls"].clear()
    clock["on_wait"] = g.stop if over == "stop" else lambda: monkeypatch.setattr(g, "window_left", lambda: 0.0)
    with pytest.raises(Stopped) as got:
        g.final_check(A)
    assert got.type is (Stopped if over == "stop" else WindowEnded)
    assert (A, B) not in g._final and wire["calls"] == [] and pings["calls"] == []
    lines = health_lines(tmp_path)
    assert [r for r in lines if r["result"] == "FINAL"] == []
    assert (lines[-1]["result"], lines[-1]["args"], lines[-1]["reason"]) == (
        "REFUSED", [A], "run was stopped" if over == "stop" else guard_mod.WINDOW_ENDED)


@pytest.mark.parametrize("order", ["stop-after-step", "step-after-stop", "baseline-stop-after-step"])
def test_the_final_check_waits_10_s_after_the_later_of_the_last_step_and_the_stop(g, clock, wire, pings, order):
    """N4, spec §3 "after its last step or its stop and after 10 s": the wait counts from whichever is later."""
    based(g, (A, 22), (A, 443))
    if order == "step-after-stop":
        wire["answers"][(A, 443)] = [cbad("http")]
        g.health(A, 443)
        clock["t"] += 3.0
        g._deep_step_ended(A, 22)
    else:
        g._deep_step_ended(A, 22)
        clock["t"] += 3.0
        if order == "stop-after-step":
            wire["answers"][(A, 443)] = [cbad("http")]
            g.health(A, 443)
        else:
            g._light_reads[(B, 636, "tls")] = lok("tls")
            wire["answers"][(B, 636)] = [cbad("tls")]
            assert g.baseline(B, 636) is None
    assert A in g._health_stopped
    clock["t"] += 1.0
    clock["waits"].clear()
    g.final_check(A)
    assert clock["waits"][0] == 9.0


@pytest.mark.parametrize("bad", ["stop-time", "step-time"])
def test_a_final_wait_whose_start_cannot_be_read_waits_the_full_10_s(g, clock, wire, pings, bad):
    """N4, fail closed: a stop time or a last-step time the guard cannot read counts as now, so the final check waits
    the whole 10 s from the call, never less."""
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    if bad == "stop-time":
        wire["answers"][(A, 443)] = [cbad("http")]
        g.health(A, 443)
        g._health_why[A] = dict(g._health_why[A], seen=None)
        g._health_why[B] = dict(g._health_why[B], seen=float("nan"))
    else:
        g._deep_end[(A, B)] = "soon"
    clock["t"] += 4.0
    clock["waits"].clear()
    g.final_check(A)
    assert clock["waits"][0] == 10.0


@pytest.mark.parametrize("judge", ["raises", "no-verdict"])
def test_a_final_verdict_the_judge_cannot_give_is_stopped_answering_entirely(g, tmp_path, wire, pings, monkeypatch,
                                                                            judge):
    """Fail closed (mutant F14): a final_verdict that raises, or answers with no verdict, reads as the cautious
    "stopped answering entirely", even when every port and the ping answered."""
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    monkeypatch.setattr(guard_mod.healthjudge, "final_verdict",
                        (lambda *a: 1 / 0) if judge == "raises" else (lambda *a: "answering "))
    got = g.final_check(A)
    assert dict(got.ports) == {(A, 22): hj.PASS} and got.ping == hj.ANSWERED
    assert got.verdict == hj.ENTIRELY and g._final[(A, B)] is got
    final = [r for r in health_lines(tmp_path) if r["result"] == "FINAL"][-1]
    assert final["verdict"] == "stopped answering entirely"


# --- r2 (critical r1 S1, N1, N3) -----------------------------------------------------------------------------------------

def _run_ends(g, monkeypatch, over):
    """A callable that ends the run: a Stop, or the window's end (window_left 0 from then on)."""
    ended = {"v": False}
    monkeypatch.setattr(g, "window_left", lambda: 0.0 if ended["v"] else None)

    def end():
        if over == "stop":
            g.stop()
        else:
            ended["v"] = True
    return end, lambda: g.stopped or ended["v"]


@pytest.mark.parametrize("over", ["stop", "window"])
@pytest.mark.parametrize("where", ["in-check", "between-checks"])
def test_a_final_check_cut_by_the_runs_end_and_a_failed_audit_write_keeps_no_record(g, tmp_path, wire, pings,
                                                                                     monkeypatch, over, where):
    """r1 S1: a Stop or window end during a final check surfaces after an audit line (the stopped check's RESULT line,
    or the next check's REFUSED line); when that write fails the OSError must not keep a FinalRecord: the run is over,
    not the device. Stopped / WindowEnded is raised (module doc), no FINAL line."""
    based(g, (A, 22), (A, 443))
    g._deep_step_ended(A, 22)
    g._deep_step_ended(A, 443)
    end, is_over = _run_ends(g, monkeypatch, over)
    real = g._audit
    failed = []

    def audit_(record):
        if is_over():
            failed.append(dict(record))
            raise OSError(28, "No space left on device")
        real(record)
        if where == "between-checks" and record.get("result") == "RESULT" and record.get("step") == "final":
            end()                                                   # after the first port's check, before the next
    monkeypatch.setattr(g, "_audit", audit_)
    if where == "in-check":
        wire["hook"] = lambda ip, port, kind, kw: (end(), cbad(kind, "closed"))[1]
    with pytest.raises(Stopped) as got:
        g.final_check(A)
    assert got.type is (Stopped if over == "stop" else WindowEnded)
    assert failed and failed[0]["result"] == ("RESULT" if where == "in-check" else "REFUSED")
    assert (A, B) not in g._final and g._light_busy == set()
    assert g._health_stopped == set()
    assert not [r for r in health_lines(tmp_path) if r["result"] == "FINAL"]


@pytest.mark.parametrize("over", ["stop", "window"])
@pytest.mark.parametrize("ping", ["answered", "audit-error"])
def test_a_run_that_ends_during_the_final_ping_keeps_no_record(g, tmp_path, wire, pings, monkeypatch, over, ping):
    """r1 S1, the normal path: the run ends while the final ping runs (it answers, or its Stop line's write fails and
    `_health_ping` reads that as lost); no FinalRecord, no FINAL line, Stopped / WindowEnded."""
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    end, _ = _run_ends(g, monkeypatch, over)
    pings["hook"] = end
    pings["raise"] = OSError(28, "No space left on device") if ping == "audit-error" else None
    with pytest.raises(Stopped) as got:
        g.final_check(A)
    assert got.type is (Stopped if over == "stop" else WindowEnded)
    assert len(pings["calls"]) == 2                                 # the baseline ping and the final ping ran
    assert (A, B) not in g._final and g._light_busy == set()
    assert not [r for r in health_lines(tmp_path) if r["result"] == "FINAL"]


def test_a_final_check_that_ends_before_the_run_does_keeps_its_record(g, tmp_path, wire, pings, monkeypatch):
    """The r2 check reads the run's state, not just any later Stop: a Stop after final_check returned leaves its
    record and its FINAL line."""
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    got = g.final_check(A)
    g.stop()
    assert g._final[(A, B)] == got and got.verdict == hj.ANSWERING
    assert [r for r in health_lines(tmp_path) if r["result"] == "FINAL"]


@pytest.mark.parametrize("case", ["failed", "slow", "unjudged"])
def test_a_health_stop_writes_its_result_line_before_its_stopped_line(g, tmp_path, wire, monkeypatch, case):
    """r1 N1 (mutant M8): a check that stops its device writes ALLOWED, then RESULT, then STOPPED."""
    based(g, (A, 22))
    wire["answers"][(A, 22)] = [cbad("ssh") if case == "failed" else cok("ssh", 3.0 if case == "slow" else 0.02)]
    if case == "unjudged":
        monkeypatch.setattr(guard_mod.healthjudge, "verdict", lambda *a: 1 / 0)
    assert g.health(A, 22) in (hj.FAILED, hj.SLOW)
    lines = health_lines(tmp_path)[-3:]
    assert [(r["result"], r.get("step")) for r in lines] == [("ALLOWED", "check"), ("RESULT", "check"),
                                                              ("STOPPED", None)]


@pytest.mark.parametrize("sample", [1, 2])
def test_a_failed_sample_builds_one_stop_record(g, tmp_path, wire, monkeypatch, sample):
    """r1 N3: a failed baseline sample records the port's skip and the device's stop once; its lines are as before."""
    wire["answers"][(A, 22)] = [cbad("ssh")] if sample == 1 else [cok("ssh"), cbad("ssh")]
    real = g._health_stop_record
    built = []
    monkeypatch.setattr(g, "_health_stop_record", lambda *a: built.append(a) or real(*a))
    assert g.baseline(A, 22) is None
    assert len(built) == 1
    lines = health_lines(tmp_path)
    assert [r["result"] for r in lines] == ["ALLOWED", "RESULT"] * sample + ["BASELINE", "STOPPED"]
    assert lines[-2]["reason"] == guard_mod.SKIPPED_NO_BASELINE and lines[-2]["baseline"] is None
    assert lines[-1]["reason"] == guard_mod.STOPPED_AT_BASELINE and lines[-1]["seconds"] == 10.0


@pytest.mark.parametrize("sample", [1, 2])
@pytest.mark.parametrize("judged", [0.1, 0.02])
def test_a_failed_sample_gives_no_baseline_whatever_the_judge_says(g, tmp_path, wire, pings, monkeypatch, sample,
                                                                   judged):
    """Fail closed (r2): once a sample failed, no baseline is kept and no ping is sent, even if the judge gives a
    number for the samples."""
    wire["answers"][(A, 22)] = [cbad("ssh")] if sample == 1 else [cok("ssh"), cbad("ssh")]
    monkeypatch.setattr(guard_mod.healthjudge, "baseline", lambda samples: judged)
    assert g.baseline(A, 22) is None
    assert (A, 22) not in g._baseline and g._baseline_skip[(A, 22)] == guard_mod.SKIPPED_NO_BASELINE
    assert g._health_why[A]["reason"] == guard_mod.STOPPED_AT_BASELINE and pings["calls"] == []
    assert [r["baseline"] for r in health_lines(tmp_path) if r["result"] == "BASELINE"] == [None]


@pytest.mark.parametrize("left", ["raises", "nan", "text"])
def test_a_window_that_cannot_be_read_when_the_final_record_is_kept_keeps_none(g, tmp_path, wire, pings, monkeypatch,
                                                                              left):
    """r2 S1, fail closed: when the final record would be kept, a window whose seconds left cannot be read counts as
    ended: no record, no FINAL line, WindowEnded."""
    based(g, (A, 22))
    g._deep_step_ended(A, 22)

    def bad():
        if left == "raises":
            raise ValueError("unreadable")
        return float("nan") if left == "nan" else "60"
    pings["hook"] = lambda: monkeypatch.setattr(g, "window_left", bad)
    with pytest.raises(WindowEnded):
        g.final_check(A)
    assert (A, B) not in g._final and g._light_busy == set()
    assert not [r for r in health_lines(tmp_path) if r["result"] == "FINAL"]


@pytest.mark.parametrize("raised", [Stopped("run was stopped"), WindowEnded(guard_mod.WINDOW_ENDED)],
                         ids=["stopped", "window-ended"])
def test_a_final_ping_that_raises_the_runs_end_keeps_no_record_whatever_the_window_reads(g, tmp_path, wire, pings,
                                                                                         raised):
    """Mutant F5 (r2): `_call` raises WindowEnded from its own clock (the budget's monotonic deadline, the window-capped
    tool timeout) while `window_left()` may still read a little time left; Stopped / WindowEnded from a check is never
    kept as a record, whatever `_run_over` reads afterwards."""
    based(g, (A, 22))
    g._deep_step_ended(A, 22)
    pings["raise"] = raised
    with pytest.raises(type(raised)):
        g.final_check(A)
    assert not g.stopped and g.window_left() is None
    assert (A, B) not in g._final and g._light_busy == set()
    assert not [r for r in health_lines(tmp_path) if r["result"] == "FINAL"]


# --- r4 (critical r2 N1) -------------------------------------------------------------------------------------------------

def _ping_audit_fails_once(guard, monkeypatch, result):
    """guard._audit raises OSError (ENOSPC) once, on the first ping line whose result is `result`; the rest is written."""
    real_audit = guard._audit
    hit = []

    def audit_(record):
        if not hit and record.get("tool") == "ping" and record.get("result") == result:
            hit.append(dict(record))
            raise OSError(28, "No space left on device")
        return real_audit(record)
    monkeypatch.setattr(guard, "_audit", audit_)
    return hit


def _end_at_ping(guard, monkeypatch, over, which):
    """The run ends (Stop or window end) as the guard's `which`-th ping call starts; the real `_call` then runs."""
    end, _ = _run_ends(guard, monkeypatch, over)
    real_call = guard._call
    n = {"v": 0}

    def call(tool, *a, **k):
        if tool == "ping":
            n["v"] += 1
            if n["v"] == which:
                end()
        return real_call(tool, *a, **k)
    monkeypatch.setattr(guard, "_call", call)


@pytest.mark.parametrize("over", ["stop", "window"])
def test_a_baseline_ping_refused_by_the_runs_end_whose_refused_write_fails_keeps_no_baseline(real, tmp_path,
                                                                                            monkeypatch, over):
    """Critical r2 N1: the run ends as the baseline ping starts and the ping's REFUSED line cannot be written. The ping
    was never sent, so it is not "lost": Stopped / WindowEnded is raised (the OSError its cause), no baseline and no
    baseline ping are kept, and no BASELINE line is written."""
    guard = real(0)
    _end_at_ping(guard, monkeypatch, over, 1)
    hit = _ping_audit_fails_once(guard, monkeypatch, "REFUSED")
    with pytest.raises(Stopped) as got:
        guard.baseline(A, 22)
    assert got.type is (Stopped if over == "stop" else WindowEnded)
    assert isinstance(got.value.__cause__, OSError)
    assert [r["result"] for r in hit] == ["REFUSED"]
    assert (A, 22) not in guard._baseline and A not in guard._ping_base
    assert not [r for r in health_lines(tmp_path) if r["result"] == "BASELINE"]
    assert guard._light_busy == set() and guard._health_stopped == set()
    assert not os.path.exists(tmp_path / "run" / guard_mod.HEALTH_PING_LOG)       # no ping started


@pytest.mark.parametrize("over", ["stop", "window"])
def test_a_final_ping_refused_by_the_runs_end_whose_refused_write_fails_keeps_no_record(real, tmp_path, monkeypatch,
                                                                                       over):
    """Critical r2 N1, the final check: the same double fault at the final ping raises Stopped / WindowEnded from the
    ping itself (the OSError its cause), keeps no FinalRecord and writes no FINAL line."""
    guard = real(0)
    guard.baseline(A, 22)
    assert guard._ping_base[A] is True
    guard._deep_step_ended(A, 22)
    _end_at_ping(guard, monkeypatch, over, 1)
    hit = _ping_audit_fails_once(guard, monkeypatch, "REFUSED")
    with pytest.raises(Stopped) as got:
        guard.final_check(A)
    assert got.type is (Stopped if over == "stop" else WindowEnded)
    assert isinstance(got.value.__cause__, OSError)
    assert [r["result"] for r in hit] == ["REFUSED"]
    assert (A, B) not in guard._final and guard._light_busy == set()
    assert not [r for r in health_lines(tmp_path) if r["result"] == "FINAL"]


@pytest.mark.parametrize("door", ["baseline", "final"])
def test_a_ping_whose_audit_write_fails_while_the_run_goes_on_still_reads_lost(real, tmp_path, monkeypatch, door):
    """The N1 fix raises only once the run is over: a failed ping line while the run goes on is still no answer (the
    baseline keeps ping lost; the final record keeps its ping lost)."""
    guard = real(0)
    if door == "final":
        guard.baseline(A, 22)
        guard._deep_step_ended(A, 22)
    hit = _ping_audit_fails_once(guard, monkeypatch, "ALLOWED")
    if door == "baseline":
        assert guard.baseline(A, 22) is not None
        assert guard._ping_base[A] is False and (A, 22) in guard._baseline
        assert [r["ping"] for r in health_lines(tmp_path) if r["result"] == "BASELINE"] == [hj.LOST]
    else:
        got = guard.final_check(A)
        assert got.ping == hj.LOST and guard._final[(A, B)] is got
    assert [r["result"] for r in hit] == ["ALLOWED"]
