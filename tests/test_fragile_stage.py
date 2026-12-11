"""NEXT 343 T8 (spec v6 §2.2, §3, §5.1-5.4, §6; v6.1 §A-B; T7b r0 N5): the `fragile` stage, on the real Guard with the
T7b test world (fake light-read wire, fake checks, fake nuclei and ping processes, a fake clock; no socket opens, no real
tool runs). Devices: two Palo Alto boxes (infrastructure, the two pinned PAN-OS templates fit), three other network makers
(infrastructure, no template fits), a camera maker (held: leave_alone) and a consumer router (truly_fragile).

Every refusal path has its own test; the stage only asks, the guard decides. Also the three read-only guard accessors
the stage needs (tiers_on, tier_reads, tier_entries). Documentation addresses only."""
import ast
import subprocess
import threading
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

import helpers
from helpers import make_ctx
from scanengine import guard as guard_mod
from scanengine import tiers, tierfilter
from scanengine.grammar import Refused
from scanengine.guard import Stopped, WindowEnded
from scanengine.intensity import Intensity
from scanengine.stages import fragile
from test_next343_t7b_door import CAMD, DRAY, FW, PAN, PAN2, T1, T2, TPL, ZYX, audit, build, g, make, wire  # noqa: F401

REPO = Path(__file__).resolve().parents[1]
INFRA = (PAN, PAN2, FW, ZYX, DRAY)
DOORS = ("lightread", "baseline", "health", "tiernuclei", "final_check", "tier_template_basis", "tier_entries",
         "cap_tiers")


@pytest.fixture(autouse=True)
def one_at_a_time(monkeypatch):
    """One device at a time unless a test says otherwise (parallel_ctx): the fake clock is shared, so the order is exact.
    NIT-1: the intensity key is real now, so the context's TODAY must say 1 too, or it would outvote PARALLEL_DEFAULT."""
    monkeypatch.setattr(fragile, "PARALLEL_DEFAULT", 1)
    monkeypatch.setattr(helpers, "TODAY", replace(helpers.TODAY, fragile_devices_parallel=1))


def ctx_of(g, **over):
    ctx = make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope)
    return replace(ctx, **over) if over else ctx


def parallel_ctx(g, n, **over):
    """A context whose intensity works on `n` devices at once (the stage's own key, NIT-1), for the tests that need
    more than one worker under the shared fake clock."""
    return replace(ctx_of(g), intensity=replace(helpers.TODAY, fragile_devices_parallel=n), **over)


def spy(g, monkeypatch, fail=None):
    """Every door call, in order, as (name, *args); `fail(name, args)` may return an exception to raise instead."""
    calls = []
    for name in DOORS:
        real = getattr(g, name)

        def wrapped(*a, _real=real, _name=name, **k):
            calls.append((_name, *a))
            exc = fail(_name, a) if fail is not None else None
            if exc is not None:
                raise exc
            return _real(*a, **k)
        monkeypatch.setattr(g, name, wrapped)
    return calls


def site_with(minutes):
    """A site as T9's load_site gives it: `fragile` is its FragileSettings (budget_minutes)."""
    return SimpleNamespace(fragile=SimpleNamespace(budget_minutes=minutes))


def names(calls, name):
    return [c[1:] for c in calls if c[0] == name]


def dev(counts, ip):
    return next(d for d in counts[fragile.RECORD]["devices"] if ip in d["ips"])


def reasons(d):
    return [s["reason"] for s in d["steps_skipped"]]


# --- the guard's three read-only accessors -------------------------------------------------------------------------------
@pytest.mark.parametrize("value, on", [(True, True), (False, False), (1, False), ("True", False), (None, False)])
def test_tiers_on_is_the_flag_read_at_call_time(tmp_path, monkeypatch, value, on):
    g = make(tmp_path)
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", value)
    assert g.tiers_on is on


def test_tier_reads_is_the_builds_plan_per_device_and_a_copy(g, wire):
    build(g)
    reads = g.tier_reads()
    assert reads[(PAN,)] == ((PAN, 22, "ssh"), (PAN, 443, "tls"), (PAN, 443, "http"), (PAN, 636, "tls"))
    assert reads[(CAMD,)] == ()
    reads.clear()
    assert g.tier_reads()[(PAN,)]


def test_tier_reads_is_empty_with_no_plan(g, wire):
    assert g.tier_reads() == {}


def test_tier_reads_is_empty_while_tiers_are_off(g, wire, monkeypatch):
    build(g)
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    assert g.tier_reads() == {}


def test_tier_reads_is_empty_once_the_plan_is_withdrawn(g, wire):
    build(g)
    g.hold_handoff()                                    # a hold after the build withdraws the plan for good
    assert g.tier_reads() == {}


def test_tier_entries_is_the_doors_own_run_list(g, wire):
    build(g)
    made = g.tier_entries()
    assert type(made) is tuple and {e.path for e in made} == {T1, T2}
    assert all(type(e) is tierfilter.TierTemplate for e in made)
    assert g.tier_entries() == made and len(wire["probes"]) == 1          # made once


def test_tier_entries_refused_while_tiers_are_off_and_no_probe_runs(g, wire, monkeypatch, tmp_path):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    with pytest.raises(Refused, match="shadow mode"):
        g.tier_entries()
    assert wire["probes"] == []                                       # no nuclei help probe
    refused = [x for x in audit(tmp_path) if x.get("result") == "REFUSED"]
    assert refused and refused[-1]["tool"] == "tiernuclei"            # MINOR-d: the off refusal is audited


def test_tier_entries_refused_during_the_hand_off_hold_and_audited(g, wire, tmp_path):
    """MINOR-d: the same gate as the door — held, withdrawn or no plan refuses the list before any probe, audited."""
    build(g)
    g.hold_handoff()
    before = list(wire["probes"])
    with pytest.raises(Refused, match="hand-off"):
        g.tier_entries()
    assert wire["probes"] == before
    assert [x for x in audit(tmp_path) if x.get("result") == "REFUSED"][-1]["tool"] == "tiernuclei"


def test_tier_entries_refused_with_the_plan_withdrawn_and_audited(g, wire, tmp_path):
    build(g)
    with g._lock:
        g._tier_withdrawn = True
    with pytest.raises(Refused, match="withdrawn"):
        g.tier_entries()
    assert [x for x in audit(tmp_path) if x.get("result") == "REFUSED"][-1]["tool"] == "tiernuclei"


def test_tier_entries_refused_with_no_plan_and_audited(g, wire, tmp_path):
    with pytest.raises(Refused, match="no light-read plan"):
        g.tier_entries()
    assert wire["probes"] == []
    assert [x for x in audit(tmp_path) if x.get("result") == "REFUSED"][-1]["tool"] == "tiernuclei"


def test_tier_entries_refused_after_stop(g, wire):
    g.stop()
    with pytest.raises(Stopped):
        g.tier_entries()
    assert wire["probes"] == []


def test_tier_entries_refused_on_a_list_error(g, wire, tmp_path):
    build(g)                                                        # the plan exists, so the list's own error is reached
    wire["probe"] = ("Usage:\n  -j  jsonl\n", False)                 # no -omit-raw line
    with pytest.raises(Refused, match="omit-raw"):
        g.tier_entries()
    assert [x for x in audit(tmp_path) if x.get("result") == "REFUSED"][-1]["tool"] == "tiernuclei"


# --- what runs, in what order ----------------------------------------------------------------------------------------------
def test_every_planned_read_then_deep_steps_then_the_final_check(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch)
    result = fragile.run(ctx_of(g))
    assert result.state == "done", result.reason
    plan = g.tier_reads()
    want = [r for ips, rs in plan.items() if ips != (CAMD,) for r in rs]
    assert sorted(names(calls, "lightread")) == sorted(want)            # every planned read, once
    order = [c[0] for c in calls]
    last_read = max(i for i, n in enumerate(order) if n == "lightread")
    assert all(i > last_read for i, n in enumerate(order) if n in ("baseline", "tiernuclei", "final_check"))
    assert names(calls, "baseline") == [(PAN, 443), (PAN2, 443)]
    assert names(calls, "tiernuclei") == [(PAN, 443, [T2, T1]), (PAN2, 443, [T2, T1])] or \
        names(calls, "tiernuclei") == [(PAN, 443, [T1, T2]), (PAN2, 443, [T1, T2])]
    assert names(calls, "final_check") == [(PAN,), (PAN2,)]
    i = order.index("final_check")
    assert order[i - 1] == "tiernuclei"                                  # right after the device's last step
    assert result.counts["template_calls"] == 2 and result.counts["final_checks"] == 2
    assert result.counts["tier_templates"] == 2


def test_a_devices_reads_follow_the_plans_order(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch)
    fragile.run(ctx_of(g))
    assert [r for r in names(calls, "lightread") if r[0] == PAN] == list(g.tier_reads()[(PAN,)])


def test_devices_are_queued_longest_first(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch)
    fragile.run(ctx_of(g))
    firsts = []
    for ip, *_ in names(calls, "lightread"):
        if ip not in firsts:
            firsts.append(ip)
    assert firsts[0] == PAN and firsts[-1] == TPL                      # 4 reads first, 2 reads last


def test_leave_alone_gets_nothing_and_says_why(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch)
    counts = fragile.run(ctx_of(g)).counts
    assert not [c for c in calls if CAMD in c]
    d = dev(counts, CAMD)
    assert d["tier"] == "leave_alone" and d["steps_run"] == []
    assert any("camera checks are not switched on yet" in (r or "") for r in reasons(d))


def test_truly_fragile_gets_light_reads_only(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch)
    counts = fragile.run(ctx_of(g)).counts
    assert names(calls, "lightread").count((TPL, 22, "ssh")) == 1
    assert not [c for c in calls if c[0] in ("baseline", "tiernuclei", "final_check") and c[1] == TPL]
    assert any("light reads only" in r and "truly_fragile" in r for r in reasons(dev(counts, TPL)))


def test_no_template_fits_records_it_and_starts_nothing(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch)
    counts = fragile.run(ctx_of(g)).counts
    for ip in (FW, ZYX, DRAY):
        assert "no tier template fits this device" in reasons(dev(counts, ip))
        assert not [c for c in calls if c[0] in ("baseline", "tiernuclei", "final_check") and c[1] == ip]


def test_the_record_has_tier_why_steps_run_and_skipped(g, wire):
    build(g)
    counts = fragile.run(ctx_of(g)).counts
    assert {tuple(d["ips"]) for d in counts[fragile.RECORD]["devices"]} == {(ip,) for ip in (*INFRA, CAMD, TPL)}
    for d in counts[fragile.RECORD]["devices"]:
        assert set(d) == {"ips", "tier", "why", "steps_run", "steps_skipped", "step_log", "reads"}
        assert d["tier"] == g.tier_of(d["ips"][0])
        assert all(set(r) == {"step", "target", "reason"} for r in d["steps_skipped"])
    assert counts[fragile.RECORD]["budget_minutes"] == fragile.DEFAULT_BUDGET_MIN
    assert "error" not in counts[fragile.RECORD]                     # SFH-9D ST2: a record read at the end says no error
    pan = dev(counts, PAN)
    assert pan["steps_run"] == ["light reads", "baseline", "templates", "final check"]      # T10's names, first-run order
    assert [s["step"] for s in pan["step_log"]][-3:] == ["baseline", "templates", "final check"]
    assert dev(counts, TPL)["steps_run"] == ["light reads"] and dev(counts, CAMD)["steps_run"] == []


def test_each_light_read_is_in_the_record_as_t10_reads_it(g, wire, monkeypatch):
    from test_next343_t4_judge import make_cert
    from test_next343_t7b_door import ok
    build(g)
    wire["answers"][(PAN, 443, "tls")] = ok("tls", cert_der=make_cert("fw.example.com"))
    wire["answers"][(PAN, 443, "http")] = ok("http", scheme="https", server="Apache/2.2.3 (Unix)")
    wire["answers"][(PAN, 22, "ssh")] = ok("ssh", banner=b"SSH-2.0-" + b"x" * 600)
    counts = fragile.run(ctx_of(g)).counts
    reads = {(r["ip"], r["port"], r["kind"]): r for r in dev(counts, PAN)["reads"]}
    assert reads[(PAN, 443, "tls")] == {"ip": PAN, "port": 443, "kind": "tls", "ok": True,
                                        "cert": {"not_after": "2028-01-01T00:00:00+00:00", "key_type": "rsa",
                                                 "key_bits": 2048}}
    assert reads[(PAN, 443, "http")]["server"] == "Apache/2.2.3 (Unix)" and reads[(PAN, 443, "http")]["ok"] is True
    assert len(reads[(PAN, 22, "ssh")]["banner"]) == fragile.TEXT_CAP
    assert set(reads) == {(ip, port, kind) for ip, port, kind in g.tier_reads()[(PAN,)]}


def test_the_guard_hands_out_the_parsed_cert_facts(g):
    """Review r0 MF-1a: the stage's tls record comes from Guard.light_facts, not from a parser it imports itself."""
    from test_next343_t4_judge import make_cert
    from test_next343_t7b_door import ok
    der = ok("tls", cert_der=make_cert("fw.example.com")).cert_der
    facts = g.light_facts(der)
    assert (facts.key_type, facts.key_bits) == ("rsa", 2048)
    assert facts.not_after.isoformat() == "2028-01-01T00:00:00+00:00"
    assert g.light_facts(None) is None
    assert g.light_facts(b"\x30\x03\x02\x01") is None


def test_an_unanswered_or_unreadable_read_is_recorded_not_ok(g):
    class Odd:
        error = None
        answered = True

        @property
        def cert_der(self):
            raise RuntimeError("odd answer")
    assert fragile._read(g, ("192.0.2.1", 443, "tls"), Odd()) == {"ip": "192.0.2.1", "port": 443, "kind": "tls",
                                                                  "ok": False}
    bad = SimpleNamespace(error="timeout", answered=False, banner=b"")
    assert fragile._read(g, ("192.0.2.1", 22, "ssh"), bad) == {"ip": "192.0.2.1", "port": 22, "kind": "ssh", "ok": False}
    junk = SimpleNamespace(error=None, answered=True, cert_der=b"\x30\x03\x02\x01")
    assert "cert" not in fragile._read(g, ("192.0.2.1", 443, "tls"), junk)


# --- every refusal path, one test each ------------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [False, 1, "True", None])
def test_tiers_off_skips_and_calls_no_door(g, wire, monkeypatch, tmp_path, value):
    build(g)
    before = audit(tmp_path)
    record = g.tier_record()
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", value)
    calls = spy(g, monkeypatch)
    result = fragile.run(ctx_of(g))
    assert (result.state, result.reason) == ("skipped", fragile.SHADOW)
    assert calls == [] and audit(tmp_path) == before and g.tier_record() == record


def test_a_guard_without_the_flag_reads_as_off(tmp_path):
    fake = SimpleNamespace(stopped=False, tier_record=lambda: pytest.fail("asked"))
    ctx = make_ctx(tmp_path, guard=fake)
    assert fragile.run(ctx).reason == fragile.SHADOW


def test_no_tier_sources_is_todays_recorded_skip(tmp_path, wire, monkeypatch):
    g = make(tmp_path)
    g.tier_sources = None
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(frozenset((PAN,))))
    with pytest.raises(Refused):
        g.tier_plan_build()
    calls = spy(g, monkeypatch)
    result = fragile.run(ctx_of(g))
    assert (result.state, result.reason) == ("skipped", fragile.NO_SOURCES) and calls == []


def test_sources_but_no_plan_is_a_failed_step_with_the_error_record(g, wire, monkeypatch):
    """Lane r1 sfh MINOR-1: the guard has tier sources (the site asked for tier checks) but no plan: nothing is asked,
    and the stage is failed (the run partial) with the guard's own why, in the record run.json `fragile` takes."""
    calls = spy(g, monkeypatch)
    result = fragile.run(ctx_of(g))
    why = g.tier_record()["error"]
    assert (result.state, result.reason) == ("failed", why) and "no tier plan" in why and calls == []
    assert result.counts == {fragile.RECORD: {"error": why}}


@pytest.mark.parametrize("odd", [None, [], "no plan", {"error": ""}, {"error": 3}, {"devices": None}])
def test_sources_and_a_plan_record_it_cannot_read_is_failed_too(g, wire, monkeypatch, odd):
    monkeypatch.setattr(g, "tier_record", lambda: odd)
    calls = spy(g, monkeypatch)
    result = fragile.run(ctx_of(g))
    assert (result.state, result.reason) == ("failed", "no tier plan") and calls == []
    assert result.counts == {fragile.RECORD: {"error": "no tier plan"}}


@pytest.mark.parametrize("value", ["5", 0, -1, 16, 2.5, True, [5], None])
def test_a_budget_setting_it_cannot_read_caps_everything_and_skips(g, wire, monkeypatch, tmp_path, value):
    build(g)
    calls = spy(g, monkeypatch)
    result = fragile.run(ctx_of(g, site=site_with(value)))
    assert (result.state, result.reason) == ("skipped", fragile.BAD_BUDGET)
    assert [c[0] for c in calls] == ["cap_tiers"] and calls[0][1] == "leave_alone"
    assert all(d["tier"] == "leave_alone" for d in g.tier_record()["devices"])
    assert "cap_failed" not in result.counts                          # SFH-9D ST1: a cap that worked records no failure


class CapBroke(RuntimeError):
    """A guard failure with a type name no other code path writes (SFH-9D ST1, ST2)."""


def test_a_cap_that_raises_on_an_unreadable_budget_is_recorded_not_swallowed(g, wire, monkeypatch):
    """SFH-9D ST1 (fragile.py cap()): the budget cannot be read AND guard.cap_tiers raises. The stage still skips with
    BAD_BUDGET and calls no other door (fail closed as today), but the result must say the cap failed: contract,
    `result.counts["cap_failed"]` is a string naming the exception's type (CapBroke here); the type name only is needed,
    so no raw exception text has to reach a page. Today the except clause drops it and the result is silent."""
    build(g)
    calls = spy(g, monkeypatch, fail=lambda name, a: CapBroke("audit write failed") if name == "cap_tiers" else None)
    result = fragile.run(ctx_of(g, site=site_with(None)))
    assert (result.state, result.reason) == ("skipped", fragile.BAD_BUDGET)
    assert [c[0] for c in calls] == ["cap_tiers"]                       # no door after the failed cap
    assert "CapBroke" in str(result.counts.get("cap_failed", "")), result.counts


def test_a_tier_record_that_cannot_be_read_at_the_end_says_so_in_the_record(g, wire, monkeypatch):
    """SFH-9D ST2 (fragile.py _counts()): guard.tier_record() works when the stage starts but raises when the record is
    made at the end. Each device row then falls back to the tier it had before the reads; the run record must say it is
    stale: contract, `counts[RECORD]["error"]` contains "tier record unreadable" and the exception's type name. The
    devices list stays (the report still shows every device)."""
    build(g)
    real = g.tier_record
    asked = []

    def record_then_broken():
        asked.append(1)
        if len(asked) > 1:
            raise CapBroke("lock gone")
        return real()
    monkeypatch.setattr(g, "tier_record", record_then_broken)
    result = fragile.run(ctx_of(g))
    record = result.counts[fragile.RECORD]
    assert len(asked) >= 2 and isinstance(record.get("devices"), list) and record["devices"]
    error = str(record.get("error", ""))
    assert "tier record unreadable" in error and "CapBroke" in error, record.keys()


def test_a_cap_that_fails_on_a_budget_it_cannot_read_says_so(g, wire, monkeypatch):
    """Lane r1 sfh NIT-1: the stage's own second wall: a cap that raises changes nothing (no door follows a skip) but is
    never silent: the skip's reason names it."""
    build(g)

    def boom(max_tier):
        raise RuntimeError("cap bug")
    monkeypatch.setattr(g, "cap_tiers", boom)
    calls = spy(g, monkeypatch)
    result = fragile.run(ctx_of(g, site=site_with("5")))
    assert result.state == "skipped" and calls == [("cap_tiers", "leave_alone")]
    # SFH-9D ST1: the cap record is in counts, not the reason
    assert result.reason == fragile.BAD_BUDGET
    assert result.counts.get("cap_failed") == "RuntimeError"


def test_budget_minutes_default_and_value():
    assert fragile.budget_minutes(SimpleNamespace(site=None)) == 5                 # no site: T9's default
    assert fragile.budget_minutes(SimpleNamespace(site=SimpleNamespace())) == 5    # a site from before T9
    assert fragile.budget_minutes(SimpleNamespace(site=site_with(2))) == 2
    assert fragile.budget_minutes(SimpleNamespace(site=site_with(15))) == 15
    assert fragile.phase_bound_s(5) == 415.5 and fragile.phase_bound_s(2) == 235.5


def test_the_phase_bound_adds_the_guards_own_derived_overhead():
    """MINOR-a: the extra is the guard's constants summed, not a remembered 100 — the door's health check (light gap, then a
    lightwire wall), the tier call's cap, the final check (its pause and wall), and the SIGTERM grace:
    0.5 + 10 + 60 + 10 + 30 + 5 = 115.5 s."""
    from scanengine import guard as guard_mod
    from scanengine import healthjudge, lightwire
    assert guard_mod.TIER_PHASE_OVERHEAD_S == (guard_mod.LIGHT_GAP_S + lightwire.WALL_S + guard_mod.TIER_CALL_S
                                               + healthjudge.FINAL_DELAY_S + healthjudge.FINAL_WALL_S
                                               + guard_mod.KILL_GRACE_S)
    assert guard_mod.TIER_PHASE_OVERHEAD_S == 115.5
    assert fragile.BOUND_EXTRA_S == guard_mod.TIER_PHASE_OVERHEAD_S


def test_a_fragile_setting_without_a_budget_is_unreadable():
    assert fragile.budget_minutes(SimpleNamespace(site=SimpleNamespace(fragile=SimpleNamespace()))) is None
    assert fragile.budget_minutes(SimpleNamespace(site=SimpleNamespace(fragile=None))) is None


def test_a_site_that_raises_reads_as_unreadable():
    class Bad:
        @property
        def fragile(self):
            raise RuntimeError("x")

    class BadBudget:
        @property
        def budget_minutes(self):
            raise RuntimeError("x")
    assert fragile.budget_minutes(SimpleNamespace(site=Bad())) is None
    assert fragile.budget_minutes(SimpleNamespace(site=SimpleNamespace(fragile=BadBudget()))) is None


def test_a_refused_light_read_ends_that_devices_reads_only(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch, fail=lambda n, a: Refused("no") if n == "lightread" and a[:2] == (PAN, 443) else None)
    counts = fragile.run(ctx_of(g)).counts
    assert [r for r in names(calls, "lightread") if r[0] == PAN] == [(PAN, 22, "ssh"), (PAN, 443, "tls")]
    assert any(r.startswith("refused: no") for r in reasons(dev(counts, PAN)))
    assert names(calls, "tiernuclei") == [(PAN2, 443, names(calls, "tiernuclei")[0][2])]     # PAN2 goes on
    assert not [c for c in calls if c[0] in ("baseline", "tiernuclei") and c[1] == PAN]


def test_an_unanswered_first_read_leaves_the_device_to_the_guard(g, wire, monkeypatch):
    """N10: the guard refuses the rest; the stage records the refusal and asks nothing more of that device."""
    build(g)
    wire["answers"][(PAN, 22, "ssh")] = guard_mod.lightwire.LightAnswer(kind="ssh", error="timeout", answered=False)
    calls = spy(g, monkeypatch)
    counts = fragile.run(ctx_of(g)).counts
    assert [r for r in names(calls, "lightread") if r[0] == PAN] == [(PAN, 22, "ssh"), (PAN, 443, "tls")]
    assert any("first light read got no answer" in r for r in reasons(dev(counts, PAN)))
    assert not [c for c in calls if c[0] in ("baseline", "tiernuclei") and c[1] == PAN]


def test_a_refused_basis_means_light_reads_only(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch, fail=lambda n, a: Refused("held") if n == "tier_template_basis" and a[0] == PAN
                else None)
    counts = fragile.run(ctx_of(g)).counts
    assert "light reads only: held" in reasons(dev(counts, PAN))
    assert not [c for c in calls if c[0] in ("baseline", "tiernuclei", "final_check") and c[1] == PAN]


def test_a_refused_run_list_is_recorded_once_and_no_template_step_runs(g, wire, monkeypatch):
    build(g)
    wire["probe"] = ("Usage:\n", False)
    calls = spy(g, monkeypatch)
    result = fragile.run(ctx_of(g))
    assert names(calls, "tiernuclei") == [] and names(calls, "baseline") == []
    assert len(names(calls, "tier_entries")) == 1 and len(wire["probes"]) == 1
    assert "omit-raw" in result.counts["tier_templates"]
    assert any("no tier templates" in r for r in reasons(dev(result.counts, PAN)))


def test_a_failed_baseline_gives_no_template_step_and_no_final_check(g, wire, monkeypatch):
    build(g)
    wire["check"][(PAN, 443)] = None                    # the baseline sample is refused: no baseline, device stopped
    calls = spy(g, monkeypatch)
    counts = fragile.run(ctx_of(g)).counts
    assert names(calls, "baseline")[0] == (PAN, 443)
    assert not [c for c in calls if c[0] in ("tiernuclei", "final_check") and c[1] == PAN]
    assert any("no baseline" in r for r in reasons(dev(counts, PAN)))
    # T11 lane r1 (safety final MINOR-2): PAN's stop covers PAN2 (same maker): no new baseline, so no tier call either
    assert (PAN2, 443) not in [c[:2] for c in names(calls, "tiernuclei")]
    assert any(r.startswith("refused: run-wide stop: same maker") for r in reasons(dev(counts, PAN2)))


def test_a_refused_baseline_ends_the_devices_deep_steps(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch, fail=lambda n, a: Refused("busy") if n == "baseline" and a[0] == PAN else None)
    counts = fragile.run(ctx_of(g)).counts
    assert "refused: busy" in reasons(dev(counts, PAN))
    assert not [c for c in calls if c[0] in ("tiernuclei", "final_check") and c[1] == PAN]


def test_a_refused_template_call_ends_the_device_and_no_final_check_without_a_step(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch, fail=lambda n, a: Refused("run-wide stop") if n == "tiernuclei" and a[0] == PAN
                else None)
    counts = fragile.run(ctx_of(g)).counts
    assert any(r.startswith("refused: run-wide stop") for r in reasons(dev(counts, PAN)))
    assert (PAN,) not in names(calls, "final_check") and (PAN2,) in names(calls, "final_check")


def test_the_doors_own_failed_health_check_refuses_and_starts_nothing(g, wire, monkeypatch):
    """The door's check before the call fails: the device is stopped, the call refused; the stage records it."""
    build(g)
    real = g.baseline

    def then_fail(ip, port):
        got = real(ip, port)
        if ip == PAN:
            wire["check"][(PAN, 443)] = None
        return got
    monkeypatch.setattr(g, "baseline", then_fail)
    counts = fragile.run(ctx_of(g)).counts
    assert not [r for r in g.runs if r["tool"] == "nuclei" and any(PAN + ":" in x for x in r["argv"])]
    assert any("health check before the call did not pass" in r for r in reasons(dev(counts, PAN)))


def test_a_door_error_that_may_have_started_a_call_still_gets_the_final_check(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch, fail=lambda n, a: OSError("pipe") if n == "tiernuclei" and a[0] == PAN else None)
    result = fragile.run(ctx_of(g))
    assert (PAN,) in names(calls, "final_check")
    assert result.state == "partial" and any("internal error" in r for r in reasons(dev(result.counts, PAN)))


def test_a_refused_final_check_is_recorded(g, wire, monkeypatch):
    build(g)
    spy(g, monkeypatch, fail=lambda n, a: Refused("one final check only") if n == "final_check" else None)
    counts = fragile.run(ctx_of(g)).counts
    assert "refused: one final check only" in reasons(dev(counts, PAN))


def test_a_thread_that_cannot_start_halts_and_joins_the_started_workers(g, wire, monkeypatch):
    """MINOR-c: when a worker's start raises, the stage halts the workers that did start and joins them in a finally, so
    none is still running when run() raises."""
    build(g)
    real = threading.Thread
    made = []
    failed = threading.Event()
    read = g.lightread

    def held(*a):                                       # the first worker waits for the failed start, so devices are
        failed.wait(5)                                  # still queued when it fails (no race with a fast worker)
        return read(*a)
    monkeypatch.setattr(g, "lightread", held)

    class Flaky(real):
        def start(self):
            made.append(self)
            if len(made) == 2:
                failed.set()
                raise RuntimeError("no thread")
            return super().start()

    monkeypatch.setattr(threading, "Thread", Flaky)
    result = fragile.run(parallel_ctx(g, 2))                # two workers, so the second start is the failing one
    assert failed.is_set()
    assert len(made) == 2
    assert [t for t in threading.enumerate() if t.name == "fragile" and t.is_alive()] == []
    # lane r1 sfh MINOR-4: the stage is failed with the error, and keeps the record of every step so far; a step left
    # out says the worker's why, never "run stopped" (nobody stopped the run)
    assert (result.state, result.reason) == ("failed", "RuntimeError: no thread")
    record = result.counts[fragile.RECORD]["devices"]
    assert {ip for d in record for ip in d["ips"]} >= set(INFRA)
    skipped = [r for d in record for r in reasons(d)]
    assert fragile.STOPPED not in skipped and fragile.WORKER_FAILED in skipped
    assert result.counts["light_reads"] >= 1


def test_no_thread_starts_at_all_every_device_says_why(g, wire, monkeypatch):
    """MINOR-4: the first start fails: no worker took any device, and each one's record says why (nothing asked)."""
    build(g)
    calls = spy(g, monkeypatch)

    class Never(threading.Thread):
        def start(self):
            raise RuntimeError("no thread")
    monkeypatch.setattr(threading, "Thread", Never)
    result = fragile.run(parallel_ctx(g, 2))
    assert (result.state, result.reason) == ("failed", "RuntimeError: no thread") and calls == []
    for d in result.counts[fragile.RECORD]["devices"]:
        if d["tier"] != "leave_alone":
            assert fragile.WORKER_FAILED in reasons(d) and d["steps_run"] == [], d


def test_a_start_failure_still_runs_the_final_check_a_started_call_owes(g, wire, monkeypatch):
    """MINOR-4: a worker that cannot start in the deep phase halts the others (no new step), but a device whose tier call
    was in flight still gets its final check: the halt is no Stop, and the guard would let it run."""
    build(g)
    real_thread = threading.Thread
    made, gate, inside, failed = [], threading.Event(), threading.Event(), threading.Event()
    real_call = g.tiernuclei

    def held(ip, port, paths):
        inside.set()
        gate.wait(5)
        return real_call(ip, port, paths)
    monkeypatch.setattr(g, "tiernuclei", held)
    calls = spy(g, monkeypatch)

    class Flaky(real_thread):
        def start(self):
            made.append(self)
            if len(made) == 4:                       # the deep phase's second worker cannot start
                inside.wait(5)                       # the first is inside its tier call
                failed.set()
                raise RuntimeError("no thread")
            return super().start()

    releaser = real_thread(target=lambda: (failed.wait(5), gate.set()), daemon=True)
    releaser.start()
    monkeypatch.setattr(threading, "Thread", Flaky)
    result = fragile.run(parallel_ctx(g, 2))
    releaser.join(5)
    assert inside.is_set() and failed.is_set() and result.state == "failed"
    probed = [c[0] for c in names(calls, "tiernuclei")]
    assert len(probed) == 1 and names(calls, "final_check") == [(probed[0],)]
    d = dev(result.counts, probed[0])
    assert d["steps_run"][-1] == "final check"
    other = PAN2 if probed[0] == PAN else PAN
    assert fragile.WORKER_FAILED in reasons(dev(result.counts, other))


def test_a_start_failure_halts_before_the_started_workers_ask_another_door(g, wire, monkeypatch):
    """m2 (review r1 Minor m2): when a worker's start raises, the finally halts the workers that did start, so after the
    failed start no door is asked again for the devices left. The join alone does not prove it: mutant C2, `ph.halt.set()`
    removed, still joins, and the worker that started keeps calling doors for every device left."""
    build(g)
    real_thread = threading.Thread
    made, gate, failed, blocked = [], threading.Event(), threading.Event(), threading.Event()
    after = []
    # hold the first worker inside its first light read; record any door call that begins after the failed start
    for name in DOORS:
        real = getattr(g, name)
        def wrapped(*a, _real=real, _name=name, **k):
            if failed.is_set():
                after.append((_name, a))
            if _name == "lightread" and not blocked.is_set():
                blocked.set()
                gate.wait(5)
            return _real(*a, **k)
        monkeypatch.setattr(g, name, wrapped)

    class Flaky(real_thread):
        def start(self):
            made.append(self)
            if len(made) == 2:                       # the second worker cannot start
                blocked.wait(5)                      # the first worker is inside its first door call
                failed.set()
                raise RuntimeError("no thread")
            return super().start()

    releaser = real_thread(target=lambda: (failed.wait(5), gate.set()), daemon=True)
    releaser.start()
    monkeypatch.setattr(threading, "Thread", Flaky)
    assert fragile.run(parallel_ctx(g, 2)).state == "failed"
    releaser.join(5)
    assert blocked.is_set() and failed.is_set()
    assert after == []                               # halt set: no door began after the failed start


def test_a_light_phase_error_stops_that_device_before_its_deep_steps(g, wire, monkeypatch):
    """MINOR-b: a device whose light phase hit an internal error is stopped (module doc); it gets no baseline, template
    call or final check, and the other devices still get theirs."""
    build(g)
    # the error comes after PAN's clean http read (443) AND after the guard has tried every planned read (the wrapper
    # calls the real door first), so the guard's own "light reads not finished" belt would not stop the deep phase: the
    # belt under test is the stage's own device error, not an empty port list and not the guard
    calls = spy(g, monkeypatch)
    wrapped = g.lightread

    def boom(ip, port, kind):
        answer = wrapped(ip, port, kind)
        if (ip, port, kind) == (PAN, 636, "tls"):
            raise RuntimeError("light bug")
        return answer
    monkeypatch.setattr(g, "lightread", boom)
    result = fragile.run(ctx_of(g))
    assert result.state == "partial"
    assert not [c for c in calls if c[1:2] == (PAN,) and c[0] in ("baseline", "tiernuclei", "final_check")]
    assert (PAN2, 443) in names(calls, "baseline") and (PAN2,) in names(calls, "final_check")
    assert any("internal error (RuntimeError)" in r for r in reasons(dev(result.counts, PAN)))


def test_an_internal_error_stops_that_device_only_and_the_stage_is_partial(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch, fail=lambda n, a: RuntimeError("bug") if n == "baseline" and a[0] == PAN else None)
    result = fragile.run(ctx_of(g))
    assert result.state == "partial" and "internal error" in result.reason
    assert any("internal error (RuntimeError)" in r for r in reasons(dev(result.counts, PAN)))
    assert (PAN2,) in names(calls, "final_check")


# --- Stop and the window ---------------------------------------------------------------------------------------------------
def test_stop_during_the_light_reads_ends_the_stage_and_asks_nothing_more(g, wire, monkeypatch):
    build(g)
    real = guard_mod.lightwire.read
    seen = []

    def read(ip, port, kind, **kw):
        seen.append((ip, port, kind))
        if len(seen) == 3:
            g.stop()
        return real(ip, port, kind, **kw)
    monkeypatch.setattr(guard_mod.lightwire, "read", read)
    calls = spy(g, monkeypatch)
    threads = threading.active_count()
    with pytest.raises(Stopped) as got:
        fragile.run(ctx_of(g))
    assert len(seen) == 3 and threading.active_count() == threads          # every worker joined
    assert not [c for c in calls if c[0] in ("baseline", "tiernuclei", "final_check")]
    counts = got.value.counts
    assert fragile.STOPPED in [r for d in counts[fragile.RECORD]["devices"] for r in reasons(d)]


def test_stop_during_a_template_call_ends_the_stage_with_no_further_step(g, wire, monkeypatch):
    build(g)
    g.during = g.stop                                   # the fake nuclei process sees the Stop
    calls = spy(g, monkeypatch)
    with pytest.raises(Stopped) as got:
        fragile.run(ctx_of(g))
    assert names(calls, "tiernuclei") == [names(calls, "tiernuclei")[0]]      # one call, then nothing
    assert names(calls, "final_check") == [] and names(calls, "baseline") == [(PAN, 443)]
    assert any(fragile.STOPPED in reasons(d) for d in got.value.counts[fragile.RECORD]["devices"])


def test_a_stop_seen_between_steps_halts_before_the_next(g, wire, monkeypatch):
    build(g)
    calls = spy(g, monkeypatch)
    real = g.tier_reads

    def reads_then_stop():
        got = real()
        g.stopped = True                                # no door raised yet
        return got
    monkeypatch.setattr(g, "tier_reads", reads_then_stop)
    with pytest.raises(Stopped):
        fragile.run(ctx_of(g))
    assert names(calls, "lightread") == []


def test_the_window_end_raises_window_ended_with_its_reason(g, wire, monkeypatch):
    build(g)
    spy(g, monkeypatch, fail=lambda n, a: WindowEnded("authorised window ended") if n == "lightread" else None)
    with pytest.raises(WindowEnded) as got:
        fragile.run(ctx_of(g))
    assert any(fragile.WINDOW in reasons(d) for d in got.value.counts[fragile.RECORD]["devices"])


# --- the phase budget (fake clock) ----------------------------------------------------------------------------------------
class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_no_new_step_after_the_phase_budget(g, wire, monkeypatch):
    build(g)
    clock = Clock()
    monkeypatch.setattr(fragile, "_clock", clock)
    calls = spy(g, monkeypatch)
    real = g.lightread

    def read(ip, port, kind):
        got = real(ip, port, kind)
        if (ip, port, kind) == (PAN, 636, "tls"):
            clock.t = 5 * 60                            # the budget ends during PAN's last read
        return got
    monkeypatch.setattr(g, "lightread", read)
    result = fragile.run(ctx_of(g))
    assert result.state == "partial" and fragile.TIME in result.reason
    assert not [c for c in calls if c[0] in ("baseline", "tiernuclei")]
    assert fragile.TIME in reasons(dev(result.counts, PAN2))


def test_the_budget_follows_the_site_key(g, wire, monkeypatch):
    build(g)
    clock = Clock()
    monkeypatch.setattr(fragile, "_clock", clock)
    real = g.lightread

    def read(ip, port, kind):
        clock.t += 25                                   # every read takes 25 s of the phase
        return real(ip, port, kind)
    monkeypatch.setattr(g, "lightread", read)
    one = fragile.run(ctx_of(g, site=site_with(1)))
    assert one.counts["light_reads"] == 3 and one.counts["phase_budget_min"] == 1


def test_a_slot_wait_past_the_budget_starts_no_call(g, wire, monkeypatch):
    """MINOR-e (n-6): the budget is checked again once a nuclei slot is ours, so a device that waited for the only slot
    past the deadline starts no template call (without that check it would start a call worth up to 70.5 s). Two devices,
    one slot; the second's wait is made exact: it sets an event before it blocks, and the holding call ends the budget."""
    build(g)
    clock = Clock()
    monkeypatch.setattr(fragile, "_clock", clock)
    calls = spy(g, monkeypatch)
    real_sem = threading.BoundedSemaphore
    waiting = threading.Event()
    count = {"n": 0}
    lock = threading.Lock()

    class Slot(real_sem):
        def acquire(self, *a, **k):
            with lock:
                count["n"] += 1
                second = count["n"] == 2
            if second:
                waiting.set()                       # the waiter, just before it blocks on the held slot
            return super().acquire(*a, **k)

    monkeypatch.setattr(fragile.threading, "BoundedSemaphore", Slot)
    real = g.tiernuclei

    def call(ip, port, paths):
        waiting.wait(timeout=5)                     # the other device is waiting for the slot this call holds
        clock.t = 10 * 60                           # the phase budget ends during that wait
        return real(ip, port, paths)
    monkeypatch.setattr(g, "tiernuclei", call)
    # two workers without the intensity key: this test pins the post-acquire budget check, not `_parallel`'s source
    monkeypatch.setattr(fragile, "_parallel", lambda ctx: 2)
    result = fragile.run(ctx_of(g))
    devices = result.counts[fragile.RECORD]["devices"]
    assert len(names(calls, "tiernuclei")) == 1
    assert result.state == "partial"
    ran = [d for d in devices if "templates" in d["steps_run"]]
    waited = [d for d in devices if any(s["step"] == "templates" and s["reason"] == fragile.TIME
                                        for s in d["steps_skipped"])]
    assert len(ran) == 1 and waited and not [d for d in waited if "templates" in d["steps_run"]]


def test_the_final_check_still_runs_after_the_budget(g, wire, monkeypatch):
    build(g)
    clock = Clock()
    monkeypatch.setattr(fragile, "_clock", clock)
    calls = spy(g, monkeypatch)
    real = g.tiernuclei

    def call(ip, port, paths):
        got = real(ip, port, paths)
        clock.t = 10 * 60
        return got
    monkeypatch.setattr(g, "tiernuclei", call)
    result = fragile.run(ctx_of(g))
    assert names(calls, "final_check") == [(PAN,)]
    assert fragile.TIME in reasons(dev(result.counts, PAN2))


# --- devices in parallel, template calls within the nuclei slots (N5) ----------------------------------------------------
def test_parallel_setting(monkeypatch):
    monkeypatch.setattr(fragile, "PARALLEL_DEFAULT", 8)
    ns = lambda v: SimpleNamespace(intensity=SimpleNamespace(fragile_devices_parallel=v))   # noqa: E731
    assert fragile._parallel(SimpleNamespace(intensity=SimpleNamespace())) == 8
    assert fragile._parallel(ns(3)) == 3 and fragile._parallel(ns(99)) == 16 and fragile._parallel(ns(0)) == 1
    assert fragile._parallel(ns("8")) == 1 and fragile._parallel(ns(True)) == 1


def test_template_calls_never_outnumber_the_nuclei_slots(g, wire, monkeypatch):
    build(g)
    monkeypatch.setattr(fragile, "_nuclei_slots", lambda ctx: 1)
    live, most, lock = [0], [0], threading.Lock()
    gate = threading.Event()

    def basis(ip):
        return ("infrastructure", "Palo Alto Networks", (), "network")

    def call(ip, port, paths):
        with lock:
            live[0] += 1
            most[0] = max(most[0], live[0])
        gate.wait(0.2)
        with lock:
            live[0] -= 1
        return 0, "x"
    monkeypatch.setattr(g, "tier_template_basis", basis)
    monkeypatch.setattr(g, "baseline", lambda ip, port: guard_mod.HealthBaseline("http", True, 0.02, (0.02, 0.02)))
    monkeypatch.setattr(g, "tiernuclei", call)
    monkeypatch.setattr(g, "final_check", lambda ip: SimpleNamespace(verdict="answering"))
    fragile.run(parallel_ctx(g, 8))
    assert most[0] == 1


def test_the_nuclei_slots_are_the_fewer_of_guard_and_context(g):
    ctx = ctx_of(g)
    assert fragile._nuclei_slots(ctx) == min(guard_mod.slots_of(g.intensity, "nuclei"),
                                             guard_mod.slots_of(ctx.intensity, "nuclei"))
    assert fragile._nuclei_slots(SimpleNamespace(guard=SimpleNamespace(intensity=None), intensity=None)) == 1


def test_the_guard_intensity_is_the_one_that_bounds_the_slots(g, monkeypatch):
    """NIT-6 (slots_ctx_only): the semaphore is the fewer of the guard's own slots and the context's, so a mutant that
    reads only the context is caught by the guard's lower value; the other direction is checked too."""
    monkeypatch.setattr(g, "intensity", Intensity(web_devices_parallel=2, web_rps=50))
    ctx = replace(ctx_of(g), intensity=Intensity(web_devices_parallel=8, web_rps=800))
    assert (guard_mod.slots_of(g.intensity, "nuclei"), guard_mod.slots_of(ctx.intensity, "nuclei")) == (2, 8)
    assert fragile._nuclei_slots(ctx) == 2
    monkeypatch.setattr(g, "intensity", Intensity(web_devices_parallel=8, web_rps=800))
    assert fragile._nuclei_slots(replace(ctx, intensity=Intensity(web_devices_parallel=2, web_rps=50))) == 2


def test_the_devices_in_parallel_come_from_the_intensity_key(g):
    """NIT-1: `fragile_devices_parallel` is the stage's own intensity key (spec v6 §2.5), absent gives the default."""
    ctx = replace(ctx_of(g), intensity=Intensity(fragile_devices_parallel=3))
    assert fragile._parallel(ctx) == 3
    assert fragile._parallel(replace(ctx, intensity=Intensity(fragile_devices_parallel=None))) == fragile.PARALLEL_DEFAULT


def test_a_refused_baseline_stops_that_device_s_other_ports(g, wire, monkeypatch):
    """NIT-6 (baseline_refused_continue): a refused baseline ends the device's deep steps (break, never continue): the
    later port is recorded as skipped with that reason and its baseline is never asked (the guard would refuse it again,
    but the stage must not ask)."""
    build(g)
    # two clean web ports for PAN: the port source only (the light reads, the plan and the guard stay as the world gives
    # them); the belt under test is the baseline loop's break, not web_ports
    monkeypatch.setattr(fragile._Device, "web_ports",
                        lambda self: [(PAN, 80), (PAN, 443)] if self.ips[0] == PAN else [])
    asked = []

    def base(ip, port):
        asked.append((ip, port))
        raise Refused("the samples did not answer")
    monkeypatch.setattr(g, "baseline", base)
    result = fragile.run(ctx_of(g))
    assert asked == [(PAN, 80)]
    skips = [(s["step"], s["target"], s["reason"]) for s in dev(result.counts, PAN)["steps_skipped"]]
    assert ("baseline", f"{PAN}:80", "refused: the samples did not answer") in skips
    assert ("baseline", f"{PAN}:443", "skipped: an earlier baseline of this device was refused") in skips


def test_a_tier_call_cut_at_its_cap_is_worded_a_timeout_not_an_internal_error(g, wire, monkeypatch):
    """NIT-3: TimeoutExpired from the door is the call's own cap, not a bug: the device says "timed out", its final check
    still runs (the call may have started), and the stage is partial for the same reason."""
    build(g)
    calls = spy(g, monkeypatch)

    def boom(ip, port, paths):
        raise subprocess.TimeoutExpired("nuclei", 60)
    monkeypatch.setattr(g, "tiernuclei", boom)
    result = fragile.run(ctx_of(g))
    assert result.state == "partial" and "timed out" in result.reason and "internal error" not in result.reason
    reasons_of = reasons(dev(result.counts, PAN))
    assert any(r.startswith("timed out (TimeoutExpired)") for r in reasons_of)
    assert not [r for r in reasons_of if "internal error" in r]
    d = dev(result.counts, PAN)
    assert names(calls, "final_check") and (PAN,) in names(calls, "final_check")   # still asked for the device
    assert any(s["step"] == "final check" and s["reason"].startswith("refused:")
               for s in d["steps_skipped"])                     # the guard refuses it: no deep step ever started


# --- imports (the guard's tables stay the guard's) ------------------------------------------------------------------------
def test_the_stage_imports_only_what_it_is_allowed():
    """Allow-only: the stage may import these names and nothing else (no tiers, tierfilter, wire, judge door or its
    parser, subprocess or socket): every probe goes through a guard door (review r0 MF-1a drops lightjudge)."""
    tree = ast.parse((REPO / "scanengine" / "stages" / "fragile.py").read_text())
    got = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            got |= {(a.name, None) for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            got |= {(node.module, a.name) for a in node.names}
    allowed = {("threading", None), ("time", None), ("scanengine", "tierselect"), ("scanengine.grammar", "Refused"),
               ("scanengine.guard", "TIER_PHASE_OVERHEAD_S"), ("scanengine.guard", "TIER_TIMEOUTS"),
               ("scanengine.guard", "QuietRefused"), ("scanengine.guard", "Stopped"),
               ("scanengine.guard", "WindowEnded"), ("scanengine.intensity", "slots_of"),
               ("scanengine.stages", "QUIET"), ("scanengine.stages", "StageResult"),
               ("scanengine.stages", "note_not_checked"), ("scanengine.stages", "quiet_snapshot")}
    assert got <= allowed, got - allowed
    assert ("scanengine", "tierselect") in got


def test_the_stage_touches_only_the_guard_attributes_and_getattr_literals_its_list_names():
    """NIT-5: allow-only over the guard's surface too: every attribute read on a guard object is one of the doors and
    accessors, and every getattr names a constant string from a listed set (no dynamic access), so a new door or a
    computed name fails this pin."""
    tree = ast.parse((REPO / "scanengine" / "stages" / "fragile.py").read_text())
    door = {"tiers_on", "tier_reads", "tier_record", "tier_entries", "tier_template_basis", "lightread", "baseline",
            "tiernuclei", "final_check", "cap_tiers", "stopped", "intensity", "tier_sources", "light_facts"}
    literals = {"answered", "banner", "budget_minutes", "cert_der", "error", "fragile", "fragile_devices_parallel",
                "intensity", "server", "site", "stopped", "tiers_on", "tier_sources", "verdict"}
    used, named = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            base = node.value
            if (isinstance(base, ast.Name) and base.id == "guard") or \
                    (isinstance(base, ast.Attribute) and base.attr == "guard"):
                used.add(node.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr":
            assert len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) \
                and isinstance(node.args[1].value, str), ast.dump(node)
            named.add(node.args[1].value)
    assert used <= door, used - door
    assert named <= literals, named - literals
    assert {"lightread", "baseline", "tiernuclei", "final_check", "tier_entries", "light_facts"} <= used
