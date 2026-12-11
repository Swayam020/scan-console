"""NEXT 343 T7a-1 (spec v6 §1.1 build trigger MF5, R3-MF-1, N1-N3; §7 I2, I4, I5, I20; pen ruling (B) 1 Dec: the shadow
record moves to T7a): the pipeline asks the guard for its tier plan once, right after `_hand_off` returns None, in its own
try, only when the merged `blocked` is None; never when ports' counts hold the KEY `auto_fragile_fallback` (any value, the
empty list included) or any `state.auto_fragile` entry's signature is CLASSIFY_FAILED. run.json `fragile_tiers` is the
guard's own record, or {"error": ...} (every device leave_alone). Nothing reads it back; a tier-code exception changes
nothing else (I4); in shadow mode only the record is written (I5). The real Guard, fake stages; no socket opens.
Documentation addresses only."""
from dataclasses import replace
from pathlib import Path

import pytest

from helpers import make_ctx
from scanengine import autofragile, pipeline, tiers
from scanengine.grammar import Refused
from scanengine.run import RunState, StageState
from scanengine.stages import StageResult
from test_next343_t7a_guard import (AUTO, DEVICES, NET, PFX, TPL, TWO_A, TWO_B, V, make_guard, sources, write_world)

REPO = Path(__file__).resolve().parents[1]
OUI_TABLE = {PFX[k]: v for k, v in V.items()}
LIVE = [ip for ip, _, _ in DEVICES] + [TWO_A, TWO_B]


def run(tmp_path, guard, fallback=None, recorded=None):
    seen = []

    def ports(ctx):
        write_world(tmp_path)
        counts = {"hosts": len(LIVE)}
        if fallback is not None:
            counts["auto_fragile_fallback"] = [{"ip": ip, "reason": "nmap gave up"} for ip in fallback]
        return StageResult("done", counts=counts)

    def rec(name):
        return lambda ctx: (seen.append(name), StageResult("done"))[1]
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": len(LIVE)}), "ports": ports,
           **{n: rec(n) for n in ("versions", "smb", "web", "tls", "ssh", "wazuh")}}
    ctx = replace(make_ctx(guard.ctx.run_dir, guard=guard, scope=guard.ctx.scope), config_dir=REPO / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-12-03T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState() for s in ("discover", "ports", "versions", "analyse")})
    if recorded is not None:
        state.auto_fragile = recorded
    return pipeline.run_pipeline(state, ctx, OUI_TABLE, reg), seen


def spy(g, monkeypatch):
    calls = []
    real = g.tier_plan_build

    def build(exclude=frozenset()):
        calls.append(exclude)
        return real(exclude=exclude)
    monkeypatch.setattr(g, "tier_plan_build", build)
    return calls


def test_the_build_runs_once_after_the_hand_off_and_its_record_is_run_jsons(tmp_path, monkeypatch):
    g = make_guard(tmp_path)
    calls = spy(g, monkeypatch)
    state, seen = run(tmp_path, g)
    assert calls == [frozenset()]
    assert state.fragile_tiers == g.tier_record() and "devices" in state.fragile_tiers
    d = {ip: x for x in state.fragile_tiers["devices"] for ip in x["ips"]}
    assert d[NET]["tier"] == "infrastructure" and d[TPL]["tier"] == "truly_fragile"
    assert RunState.load(g.ctx.run_dir).fragile_tiers == state.fragile_tiers
    assert "versions" in seen


@pytest.mark.parametrize("fallback", [[], [TPL]])
def test_no_build_when_ports_counts_hold_the_fallback_key_even_empty(tmp_path, monkeypatch, fallback):
    g = make_guard(tmp_path)
    calls = spy(g, monkeypatch)
    state, _ = run(tmp_path, g, fallback=fallback)
    assert calls == [] and g._light_plan is None
    assert "fallback" in state.fragile_tiers["error"] and "devices" not in state.fragile_tiers


def test_the_fallback_check_reads_the_key_never_its_value():
    src = Path(pipeline.__file__).read_text()
    body = src[src.index("def _tier_build"):]
    body = body[:body.index("\ndef ", 1)]
    assert '"auto_fragile_fallback" in' in body
    assert 'get("auto_fragile_fallback")' not in body and "or []" not in body


def test_no_build_when_classification_failed(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise autofragile.AutoFragileError("x")
    monkeypatch.setattr(pipeline.autofragile, "classify", boom)   # the guard's judged_devices still works
    g = make_guard(tmp_path)
    calls = spy(g, monkeypatch)
    state, _ = run(tmp_path, g)
    assert any(e.get("signature") == pipeline.CLASSIFY_FAILED for e in state.auto_fragile.values())
    assert calls == [] and "classification" in state.fragile_tiers["error"]


def test_no_build_when_the_hand_off_failed(tmp_path, monkeypatch):
    g = make_guard(tmp_path)
    calls = spy(g, monkeypatch)

    def refuse(scope):
        raise Refused("scope change refused: allow differs")
    monkeypatch.setattr(g, "widen_scope", refuse)
    state, _ = run(tmp_path, g)
    assert calls == [] and "error" in state.fragile_tiers and g._light_plan is None


def test_a_resumed_run_gets_no_plan(tmp_path):
    g = make_guard(tmp_path)
    recorded = {NET: {"signature": "network-maker", "why": "an earlier run", "signatures": ["network-maker"]}}
    state, seen = run(tmp_path, g, recorded=recorded)
    assert "error" in state.fragile_tiers and g._light_plan is None
    assert "versions" in seen                                # nothing else changed


def test_a_tier_code_exception_changes_nothing_else(tmp_path, monkeypatch):
    base = make_guard(tmp_path / "a")
    state_a, seen_a = run(tmp_path / "a", base)
    g = make_guard(tmp_path / "b")

    def boom(exclude=frozenset()):
        raise RuntimeError("tier bug")
    monkeypatch.setattr(g, "tier_plan_build", boom)
    state_b, seen_b = run(tmp_path / "b", g)
    assert "RuntimeError" in state_b.fragile_tiers["error"]
    assert seen_a == seen_b and state_a.state == state_b.state
    assert {n: s.state for n, s in state_a.stages.items()} == {n: s.state for n, s in state_b.stages.items()}
    assert state_a.auto_fragile == state_b.auto_fragile


def test_a_guard_with_no_tier_plan_door_still_runs(tmp_path, monkeypatch):
    g = make_guard(tmp_path)
    monkeypatch.delattr(type(g), "tier_plan_build")
    state, seen = run(tmp_path, g)
    assert "error" in state.fragile_tiers and "versions" in seen


def test_no_tier_sources_records_an_error_and_runs_on(tmp_path):
    g = make_guard(tmp_path, tier=False)
    state, seen = run(tmp_path, g)
    assert "error" in state.fragile_tiers and "versions" in seen


def test_run_state_keeps_the_record():
    assert RunState.__dataclass_fields__["fragile_tiers"].default is None


def test_nothing_reads_the_record_back():
    """I5: the report, the inventory, the analysis and the stages never read run.json fragile_tiers."""
    readers = [p for p in (REPO / "scanengine").rglob("*.py")
               if p.name not in ("pipeline.py", "run.py", "guard.py", "tiers.py", "rules.py")]
    assert not [str(p) for p in readers if "fragile_tiers" in p.read_text()]
    src = (REPO / "scanengine" / "pipeline.py").read_text()
    assert src.count("fragile_tiers") == src.count("state.fragile_tiers =") + src.count("# fragile_tiers")


def test_the_shadow_run_keeps_every_stage_and_count(tmp_path, monkeypatch):
    """I5 on the whole fake run: with tier sources the stages and their counts are the ones before tiers existed. T11:
    the tiers are on, so shadow mode is tested with the flag patched off."""
    from test_guard_fragile import BEFORE_COUNTS, BEFORE_STATES, run_small
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    csv = tmp_path / "oui.csv"
    csv.write_text("Registry,Assignment,Organization Name\n")
    ts = replace(sources(tmp_path), oui=csv)
    seen = {}
    _, state, lines = run_small(tmp_path, monkeypatch, seen=seen, tier_sources=ts)
    assert {n: s.state for n, s in state.stages.items()} == BEFORE_STATES
    for stage, want in BEFORE_COUNTS.items():
        assert {k: state.stages[stage].counts.get(k) for k in want} == want, stage
    assert state.fragile_tiers is not None
    assert not [x for x in lines if x.get("tool") == "lightread" and x.get("result") != "REFUSED"]



def test_a_real_plan_changes_no_stage_no_count_and_reads_nothing(tmp_path, monkeypatch):
    """I5 with a non-empty plan (r0 S4: the run_small shadow test plans no device): the same run with and without tier
    sources gives the same stages, counts and auto-fragile set; the only difference is the record and its audit line.

    NEXT 514 (A1): each stage's counts carry the scanner's load, which moves on the real machine between two runs.
    Pin the reader to a fixed load so the comparison still covers every non-duration count, load keys included."""
    monkeypatch.setattr("os.getloadavg", lambda: (0.5, 0.25, 0.125))
    monkeypatch.setattr("os.cpu_count", lambda: 4)
    a = make_guard(tmp_path / "a")
    state_a, seen_a = run(tmp_path / "a", a)
    b = make_guard(tmp_path / "b", tier=False)
    state_b, seen_b = run(tmp_path / "b", b)
    assert len(state_a.fragile_tiers["devices"]) >= 10 and "error" in state_b.fragile_tiers
    assert seen_a == seen_b and state_a.auto_fragile == state_b.auto_fragile
    untimed = lambda st: {n: (s.state, {k: v for k, v in s.counts.items() if not k.endswith("_s")})  # noqa: E731
                          for n, s in st.stages.items()}            # durations vary run to run
    assert untimed(state_a) == untimed(state_b)
    assert untimed(state_a)["discover"][1]["load_1m"] == 0.5    # N4: the pin took: the load keys are present
    import json
    lines = [json.loads(x) for x in (tmp_path / "a" / "audit.jsonl").read_text().splitlines()]
    assert not [x for x in lines if x.get("tool") == "lightread"]
    assert [x["result"] for x in lines if x.get("tool") == "tierplan"] == ["PLANNED"]



@pytest.mark.parametrize("verdict", ["confirmed", "cleared"])
def test_the_pipeline_with_the_hypervisor_read_builds_once_after_its_one_widen(tmp_path, monkeypatch, verdict):
    """r1 N3: the real Guard with hv_sources through run_pipeline: one hold, the reads, one widen, then the plan. A
    confirmed Proxmox host is infrastructure earned by hypervisor; a cleared one is not on the plan (leave_alone)."""
    import json
    from scanengine import guard as guard_mod
    from scanengine.hvread import Verdict
    from test_next343_t7a_guard import ANSWER, CONFIRMED, PVE, by_ip
    v = CONFIRMED if verdict == "confirmed" else Verdict("cleared", "not-a-hypervisor")
    monkeypatch.setattr(guard_mod.hvwire, "exchange", lambda ip, port, request, **kw: ANSWER)
    monkeypatch.setattr(guard_mod.hvread, "judge", lambda kind, answer, sigs: v)
    g = make_guard(tmp_path, hv=True)
    state, _ = run(tmp_path, g)
    lines = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    order = [(x["tool"], x["result"]) for x in lines if x["tool"] in ("handoff", "widen_scope", "tierplan")]
    assert order[:3] == [("handoff", "HELD"), ("widen_scope", "WIDENED"), ("tierplan", "PLANNED")]
    assert set(order[3:]) <= {("widen_scope", "WIDENED")}         # only the versions backstop comes after the build
    assert g._holds == 1 and g._widened_before_hold is False
    assert [r for _, r in order].count("WIDENED") == g._widens_after_hold
    d = by_ip(state.fragile_tiers)
    if verdict == "confirmed":
        assert (d[PVE]["tier"], d[PVE]["earned"]) == ("infrastructure", "hypervisor")
    else:
        assert PVE not in d and g.tier_of(PVE) == "leave_alone"
