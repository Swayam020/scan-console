"""HYPERVISOR-CHECK-30N step 4 (the pen, 30 Nov: T1, T2, T3 from review b077071e, plus N4).

- T1, plan v4 §10 §4 MUST: run.json `hypervisor` = {ip: {verdict, kinds, why[, product]}}. Every planned device's addresses
  are written as "reading" BEFORE the first read; the final verdicts before the widen. A run whose run.json already holds
  a `hypervisor` record never reads again (one try only): every candidate stays fragile. Schema 1.5.
- T2, plan §10 §1 SHOULD, the post-versions backstop: after `versions`, a cleared device whose -sV record names a
  hypervisor marker, or has no record at all, is widened fragile again before smb, web, tls and ssh. A run without a
  `versions` stage reads nothing (nothing would back the read up). Any failure there blocks the later probe stages.
- T3: `hv_estimate_s` (the read phase's upper bound) goes in ports' counts before the first read.
- N4: a ruleset without a built-in hypervisor signature plans nothing.
Fakes only (no socket opens): documentation addresses."""
import json
from dataclasses import replace

import pytest

from helpers import make_ctx, make_scope
from scanengine import estimate, guard as guard_mod, hvwire, pipeline
from scanengine.grammar import Ctx, Refused
from scanengine.guard import Guard, HvSources
from scanengine.run import RUN_SCHEMA, RunState, StageState
from scanengine.stages import StageResult
from test_autofragile import CONFIG_RULES, OUI, write_run
# hv5e rebase §3: the run's profile the guard strips by (FIX 1); the stages these tests run use standard
STANDARD = __import__("scanengine.engagement", fromlist=["load_profiles"]).load_profiles(
    __import__("pathlib").Path(__file__).resolve().parents[1] / "config" / "profiles.yml")["standard"]
from test_hvcheck_step3_handoff import (CLEARED, CONFIRMED, ESXI, GEN, HOSTS, KEPT, PLAN, PORTS, PVE, ROOT, TWO_A, TWO_B,
                                        HvGuard, dev, hand_off, oui_csv, run_folder, runs)


# --- T1: the record -----------------------------------------------------------------------------------------------------

def test_the_schema_says_the_record_is_there():
    assert RUN_SCHEMA.startswith("1.") and int(RUN_SCHEMA.split(".")[1]) >= 6      # 1.6 added it; 1.7 fragile_tiers (343 T7a-1)


def test_every_candidate_is_written_reading_before_the_first_read(tmp_path):
    seen = []
    g = HvGuard(runs(tmp_path), PLAN)
    real = g.hvread

    def look(ip, port, kind):
        if not seen:
            seen.append(json.loads((g.run_dir / "run.json").read_text()).get("hypervisor"))
        return real(ip, port, kind)
    g.hvread = look
    hand_off(tmp_path, g)
    two = [TWO_A, TWO_B]
    assert seen[0] == {ESXI: {"verdict": "reading", "kinds": ["vmware"], "device": [ESXI]},
                       PVE: {"verdict": "reading", "kinds": ["proxmox"], "device": [PVE]},
                       TWO_A: {"verdict": "reading", "kinds": ["vmware"], "device": two},
                       TWO_B: {"verdict": "reading", "kinds": ["vmware"], "device": two}}


def test_the_final_verdicts_are_recorded_before_the_widen(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN, reads={(PVE, "proxmox"): CONFIRMED, (TWO_B, "vmware"): KEPT})
    at_widen = []
    real = g.widen_scope

    def widen(scope):
        at_widen.append(json.loads((g.run_dir / "run.json").read_text()).get("hypervisor"))
        return real(scope)
    g.widen_scope = widen
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    rec = state.hypervisor
    assert at_widen == [rec]
    assert rec[ESXI] == {"verdict": "cleared", "kinds": ["vmware"], "why": CLEARED.why, "device": [ESXI],
                        "requests": 1}                                   # review 7d987276 M2: the exact count
    assert rec[PVE] == {"verdict": "confirmed", "kinds": ["proxmox"], "why": "about", "product": CONFIRMED.product,
                        "device": [PVE], "requests": 1}
    assert rec[TWO_A]["verdict"] == rec[TWO_B]["verdict"] == "kept"
    assert json.loads((ctx.run_dir / "run.json").read_text())["hypervisor"] == rec
    assert RunState.load(ctx.run_dir).hypervisor == rec


def test_a_failure_in_the_read_phase_records_every_candidate_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline.hvread, "combine", lambda vs: 1 / 0)
    g = HvGuard(runs(tmp_path), PLAN)
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert {r["verdict"] for r in state.hypervisor.values()} == {"kept"}
    assert all(r["why"] == "read-phase-failed" for r in state.hypervisor.values())


def test_a_run_that_already_holds_a_record_never_reads_again(tmp_path):
    """One try only: a rerun of the hand-off on a run.json that says "reading" (the run died mid-read), or anything else."""
    for record in ({ESXI: {"verdict": "reading", "kinds": ["vmware"]}}, {}, "not a mapping"):   # N1: below
        g = HvGuard(runs(tmp_path), PLAN)
        write_run(g.run_dir, HOSTS, PORTS)
        ctx = replace(make_ctx(g.run_dir, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
        state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                         scanner_ip="192.0.2.6", privileged=False,
                         stages={"ports": StageState(state="done"), "versions": StageState()})
        state.hypervisor = record
        pipeline._hand_off(state, ctx, OUI, state.stages["ports"])
        assert g.events == ["held", "widen"], record
        assert {ESXI, PVE, TWO_A, TWO_B} <= set(state.auto_fragile)
        assert "once" in state.stages["ports"].counts["hv_skipped"]
        assert state.hypervisor == record                                # never rewritten


def test_a_run_without_a_versions_stage_reads_nothing(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN)
    write_run(g.run_dir, HOSTS, PORTS)
    ctx = replace(make_ctx(g.run_dir, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="quick", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(state="done"), "web": StageState()})
    pipeline._hand_off(state, ctx, OUI, state.stages["ports"])
    assert g.events == ["held", "widen"] and state.hypervisor is None
    assert "versions" in state.stages["ports"].counts["hv_skipped"]


# --- T2: the post-versions backstop ---------------------------------------------------------------------------------

DEEP = ("smb", "web", "tls", "ssh")


def run_with_versions(tmp_path, versions_out, versions_state="done", plan=PLAN, reads=None, widen_fails_after=None):
    seen = []
    g = HvGuard(runs(tmp_path), plan, reads=reads)
    if widen_fails_after is not None:
        real, calls = g.widen_scope, []

        def widen(scope):
            calls.append(scope)
            if len(calls) > widen_fails_after:
                raise Refused("scope change refused: a test refusal")
            return real(scope)
        g.widen_scope = widen

    def ports(ctx):
        write_run(ctx.run_dir, HOSTS, PORTS)
        return StageResult("done", counts={"hosts": len(HOSTS)})

    def versions(ctx):
        seen.append(("versions", set(ctx.scope.auto_fragile)))
        if versions_out is not None:
            (ctx.run_dir / "versions.json").write_text(versions_out if isinstance(versions_out, str)
                                                       else json.dumps(versions_out))
        return StageResult(versions_state, reason=None if versions_state == "done" else "a test")

    def deep(name):
        return lambda ctx: (seen.append((name, set(ctx.scope.auto_fragile))), StageResult("done"))[1]
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": 6}), "ports": ports, "versions": versions,
           **{n: deep(n) for n in DEEP}}
    ctx = replace(make_ctx(g.run_dir, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState() for s in ("discover", "ports", "versions", *DEEP, "analyse")})
    state = pipeline.run_pipeline(state, ctx, OUI, reg)
    return state, ctx, seen


def entry(*texts, port=443):
    return {"ports": [{"port": port, "service": "https", "product": t, "scripts": {}} for t in texts], "hostscripts": {}}


def test_a_cleared_device_with_a_plain_sv_record_stays_cleared(tmp_path):
    state, ctx, seen = run_with_versions(tmp_path, {ESXI: entry("nginx 1.24.0"), PVE: entry("nginx", port=8006),
                                                    TWO_A: entry("x"), TWO_B: entry("x")})
    assert ESXI not in state.auto_fragile and state.hypervisor[ESXI]["verdict"] == "cleared"
    assert all(ESXI not in fragile for name, fragile in seen if name in DEEP)
    assert state.stages["versions"].counts["hv_backstop"] == 0


@pytest.mark.parametrize("found", [entry("VMware ESXi SOAP API 8.0.2"),
                                   {"ports": [{"port": 8006, "service": "https", "product": "",
                                               "scripts": {"http-title": "Proxmox Virtual Environment"}}]},
                                   {"ports": [], "hostscripts": {"vmware-version": "Server version: 8.0.2"}}])
def test_a_cleared_device_whose_sv_record_names_a_hypervisor_is_fragile_again_before_the_deep_stages(tmp_path, found):
    state, ctx, seen = run_with_versions(tmp_path, {ESXI: found, PVE: entry("x", port=8006), TWO_A: entry("x"), TWO_B: entry("x")})
    assert ESXI in state.auto_fragile and state.auto_fragile[ESXI]["signature"] == pipeline.HV_BACKSTOP
    assert state.hypervisor[ESXI]["verdict"] == "kept" and state.hypervisor[ESXI]["why"] == "backstop-marker"
    assert all(ESXI in fragile for name, fragile in seen if name in DEEP) and {n for n, _ in seen} >= set(DEEP)
    assert ESXI not in next(f for n, f in seen if n == "versions")       # versions itself ran on it, as -sV does
    assert state.stages["versions"].counts["hv_backstop"] == 1


@pytest.mark.parametrize("out,vstate,back", [(None, "failed", {ESXI, PVE}), ({}, "done", {ESXI, PVE}),
                                             ("not json", "done", {ESXI, PVE}), ({ESXI: "odd"}, "done", {ESXI, PVE}),
                                             ([ESXI], "done", {ESXI, PVE}), ({PVE: entry("x", port=8006)}, "partial", {ESXI})])
def test_a_cleared_device_with_no_usable_sv_record_is_fragile_again(tmp_path, out, vstate, back):
    state, ctx, seen = run_with_versions(tmp_path, out, versions_state=vstate)
    assert back <= set(state.auto_fragile)
    assert all(back <= fragile for name, fragile in seen if name in DEEP)
    assert ({ESXI, PVE} - back).isdisjoint(state.auto_fragile)          # a clean record keeps its device cleared


def test_a_backstop_widen_that_fails_blocks_the_later_probe_stages(tmp_path):
    state, ctx, seen = run_with_versions(tmp_path, {ESXI: entry("VMware ESXi")}, widen_fails_after=1)
    assert not any(n in DEEP for n, _ in seen)
    for n in DEEP:
        assert state.stages[n].state == "skipped" and "backstop" in state.stages[n].reason
    assert state.state == "partial"


def test_no_backstop_work_without_a_cleared_device(tmp_path):
    state, ctx, seen = run_with_versions(tmp_path, "not json", reads={(ESXI, "vmware"): KEPT, (PVE, "proxmox"): KEPT,
                                                                      (TWO_A, "vmware"): KEPT})
    assert "hv_backstop" not in state.stages["versions"].counts
    assert {n for n, _ in seen} >= set(DEEP)


# --- T3: the read phase's estimate ------------------------------------------------------------------------------------

def test_the_read_phase_estimate_is_recorded_before_the_first_read(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN)
    counts = []
    real = g.hvread

    def look(ip, port, kind):
        if not counts:
            counts.append(json.loads((g.run_dir / "run.json").read_text())["stages"]["ports"]["counts"].get("hv_estimate_s"))
        return real(ip, port, kind)
    g.hvread = look
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert set(counts) == {estimate.hv_reads(3, 2, guard_mod.HV_MAX_READS, pipeline.HV_BUDGET_S + pipeline.HV_GRACE_S)}
    assert stage.counts["hv_estimate_s"] == counts[0]


def test_the_read_estimate_model():
    assert estimate.HV_READ_WALL_S == hvwire.WALL_S
    assert estimate.hv_reads(0, 0, 4, 75) == 0
    assert estimate.hv_reads(3, 2, 4, 75) == 20                          # one wave, two reads in a row
    assert estimate.hv_reads(9, 1, 4, 75) == 30                          # three waves
    assert estimate.hv_reads(40, 2, 4, 75) == 75                         # never past the budget and grace


# --- N4 -----------------------------------------------------------------------------------------------------------------

def test_a_ruleset_without_a_built_in_hypervisor_signature_plans_nothing(tmp_path):
    rules = tmp_path / "rules.yml"
    text = CONFIG_RULES.read_text()
    cut = "  - id: hypervisor-proxmox\n    when: { ports_any: [8006] }\n"
    assert cut in text
    rules.write_text(text.replace(cut, ""))
    run = run_folder(tmp_path)
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {},
              hv_sources=HvSources(rules=rules, site_rules=None, oui=oui_csv(tmp_path),
                                   profile=STANDARD, ports_extra=()))
    g.hold_handoff()
    with pytest.raises(Refused, match="hypervisor-proxmox not loaded"):
        g.hv_plan()


# --- review a3934e5d: M1 (a device is judged whole), S1 (a record must hold the read port), N1, N2 ---------------------

def test_each_address_records_its_device(tmp_path):
    state, ctx, stage, blocked = hand_off(tmp_path, HvGuard(runs(tmp_path), PLAN))
    assert state.hypervisor[TWO_A]["device"] == state.hypervisor[TWO_B]["device"] == [TWO_A, TWO_B]
    assert state.hypervisor[ESXI]["device"] == [ESXI]


@pytest.mark.parametrize("two", [{TWO_A: entry("VMware ESXi SOAP API"), TWO_B: entry("nginx")},
                                 {TWO_B: entry("nginx")}, {TWO_A: entry("nginx"), TWO_B: {"ports": [], "hostscripts": {}}}])
def test_one_address_of_a_device_named_or_unbacked_makes_the_whole_device_fragile_again(tmp_path, two):
    state, ctx, seen = run_with_versions(tmp_path, {ESXI: entry("nginx"), PVE: entry("x", port=8006), **two})
    assert {TWO_A, TWO_B} <= set(state.auto_fragile)
    assert state.hypervisor[TWO_A]["verdict"] == state.hypervisor[TWO_B]["verdict"] == "kept"
    assert all({TWO_A, TWO_B} <= fragile for name, fragile in seen if name in DEEP)
    assert ESXI not in state.auto_fragile and PVE not in state.auto_fragile


@pytest.mark.parametrize("bad", [{"ports": [], "hostscripts": {}}, entry("OpenSSH 9.6", port=22),
                                 {"ports": "odd", "hostscripts": {}}])
def test_a_record_without_the_read_port_does_not_back_a_clear(tmp_path, bad):
    state, ctx, seen = run_with_versions(tmp_path, {ESXI: bad, PVE: entry("x", port=8006), TWO_A: entry("x"),
                                                    TWO_B: entry("x")})
    assert ESXI in state.auto_fragile and PVE not in state.auto_fragile


def test_a_cleared_record_without_a_readable_device_widens_every_cleared_address(tmp_path):
    state, ctx, seen = run_with_versions(tmp_path, {ESXI: entry("x"), PVE: entry("x", port=8006), TWO_A: entry("x"),
                                                    TWO_B: entry("x")})
    assert ESXI not in state.auto_fragile                               # the control: all clear
    state2 = RunState(**{**state.__dict__})
    state2.hypervisor = {ip: {k: v for k, v in r.items() if k != "device"} for ip, r in state.hypervisor.items()}
    state2.hypervisor[ESXI]["device"] = "not a list"
    blocked = pipeline._backstop(state2, ctx, state2.stages["versions"])
    assert blocked is None and {ESXI, PVE, TWO_A, TWO_B} <= set(state2.auto_fragile)


def test_a_rerun_marks_a_recorded_clear_kept(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN)
    write_run(g.run_dir, HOSTS, PORTS)
    ctx = replace(make_ctx(g.run_dir, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={"ports": StageState(state="done"), "versions": StageState()})
    state.hypervisor = {ESXI: {"verdict": "cleared", "kinds": ["vmware"], "why": "clear-negative", "device": [ESXI]}}
    pipeline._hand_off(state, ctx, OUI, state.stages["ports"])
    assert g.events == ["held", "widen"] and ESXI in state.auto_fragile
    assert state.hypervisor[ESXI]["verdict"] == "kept" and state.hypervisor[ESXI]["why"] == "read-once-rerun"


def test_a_readable_candidate_the_plan_left_out_is_recorded_kept(tmp_path):
    g = HvGuard(runs(tmp_path), [dev(ESXI)])
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert state.hypervisor[ESXI]["verdict"] == "cleared"
    for ip in (PVE, TWO_A, TWO_B):
        assert state.hypervisor[ip]["verdict"] == "kept" and state.hypervisor[ip]["why"] == "not-planned", ip
        assert ip in state.auto_fragile


# --- review 67338497: S-1 (device lists must agree), NIT-1, NIT-2, NIT-3 ------------------------------------------------

def _cleared_run(tmp_path):
    state, ctx, seen = run_with_versions(tmp_path, {ESXI: entry("x"), PVE: entry("x", port=8006), TWO_A: entry("x"),
                                                    TWO_B: entry("x")})
    assert not {ESXI, PVE, TWO_A, TWO_B} & set(state.auto_fragile)       # the control: all four clear
    return state, ctx


@pytest.mark.parametrize("bend", ["overlap", "member-not-cleared", "member-without-record", "kept-names-a-clear"])
def test_device_lists_that_do_not_agree_widen_every_cleared_address(tmp_path, bend):
    state, ctx = _cleared_run(tmp_path)
    rec = state.hypervisor
    if bend == "overlap":            # ESXI claims TWO_A; TWO_A and TWO_B still claim each other
        rec[ESXI]["device"] = [ESXI, TWO_A]
    elif bend == "member-not-cleared":
        rec[ESXI]["device"] = [ESXI, GEN]
        rec[GEN] = {"verdict": "kept", "kinds": ["vmware"], "why": "x", "device": [ESXI, GEN]}   # NIT-A; since NIT-B `claimed` also rejects it (review e7a8249a NIT-1)
    elif bend == "kept-names-a-clear":   # review e69b9c7b NIT-B: a kept record claims a cleared address
        rec[GEN] = {"verdict": "kept", "kinds": ["vmware"], "why": "x", "device": [GEN, ESXI]}
    else:
        rec[ESXI]["device"] = [ESXI, GEN]
    blocked = pipeline._backstop(state, ctx, state.stages["versions"])
    assert blocked is None and {ESXI, PVE, TWO_A, TWO_B} <= set(state.auto_fragile)


def test_a_rerun_marks_a_recorded_clear_kept_on_every_path(tmp_path, monkeypatch):
    """NIT-1: also when the deep stages are already blocked, and when nothing is readable (classify fell back)."""
    for how in ("blocked", "fell-back"):
        g = HvGuard(runs(tmp_path), PLAN)
        write_run(g.run_dir, HOSTS, PORTS)
        ctx = replace(make_ctx(g.run_dir, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
        state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                         scanner_ip="192.0.2.6", privileged=False,
                         stages={"ports": StageState(state="done"), "versions": StageState()})
        state.hypervisor = {ESXI: {"verdict": "cleared", "kinds": ["vmware"], "why": "c", "device": [ESXI]}}
        if how == "fell-back":
            with monkeypatch.context() as m:
                m.setattr(pipeline.autofragile, "classify", lambda *a, **k: 1 / 0)
                pipeline._hand_off(state, ctx, OUI, state.stages["ports"])
        else:
            pipeline._hand_off(state, ctx, OUI, state.stages["ports"], read=False)
        assert state.hypervisor[ESXI]["verdict"] == "kept", how


def test_no_planned_device_still_records_the_left_out_candidates(tmp_path):
    g = HvGuard(runs(tmp_path), [])
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert {ip: r["why"] for ip, r in state.hypervisor.items()} == {ip: "not-planned" for ip in (ESXI, PVE, TWO_A, TWO_B)}


def test_a_read_phase_failure_keeps_the_left_out_records(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline.hvread, "combine", lambda vs: 1 / 0)
    g = HvGuard(runs(tmp_path), [dev(ESXI)])
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert state.hypervisor[ESXI]["why"] == "read-phase-failed"
    assert {state.hypervisor[ip]["why"] for ip in (PVE, TWO_A, TWO_B)} == {"not-planned"}
