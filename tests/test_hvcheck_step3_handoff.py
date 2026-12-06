"""HYPERVISOR-CHECK-30N step 3 (the pen's step 2 line-read, picks (2)/(3) and the step 3 MUSTs): the hand-off runs the
hypervisor read between the classification and the one widen.

- S2 pick: the GUARD loads the ruleset (config rules.yml + the site's) and the vendor table itself from `HvSources` given
  at construction; `hv_plan` takes no ruleset or table from a caller. Its candidates are exactly classify's entries whose
  every signature is a hypervisor one.
- `hold_handoff` runs immediately before `_classified`; the flag stays held on every failure path.
- exclude = every address whose merged entry is not a hypervisor-only classify hit (ports-stage fallback, a recorded-set
  entry, any other signature); a classification that fell back plans and reads nothing.
- Every read is waited for (an overall budget, at most HV_MAX_READS at once, never two on one device) before the one
  widen; an exception anywhere in the read phase still widens, every candidate kept.
- Only a device whose combined verdict is `cleared` leaves the merged set; `confirmed` stays with its product named.
- `hv_reads_s` (and the device counts) go in ports' counts; `auto_fragile_s` does not include the reads.
Fakes only (no socket opens): documentation addresses."""
import inspect
import json
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from helpers import ECHO, FakeGuard, make_ctx, make_scope
from scanengine import autofragile, guard as guard_mod, hvread, pipeline
from scanengine.grammar import Ctx, Refused
from scanengine.guard import Guard, HvDevice, HvSources
from scanengine.hvread import Answer, Verdict
from scanengine.rules import load_layers
from scanengine.run import RunState, StageState
from test_autofragile import CONFIG_RULES, OUI, mac, write_run

ROOT = Path(__file__).resolve().parents[1]
# hv5e rebase §3: the run's profile the guard strips by (FIX 1); the stages these tests run use standard
STANDARD = __import__("scanengine.engagement", fromlist=["load_profiles"]).load_profiles(
    __import__("pathlib").Path(__file__).resolve().parents[1] / "config" / "profiles.yml")["standard"]
ESXI, PVE, CAM, GEN = "192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.30"
TWO_A, TWO_B = "192.0.2.40", "192.0.2.41"               # one ESXi device, two addresses
# hv5e rebase (FIX 1): the MAC pairs are a maker no rule names (acme-switch). A Dell pair on [902, 443] is now also
# bmc-maker in FIX 1's stripped view (902 and 443 are both signature ports, so both are stripped), so never a read candidate: test_hv5e_rebase pins that
HOSTS = [{"ip": ESXI, "family": "unix-like"}, {"ip": PVE, "family": "unix-like"}, {"ip": CAM, "family": "unix-like"},
         {"ip": GEN, "family": "unix-like"},
         {"ip": TWO_A, "mac": mac("acme-switch", 2), "family": "unix-like"}, {"ip": TWO_B, "mac": mac("acme-switch", 2), "family": "unix-like"}]
PORTS = {ESXI: [902, 443], PVE: [8006, 22], CAM: [554, 902, 443], GEN: [22, 80], TWO_A: [902, 443], TWO_B: [902, 443]}
CERT = b"0\x82 CN=login.example.test"
NGINX = Answer(error=None, version=11, status=404, reason="Not Found", headers=(("Server", "nginx"), ("Content-Type", "text/html")),
               body=b"<html>404</html>", cert_der=CERT, bytes_read=200, writes=1)
CLEARED, KEPT = Verdict("cleared", "clear-negative"), Verdict("kept", "no-answer")
CONFIRMED = Verdict("confirmed", "about", {"status": 200}, {"full_name": "VMware ESXi 8.0.2 build-22380479", "name": "VMware ESXi",
                                                          "version": "8.0.2", "build": "22380479"})


def oui_csv(tmp_path):
    csv = tmp_path / "oui.csv"
    if not csv.exists():
        csv.write_text("Registry,Assignment,Organization Name\n" + "".join(f'MA-L,{k},"{v}"\n' for k, v in OUI.items()))
    return csv


def sources(tmp_path, site_rules=None):
    return HvSources(rules=CONFIG_RULES, site_rules=site_rules, oui=oui_csv(tmp_path), profile=STANDARD, ports_extra=())


def run_folder(tmp_path, hosts=HOSTS, ports=PORTS):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    write_run(run, hosts, ports)
    return run


def hypervisor_only(found):
    return {ip for ip, e in found.items()
            if (s := autofragile.recorded_signatures(e)) and all(x in hvread.HYPERVISOR_SIGNATURES for x in s)}


# --- 1. S2: the guard loads what it judges with -----------------------------------------------------------------------

def test_hv_plan_takes_no_ruleset_or_table_from_a_caller():
    assert list(inspect.signature(Guard.hv_plan).parameters) == ["self", "exclude"]


def test_a_guard_given_no_sources_plans_nothing_and_says_so(tmp_path):
    run = run_folder(tmp_path)
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {})
    g.hold_handoff()
    with pytest.raises(Refused, match="no ruleset"):
        g.hv_plan()
    lines = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["tool"] == "hvread"


def test_the_plans_candidates_are_exactly_classifys_hypervisor_only_entries(tmp_path):
    run = run_folder(tmp_path)
    scope = make_scope(["192.0.2.0/24"])
    found = autofragile.classify(run, OUI, scope, load_layers(CONFIG_RULES, None), extra_only=())
    g = Guard(Ctx(scope, run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {}, hv_sources=sources(tmp_path))
    g.hold_handoff()
    planned = {ip for d in g.hv_plan() for ip in d.ips}
    assert planned == hypervisor_only(found) == {ESXI, PVE, TWO_A, TWO_B}


def test_the_guard_loads_the_site_rules_too(tmp_path):
    """A site signature that also matches the ESXi host makes it a mixed device: never planned."""
    run = run_folder(tmp_path)
    site = tmp_path / "site-rules.yml"
    site.write_text("fragile:\n  - id: site-ups-on-902\n    when: { ports_any: [902] }\n")
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {},
              hv_sources=sources(tmp_path, site_rules=site))
    g.hold_handoff()
    assert {ip for d in g.hv_plan() for ip in d.ips} == {PVE}


def test_a_broken_site_rules_file_plans_nothing(tmp_path):
    run = run_folder(tmp_path)
    site = tmp_path / "site-rules.yml"
    site.write_text("fragile: [\n")
    g = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {},
              hv_sources=sources(tmp_path, site_rules=site))
    g.hold_handoff()
    with pytest.raises(Refused):
        g.hv_plan()


# --- 2. the hand-off with a scripted guard ------------------------------------------------------------------------------

class HvGuard(FakeGuard):
    """A FakeGuard whose hand-off calls are scripted: `plan` (or a callable), `reads[(ip, kind)]` = a Verdict, an
    exception or a callable; it records every event and refuses a widen while a read is in flight, as the real one does."""

    def __init__(self, run_dir, plan=(), reads=None, delay=0.0):
        super().__init__(run_dir, vet=False)
        self.plan, self.reads, self.delay = plan, reads or {}, delay
        self.events, self.excluded, self.busy, self.peak = [], None, set(), 0
        self.lock = threading.Lock()
        self.hv_on = True                   # review 7d987276 M1: the read is on for this guard (a site that turned it on)

    def hold_handoff(self):
        self.events.append("held")

    def hv_plan(self, exclude=frozenset()):
        self.events.append("plan")
        self.excluded = set(exclude)
        self.last = self.plan() if callable(self.plan) else [d for d in self.plan if not any(ip in exclude for ip in d.ips)]
        return self.last

    def hvread(self, ip, port, kind):
        key = next(d.ips for d in self.last if ip in d.ips)
        with self.lock:
            assert key not in self.busy, "two reads on one device at once"
            self.busy.add(key)
            self.peak = max(self.peak, len(self.busy))
            self.events.append(("read", ip, kind))
        try:
            if self.delay:
                time.sleep(self.delay)
            what = self.reads.get((ip, kind), CLEARED)
            if callable(what):
                what = what()
            if isinstance(what, BaseException):
                raise what
            return NGINX, what
        finally:
            with self.lock:
                self.busy.discard(key)

    def widen_scope(self, scope):
        with self.lock:
            if self.busy:
                raise Refused("scope change refused: a hypervisor read is in flight")
            self.events.append("widen")
        super().widen_scope(scope)


def dev(*ips, kind="vmware"):
    port = hvread.KIND_PORT[kind]
    sig = "hypervisor-esxi-auth" if kind == "vmware" else "hypervisor-proxmox"
    return HvDevice(ips=tuple(ips), signatures=(sig,), reads=tuple((ip, port, kind) for ip in ips))


PLAN = [dev(ESXI), dev(PVE, kind="proxmox"), dev(TWO_A, TWO_B)]


def hand_off(tmp_path, guard, recorded=None, fallback=None, ports=PORTS):
    run = guard.run_dir
    write_run(run, HOSTS, ports)
    ctx = replace(make_ctx(run, guard=guard, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(), "versions": StageState()})
    if recorded is not None:
        state.auto_fragile = dict(recorded)
    stage = state.stages["ports"]
    stage.state = "done"
    if fallback is not None:
        stage.counts = {"auto_fragile_fallback": [{"ip": ip, "reason": "nmap gave up"} for ip in fallback]}
    blocked = pipeline._hand_off(state, ctx, OUI, stage)
    return state, ctx, stage, blocked


def runs(tmp_path):
    p = tmp_path / "run"
    p.mkdir(exist_ok=True)
    return p


def test_only_a_cleared_device_leaves_the_set_and_a_confirmed_one_names_its_product(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN, reads={(PVE, "proxmox"): CONFIRMED, (TWO_B, "vmware"): KEPT})
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert blocked is None
    assert ESXI not in state.auto_fragile and ESXI not in ctx.scope.auto_fragile         # cleared
    assert state.auto_fragile[PVE]["product"] == CONFIRMED.product and PVE in ctx.scope.auto_fragile
    assert {TWO_A, TWO_B} <= set(state.auto_fragile) and {TWO_A, TWO_B} <= ctx.scope.auto_fragile   # one read kept
    assert CAM in state.auto_fragile                                                     # camera + hypervisor
    assert "product" not in state.auto_fragile[TWO_A]
    assert stage.counts["auto_fragile_count"] == len(state.auto_fragile)
    assert (stage.counts["hv_devices"], stage.counts["hv_cleared"], stage.counts["hv_confirmed"]) == (3, 1, 1)
    assert json.loads((ctx.run_dir / "run.json").read_text())["auto_fragile"] == state.auto_fragile


def test_the_flag_is_held_before_classify_and_the_widen_comes_after_every_read(tmp_path, monkeypatch):
    g = HvGuard(runs(tmp_path), PLAN, delay=0.05)
    real = autofragile.classify
    monkeypatch.setattr(autofragile, "classify", lambda *a, **k: (g.events.append("classify"), real(*a, **k))[1])
    hand_off(tmp_path, g)
    assert g.events[:3] == ["held", "classify", "plan"]
    assert g.events[-1] == "widen" and g.events.count("widen") == 1
    assert sorted(e for e in g.events if isinstance(e, tuple)) == sorted(
        ("read", ip, k) for d in PLAN for ip, _, k in d.reads)


def test_exclude_holds_every_address_that_is_not_a_hypervisor_only_classify_hit(tmp_path):
    """A ports-stage fallback on the ESXi host (hidden today behind classify's entry by setdefault), a recorded entry on
    the Proxmox host, the camera: all excluded, never read, still fragile, even if a plan offered them."""
    recorded = {PVE: {"signature": "hypervisor-proxmox", "why": "an earlier run", "signatures": ["hypervisor-proxmox"]}}
    g = HvGuard(runs(tmp_path), lambda: PLAN + [dev(CAM)])
    state, ctx, stage, blocked = hand_off(tmp_path, g, recorded=recorded, fallback=[ESXI])
    assert blocked is None
    assert {ESXI, PVE, CAM} <= g.excluded and not {TWO_A, TWO_B} & g.excluded
    reads = {e[1] for e in g.events if isinstance(e, tuple)}
    assert reads == {TWO_A, TWO_B}                                       # the plan's others are ignored, never read
    assert {ESXI, PVE, CAM} <= set(state.auto_fragile) and not {TWO_A, TWO_B} & set(state.auto_fragile)


def test_a_classification_that_fell_back_plans_and_reads_nothing(tmp_path, monkeypatch):
    g = HvGuard(runs(tmp_path), PLAN)

    def broken(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(autofragile, "classify", broken)
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert "plan" not in g.events and not any(isinstance(e, tuple) for e in g.events)
    assert g.events == ["held", "widen"] and blocked is None and stage.state == "partial"
    assert ESXI in state.auto_fragile and state.auto_fragile[ESXI]["signature"] == pipeline.CLASSIFY_FAILED


def test_no_candidate_means_no_plan_at_all(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN)
    hand_off(tmp_path, g, ports={GEN: [22, 80], CAM: [554]})
    assert g.events == ["held", "widen"]


@pytest.mark.parametrize("boom", [RuntimeError("bug"), Refused("one try only"), guard_mod.Stopped("run was stopped")])
def test_a_read_that_raises_keeps_its_device_and_the_others_still_read(tmp_path, boom):
    g = HvGuard(runs(tmp_path), PLAN, reads={(ESXI, "vmware"): boom})
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert blocked is None and g.events[-1] == "widen"
    assert ESXI in state.auto_fragile and PVE not in state.auto_fragile


def test_a_plan_that_raises_still_widens_with_every_candidate_kept(tmp_path):
    def refused():
        raise Refused("no hypervisor plan: ruleset or vendor table unreadable")
    g = HvGuard(runs(tmp_path), refused)
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert blocked is None and g.events[-1] == "widen"
    assert {ESXI, PVE, TWO_A, TWO_B} <= set(state.auto_fragile)
    assert "Refused" in stage.counts["hv_error"] and stage.counts["hv_cleared"] == 0


def test_a_bug_in_the_read_phase_itself_still_widens_with_every_candidate_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline.hvread, "combine", lambda vs: 1 / 0)
    g = HvGuard(runs(tmp_path), PLAN)
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert blocked is None and g.events[-1] == "widen"
    assert {ESXI, PVE, TWO_A, TWO_B} <= set(state.auto_fragile)
    assert "ZeroDivisionError" in stage.counts["hv_error"]


def test_at_most_the_cap_at_once_and_never_two_on_one_device(tmp_path):
    plan = [dev(f"192.0.2.{100 + i}") for i in range(9)] + [dev(TWO_A, TWO_B)]
    hosts = HOSTS + [{"ip": d.ips[0], "family": "unix-like"} for d in plan[:-1]]
    ports = PORTS | {d.ips[0]: [902, 443] for d in plan[:-1]}
    g = HvGuard(runs(tmp_path), plan, delay=0.05)
    write_run(g.run_dir, hosts, ports)
    state, ctx, stage, blocked = hand_off_with(tmp_path, g, hosts, ports)
    assert blocked is None and 1 < g.peak <= guard_mod.HV_MAX_READS
    assert stage.counts["hv_cleared"] == 10


def hand_off_with(tmp_path, g, hosts, ports):
    run = g.run_dir
    write_run(run, hosts, ports)
    ctx = replace(make_ctx(run, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={"ports": StageState(state="done"), "versions": StageState()})
    return (state, ctx, state.stages["ports"], pipeline._hand_off(state, ctx, OUI, state.stages["ports"]))


def _handoff_clock(monkeypatch, start=100.0):
    """NEXT 294 / 478: a fake clock for the hand-off (pipeline's own `time` only). Load and
    classification cannot move it; only the test or pipeline.time.sleep can."""
    now = [float(start)]
    lock = threading.Lock()

    def monotonic():
        with lock:
            return now[0]

    def sleep(seconds):
        with lock:
            now[0] += float(seconds)

    monkeypatch.setattr(pipeline, "time", type("FakeTime", (), {
        "monotonic": staticmethod(monotonic),
        "sleep": staticmethod(sleep),
    }))
    return now


def test_the_budget_stops_new_reads_and_every_started_read_is_waited_for(tmp_path, monkeypatch):
    # NEXT 478: the < 2 s bound is on a fake clock, the way NEXT 294 timed the read seconds
    # (this test failed at 9.7 s under load when it used the wall clock).
    _handoff_clock(monkeypatch)
    monkeypatch.setattr(pipeline, "HV_BUDGET_S", 0.15)
    plan = [dev(f"192.0.2.{100 + i}") for i in range(8)]
    hosts = [{"ip": d.ips[0], "family": "unix-like"} for d in plan]
    ports = {d.ips[0]: [902, 443] for d in plan}
    g = HvGuard(runs(tmp_path), plan)
    real = g.hvread
    wave = threading.Barrier(guard_mod.HV_MAX_READS, timeout=5)
    jumped = False
    gate = threading.Lock()

    def timed_read(ip, port, kind):
        # Wait until the first wave has started, then move the fake clock once
        # (a per-read jump would expire the budget before the other workers pop).
        nonlocal jumped
        wave.wait()
        with gate:
            if not jumped:
                pipeline.time.sleep(0.3)
                jumped = True
        return real(ip, port, kind)

    g.hvread = timed_read
    started = pipeline.time.monotonic()
    state, ctx, stage, blocked = hand_off_with(tmp_path, g, hosts, ports)
    assert blocked is None and pipeline.time.monotonic() - started < 2
    read = {e[1] for e in g.events if isinstance(e, tuple)}
    assert len(read) == guard_mod.HV_MAX_READS                          # the first four; the budget ended before more
    assert set(state.auto_fragile) == {d.ips[0] for d in plan} - read  # never read: kept
    assert g.events[-1] == "widen"


def test_a_read_that_outlives_the_wait_fails_the_hand_off_closed_never_hangs(tmp_path, monkeypatch):
    # NEXT 478: the < 2 s bound is on a fake clock (classification and load cannot inflate it).
    _handoff_clock(monkeypatch)
    monkeypatch.setattr(pipeline, "HV_BUDGET_S", 0.05)
    monkeypatch.setattr(pipeline, "HV_GRACE_S", 0.1)
    release = threading.Event()
    g = HvGuard(runs(tmp_path), PLAN, reads={(ESXI, "vmware"): lambda: (release.wait(5), CLEARED)[1]})
    started = pipeline.time.monotonic()
    try:
        state, ctx, stage, blocked = hand_off(tmp_path, g)
    finally:
        release.set()
    assert pipeline.time.monotonic() - started < 2
    assert blocked is not None and "hand-off failed" in blocked and stage.state == "partial"   # the widen was refused
    assert "widen" not in g.events
    assert "TimeoutError" in stage.counts["hv_error"] and stage.counts["hv_cleared"] == 0   # review b077071e S2


def test_a_stop_during_the_reads_starts_no_more(tmp_path):
    plan = [dev(f"192.0.2.{100 + i}") for i in range(8)]
    hosts = [{"ip": d.ips[0], "family": "unix-like"} for d in plan]
    ports = {d.ips[0]: [902, 443] for d in plan}
    g = HvGuard(runs(tmp_path), plan, delay=0.2)
    real = g.hvread

    def stop_at_first(ip, port, kind):         # the Stop lands as the first read starts, before any read can end
        g.stopped = True
        return real(ip, port, kind)
    g.hvread = stop_at_first
    g.reads = {(plan[0].ips[0], "vmware"): KEPT}  # the real guard makes a read a Stop lands on raise Stopped: kept
    state, ctx, stage, blocked = hand_off_with(tmp_path, g, hosts, ports)
    read = {e[1] for e in g.events if isinstance(e, tuple)}
    assert len(read) <= guard_mod.HV_MAX_READS
    assert g.events[-1] == "widen"
    assert {d.ips[0] for d in plan} - read <= set(state.auto_fragile)          # review b077071e N3: never read, kept
    assert plan[0].ips[0] in state.auto_fragile


def test_a_failure_while_the_set_changes_clears_nothing(tmp_path, monkeypatch):
    """The cleared drops and the confirmed products go in together or not at all."""
    g = HvGuard(runs(tmp_path), PLAN, reads={(PVE, "proxmox"): Verdict("confirmed", "about", {}, product=["not", "a", "dict"])})
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert blocked is None and {ESXI, PVE, TWO_A, TWO_B} <= set(state.auto_fragile)
    assert "hv_error" in stage.counts and all("product" not in e for e in state.auto_fragile.values())


def test_the_read_seconds_are_their_own_count(tmp_path, monkeypatch):
    # NEXT 294: a fake clock for the hand-off (pipeline's own `time` only), moved only by the read, so load can never put
    # classification seconds into either count (was `1.519 < 0.3` on a busy suite): the read's 0.3 s is hv_reads_s, and
    # auto_fragile_s is the rest of the hand-off with the read taken out
    now = [100.0]
    monkeypatch.setattr(pipeline, "time", type("FakeTime", (), {"monotonic": staticmethod(lambda: now[0])}))
    g = HvGuard(runs(tmp_path), [dev(ESXI)])
    real_read = g.hvread

    def timed_read(ip, port, kind):
        now[0] += 0.3
        return real_read(ip, port, kind)
    g.hvread = timed_read
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert blocked is None and any(e[:2] == ("read", ESXI) for e in g.events if isinstance(e, tuple))
    assert stage.counts["hv_reads_s"] == 0.3
    assert stage.counts["auto_fragile_s"] == 0.0


def test_the_counts_are_there_when_nothing_was_read(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN)
    state, ctx, stage, blocked = hand_off(tmp_path, g, ports={GEN: [22, 80]})
    assert (stage.counts["hv_devices"], stage.counts["hv_cleared"], stage.counts["hv_confirmed"]) == (0, 0, 0)
    assert stage.counts["hv_reads_s"] == 0


def test_a_hold_that_fails_blocks_the_run_like_any_failed_hand_off(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN)

    def broken():
        raise RuntimeError("no flag")
    g.hold_handoff = broken
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert blocked is not None and "hand-off failed" in blocked and "widen" not in g.events


# --- 3. the stages that still run after a blocked hand-off never ask the guard ------------------------------------------

@pytest.mark.parametrize("module", ["analyse", "analyst", "report", "inventory", "vulns"])
def test_the_after_stages_never_vet(module):
    src = (ROOT / "scanengine" / f"{module}.py").read_text()
    assert not any(x in src for x in (".vet(", "vet_siem", ".call(", "hvread(", "guard.hv"))


# --- 4. end to end: the real Guard and run_pipeline on fake tools; only the wire is faked ------------------------------

from test_guard_fragile import run_small, small_network        # noqa: E402
from test_hvcheck_step2_hvread import about, ans               # noqa: E402

HV = "192.0.2.5"                                               # a live host of small_network() with no port of its own


def hv_network():
    net = small_network()
    net.naabu[HV] = net.confirmed[HV] = [902, 443]
    return net


def run_hv(tmp_path, monkeypatch, answer):
    wire = []

    def exchange(ip, port, request, **kw):
        wire.append((ip, port, request))
        return answer
    monkeypatch.setattr(guard_mod.hvwire, "exchange", exchange)
    net, state, lines = run_small(tmp_path, monkeypatch, net=hv_network(),
                                  hv_sources=HvSources(rules=ROOT / "config" / "rules.yml", site_rules=None,
                                                       oui=tmp_path / "no-oui.csv", profile=STANDARD, ports_extra=()))
    widen = next(i for i, x in enumerate(lines) if x.get("result") == "WIDENED")
    deep = [x for x in lines[widen:] if x.get("result") == "ALLOWED" and HV in (x.get("targets") or [])]
    return state, lines, wire, deep


def test_end_to_end_a_cleared_esxi_lookalike_gets_the_deep_stages(tmp_path, monkeypatch):
    state, lines, wire, deep = run_hv(tmp_path, monkeypatch, ans(status=404, body=b"<html>404</html>",
                                                                  headers=[("Server", "nginx")]))
    assert [(ip, port) for ip, port, _ in wire] == [(HV, 443)]
    assert wire[0][2] == hvread.request_bytes("vmware", HV, 443)
    assert HV not in state.auto_fragile and state.stages["ports"].counts["hv_cleared"] == 1
    held = next(i for i, x in enumerate(lines) if x.get("tool") == "handoff")
    widen = next(i for i, x in enumerate(lines) if x.get("result") == "WIDENED")
    hv = [i for i, x in enumerate(lines) if x.get("tool") == "hvread"]
    assert held < min(hv) and max(hv) < widen                  # every read inside the held hand-off
    assert not any(x.get("result") == "ALLOWED" and x.get("tool") not in ("hvread",) for x in lines[held:widen])
    assert any(x["tool"] == "nmap" and "-sV" in x["args"] for x in deep)     # versions now reaches it


def test_end_to_end_a_confirmed_esxi_stays_fragile_with_its_product(tmp_path, monkeypatch):
    state, lines, wire, deep = run_hv(tmp_path, monkeypatch, ans(status=200, body=about(), ctype="text/xml"))
    assert len(wire) == 1 and HV in state.auto_fragile
    assert state.auto_fragile[HV]["product"]["full_name"] == "VMware ESXi 8.0.2 build-22380479"
    assert deep == [] and not any(x.get("result") == "REFUSED" and x.get("tool") != "hvread" for x in lines)


def test_end_to_end_no_answer_keeps_it_fragile(tmp_path, monkeypatch):
    state, lines, wire, deep = run_hv(tmp_path, monkeypatch, Answer(error="refused"))
    assert len(wire) == 1 and HV in state.auto_fragile and deep == []


def test_the_cli_gives_the_guard_the_rules_and_table_it_gives_the_pipeline():
    src = (ROOT / "scanengine" / "cli.py").read_text()
    assert 'hv_sources=(HvSources(rules=CONFIG / "rules.yml", site_rules=site.rules_file(),' in src
    assert "ports_extra=site.ports_extra()) if site.hypervisor_read else None)" in src   # review 7d987276 M1: off by default
    assert "config_dir=CONFIG," in src and "site_rules=site.rules_file(), tools=infos," in src   # what _classified loads
    assert "state = run_pipeline(state, ctx, _oui_table())" in src                            # the default table
    assert inspect.signature(__import__("scanengine.oui", fromlist=["load_oui"]).load_oui).parameters["path"].default \
        == __import__("scanengine.oui", fromlist=["DEFAULT_OUI"]).DEFAULT_OUI


# --- 5. fix round (review b077071e S3, N2; the pen's S1 (a)) ------------------------------------------------------------

def test_a_device_whose_first_read_ends_after_the_budget_never_starts_its_second(tmp_path, monkeypatch):
    # NEXT 625: the fake clock (NEXT 294/478's `_handoff_clock`), never real elapsed time, so a loaded VM cannot spend
    # the budget before the first read starts (was `assert [] == ['192.0.2.40']` under load: the worker thread had not
    # been scheduled inside 0.1 s of real time, so no read ran at all). Only the read itself moves the clock, past the
    # budget; the device's second read must still never start.
    _handoff_clock(monkeypatch)
    monkeypatch.setattr(pipeline, "HV_BUDGET_S", 0.1)
    g = HvGuard(runs(tmp_path), [dev(TWO_A, TWO_B)],
                reads={(TWO_A, "vmware"): lambda: (pipeline.time.sleep(0.3), CLEARED)[1]})
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert [e[1] for e in g.events if isinstance(e, tuple)] == [TWO_A]
    assert {TWO_A, TWO_B} <= set(state.auto_fragile) and stage.counts["hv_cleared"] == 0


def test_no_read_when_the_deep_stages_are_blocked_already(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN)
    write_run(g.run_dir, HOSTS, PORTS)
    ctx = replace(make_ctx(g.run_dir, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(state="done")})
    pipeline._hand_off(state, ctx, OUI, state.stages["ports"], read=False)
    assert g.events == ["held", "widen"] and ESXI in state.auto_fragile
    assert state.stages["ports"].counts["hv_skipped"] == "the deep stages were already blocked"


def _pipeline(tmp_path, guard, recorded=None, siem="a SIEM"):
    from scanengine.stages import StageResult
    seen = []

    def ports(ctx):
        write_run(ctx.run_dir, HOSTS, PORTS)
        return StageResult("done", counts={"hosts": len(HOSTS)})

    def rec(name):
        return lambda ctx: (seen.append(name), StageResult("done"))[1]
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": 6}), "ports": ports,
           **{n: rec(n) for n in ("versions", "smb", "web", "tls", "ssh", "wazuh")}}
    ctx = replace(make_ctx(guard.run_dir, guard=guard, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config",
                  siem=siem)
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState() for s in ("discover", "ports", "versions", "wazuh", "analyse")})
    if recorded is not None:
        state.auto_fragile = recorded
    return pipeline.run_pipeline(state, ctx, OUI, reg), seen


def test_after_a_failed_hand_off_the_siem_stage_says_it_was_refused_and_why(tmp_path):
    g = HvGuard(runs(tmp_path), PLAN)

    def refuse(scope):
        raise Refused("scope change refused: allow differs")
    g.widen_scope = refuse
    state, seen = _pipeline(tmp_path, g)
    w = state.stages["wazuh"]
    assert (w.state, w.reason) == ("skipped", pipeline.HANDOFF_FAILED_SIEM) and "wazuh" not in seen
    assert "hand-off failed" in w.reason and "SIEM" in w.reason and state.state == "partial"
    assert seen == [] and state.stages["versions"].state == "skipped"   # nothing after ports reached a host


def test_a_recorded_set_that_cannot_be_applied_still_lets_the_siem_stage_run_and_reads_nothing(tmp_path):
    """No hand-off flag was ever left held there (the hand-off itself succeeds), so wazuh still runs, as before."""
    g = HvGuard(runs(tmp_path), PLAN)
    real, calls = g.widen_scope, []

    def once(scope):                    # the recorded set's widen is refused; the hand-off's own one is not
        calls.append(scope)
        if len(calls) == 1:
            raise Refused("scope change refused: a transient refusal")
        return real(scope)
    g.widen_scope = once
    recorded = {GEN: {"signature": "printer-ports", "why": "an earlier run", "signatures": ["printer-ports"]}}
    state, seen = _pipeline(tmp_path, g, recorded=recorded)
    assert state.stages["wazuh"].state == "done" and "wazuh" in seen and "versions" not in seen
    assert "plan" not in g.events and not any(isinstance(e, tuple) for e in g.events)


def test_with_no_siem_a_failed_hand_off_leaves_the_siem_stage_to_say_so_itself(tmp_path):
    """Review 45a27305 SHOULD-1: siem none (the core case) has no SIEM read to refuse: the stage runs as before."""
    g = HvGuard(runs(tmp_path), PLAN)

    def refuse(scope):
        raise Refused("scope change refused: allow differs")
    g.widen_scope = refuse
    state, seen = _pipeline(tmp_path, g, siem=None)
    assert state.stages["wazuh"].state == "done" and "wazuh" in seen and "versions" not in seen
