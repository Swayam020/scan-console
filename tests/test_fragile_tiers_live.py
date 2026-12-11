"""NEXT 343 T11 (spec v6 §2.2, §2.5, §3, §5.4, §8 T11, Rulings 2-3; v6.1 §A.2, I-CEIL-3): the fragile tiers switched on.
Acceptance tests that pin the tiers-on behaviour: A1-A4, and A5 the lane decision that
`fragile_devices_parallel` stays out of the intensity keys.

None of these tests sets FRAGILE_TIERS_ON: they read the shipped value (`live` puts it back after the T7b `wire` fixture
sets it True), so the end-to-end pins below run against the shipped state. The world is the real Guard and the real
pipeline and `fragile` stage; only the wire and subprocess layer the T7b tests fake is faked (lightwire.read and
.check, the guard's `_run`, the nuclei help probe), each call recorded, and any socket connect or process start that
gets past those fakes fails the test. Documentation addresses only."""
import argparse
import socket
import subprocess
from collections import Counter
from dataclasses import replace
from pathlib import Path

import helpers
import pytest
import test_next343_t7b_door as t7b
from helpers import make_ctx, make_scope
from test_autofragile import write_run
from test_fragile_tiers_on_pins import TOOL_PATHS
from test_next343_t7a_guard import RULES, STANDARD
from test_next343_t7b_door import FIX, PAN, PAN2, wire, wire_calls  # noqa: F401 (wire: fixture)

from scanengine import guard as guard_mod
from scanengine import healthjudge, pipeline, tiers
from scanengine.grammar import Ctx
from scanengine.guard import Guard, TierSources
from scanengine.intensity import (
    CEILINGS,
    KEYS,
    SCALE,
    TODAY,
    Intensity,
    clamp_to_ceiling,
    parse_intensity,
    resolve_intensity,
)
from scanengine.run import RunState, StageState
from scanengine.stages import StageResult, fragile

REPO = Path(__file__).resolve().parents[1]
SHIPPED_ON = tiers.FRAGILE_TIERS_ON              # read at import, before any fixture patches it
SHIPPED_EMBEDDED = tiers.EMBEDDED_LIVE

# --- the A2 world: one device of each outcome -----------------------------------------------------------------------------
V = {"paloalto": "Palo Alto Networks", "apc": "American Power Conversion Corp", "tplink": "TP-LINK TECHNOLOGIES CO.,LTD.",
     "hikvision": "Hangzhou Hikvision Digital Technology Co.,Ltd.", "acme": "Acme Widgets Ltd",
     "fortinet": "Fortinet, Inc."}
PFX = {k: f"0040{i:02X}" for i, k in enumerate(V)}
INF, UPS, RTR, CAM, OT, SITE = (f"192.0.2.{n}" for n in (50, 51, 52, 53, 54, 55))
DEVICES = [(INF, "paloalto", [22, 443]),        # network maker + SSH: infrastructure (I-CEIL-3, Ruling 4), templates fit
           (UPS, "apc", [80, 443]),             # power maker: truly_fragile (Ruling 3)
           (RTR, "tplink", [22, 80]),           # consumer router: nothing earned, truly_fragile (rule 4)
           (CAM, "hikvision", [80, 554]),       # camera maker: held by the ceiling, leave_alone (v6.1 A.2)
           (OT, "acme", [22, 502]),             # an OT signature port: leave_alone (Ruling 1)
           (SITE, "fortinet", [22])]            # on the site's scope.fragile: leave_alone
TRULY_FRAGILE = {UPS: {(80, "http"): 1, (443, "tls"): 1, (443, "http"): 1},   # spec §2.1 table: one read per kind
                 RTR: {(22, "ssh"): 1, (80, "http"): 1}}
NOTHING = (CAM, OT, SITE)


def mac(k, n):
    return f"{PFX[k][0:2]}:{PFX[k][2:4]}:{PFX[k][4:6]}:00:00:{n:02x}"


def write_world(tmp_path):
    run = tmp_path / "run"
    run.mkdir(parents=True, exist_ok=True)
    hosts = [{"ip": ip, "family": "unix-like", "mac": mac(k, i + 1)} for i, (ip, k, _) in enumerate(DEVICES)]
    write_run(run, hosts, {ip: ps for ip, _, ps in DEVICES})
    csv = tmp_path / "oui.csv"
    csv.write_text("Registry,Assignment,Organization Name\n" + "".join(f'MA-L,{PFX[k]},"{v}"\n' for k, v in V.items()))
    return run, csv


def make_world_guard(tmp_path):
    """The real Guard over the A2 world: the site's fragile_mode slow-deep (TierSources.mode, as the CLI builds it),
    SITE on the site's scope.fragile, the T12 template fixture tree, every tool the guard knows at a fake path
    (TOOL_PATHS: its `_run` is faked), so a deep call is refused by the guard, never by a missing tool."""
    run, csv = write_world(tmp_path)
    ts = TierSources(rules=RULES, oui=csv, profile=STANDARD, ports_extra=(), mode="slow-deep", fragile_deep=(),
                     ot_light=False)
    scope = make_scope(["192.0.2.0/24"], fragile=[f"{SITE}/32"])
    g = Guard(Ctx(scope, run, FIX), tmp_path / "audit.jsonl", TOOL_PATHS, tier_sources=ts)
    g._exclusion_stats = guard_mod.outside_fetch.ListStats(entries=0, walked=0, unreadable=0)
    return wire_calls(g)


@pytest.fixture
def live(wire, monkeypatch):  # noqa: F811 (the T7b fixture, imported)
    """The T7b fake wire with the shipped flag put back (never forced on here), each wire call recorded, and a trap on
    any socket connect or process start that gets past the fakes."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", SHIPPED_ON)
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", SHIPPED_EMBEDDED)
    wire["reads"], wire["checks"], wire["escaped"], wire["seq"] = [], [], [], {}
    read, check = guard_mod.lightwire.read, guard_mod.lightwire.check

    def rec_read(ip, port, kind, **kw):
        wire["reads"].append((ip, port, kind))
        return read(ip, port, kind, **kw)

    def rec_check(ip, port, kind, **kw):
        wire["checks"].append((ip, port, kind))
        seq = wire["seq"].get((ip, port))
        if seq:                                     # a per-port list of check seconds (None: a failed check)
            wire["check"][(ip, port)] = seq.pop(0) if len(seq) > 1 else seq[0]
        return check(ip, port, kind, **kw)
    monkeypatch.setattr(guard_mod.lightwire, "read", rec_read)
    monkeypatch.setattr(guard_mod.lightwire, "check", rec_check)

    def trap(name):
        def escaped(*a, **k):
            wire["escaped"].append((name, a))
            raise AssertionError(f"{name} reached past the fakes: {a!r}")
        return escaped
    monkeypatch.setattr(socket, "create_connection", trap("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", trap("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", trap("socket.connect_ex"))
    monkeypatch.setattr(subprocess, "Popen", trap("subprocess.Popen"))
    return wire


def run_pipeline(tmp_path, g, world=write_world, oui_table=None, n=None):
    """A standard run through the real pipeline (fake stages before `fragile`, as test_fragile_pipeline does; the
    ports stage writes the world), the real `fragile` stage, one device at a time under the shared fake clock."""
    n = len(DEVICES) if n is None else n

    def ports(ctx):
        world(tmp_path)
        return StageResult("done", counts={"hosts": n})
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": n}), "ports": ports,
           **{s: (lambda ctx: StageResult("done")) for s in ("versions", "smb", "web", "login", "tls", "ssh", "wazuh")},
           "fragile": fragile.run}
    ctx = replace(make_ctx(g.ctx.run_dir, guard=g, scope=g.ctx.scope), config_dir=REPO / "config",
                  intensity=replace(helpers.TODAY, fragile_devices_parallel=1))
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-12-04T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState() for s in ("discover", "ports", "ssh", "fragile", "wazuh", "analyse")})
    return pipeline.run_pipeline(state, ctx, oui_table or {PFX[k]: v for k, v in V.items()}, reg)


def touched(w, g, ip):
    """Every wire or process call that names `ip`: light reads, checks (baseline, health, final), `_run` argv."""
    return {"reads": [r for r in w["reads"] if r[0] == ip], "checks": [c for c in w["checks"] if c[0] == ip],
            "runs": [(r["tool"], r["argv"]) for r in g.runs if any(ip in str(a) for a in r["argv"])]}


# --- A1: the switch -----------------------------------------------------------------------------------------------------
def test_a1_the_tiers_are_on_the_ceiling_holds_and_the_stage_is_planned_and_offered(tmp_path, live):
    """T11 (1): FRAGILE_TIERS_ON is exactly True and EMBEDDED_LIVE stays exactly False; a standard run plans the
    `fragile` stage (the pipeline keeps its row) and the console form offers it (standard's stages include it)."""
    assert tiers.FRAGILE_TIERS_ON is True, "T11: the fragile tiers are still off (shadow mode)"
    assert tiers.EMBEDDED_LIVE is False
    assert guard_mod.tiers_on() is True
    from app import web_scans
    assert "fragile" in web_scans._shown_stages()
    assert "fragile" in web_scans._profile_stages("standard") and "fragile" in web_scans._profile_stages("full")
    g = make_world_guard(tmp_path)
    state = run_pipeline(tmp_path, g)
    assert "fragile" in state.stages and state.stages["fragile"].state == "done", state.stages.get("fragile")


# --- A2: the core safety pin, end to end --------------------------------------------------------------------------------
def test_a2_truly_fragile_light_reads_only_leave_alone_nothing_infrastructure_its_steps(tmp_path, live):
    """Spec v6 §2.2 table with the tiers on, a slow-deep site: a truly_fragile device (a UPS, Ruling 3; a consumer
    router with nothing earned, rule 4) gets exactly its planned light reads (one ssh line / one TLS handshake / one GET
    per planned port and kind, §2.1) and never a health check, baseline, ping, tier nuclei or any other tool; a
    leave_alone device (a camera held by the ceiling, an OT device, a site scope.fragile address) gets nothing at all; the
    infrastructure device gets its light reads, baseline, a tier nuclei call and its final check (not vacuous)."""
    g = make_world_guard(tmp_path)
    state = run_pipeline(tmp_path, g)
    plan = {ip: d for d in (state.fragile_tiers or {}).get("devices", []) for ip in d["ips"]}
    st = state.stages.get("fragile")
    assert st is not None and st.state == "done", f"the fragile stage did not run: {st}"
    assert plan[INF]["tier"] == tiers.INFRASTRUCTURE
    assert plan[UPS]["tier"] == plan[RTR]["tier"] == tiers.TRULY_FRAGILE
    assert all(plan[ip]["tier"] == tiers.LEAVE_ALONE for ip in NOTHING)
    assert plan[CAM].get("held") == "camera" and tiers.EMBEDDED_LIVE is False
    assert live["escaped"] == []

    inf = touched(live, g, INF)                                     # not vacuous: the deep path ran on the wire
    assert inf["reads"] and inf["checks"]
    assert [t for t, _ in inf["runs"]].count("nuclei") >= 1 and "ping" in [t for t, _ in inf["runs"]]
    rec = next(d for d in state.fragile["devices"] if INF in d["ips"])
    assert rec["steps_run"] == ["light reads", "baseline", "templates", "final check"]

    for ip, want in TRULY_FRAGILE.items():
        t = touched(live, g, ip)
        assert Counter((p, k) for _, p, k in t["reads"]) == Counter(want), ip       # exactly the planned reads, once
        assert t["checks"] == [] and t["runs"] == [], ip            # no baseline, health, final check, ping, tool
        rec = next(d for d in state.fragile["devices"] if ip in d["ips"])
        assert rec["steps_run"] == ["light reads"], ip
    for ip in NOTHING:
        assert touched(live, g, ip) == {"reads": [], "checks": [], "runs": []}, ip
        rec = next(d for d in state.fragile["devices"] if ip in d["ips"])
        assert rec["steps_run"] == [] and rec["reads"] == [], ip
    tools = {r["tool"] for r in g.runs}
    # tests review r1 NIT-3: the guard has a path for every tool (TOOL_PATHS), so this is a real check
    assert set(TOOL_PATHS) > {"nuclei", "ping"} and tools <= {"nuclei", "ping"}, tools    # no nmap, httpx, testssl, ...
    assert all(INF in " ".join(map(str, r["argv"])) for r in g.runs)    # every process the stage started is INF's


# --- A3: the health stop (§3, Ruling 2) -----------------------------------------------------------------------------------
@pytest.mark.parametrize("health, verdict", [
    pytest.param([0.02, 0.02, healthjudge.SLOW_FACTOR * 0.02 + 0.2], healthjudge.SLOW, id="slower-than-3x-baseline"),
    pytest.param([0.02, 0.02, None], healthjudge.FAILED, id="one-failed-check")])
def test_a3_a_health_stop_ends_the_device_and_its_maker_family(tmp_path, live, health, verdict):
    """Spec v6 §3: a check slower than max(SLOW_FACTOR x baseline, baseline + 100 ms), or one failed check (the
    spec's and healthjudge's rule: ONE failure, not two), stops the device: no tier nuclei call starts on it and no deep
    step follows; Ruling 2: after that stop no deep step on a device of the same maker (PAN2, also Palo Alto). Through
    the real pipeline, stage and Guard; the check seconds come from the fake wire (baseline 2 samples, then the door's
    own check)."""
    g = wire_calls(t7b.make(tmp_path))                   # the T7b world: PAN and PAN2 (Palo Alto, templates fit), ...
    live["seq"][(PAN, 443)] = list(health)               # PAN's two baseline samples, then the door's own check
    state = run_pipeline(tmp_path, g, world=lambda tp: t7b.make(tp), oui_table={t7b.PFX[k]: v for k, v in t7b.V.items()},
                         n=len(t7b.DEVICES))
    st = state.stages.get("fragile")
    assert st is not None and st.state in ("done", "partial"), f"the fragile stage did not run: {st}"
    assert PAN in g._health_stopped
    nuclei = [r for r in g.runs if r["tool"] == "nuclei"]
    assert not [r for r in nuclei if f"://{PAN}:" in " ".join(r["argv"])]       # the stopped device: no call started
    assert not [r for r in nuclei if f"://{PAN2}:" in " ".join(r["argv"])]      # Ruling 2: same maker, no deep step
    pan = next(d for d in state.fragile["devices"] if PAN in d["ips"])
    assert "templates" not in pan["steps_run"]
    assert any(f"health check before the call did not pass ({verdict})" in (s["reason"] or "")
               for s in pan["steps_skipped"] if s["step"] == "templates"), pan["steps_skipped"]
    pan2 = next(d for d in state.fragile["devices"] if PAN2 in d["ips"])
    assert "templates" not in pan2["steps_run"] and PAN2 not in g._health_stopped
    # T11 lane r1 (safety final MINOR-2): the family stop refuses PAN2's baseline too, so it gets no new check at all
    assert "baseline" not in pan2["steps_run"]
    assert any("run-wide stop: same maker as a stopped device" in (s["reason"] or "")
               for s in pan2["steps_skipped"] if s["step"] == "baseline"), pan2["steps_skipped"]


# --- A4: the CLI flag shown, still lower-only ----------------------------------------------------------------------------
def test_a4_the_fragile_flag_is_shown_in_run_help_and_still_only_lowers(tmp_path, monkeypatch, capsys):
    from scanengine import cli
    with pytest.raises(SystemExit):
        cli.main(["run", "--help"])
    out = capsys.readouterr().out
    assert "--fragile" in out, "T11: `scan run --fragile` is still hidden from --help"
    assert all(m in out for m in guard_mod.MODES)
    action = next(a for a in cli.build_parser()._subparsers._group_actions[0].choices["run"]._actions
                  if "--fragile" in a.option_strings)
    assert action.help not in (None, argparse.SUPPRESS) and action.default is None
    from test_engagement_fragile import LIGHT, SLOW, _run
    rc, seen, _ = _run(tmp_path, monkeypatch, "fragile_mode: light-only\n", more=("--fragile", SLOW))
    assert rc == 0 and seen["ctx"].guard.tier_sources.mode == LIGHT                 # never raises the site's mode


# --- A5: the fragile parallel bound stays the stage's own (T11 lane decision) ---------------------------------------------
def test_a5_fragile_devices_parallel_stays_out_of_intensity_so_acknowledged_sites_are_not_asked_again():
    """T11 lane decision (spec review SHOULD-6): `fragile_devices_parallel` is NOT an intensity key, preset value or
    ceiling, so no acknowledged site acknowledges again (authorisation compares the acknowledged keys with KEYS); a site
    cannot name it; the stage's own bound is v6 §2.5's numbers (default 8, ceiling 16) and the resolved intensity leaves
    the field None, which the stage reads as its default."""
    key = "fragile_devices_parallel"
    assert key not in KEYS and key not in CEILINGS
    assert (TODAY.fragile_devices_parallel, SCALE.fragile_devices_parallel) == (None, None)
    with pytest.raises(ValueError, match=f"{key}.*unknown key"):
        parse_intensity({key: 2}, "site.yml", required=True)
    assert (fragile.PARALLEL_DEFAULT, fragile.PARALLEL_CEILING) == (8, 16)
    got, notes = resolve_intensity(parse_intensity(None, "site.yml", required=True))
    assert got.fragile_devices_parallel is None and not any(key in n for n in notes)
    assert fragile._parallel(type("C", (), {"intensity": got})()) == fragile.PARALLEL_DEFAULT
    assert fragile._parallel(type("C", (), {"intensity": Intensity(**{key: 40})})()) == fragile.PARALLEL_CEILING
    clamped, notes = clamp_to_ceiling(Intensity(preset="scale"))                    # the guard's last cap adds no key
    assert clamped.fragile_devices_parallel is None and not any(key in n for n in notes)
