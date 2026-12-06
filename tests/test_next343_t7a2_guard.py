"""NEXT 343 T7a-2 (spec v6 §1.3 rule 5-6, §1.4, §2.2, §4, §5.3; v6.1 §A.2-A.7, §B; I13-I15, I-CEIL-2, -4, -6..-9, -12,
-13; pen T7A2-DESIGN-3D with Q1-Q5 and pins (1)-(3)): the moves and the doors, on the real Guard with a fake wire.

- After each light read the guard re-judges the device from its own reads (lightjudge.judge -> tiers.after_reads from the
  build's decision). A move toward caution is in force at once (then audited MOVED); the one promotion only once every
  planned read of the device was tried, not vetoed by an errored text of another tier (T4 pick 1), audited first.
  Every write goes through one path: the mode cap, `cap_tiers`' max, then the ceiling last (held is sticky; embedded
  hits on any text hold). The run date is the guard's UTC date read once at build (Q5).
- `cap_tiers(max_tier)`: narrow-only, idempotent, any order (I-CEIL-7).
- Doors read the CURRENT tier from `_tier_plan` (pin 3): lightread refuses leave_alone, an embedded tier or a held device
  (A.4); baseline and health refuse those and truly_fragile (A.5), and refuse until every planned read was tried (Q3);
  tier_template_basis refuses until then too.
- A hold after the build withdraws the plan for good (P1, Q1): tier_of leave_alone, every door (final_check too) and the
  basis refused, no write un-withdraws (pin 1).
- fragile_deep (P2): only A.7's record words on a listed truly_fragile device, never a raise.
- #10 stays an empty allowlist on tiered addresses (Q2 (a), I15); loginread refuses every tiered address (B).
Fakes only: no socket opens. Documentation addresses only."""
import ast
import dataclasses
import json
from datetime import date
from itertools import permutations

import pytest

from helpers import make_scope
from scanengine import guard as guard_mod
from scanengine import lightjudge, tiers
from scanengine.grammar import GRAMMARS, Ctx, Refused
from scanengine.guard import Guard, HealthBaseline, TierSources
from scanengine.lightwire import CheckAnswer, LightAnswer
from scanengine.scope import Net
from test_autofragile import write_run
from test_next343_t7a_guard import PFX, REPO, RULES, STANDARD, V, mac

INF, EMB, TF, LA = tiers.INFRASTRUCTURE, tiers.EMBEDDED, tiers.TRULY_FRAGILE, tiers.LEAVE_ALONE
RT, FW, OTD, CAMD, CAMOT, ZYX = (f"192.0.2.{n}" for n in (10, 11, 12, 13, 14, 15))
DEEP, SITEF, OTDEEP, DEEPFW = (f"192.0.2.{n}" for n in (70, 71, 72, 73))
DEEP_NET = (Net("192.0.2.64/26"),)
DEVICES = [(RT, "tplink", [22, 80, 8080]), (FW, "fortinet", [22, 443]), (OTD, "acme", [22, 502]),
           (CAMD, "hikvision", [80, 554]), (CAMOT, "hikvision", [80, 554, 502]), (ZYX, "zyxel", [22]),
           (DEEP, "tplink", [22]), (SITEF, "fortinet", [22]), (OTDEEP, "acme", [22, 502]), (DEEPFW, "fortinet", [22])]
AUTO = frozenset(ip for ip, _, _ in DEVICES)
WAITS = "fragile_deep: waits for the embedded step"
OT_BANNER = b"SSH-2.0-OpenSSH_9.6 SIMATIC S7-1500\r\n"
OLD_BANNER = b"SSH-2.0-dropbear_2012.55\r\n"
TODAY = date(2026, 12, 3)


def world(tmp_path):
    run = tmp_path / "run"
    run.mkdir(parents=True, exist_ok=True)
    hosts = [{"ip": ip, "family": "unix-like", "mac": mac(k, i + 1)} for i, (ip, k, _) in enumerate(DEVICES)]
    write_run(run, hosts, {ip: ps for ip, _, ps in DEVICES})
    csv = tmp_path / "oui.csv"
    csv.write_text("Registry,Assignment,Organization Name\n" + "".join(f'MA-L,{PFX[k]},"{v}"\n' for k, v in V.items()))
    return run, csv


def make(tmp_path, **over):
    run, csv = world(tmp_path)
    kw = dict(rules=RULES, oui=csv, profile=STANDARD, ports_extra=(), mode="slow-deep", fragile_deep=DEEP_NET,
              ot_light=False)
    scope = make_scope(["192.0.2.0/24"], fragile=[f"{SITEF}/32"])
    return Guard(Ctx(scope, run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {},
                 tier_sources=TierSources(**(kw | over)))


def build(g):
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    return g.tier_plan_build()


def ok(kind, **kw):
    if kind == "ssh":
        kw.setdefault("banner", b"SSH-2.0-OpenSSH_9.6\r\n")
    if kind == "http":
        kw.setdefault("scheme", "http")
        kw.setdefault("status", 200)
    return LightAnswer(kind=kind, error=None, answered=True, **kw)


@pytest.fixture
def wire(monkeypatch):
    """FRAGILE_TIERS_ON, a fake clock, a fake light-read wire (answers[(ip, port, kind)]), clean checks, a fixed date."""
    state = {"answers": {}, "t": 1000.0}
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    monkeypatch.setattr(guard_mod.lightwire, "tls_ready", lambda: True)
    monkeypatch.setattr(guard_mod, "_light_now", lambda: state["t"])

    def wait(event, seconds):
        state["t"] += seconds
        return event.is_set()
    monkeypatch.setattr(guard_mod, "_light_wait", wait)
    monkeypatch.setattr(guard_mod.lightwire, "read",
                        lambda ip, port, kind, **kw: state["answers"].get((ip, port, kind), ok(kind)))
    monkeypatch.setattr(guard_mod.lightwire, "check",
                        lambda ip, port, kind, **kw: CheckAnswer(kind=kind, ok=True, error=None, seconds=0.02,
                                                                 scheme=kw.get("https") and "https" or None))
    monkeypatch.setattr(guard_mod, "_tier_today", lambda: TODAY, raising=False)
    return state


@pytest.fixture
def g(tmp_path, wire):
    guard = make(tmp_path)
    guard._call = lambda *a, **k: 0                   # the baseline's ping
    return guard


def reads_of(g, ip):
    return sorted(k for k in g._light_plan if k[0] == ip)


def read_all(g, ip):
    for ip_, port, kind in sorted(reads_of(g, ip), key=lambda k: (k[1], ["ssh", "tls", "http"].index(k[2]))):
        g.lightread(ip_, port, kind)


def entry(g, ip):
    return next(d for d in g.tier_record()["devices"] if ip in d["ips"])


def audit(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]


# --- the one promotion (§1.4 rule 3, J2) ------------------------------------------------------------------------------
def test_a_promotion_waits_for_every_planned_read(g, wire):
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    g.lightread(RT, 80, "http")
    assert g.tier_of(RT) == TF
    g.lightread(RT, 8080, "http")
    assert g.tier_of(RT) == TF
    with pytest.raises(Refused, match="light reads not finished"):
        g.tier_template_basis(RT)
    g.lightread(RT, 22, "ssh")
    assert g.tier_of(RT) == INF


def test_the_promotion_carries_its_one_class_and_its_ids(g, wire):
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    read_all(g, RT)
    assert g.tier_template_basis(RT) == (INF, V["tplink"], ("net-ubiquiti-edgeos",), "network")
    d = entry(g, RT)
    assert d["tier"] == INF and d["earned"] == "network" and d["moves"] == [
        {"from": TF, "to": INF, "why": "infrastructure: product pattern net-ubiquiti-edgeos"}]


@pytest.mark.parametrize("printer,camera", [
    ("HP Color LaserJet Pro MFP M479fdw", "DS-2CD2032-I"),
    ("Brother HL-L2350DW series", "Dahua IPC-HDW2431T-AS"),
])
def test_a_hold_only_camera_model_blocks_another_class_promotion(g, wire, monkeypatch, printer, camera):
    """NEXT 527 r2 MF-A (reviewer probe): a printer title plus a clean hold-only camera model title on another port.
    On 65597a00 the model forms were promotion rows: both classes gave product_tier embedded, `earned` None (the base
    result) and tier_template_basis Refused "no one earning class". At b84407fd the hold-only id was dropped from the
    judge's ids, so the printer class won alone: tier embedded, earned "printer", basis allowed (fail-open). The fix
    blocks the promotion outright: judge product_pattern/product_tier None, tier stays truly_fragile, earned None, and
    tier_template_basis Refused (the base's refusal, by the no-promotion path)."""
    # the base result this restores (same two titles through the real guard on 65597a00): no template either way
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", True)
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title=printer)
    wire["answers"][(RT, 8080, "http")] = ok("http", title=camera)
    read_all(g, RT)
    reads = {(RT, 80, "http"): wire["answers"][(RT, 80, "http")],
             (RT, 8080, "http"): wire["answers"][(RT, 8080, "http")]}
    judged = lightjudge.judge(reads, TODAY)
    assert judged.product_tier is None and judged.product_pattern is None
    assert g.tier_of(RT) == TF and entry(g, RT)["earned"] is None
    with pytest.raises(Refused, match="no tier template"):
        g.tier_template_basis(RT)


def test_two_classes_of_one_tier_promote_with_no_class(g, wire):
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    wire["answers"][(RT, 8080, "http")] = ok("http", title="VMware ESXi")
    read_all(g, RT)
    assert g.tier_of(RT) == INF and entry(g, RT)["earned"] is None
    with pytest.raises(Refused, match="no one earning class"):
        g.tier_template_basis(RT)


def test_a_promotion_is_audited_before_it_is_in_force(g, wire, tmp_path):
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    read_all(g, RT)
    moved = [x for x in audit(tmp_path) if x["result"] == "MOVED"]
    assert moved == [{**moved[0], "tool": "tierplan", "ips": [RT], "from": TF, "to": INF}]
    order = [x["result"] for x in audit(tmp_path) if x["tool"] in ("tierplan", "lightread")]
    assert order[-2:] == ["MOVED", "RESULT"]              # the move is judged before the read's RESULT line


def test_a_promotion_whose_audit_line_fails_is_not_in_force(g, wire, monkeypatch):
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    g.lightread(RT, 80, "http")
    g.lightread(RT, 8080, "http")
    real = g._audit

    def failing(rec):
        if rec.get("result") == "MOVED":
            raise OSError("disk full")
        real(rec)
    monkeypatch.setattr(g, "_audit", failing)
    with pytest.raises(OSError):
        g.lightread(RT, 22, "ssh")
    assert g.tier_of(RT) == TF


# --- moves toward caution, at once (§1.4 rules 1-2; pin 3) -------------------------------------------------------------
def test_ot_text_leaves_the_device_alone_at_once_and_its_next_read_is_refused(g, wire):
    build(g)
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=OT_BANNER)
    g.lightread(FW, 22, "ssh")
    assert g.tier_of(FW) == LA
    with pytest.raises(Refused, match="leave_alone"):
        g.lightread(FW, 443, "tls")
    assert entry(g, FW)["moves"][0]["to"] == LA


def test_ot_text_under_ot_light_is_light_reads_only(tmp_path, wire):
    g = make(tmp_path, ot_light=True)
    build(g)
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=OT_BANNER)
    g.lightread(FW, 22, "ssh")
    assert g.tier_of(FW) == TF


def test_old_software_demotes_at_once(g, wire):
    build(g)
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=OLD_BANNER)
    g.lightread(FW, 22, "ssh")
    assert g.tier_of(FW) == TF


def test_rompager_451_stays_old_and_blocks_promotion(g, wire, monkeypatch):
    """NEXT 527 r1 MF2 (reviewer probe P2c): Server "RomPager/4.51 UPnP/1.0" + an EdgeOS title stays truly_fragile.
    R21 marks 4.34+ UNVERIFIED (unknown), so it gets no R21 row; the settled option (a) row (< 5 old) must remain."""
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", True)
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS", server="RomPager/4.51 UPnP/1.0")
    read_all(g, RT)
    d = entry(g, RT)
    # base result again: truly_fragile, no promotion (the build's rule-4 tier is already TF, so no move is recorded;
    # old software is what blocks the EdgeOS promotion)
    assert g.tier_of(RT) == TF and d["tier"] == TF and d["held"] is None
    assert d["moves"] == []
    judged = lightjudge.judge({(RT, 80, "http"): wire["answers"][(RT, 80, "http")]}, TODAY)
    assert judged.old_software is True
    rule4 = tiers.Decision(TF, 4, "truly fragile: no signature earned a deeper tier", True)
    assert tiers.after_reads(rule4, judged).tier == TF


def test_a_caution_move_whose_audit_line_fails_stays_in_force(g, wire, monkeypatch):
    build(g)
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=OT_BANNER)
    real = g._audit

    def failing(rec):
        if rec.get("result") == "MOVED":
            raise OSError("disk full")
        real(rec)
    monkeypatch.setattr(g, "_audit", failing)
    with pytest.raises(OSError):
        g.lightread(FW, 22, "ssh")
    assert g.tier_of(FW) == LA


def test_a_re_judge_that_raises_leaves_the_device_alone(g, wire, monkeypatch):
    build(g)
    monkeypatch.setattr(tiers, "after_reads", lambda *a, **k: 1 / 0)
    g.lightread(FW, 22, "ssh")
    assert g.tier_of(FW) == LA and entry(g, FW)["why"] == "after reads: internal error"


# --- the run date (Q5) ------------------------------------------------------------------------------------------------------
def test_the_run_date_is_the_guards_own_read_once_at_build(g, wire, monkeypatch):
    monkeypatch.setattr(guard_mod, "_tier_today", lambda: date(2015, 6, 1))
    build(g)
    monkeypatch.setattr(guard_mod, "_tier_today", lambda: date(2040, 1, 1))
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=OLD_BANNER)
    g.lightread(FW, 22, "ssh")
    assert g.tier_of(FW) == INF                         # 2012 is not old in 2015


@pytest.mark.parametrize("today", [lambda: 1 / 0, lambda: None, lambda: "2026-12-03"])
def test_a_date_it_cannot_read_refuses_the_build(g, wire, monkeypatch, today):
    """r1 N6: with no run date neither promotion nor old-software demotion can be judged: no plan, every address
    leave_alone, every door refused."""
    monkeypatch.setattr(guard_mod, "_tier_today", today)
    with pytest.raises(Refused, match="run date"):
        build(g)
    assert g.tier_of(FW) == LA and "run date" in g.tier_record()["error"]
    with pytest.raises(Refused):
        g.lightread(FW, 22, "ssh")


# --- T4 pick 1: an errored text of another tier vetoes (seen with the ceiling lifted) -----------------------------------
def test_an_errored_text_of_another_tier_vetoes_the_promotion(g, wire, monkeypatch):
    """NEXT 527 r1 MF1 (reviewer probe P2b): the pre-527 input. The hold-only model forms keep the errored veto."""
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", True)
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    wire["answers"][(RT, 8080, "http")] = LightAnswer(kind="http", error="timeout", answered=True,
                                                       title="DS-2CD2032-I")
    read_all(g, RT)
    assert g.tier_of(RT) == TF


def test_an_errored_axis_text_of_another_tier_also_vetoes(g, wire, monkeypatch):
    """NEXT 527 addition: the Axis model form (a PROMOTION row) vetoes the same way."""
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", True)
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    wire["answers"][(RT, 8080, "http")] = LightAnswer(kind="http", error="timeout", answered=True,
                                                       title="AXIS M3045-V Network Camera")
    read_all(g, RT)
    assert g.tier_of(RT) == TF


@pytest.mark.parametrize("title", ["FortiGate", "Login", None])
def test_an_errored_text_of_the_same_tier_or_no_match_does_not_veto(g, wire, monkeypatch, title):
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", True)
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    wire["answers"][(RT, 8080, "http")] = LightAnswer(kind="http", error="timeout", answered=True, title=title)
    read_all(g, RT)
    assert g.tier_of(RT) == INF


def test_errored_tiers_it_cannot_read_vetoes(g, wire, monkeypatch):
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", True)
    monkeypatch.setattr(lightjudge, "errored_tiers", lambda reads: None)
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    read_all(g, RT)
    assert g.tier_of(RT) == TF


# --- the ceiling on every write (A.2; I-CEIL-2, -12, -13) --------------------------------------------------------------------
def test_a_printer_promotion_ends_left_alone_held(g, wire):
    """I-CEIL-2: held at the read that shows it (any text holds at once), no baseline, no basis."""
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="HP LaserJet Pro M404")
    g.lightread(RT, 80, "http")
    d = entry(g, RT)
    assert d["tier"] == LA and d["held"] == "printer" and d["why"] == tiers.HOLD_WHY["printer"]
    read_all_left = [k for k in reads_of(g, RT) if k not in g._light_tried]
    for ip, port, kind in read_all_left:
        with pytest.raises(Refused):
            g.lightread(ip, port, kind)
    with pytest.raises(Refused):
        g.baseline(RT, 80)
    with pytest.raises(Refused):
        g.tier_template_basis(RT)


def test_mixed_infrastructure_and_camera_hits_hold(g, wire):
    """I-CEIL-12, the pre-527 input (NEXT 527 r1 MF1, reviewer probe P2a): ROSSSH + a Hikvision model title."""
    build(g)
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=b"SSH-2.0-ROSSSH\r\n")
    wire["answers"][(FW, 443, "http")] = ok("http", title="DS-2CD2032-I", scheme="https")
    read_all(g, FW)
    assert entry(g, FW)["held"] == "camera" and g.tier_of(FW) == LA


def test_mixed_infrastructure_and_axis_hits_hold(g, wire):
    """NEXT 527 addition: the Axis model form holds too."""
    build(g)
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=b"SSH-2.0-ROSSSH\r\n")
    wire["answers"][(FW, 443, "http")] = ok("http", title="AXIS M3045-V Network Camera", scheme="https")
    read_all(g, FW)
    assert entry(g, FW)["held"] == "camera" and g.tier_of(FW) == LA


@pytest.mark.parametrize("error", ["timeout", "blocked", "stopped"])
def test_camera_text_only_in_an_errored_read_holds(g, wire, error):
    """I-CEIL-13."""
    build(g)
    wire["answers"][(FW, 22, "ssh")] = LightAnswer(kind="ssh", error=error, answered=True,
                                                    banner=b"SSH-2.0-x Hikvision-Webs\r\n")
    g.lightread(FW, 22, "ssh")
    assert entry(g, FW)["held"] == "camera" and g.tier_of(FW) == LA


def test_hits_it_cannot_read_hold_as_embedded(g, wire, monkeypatch):
    monkeypatch.setattr(lightjudge, "embedded_hits", lambda reads: None)
    build(g)
    g.lightread(FW, 22, "ssh")
    d = entry(g, FW)
    assert d["tier"] == LA and d["held"] == "embedded" and d["why"] == tiers.HOLD_WHY["embedded"]


def test_held_is_sticky(g, wire):
    build(g)
    wire["answers"][(FW, 22, "ssh")] = LightAnswer(kind="ssh", error="timeout", answered=True,
                                                    banner=b"Hikvision-Webs")
    g.lightread(FW, 22, "ssh")
    g.cap_tiers(INF)
    assert entry(g, FW)["held"] == "camera" and g.tier_of(FW) == LA


def test_a_camera_with_an_ot_port_under_ot_light_is_held(tmp_path, wire):
    """I-CEIL-6 / A.3."""
    g = make(tmp_path, ot_light=True)
    build(g)
    assert entry(g, CAMOT)["tier"] == LA and entry(g, CAMOT)["held"] == "camera"


# --- cap_tiers and the mode on every write (§5.3 n-4, §4 N-4; I-CEIL-7; pin 2) ------------------------------------------------
def test_cap_tiers_only_narrows_and_is_idempotent(g, wire, tmp_path):
    build(g)
    g.cap_tiers(TF)
    assert g.tier_of(FW) == TF and g.tier_of(ZYX) == TF
    g.cap_tiers(INF)
    assert g.tier_of(FW) == TF
    g.cap_tiers(TF)
    assert g.tier_of(FW) == TF
    g.cap_tiers(LA)
    assert {d["tier"] for d in g.tier_record()["devices"]} == {LA}
    with pytest.raises(Refused, match="leave_alone"):
        g.lightread(RT, 22, "ssh")
    assert [x["max_tier"] for x in audit(tmp_path) if x["result"] == "CAPPED"] == [TF, INF, TF, LA]


@pytest.mark.parametrize("bad", ["INFRASTRUCTURE", None, 3, "embedded ", ""])
def test_a_cap_that_is_not_a_tier_leaves_everything_alone(g, wire, bad):
    build(g)
    g.cap_tiers(bad)
    assert {d["tier"] for d in g.tier_record()["devices"]} == {LA}


def test_a_cap_at_embedded_while_the_ceiling_holds_is_light_reads_only_never_a_hold(g, wire, tmp_path):
    """I-CEIL-7: a cap is no evidence. While embedded is not live, a cap at embedded keeps an infrastructure device at
    truly_fragile (inside the cap), never held, so caps in any order give one plan."""
    build(g)
    g.cap_tiers(EMB)
    d = entry(g, FW)
    assert d["tier"] == TF and d["held"] is None and d["moves"] == [
        {"from": INF, "to": TF, "why": d["why"]}] and "capped by cap_tiers at truly_fragile" in d["why"]
    assert [x["in_force"] for x in audit(tmp_path) if x["result"] == "CAPPED"] == [EMB]


def test_a_cap_at_embedded_is_embedded_once_the_ceiling_lifts(g, wire, monkeypatch):
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", True)
    build(g)
    g.cap_tiers(EMB)
    assert g.tier_of(FW) == EMB


def test_a_cap_before_the_build_applies_at_the_build(g, wire):
    g.cap_tiers(TF)
    build(g)
    assert g.tier_of(FW) == TF


@pytest.mark.parametrize("how", ["light-only", "cap"])
def test_a_promotion_never_passes_the_mode_or_the_cap(tmp_path, wire, how):
    """Pen pin 2: the promotion goes through the one write path."""
    g = make(tmp_path, mode="light-only" if how == "light-only" else "slow-deep")
    build(g)
    if how == "cap":
        g.cap_tiers(TF)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    read_all(g, RT)
    assert g.tier_of(RT) == TF


def _plan_tiers(tmp_path, wire, mode, cap, before, name):
    g = make(tmp_path / name, mode=mode)
    if before:
        g.cap_tiers(cap)
    build(g)
    if not before:
        g.cap_tiers(cap)
    return {ip: d["tier"] for d in g.tier_record()["devices"] for ip in d["ips"]}


@pytest.mark.parametrize("mode", ["slow-deep", "light-only", "leave-alone"])
@pytest.mark.parametrize("cap", [INF, EMB, TF, LA])
def test_every_order_of_mode_cap_and_ceiling_gives_one_plan(tmp_path, wire, mode, cap):
    """I-CEIL-7: the cap before or after the build, the mode at build, the ceiling last: one plan; the camera stays
    leave_alone (light-only + camera included)."""
    a = _plan_tiers(tmp_path, wire, mode, cap, True, "a")
    b = _plan_tiers(tmp_path, wire, mode, cap, False, "b")
    assert a == b and a[CAMD] == LA
    for order in permutations([cap, TF, INF]):
        g = make(tmp_path / f"p{'-'.join(order)}", mode=mode)
        build(g)
        for c in order:
            g.cap_tiers(c)
        assert g.tier_of(FW) == tiers.most_cautious([a[FW], TF])


# --- the doors read the current tier (A.4, A.5, Q3; pin 3) --------------------------------------------------------------------
def _inject(g, ip, **change):
    ips = next(k for k in g._tier_plan if ip in k)
    g._tier_plan[ips] = dataclasses.replace(g._tier_plan[ips], **change)


@pytest.mark.parametrize("change", [{"tier": EMB}, {"held": "camera"}, {"tier": EMB, "held": "bmc"}])
def test_every_door_refuses_an_embedded_tier_or_a_held_device(g, wire, change):
    """I-CEIL-8: a second wall behind the plan."""
    build(g)
    g.lightread(FW, 22, "ssh")
    _inject(g, FW, **change)
    with pytest.raises(Refused, match="embedded checks not switched on yet"):
        g.lightread(FW, 443, "tls")
    for door in (lambda: g.baseline(FW, 22), lambda: g.health(FW, 22)):
        with pytest.raises(Refused, match="embedded checks not switched on yet"):
            door()
    with pytest.raises(Refused):
        g.tier_template_basis(FW)


def test_baseline_and_health_refuse_a_truly_fragile_device(g, wire):
    """I-CEIL-9 / A.5: light reads only."""
    build(g)
    read_all(g, RT)
    for door in (lambda: g.baseline(RT, 22), lambda: g.health(RT, 22)):
        with pytest.raises(Refused, match="light reads only"):
            door()


def test_baseline_waits_for_every_planned_read_of_the_device(g, wire):
    """Q3."""
    build(g)
    g.lightread(FW, 22, "ssh")
    with pytest.raises(Refused, match="light reads not finished"):
        g.baseline(FW, 22)
    g.lightread(FW, 443, "tls")
    g.lightread(FW, 443, "http")
    assert type(g.baseline(FW, 22)) is HealthBaseline


def test_a_door_reads_the_plan_not_the_light_device(g, wire):
    """Pin 3: the light plan keeps its build tier; the door goes by _tier_plan's current entry."""
    build(g)
    light = g._light_plan[(FW, 443, "tls")]
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=OT_BANNER)
    g.lightread(FW, 22, "ssh")
    assert g._light_plan[(FW, 443, "tls")] is light and light.tier == INF
    with pytest.raises(Refused, match="leave_alone"):
        g.lightread(FW, 443, "tls")


def test_a_light_device_with_no_plan_entry_is_refused(g, wire):
    build(g)
    ips = next(k for k in g._tier_plan if FW in k)
    del g._tier_plan[ips]
    with pytest.raises(Refused, match="not on the tier plan"):
        g.lightread(FW, 22, "ssh")


# --- a hold after the build withdraws the plan (P1, Q1, pin 1) ------------------------------------------------------------------
def test_a_hold_after_the_build_withdraws_the_plan_for_good(g, wire, tmp_path):
    build(g)
    g.lightread(FW, 22, "ssh")
    g._deep_step_ended(FW, 22)
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    assert {g.tier_of(ip) for ip in AUTO} == {LA}
    assert {d["tier"] for d in g.tier_record()["devices"]} == {LA}
    for door in (lambda: g.lightread(FW, 443, "tls"), lambda: g.baseline(FW, 22), lambda: g.health(FW, 22),
                 lambda: g.final_check(FW), lambda: g.tier_template_basis(FW)):
        with pytest.raises(Refused, match="withdrawn"):
            door()
    assert [x for x in audit(tmp_path) if x["result"] == "WITHDRAWN"]


def test_no_write_un_withdraws(g, wire):
    """Pen pin 1: build -> two reads -> hold -> the read that would promote is refused, and the write path itself keeps
    the plan withdrawn (a re-judge, a cap)."""
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    g.lightread(RT, 80, "http")
    g.lightread(RT, 8080, "http")
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    with pytest.raises(Refused, match="withdrawn"):
        g.lightread(RT, 22, "ssh")
    g._light_reads[(RT, 22, "ssh")] = ok("ssh")
    g._light_tried.add((RT, 22, "ssh"))
    g._tier_rejudge((RT,))
    g.cap_tiers(INF)
    assert g.tier_of(RT) == LA
    with pytest.raises(Refused, match="withdrawn"):
        g.tier_template_basis(RT)


def test_a_hold_before_the_build_withdraws_nothing(g, wire):
    build(g)
    assert g.tier_of(FW) == INF


def _calls(tree, name):
    return [(fn.name, node) for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
            for node in ast.walk(fn) if isinstance(node, ast.Call)
            and (getattr(node.func, "attr", None) == name or getattr(node.func, "id", None) == name)]


def test_the_hand_off_is_held_in_one_place_reached_once():
    """P1 (b): the only non-test hold_handoff call is in pipeline._hand_off, and _hand_off has one call site."""
    holds, hand_offs = [], []
    for f in [*(REPO / "scanengine").rglob("*.py"), *(REPO / "app").rglob("*.py")]:
        tree = ast.parse(f.read_text())
        holds += [(f.name, fn) for fn, _ in _calls(tree, "hold_handoff")]
        hand_offs += [(f.name, fn) for fn, _ in _calls(tree, "_hand_off")]
        assert "hold_handoff" not in f.read_text().replace("def hold_handoff", "").replace(
            ".hold_handoff()", "") or f.name in ("guard.py", "pipeline.py"), f
    assert holds == [("pipeline.py", "_hand_off")]
    assert len(hand_offs) == 1 and hand_offs[0][0] == "pipeline.py"


# --- fragile_deep while the ceiling holds (P2, A.7, I-CEIL-4, I13) ---------------------------------------------------------------
def test_a_listed_truly_fragile_device_stays_and_says_it_waits(g, wire):
    build(g)
    d = entry(g, DEEP)
    assert d["tier"] == TF and d["why"].endswith("; " + WAITS)
    assert WAITS not in entry(g, RT)["why"]


def test_fragile_deep_never_beats_scope_fragile_or_reaches_ot(tmp_path, wire):
    g = make(tmp_path, ot_light=True)
    build(g)
    assert entry(g, SITEF)["tier"] == LA and WAITS not in entry(g, SITEF)["why"]
    assert entry(g, OTDEEP)["tier"] == TF and WAITS not in entry(g, OTDEEP)["why"]


def test_a_demotion_into_truly_fragile_inside_the_list_says_it_waits(g, wire):
    build(g)
    wire["answers"][(DEEPFW, 22, "ssh")] = ok("ssh", banner=OLD_BANNER)
    g.lightread(DEEPFW, 22, "ssh")
    d = entry(g, DEEPFW)
    assert d["tier"] == TF and d["why"].endswith("; " + WAITS)


@pytest.mark.parametrize("over", [{"mode": "light-only"}, {"fragile_deep": list(DEEP_NET)},
                                  {"fragile_deep": "192.0.2.64/26"}, {"fragile_deep": ("192.0.2.64/26",)},
                                  {"fragile_deep": ()}])
def test_no_waits_words_off_slow_deep_or_with_a_list_it_cannot_read(tmp_path, wire, over):
    g = make(tmp_path, **over)
    build(g)
    assert entry(g, DEEP)["tier"] == TF and WAITS not in entry(g, DEEP)["why"]


def test_fragile_deep_never_raises_a_tier(g, wire):
    build(g)
    assert {d["tier"] for d in g.tier_record()["devices"] if d["ips"][0] in (DEEP, DEEPFW)} <= {TF, INF}
    assert entry(g, DEEPFW)["tier"] == INF


# --- OT/medical (I13) ------------------------------------------------------------------------------------------------------------
def test_an_ot_device_without_the_opt_in_is_left_alone_and_never_read(g, wire):
    build(g)
    assert g.tier_of(OTD) == LA
    with pytest.raises(Refused):
        g.lightread(OTD, 22, "ssh")


def test_an_ot_device_under_the_opt_in_gets_light_reads_only(tmp_path, wire):
    g = make(tmp_path, ot_light=True)
    g._call = lambda *a, **k: 0
    build(g)
    read_all(g, OTD)
    assert g.tier_of(OTD) == TF
    with pytest.raises(Refused, match="light reads only"):
        g.baseline(OTD, 22)


# --- #10 on a tiered address stays an empty allowlist (Q2 (a), I15) ------------------------------------------------------------
@pytest.mark.parametrize("tool", sorted(GRAMMARS) + ["a-tool-added-later"])
@pytest.mark.parametrize("ip", [FW, RT, OTD, CAMD])
def test_every_deep_call_on_a_tiered_address_is_refused(g, wire, tool, ip):
    build(g)
    with pytest.raises(Refused, match="fragile"):
        g._refuse_deep_on_fragile(tool, ["--a-deep-flag", ip], [ip])


def test_no_tier_allowlist_row_exists_yet():
    text = (REPO / "scanengine" / "guard.py").read_text() + (REPO / "scanengine" / "tiers.py").read_text()
    assert "ssh-audit" not in text


# --- loginread on a tiered address (v6.1 §B, r1 NIT-5) --------------------------------------------------------------------------
@pytest.mark.parametrize("ip", [FW, RT, CAMD, OTD])
def test_loginread_refuses_every_tiered_address(g, wire, ip):
    from test_next409_login import _row, _table
    build(g)
    g.login_table = _table([_row()])
    with pytest.raises(Refused, match="fragile"):
        g.loginread(ip, 80, "http", _row())


# --- the record ---------------------------------------------------------------------------------------------------------------------
def test_the_record_carries_moves(g, wire):
    build(g)
    assert all(d["moves"] == [] for d in g.tier_record()["devices"])
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=OLD_BANNER)
    g.lightread(FW, 22, "ssh")
    assert entry(g, FW)["moves"] == [{"from": INF, "to": TF, "why": "old embedded software in a light read"}]


# --- mutant killers (r0 prep: M12, M18, M23, M30) -------------------------------------------------------------------------------
def test_no_write_un_holds_a_device(g, wire):
    """M12: held is sticky in the write path itself, whatever a later write proposes."""
    build(g)
    ips = next(k for k in g._tier_plan if CAMD in k)
    with g._lock:
        made = g._tier_write(ips, INF, "a write that would deepen", 3, "network", None)
    assert (made.tier, made.held) == (LA, "camera") and g.tier_of(CAMD) == LA


def test_a_leave_alone_device_is_never_promoted(g, wire, monkeypatch):
    """M18: the one promotion starts only from truly_fragile (a re-judge that raised left the device alone)."""
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    g.lightread(RT, 80, "http")
    real = tiers.after_reads
    monkeypatch.setattr(tiers, "after_reads", lambda *a, **k: 1 / 0)
    g.lightread(RT, 8080, "http")
    assert g.tier_of(RT) == LA
    monkeypatch.setattr(tiers, "after_reads", real)
    g._light_reads[(RT, 22, "ssh")] = ok("ssh")
    g._light_tried.add((RT, 22, "ssh"))
    g._tier_rejudge((RT,))
    assert g.tier_of(RT) == LA


@pytest.mark.parametrize("before", [True, False])
def test_a_looser_cap_later_never_lets_a_promotion_past_the_earlier_one(tmp_path, wire, before):
    """M23: cap_tiers is narrow-only for every later write, the build and a promotion included."""
    g = make(tmp_path)
    if before:
        g.cap_tiers(TF)
        g.cap_tiers(INF)
    build(g)
    if not before:
        g.cap_tiers(TF)
        g.cap_tiers(INF)
    assert g.tier_of(FW) == TF
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    read_all(g, RT)
    assert g.tier_of(RT) == TF


def test_a_withdrawal_gives_every_device_its_words(g, wire):
    """M30: every entry, one that was leave_alone already included, says the plan was withdrawn."""
    build(g)
    g.hold_handoff()
    assert {d["why"] for d in g.tier_record()["devices"]} == {guard_mod.TIER_WITHDRAWN}


# --- r1 (r0 safety S1, S3, N1, N2, N3, N4) -------------------------------------------------------------------------------------
def test_no_basis_while_the_devices_last_read_is_in_flight(g, wire):
    """S1: the basis waits until the device's last read is judged (an OT text there drops the device)."""
    build(g)
    g.lightread(FW, 22, "ssh")
    g.lightread(FW, 443, "tls")
    seen = {}

    def answer(ip, port, kind, **kw):
        with pytest.raises(Refused, match="in flight"):
            g.tier_template_basis(FW)
        seen["inside"] = True
        return ok("http", title="SIMATIC S7-1500 web", scheme="https")
    guard_mod.lightwire.read = answer
    g.lightread(FW, 443, "http")
    assert seen == {"inside": True} and g.tier_of(FW) == LA
    with pytest.raises(Refused):
        g.tier_template_basis(FW)


def test_two_embedded_classes_hold_as_embedded(g, wire):
    """S3 (R4): a printer and a camera text on one device: held "embedded", A.9's words."""
    build(g)
    wire["answers"][(FW, 443, "http")] = ok("http", title="HP LaserJet Pro M404", server="Hikvision-Webs",
                                            scheme="https")
    read_all(g, FW)
    d = entry(g, FW)
    assert (d["tier"], d["held"], d["why"]) == (LA, "embedded", tiers.HOLD_WHY["embedded"])


def test_camera_text_on_the_read_that_completes_a_promotion_holds(g, wire):
    """S3 (R12): the last read both completes a rule-4 promotion and shows camera text: held, never infrastructure."""
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    wire["answers"][(RT, 22, "ssh")] = ok("ssh", banner=b"SSH-2.0-OpenSSH_9.6 Hikvision-Webs\r\n")
    for port, kind in ((80, "http"), (8080, "http"), (22, "ssh")):      # the camera text comes last
        g.lightread(RT, port, kind)
    d = entry(g, RT)
    assert (d["tier"], d["held"]) == (LA, "camera") and g.tier_of(RT) == LA


@pytest.mark.parametrize("where", ["rejudge", "cap"])
def test_a_write_path_that_raises_leaves_the_device_alone_and_keeps_a_hold(g, wire, monkeypatch, where):
    """S3 (R3) and N7: `_tier_entry`'s own error is leave_alone, "ceiling: internal error"; a hold already set stays."""
    build(g)
    cam = next(k for k in g._tier_plan if CAMD in k)
    monkeypatch.setattr(tiers, "cap", lambda *a, **k: 1 / 0)
    if where == "rejudge":
        wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=OLD_BANNER)
        g.lightread(FW, 22, "ssh")
    else:
        g.cap_tiers(TF)
        with g._lock:
            g._tier_write(cam, INF, "x", 3, None, None)
        assert g._tier_plan[cam].held == "camera"
    d = entry(g, FW)
    assert (d["tier"], d["why"]) == (LA, "ceiling: internal error")


def test_a_write_path_that_raises_at_the_build_keeps_the_signature_hold(g, wire, monkeypatch):
    """r1 critical NIT-3: a hold that comes with the failing call (here the build's camera signature hold, `old` None)
    stays on the entry: leave_alone, "ceiling: internal error", held "camera"."""
    monkeypatch.setattr(tiers, "cap", lambda *a, **k: 1 / 0)
    build(g)
    d = entry(g, CAMD)
    assert (d["tier"], d["why"], d["held"]) == (LA, "ceiling: internal error", "camera")
    assert entry(g, FW)["held"] is None


def test_a_re_judge_hold_is_kept_when_the_write_path_raises_before_it_reads_it(g, wire, monkeypatch):
    """r2 critical NIT-A (460): the re-judge records the camera hold in `_embedded_seen`, then `_tier_entry` raises at
    `tiers.cap` before it reads that record: the entry still carries the hold (leave_alone, "ceiling: internal
    error", held "camera")."""
    build(g)
    monkeypatch.setattr(tiers, "cap", lambda *a, **k: 1 / 0)
    wire["answers"][(FW, 22, "ssh")] = ok("ssh", banner=b"SSH-2.0-x Hikvision-Webs\r\n")
    g.lightread(FW, 22, "ssh")
    d = entry(g, FW)
    assert (d["tier"], d["why"], d["held"]) == (LA, "ceiling: internal error", "camera")
    assert g.tier_of(FW) == LA


def test_a_device_the_read_index_does_not_name_is_never_done(g, wire):
    """r1 critical NIT-2 (X3): `_light_done` fails closed for a device missing from the build's read index: the doors
    refuse it as unfinished, whatever its reads."""
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    read_all(g, RT)
    assert g.tier_template_basis(RT)[0] == INF
    rt = next(k for k in g._tier_plan if RT in k)
    with g._lock:
        del g._tier_reads[rt]
        assert g._light_done(rt) is False
    with pytest.raises(Refused, match="light reads not finished"):
        g.tier_template_basis(RT)


def test_the_re_judge_reads_one_device_never_the_whole_plan():
    """r1 critical NIT-2 (X2), r0 S2's cost; r2 NIT-D: `_light_done` and `_tier_rejudge` never name the light plan and
    never walk the guard's stored reads or tried reads (no iteration, items/keys/values/copy, or call argument of
    `_light_reads` / `_light_tried` or of an alias of either; membership tests are fine); they go through the device's
    own entry in `_tier_reads`."""
    tree = ast.parse((REPO / "scanengine" / "guard.py").read_text())
    fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    for name in ("_light_done", "_tier_rejudge"):
        fn = fns[name]
        attrs = [n for n in ast.walk(fn) if isinstance(n, ast.Attribute)]
        assert not [a for a in attrs if a.attr == "_light_plan"], name
        assert any(a.attr == "_tier_reads" for a in attrs), name
        assert _walks_stored_reads(fn) == [], name


_STORED = ("_light_reads", "_light_tried")


def _walks_stored_reads(fn) -> list:
    aliases = {t.id for n in ast.walk(fn) if isinstance(n, (ast.Assign, ast.AnnAssign))
               for t in (n.targets if isinstance(n, ast.Assign) else [n.target])
               if isinstance(t, ast.Name) and isinstance(n.value, ast.Attribute) and n.value.attr in _STORED}

    def stored(node):
        return (isinstance(node, ast.Attribute) and node.attr in _STORED) or (
            isinstance(node, ast.Name) and node.id in aliases)
    out = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Attribute) and n.attr in ("items", "keys", "values", "copy") and stored(n.value):
            out.append("method")
        if isinstance(n, (ast.For, ast.comprehension)) and stored(n.iter):
            out.append("iteration")
        if isinstance(n, ast.Call) and any(stored(a) or isinstance(a, ast.Starred) and stored(a.value) for a in n.args):
            out.append("call argument")
    return out


@pytest.mark.parametrize("src", [
    "def f(self):\n    stored = self._light_reads\n    return dict(stored.items())\n",
    "def f(self):\n    return all(k in list(self._light_tried) for k in ())\n",
    "def f(self):\n    return [k for k in self._light_tried]\n"])
def test_the_cost_pin_sees_aliases_and_tried_walks(src):
    """r2 NIT-D (Y6, Y7)."""
    assert _walks_stored_reads(ast.parse(src).body[0])


def test_a_cap_landing_while_a_promotion_is_audited_wins_and_records_no_empty_move(g, wire, monkeypatch):
    """N1, N2: the promotion writes only over the entry it judged; a cap in between leaves the cap's tier, and the record
    gains no truly_fragile -> truly_fragile move."""
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    g.lightread(RT, 80, "http")
    g.lightread(RT, 8080, "http")
    real = g._audit

    def capping(rec):
        real(rec)
        if rec.get("result") == "MOVED":
            g.cap_tiers(TF)
    monkeypatch.setattr(g, "_audit", capping)
    g.lightread(RT, 22, "ssh")
    assert g.tier_of(RT) == TF and entry(g, RT)["moves"] == []


@pytest.mark.parametrize("what", ["cap", "hold"])
def test_a_cap_or_hold_landing_during_the_build_is_applied_at_the_build(g, wire, monkeypatch, what):
    """N4 (R5): the build-end recap applies a cap or a hold that came after the entries were made."""
    real = g._audit

    def during(rec):
        real(rec)
        if rec.get("result") == "PLANNED":
            g.cap_tiers(TF) if what == "cap" else g.hold_handoff()
    monkeypatch.setattr(g, "_audit", during)
    build(g)
    assert g.tier_of(FW) == (TF if what == "cap" else LA)
    if what == "hold":
        assert {d["why"] for d in g.tier_record()["devices"]} == {guard_mod.TIER_WITHDRAWN}


_PLANS = ("_tier_plan", "_light_plan", "_tier_reads", "_tier_index")
_MUTATORS = {"update", "pop", "popitem", "setdefault", "clear", "__setitem__", "__delitem__", "__ior__"}
_PLAN_READERS = {("tier_record", "_tier_devices"): "plan"}     # the one call that hands a plan on; its parameter is read only
_BUILD_LOCALS = ("plan", "light", "index", "bases", "where")    # what the build puts in force: never touched after


def _hidden_writes(tree, readers=_PLAN_READERS):
    """(bad, handed) of the no-hidden-writes pin (N3; r2 NIT-B, NIT-C): see the test below."""
    fns = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    callee_alias = {callee: param for (_, callee), param in readers.items()}
    bad, handed = [], set()
    for (caller, callee), param in readers.items():          # NIT-C: the receiving name is the callee's parameter
        target = fns.get(callee)
        names = [a.arg for a in target.args.args] if target is not None else []
        if param not in names:
            bad.append((callee, "reader parameter"))
    for fn in fns.values():
        if fn.name == "__init__":
            continue
        if fn.name == "tier_plan_build":                       # NIT-B Y9: the build's own dicts once they are in force
            put = [n for n in ast.walk(fn) if isinstance(n, ast.Assign) and any(
                isinstance(t, ast.Attribute) and t.attr in _PLANS for t in n.targets)]
            after = max((n.lineno for n in put), default=None)
            if after is None:
                continue
            local = {n.value.id for n in put if isinstance(n.value, ast.Name)} | set(_BUILD_LOCALS)
            for n in ast.walk(fn):
                if getattr(n, "lineno", 0) <= after:
                    continue
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUTATORS \
                        and isinstance(n.func.value, ast.Name) and n.func.value.id in local:
                    bad.append((fn.name, "build dict after the plan is in force"))
                if isinstance(n, (ast.Assign, ast.AugAssign, ast.Delete)):
                    ts = n.targets if isinstance(n, (ast.Assign, ast.Delete)) else [n.target]
                    for t in ts:
                        for e in ast.walk(t):
                            if isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name) and e.value.id in local:
                                bad.append((fn.name, "build dict after the plan is in force"))
                            if isinstance(n, ast.AugAssign) and isinstance(e, ast.Name) and e.id in local:
                                bad.append((fn.name, "build dict after the plan is in force"))
            continue
        aliases = {}
        changed = True
        while changed:                                         # NIT-B Y2, Y3: annotated and chained aliases
            changed = False
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign):
                    pairs = [(t, n.value) for t in n.targets]
                elif isinstance(n, ast.AnnAssign) and n.value is not None:
                    pairs = [(n.target, n.value)]
                else:
                    continue
                for t, v in pairs:
                    src = v.attr if isinstance(v, ast.Attribute) and v.attr in _PLANS else \
                        aliases.get(v.id) if isinstance(v, ast.Name) else None
                    if src and isinstance(t, ast.Name) and t.id not in aliases:
                        aliases[t.id] = src
                        changed = True
        if fn.name in callee_alias:
            aliases[callee_alias[fn.name]] = "_tier_plan"

        def plan_of(node):
            if isinstance(node, ast.Attribute) and node.attr in _PLANS:
                return node.attr
            if isinstance(node, ast.Name):
                return aliases.get(node.id)
            if isinstance(node, ast.Starred):                  # NIT-B Y8: *(plan,) and *plans
                inner = node.value
                if isinstance(inner, (ast.Tuple, ast.List, ast.Set)):
                    return next((p for p in map(plan_of, inner.elts) if p), None)
                return plan_of(inner)
            return None
        for n in ast.walk(fn):
            if isinstance(n, ast.Delete) and any(isinstance(t, ast.Subscript) and plan_of(t.value) for t in n.targets):
                bad.append((fn.name, "del"))
            if isinstance(n, ast.Call):
                args = [*n.args, *(k.value for k in n.keywords)]
                if isinstance(n.func, ast.Attribute) and n.func.attr in _MUTATORS and (
                        plan_of(n.func.value) or any(plan_of(a) for a in args)):
                    bad.append((fn.name, n.func.attr))
                callee = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None)
                if any(plan_of(a) for a in args):
                    handed.add((fn.name, callee))
                    param = readers.get((fn.name, callee))      # NIT-C: the plan goes in exactly that parameter
                    target = fns.get(callee)
                    if param is not None and target is not None:
                        names = [a.arg for a in target.args.args][1:]
                        at = [names[i] if i < len(names) else None for i, a in enumerate(n.args) if plan_of(a)]
                        at += [k.arg for k in n.keywords if plan_of(k.value)]
                        if at != [param]:
                            bad.append((fn.name, "plan in another parameter"))
            if isinstance(n, ast.AugAssign) and plan_of(n.target):     # NIT-B Y1: plan |= {} on an alias
                bad.append((fn.name, "augmented write"))
            targets = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(
                n, (ast.AugAssign, ast.AnnAssign)) else []
            for t in targets:
                for e in ast.walk(t):                          # NIT-B Y4: an item write inside a tuple target
                    if isinstance(e, ast.Subscript) and plan_of(e.value) and not (
                            fn.name == "_tier_write" and plan_of(e.value) == "_tier_plan" and t is e):
                        bad.append((fn.name, "item write"))
    return bad, handed


def test_no_hidden_writes_to_the_plans():
    """N3 (r1 critical SHOULD-1, NIT-1; r2 NIT-B, NIT-C): beyond the writer pin's assignments: no `del`, no mutating call
    (bound, or unbound with a plan as an argument, e.g. `dict.update(plan, ...)`, a starred one too), no augmented
    write and no item write (a tuple target's too) through a plan or an alias of one (plain, annotated or chained),
    anywhere in guard.py but `_tier_write` (its one `_tier_plan` item write) and the build, which never touches the
    dicts it put in force after that. A plan is handed to another function only in `_PLAN_READERS`, in exactly the
    callee parameter the table names, which is held to the same rules."""
    bad, handed = _hidden_writes(ast.parse((REPO / "scanengine" / "guard.py").read_text()))
    assert bad == []
    assert handed == set(_PLAN_READERS)


_Y = {
    "Y1": "class G:\n    def f(self):\n        plan = self._tier_plan\n        plan |= {}\n",
    "Y2": "class G:\n    def f(self):\n        p: dict = self._tier_plan\n        p.clear()\n",
    "Y3": "class G:\n    def f(self):\n        plan = self._tier_plan\n        p = plan\n        p.update({})\n",
    "Y4": "class G:\n    def f(self):\n        plan = self._tier_plan\n        _, plan[1] = 0, plan[1]\n",
    "Y8": "class G:\n    def f(self):\n        plan = self._tier_plan\n        (lambda p: p.update({}))(*(plan,))\n",
    "Y9": ("class G:\n    def tier_plan_build(self):\n        index = {}\n        self._tier_reads = index\n"
           "        index.clear()\n"),
    "Y10": "class G:\n    def f(self):\n        idx = self._tier_index\n        idx[1] = 2\n",
}


@pytest.mark.parametrize("name", sorted(_Y))
def test_the_hidden_write_pin_sees_each_r2_form(name):
    """r2 NIT-B: each form the r2 probe left SURVIVED is now flagged (or handed on, which the pin refuses)."""
    bad, handed = _hidden_writes(ast.parse(_Y[name]))
    assert bad or handed, name


@pytest.mark.parametrize("src", [
    "class G:\n    def tier_record(self):\n        self._tier_devices(self._tier_moves, self._tier_plan)\n"
    "    def _tier_devices(self, plan, moves):\n        return 1\n",
    "class G:\n    def tier_record(self):\n        self._tier_devices(self._tier_plan, {})\n"
    "    def _tier_devices(self, devices, moves):\n        return 1\n"])
def test_the_reader_table_is_checked_against_the_callee(src):
    """r2 NIT-C: the table's parameter must be the callee's, and the plan must be handed in exactly that one."""
    bad, _ = _hidden_writes(ast.parse(src))
    assert bad


def test_a_promotion_never_writes_over_an_entry_that_changed_while_it_was_audited(g, wire, monkeypatch):
    """N1 (M46): defence in depth: whatever changed the entry between the MOVED line and the write (here leave_alone,
    with no cap or hold behind it), the promotion does not write over it."""
    build(g)
    wire["answers"][(RT, 80, "http")] = ok("http", title="EdgeOS")
    g.lightread(RT, 80, "http")
    g.lightread(RT, 8080, "http")
    real = g._audit

    def changing(rec):
        real(rec)
        if rec.get("result") == "MOVED":
            ips = next(k for k in g._tier_plan if RT in k)
            g._tier_plan[ips] = dataclasses.replace(g._tier_plan[ips], tier=LA, why="changed meanwhile")
    monkeypatch.setattr(g, "_audit", changing)
    g.lightread(RT, 22, "ssh")
    assert g.tier_of(RT) == LA and entry(g, RT)["why"] == "changed meanwhile"
