"""NEXT 343 T7a-1 (spec v6 §1.1, §1.3, §7 I1-I3, I6, I16, I18, I20; v6.1 §A.2, A.6, A.9, I-CEIL-1, -3, -5, -10, -14 at
build; T6 r2 spec note: the earning class; pen 3 Dec): the guard's own tier plan, on the real Guard.

- `TierSources` (frozen; no site rules field at all): the guard's own sources; never `hv_sources`, and `hv_on` stays
  `hv_sources is not None` (I18).
- The guard's own hypervisor record: every verdict of its own `hvread`, per device, kept across the widen (MF4);
  run.json is never read (I1).
- `tier_plan_build(exclude)`: refused (audited, no plan: every door refuses, every address leave_alone) unless this
  guard held the hand-off and then widened, with no widen before that hold, once; with tier sources whose built-in
  ruleset passes `tiers.check_ruleset` (I20). The set: `scope.auto_fragile` at build, minus site `scope.fragile`, minus
  `exclude`; a device with any address outside it is leave_alone; the decision is `tiers.decide` on the guard's own
  judgement; the ceiling (EMBEDDED_LIVE not True) holds a device whose signatures hold (A.2), why by class (A.9); an
  exception there: leave_alone "ceiling: internal error" (A.6). The light plan holds every read of every planned device
  not leave_alone (`tiers.read_plan`, full address tuple; a raise: that device leave_alone).
- Settings read fail-closed: mode not exactly one of the three words -> leave-alone; ot_light not exactly True -> False.
- The plan keeps the ONE earning class (`tiers.earning_class`); `tier_template_basis(ip)` is what T7b reads before any
  `entry_allowed` call, refused when the class and a known product disagree (pen 3 Dec).
Fakes only: no socket opens. Documentation addresses only."""
import ast
import ipaddress
import dataclasses
import json
from pathlib import Path

import pytest

from helpers import ECHO, make_scope
from scanengine import guard as guard_mod
from scanengine import tiers
from scanengine.grammar import Ctx, Grammar, Refused, target_ip
from scanengine.guard import Guard, HvSources, TierSources
from scanengine.hvread import Answer, Verdict
from test_autofragile import write_run

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "config" / "rules.yml"
STANDARD = __import__("scanengine.engagement", fromlist=["load_profiles"]).load_profiles(
    REPO / "config" / "profiles.yml")["standard"]
V = {"fortinet": "Fortinet, Inc.", "zyxel": "Zyxel Communications Corporation", "netgear": "NETGEAR",
     "tplink": "TP-LINK TECHNOLOGIES CO.,LTD.", "hikvision": "Hangzhou Hikvision Digital Technology Co.,Ltd.",
     "apc": "American Power Conversion Corp", "ubiquiti": "Ubiquiti Inc", "acme": "Acme Widgets Ltd",
     "grandstream": "Grandstream Networks, Inc.", "apple": "Apple, Inc.", "brother": "Brother Industries, LTD.",
     "dell": "Dell Inc.", "yealink": "Yealink(Xiamen) Network Technology Co.,Ltd.", "draytek": "DrayTek Corp."}
PFX = {k: f"0020{i:02X}" for i, k in enumerate(V)}


def mac(k, n):
    return f"{PFX[k][0:2]}:{PFX[k][2:4]}:{PFX[k][4:6]}:00:00:{n:02x}"


NET, ZYX, NGR, TPL, CAM, UPS, UBNT, PVE = (f"192.0.2.{n}" for n in (10, 11, 12, 13, 14, 15, 16, 17))
ESX, FPVE, GS, HIKP, MACB, K8S, OT, SITE = (f"192.0.2.{n}" for n in (18, 19, 20, 21, 22, 23, 24, 25))
PRN, BMC, PHONE, DRAY, BGP, TWO_A, TWO_B = (f"192.0.2.{n}" for n in (26, 27, 28, 29, 30, 40, 41))
DEVICES = [(NET, "fortinet", [22, 443]), (ZYX, "zyxel", [22]), (NGR, "netgear", [22]), (TPL, "tplink", [22, 80]),
           (CAM, "hikvision", [80, 554]), (UPS, "apc", [80, 554]), (UBNT, "ubiquiti", [22, 554]),
           (PVE, "acme", [22, 8006]), (ESX, "acme", [902, 443]), (FPVE, "fortinet", [22, 8006]),
           (GS, "grandstream", [554, 5060]), (HIKP, "hikvision", [80, 9100]), (MACB, "apple", [631]),
           (K8S, "acme", [22, 179, 6443]), (OT, "acme", [22, 502]), (SITE, "fortinet", [22]),
           (PRN, "brother", [80, 9100]), (BMC, "dell", [22, 443]), (PHONE, "yealink", [80, 5060]),
           (DRAY, "draytek", [22, 443]), (BGP, None, [22, 179])]
AUTO = frozenset(ip for ip, _, _ in DEVICES if ip != K8S) | {TWO_A, TWO_B}
INF, EMB, TF, LA = tiers.INFRASTRUCTURE, tiers.EMBEDDED, tiers.TRULY_FRAGILE, tiers.LEAVE_ALONE
EXPECT = {NET: INF, ZYX: INF, NGR: INF, TPL: TF, CAM: LA, UPS: LA, UBNT: LA, PVE: TF, ESX: TF, FPVE: INF, GS: LA,
          HIKP: LA, MACB: TF, OT: LA, SITE: LA, PRN: LA, BMC: LA, PHONE: LA, DRAY: INF, BGP: TF, TWO_A: INF, TWO_B: INF}
HELD = {CAM: "camera", UPS: "camera", UBNT: "camera", PRN: "printer", BMC: "bmc", PHONE: "voip"}
CONFIRMED = Verdict("confirmed", "about", {"status": 200}, {"name": "Proxmox VE"})
ANSWER = Answer(error=None, version=11, status=200, reason="OK", headers=(("Server", "pve-api-daemon/3.0"),),
                body=b"{}", cert_der=b"", bytes_read=100, writes=1)


def write_world(tmp_path):
    run = tmp_path / "run"
    run.mkdir(parents=True, exist_ok=True)
    hosts = [{"ip": ip, "family": "unix-like", **({"mac": mac(k, i + 1)} if k else {})}
             for i, (ip, k, _) in enumerate(DEVICES)]
    hosts += [{"ip": TWO_A, "family": "unix-like", "mac": mac("fortinet", 0x40)},
              {"ip": TWO_B, "family": "unix-like", "mac": mac("fortinet", 0x40)}]
    ports = {ip: ps for ip, _, ps in DEVICES} | {TWO_A: [22], TWO_B: [22]}
    write_run(run, hosts, ports)
    csv = tmp_path / "oui.csv"
    csv.write_text("Registry,Assignment,Organization Name\n" + "".join(f'MA-L,{PFX[k]},"{v}"\n' for k, v in V.items()))
    return run, csv


def sources(tmp_path, **over):
    _, csv = write_world(tmp_path)
    kw = dict(rules=RULES, oui=csv, profile=STANDARD, ports_extra=(), mode="slow-deep", fragile_deep=(), ot_light=False)
    return TierSources(**(kw | over))


def make_guard(tmp_path, *, hv=False, site_rules=None, tier=True, **over):
    run, csv = write_world(tmp_path)
    scope = make_scope(["192.0.2.0/24"], fragile=[f"{SITE}/32"])
    hvs = HvSources(rules=RULES, site_rules=site_rules, oui=csv, profile=STANDARD, ports_extra=()) if hv else None
    return Guard(Ctx(scope, run, tmp_path / "tpl"), tmp_path / "audit.jsonl", {"echoer": ECHO},
                 {"echoer": Grammar(positional=target_ip)}, hv_sources=hvs,
                 tier_sources=sources(tmp_path, **over) if tier else None)


@pytest.fixture
def g(tmp_path):
    return make_guard(tmp_path)


def audit(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]


def handed(g, auto=AUTO, exclude=frozenset()):
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(auto))
    return g.tier_plan_build(exclude=exclude)


def by_ip(record):
    return {ip: d for d in record["devices"] for ip in d["ips"]}


# --- the sources (MF1, I18) ------------------------------------------------------------------------------------------------
def test_tier_sources_hold_no_site_rules_and_are_frozen(tmp_path):
    assert [f.name for f in dataclasses.fields(TierSources)] == [
        "rules", "oui", "profile", "ports_extra", "mode", "fragile_deep", "ot_light"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        sources(tmp_path).mode = "light-only"


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
@pytest.mark.parametrize("extras", [(), (8443,)], ids=["no-extra", "site-extra"])
def test_the_tier_plan_strips_exactly_what_classify_strips(tmp_path, monkeypatch, naabu, extras):
    """FIX 1 / NEXT 347: the plan judges each device without every port the extra calls may send, the Kubernetes
    NodePort range included where that call can run (naabu), so a NodePort never takes a mark away here either."""
    from scanengine import autofragile, rules
    seen = []
    real = autofragile.judged_device_records

    def spy(*a, **kw):
        seen.append(sorted(kw["extra_only"]))
        return real(*a, **kw)
    monkeypatch.setattr(autofragile, "judged_device_records", spy)
    run, _ = write_world(tmp_path)
    tools = {"echoer": ECHO} | ({"naabu": ECHO} if naabu else {})
    g = Guard(Ctx(make_scope(["192.0.2.0/24"], fragile=[f"{SITE}/32"]), run, tmp_path / "tpl"),
              tmp_path / "audit.jsonl", tools, {"echoer": Grammar(positional=target_ip)},
              tier_sources=sources(tmp_path, ports_extra=extras))
    handed(g)
    want = sorted(autofragile.classify_strip_ports(STANDARD, extras, rules.load_layers(RULES, None), naabu))
    assert seen == [want]
    assert (30080 in want) is naabu


def test_tier_sources_never_turn_the_hypervisor_read_on(tmp_path):
    g = make_guard(tmp_path)
    assert g.hv_on is False
    g.hold_handoff()
    with pytest.raises(Refused):
        g.hv_plan()


def test_a_site_role_in_the_hypervisor_sources_never_raises_a_tier(tmp_path):
    site = tmp_path / "site-rules.yml"
    site.write_text("roles:\n  - role: network-device\n    when: { vendor_regex: '(?i)tp-link', ports_any: [22] }\n")
    g = make_guard(tmp_path, hv=True, site_rules=site)
    assert by_ip(handed(g))[TPL]["tier"] == TF


# --- when a build may run (I20) --------------------------------------------------------------------------------------------
def _never_held(g):
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))


def _held_not_widened(g):
    g.hold_handoff()


def _widened_before_the_hold(g):          # a resume: _apply_recorded's widen comes first
    g.widen_scope(g.ctx.scope.with_auto_fragile({NET}))
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))


def _refused_widen_after_the_hold(g):
    g.hold_handoff()
    with pytest.raises(Refused):
        g.widen_scope(make_scope(["198.51.100.0/24"]))


def _built_once_already(g):
    handed(g)


@pytest.mark.parametrize("before", [_never_held, _held_not_widened, _widened_before_the_hold,
                                    _refused_widen_after_the_hold, _built_once_already])
def test_a_build_is_refused_out_of_its_one_place(g, tmp_path, before):
    before(g)
    with pytest.raises(Refused):
        g.tier_plan_build()
    assert any(r.get("tool") == guard_mod.TIERPLAN and r["result"] == "REFUSED" for r in audit(tmp_path))
    if before is not _built_once_already:
        assert g._light_plan is None and "error" in g.tier_record()
        assert all(g.tier_of(ip) == LA for ip in AUTO)


def test_a_build_while_the_hand_off_is_held_again_is_refused(g):
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    g.hold_handoff()
    with pytest.raises(Refused):
        g.tier_plan_build()


def test_no_tier_sources_no_plan(tmp_path):
    g = make_guard(tmp_path, tier=False)
    with pytest.raises(Refused):
        handed(g)
    assert g._light_plan is None and "error" in g.tier_record()


@pytest.mark.parametrize("over", [{"rules": Path("/nonexistent/rules.yml")}, {"oui": Path("/nonexistent/oui.csv")}])
def test_unreadable_sources_no_plan(tmp_path, over):
    g = make_guard(tmp_path, **over)
    with pytest.raises(Refused):
        handed(g)
    assert g._light_plan is None and "error" in g.tier_record()


def test_a_ruleset_tiers_cannot_judge_with_no_plan(tmp_path, monkeypatch):
    def bad(ruleset):
        raise tiers.TierError("the built-in ruleset has errors")
    monkeypatch.setattr(tiers, "check_ruleset", bad)
    g = make_guard(tmp_path)
    with pytest.raises(Refused):
        handed(g)
    assert g._light_plan is None


def test_no_record_before_a_build(g):
    assert g.tier_record() == {"error": "no tier plan was built"} and g.tier_of(NET) == LA


# --- the plan (I16, I6, I-CEIL-1, -3, -5, -14) ------------------------------------------------------------------------------
def test_each_device_gets_the_guards_own_tier(g, tmp_path):
    rec = handed(g)
    got = {ip: d["tier"] for ip, d in by_ip(rec).items()}
    assert got == EXPECT
    assert K8S not in got                                   # not fragile: no plan entry at all
    assert all(g.tier_of(ip) == t for ip, t in EXPECT.items())
    assert g.tier_of(K8S) == LA and g.tier_record() == rec
    line = [r for r in audit(tmp_path) if r.get("tool") == guard_mod.TIERPLAN]
    assert [r["result"] for r in line] == ["PLANNED"] and line[0]["devices"] == rec["devices"]


def test_the_record_carries_tier_why_held_rule_and_earned(g):
    d = by_ip(handed(g))
    assert set(d[NET]) == {"ips", "tier", "why", "held", "rule", "earned", "moves"}       # T7a-2: + moves
    assert d[NET]["moves"] == []
    assert (d[NET]["earned"], d[NET]["held"], d[NET]["rule"]) == ("network", None, 3)
    assert d[TWO_A]["ips"] == [TWO_A, TWO_B]
    assert d[TPL]["earned"] is None and d[OT]["earned"] is None


@pytest.mark.parametrize("ip, cls", sorted(HELD.items()))
def test_a_held_device_is_left_alone_with_its_class_words(g, ip, cls):
    d = by_ip(handed(g))[ip]
    assert (d["tier"], d["held"], d["why"], d["earned"]) == (LA, cls, tiers.HOLD_WHY[cls], None)


@pytest.mark.parametrize("ip", [GS, HIKP])
def test_a_device_held_by_two_classes_is_left_alone_and_earns_nothing(g, ip):
    d = by_ip(handed(g))[ip]
    assert d["tier"] == LA and d["held"] is not None and d["earned"] is None


def test_the_hold_is_the_ceilings(g, monkeypatch):
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", True)
    d = by_ip(handed(g))
    assert (d[CAM]["tier"], d[CAM]["held"], d[CAM]["earned"]) == (EMB, None, "camera")
    assert d[UPS]["tier"] == TF and d[GS]["earned"] is None


@pytest.mark.parametrize("live", [1, "True", None, object()])
def test_anything_but_the_object_true_holds(g, monkeypatch, live):
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", live)
    assert by_ip(handed(g))[CAM]["tier"] == LA


def test_a_hold_that_raises_leaves_the_device_alone(g, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(tiers, "embedded_hold", boom)
    d = by_ip(handed(g))
    assert all(x["tier"] == LA and x["why"] == "ceiling: internal error" for x in d.values())
    assert g._light_plan == {}


# --- the guard's own hypervisor record (MF4, I1, I6) --------------------------------------------------------------------------
def _read_pve(g, monkeypatch, verdict):
    monkeypatch.setattr(guard_mod.hvwire, "exchange", lambda ip, port, request, **kw: ANSWER)
    monkeypatch.setattr(guard_mod.hvread, "judge", lambda kind, answer, sigs: verdict)
    g.hold_handoff()
    assert {d.ips for d in g.hv_plan()} >= {(PVE,)}
    g.hvread(PVE, 8006, "proxmox")
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    return by_ip(g.tier_plan_build())


def test_its_own_confirmed_read_earns_the_hypervisor_tier_and_class(tmp_path, monkeypatch):
    d = _read_pve(make_guard(tmp_path, hv=True), monkeypatch, CONFIRMED)
    assert (d[PVE]["tier"], d[PVE]["earned"]) == (INF, "hypervisor")
    assert d[ESX]["tier"] == TF                              # never read: nothing earned


def test_a_read_that_did_not_confirm_earns_nothing(tmp_path, monkeypatch):
    d = _read_pve(make_guard(tmp_path, hv=True), monkeypatch, Verdict("kept", "no-answer"))
    assert d[PVE]["tier"] == TF


def test_run_json_is_never_read(g):
    (g.ctx.run_dir / "run.json").write_text(json.dumps({
        "hypervisor": {PVE: {"verdict": "confirmed", "kinds": ["proxmox"], "device": [PVE]}},
        "fragile_tiers": {"devices": [{"ips": [TPL], "tier": INF, "why": "x", "held": None, "rule": 3,
                                       "earned": "network"}]}}))
    d = by_ip(handed(g))
    assert d[PVE]["tier"] == TF and d[TPL]["tier"] == TF


# --- the address set (MF3, I2) --------------------------------------------------------------------------------------------------
def test_the_exclude_set_only_leaves_alone(g):
    d = by_ip(handed(g, exclude=frozenset({NET, TPL})))
    assert d[NET]["tier"] == LA and d[TPL]["tier"] == LA and "exclude" in d[NET]["why"]
    assert d[ZYX]["tier"] == INF


def test_a_site_fragile_address_is_left_alone(g):
    d = by_ip(handed(g))[SITE]
    assert d["tier"] == LA and "scope.fragile" in d["why"]


def test_an_address_outside_the_set_gets_no_entry_and_its_device_stays_alone(g):
    d = by_ip(handed(g, auto=AUTO - {ZYX, TWO_B}))
    assert ZYX not in d and g.tier_of(ZYX) == LA
    assert d[TWO_A]["tier"] == LA and "outside" in d[TWO_A]["why"]


def test_an_address_the_judgement_gives_no_signature_is_left_alone(g):
    d = by_ip(handed(g, auto=AUTO | {K8S}))
    assert d[K8S]["tier"] == LA


def test_an_address_added_after_the_build_stays_alone_and_unplanned(g):
    handed(g, auto=AUTO - {NGR})
    g.widen_scope(g.ctx.scope.with_auto_fragile({NGR}))     # e.g. the versions backstop re-adds it
    assert g.tier_of(NGR) == LA
    assert not any(ip == NGR for ip, _, _ in g._light_plan)


# --- the light plan (NEXT 426) ----------------------------------------------------------------------------------------------------
def test_the_light_plan_holds_every_read_of_each_planned_device_and_nothing_else(g):
    rec = handed(g)
    ports = json.loads((g.ctx.run_dir / "ports.json").read_text())
    rs = __import__("scanengine.rules", fromlist=["load"]).load(RULES)
    want = {}
    for d in rec["devices"]:
        if d["tier"] == LA:
            continue
        reads = tiers.read_plan({ip: ports[ip] for ip in d["ips"]}, rs)
        for r in reads:
            want[r] = (tuple(d["ips"]), d["tier"], reads)
    got = {k: (v.ips, v.tier, v.reads) for k, v in g._light_plan.items()}
    assert got == want and want
    assert all(type(v) is guard_mod.LightDevice for v in g._light_plan.values())
    assert g._light_plan[(TWO_B, 22, "ssh")].ips == (TWO_A, TWO_B)


def test_a_read_plan_that_raises_leaves_only_that_device_alone(g, monkeypatch):
    real = tiers.read_plan

    def picky(device_ports, ruleset):
        if NET in device_ports:
            raise tiers.TierError("x")
        return real(device_ports, ruleset)
    monkeypatch.setattr(tiers, "read_plan", picky)
    d = by_ip(handed(g))
    assert d[NET]["tier"] == LA and d[ZYX]["tier"] == INF
    assert d[NET]["earned"] is None and "light-read plan" in d[NET]["why"]       # r0 S4 MJ


def test_shadow_mode_still_refuses_every_light_read(g, monkeypatch):
    handed(g)
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)          # on since T11: shadow mode is tested by patching it off
    with pytest.raises(Refused, match="shadow"):
        g.lightread(NET, 22, "ssh")


def test_a_str_subclass_read_kind_is_refused(g, monkeypatch):
    handed(g)
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)

    class Kind(str):
        pass
    with pytest.raises(Refused, match="not a light read"):
        g.lightread(NET, 22, Kind("ssh"))


# --- settings, read fail-closed (J4) ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", ["leave-alone", "LEAVE-ALONE", "slow deep", None, 3, ""])
def test_a_mode_that_is_not_exactly_one_of_the_words_leaves_everything_alone(tmp_path, mode):
    d = by_ip(handed(make_guard(tmp_path, mode=mode)))
    assert {x["tier"] for x in d.values()} == {LA}


def test_light_only_caps_at_truly_fragile(tmp_path):
    d = by_ip(handed(make_guard(tmp_path, mode="light-only")))
    assert d[NET]["tier"] == TF and d[TPL]["tier"] == TF and d[CAM]["tier"] == LA


@pytest.mark.parametrize("ot, want", [(True, TF), (False, LA), ("yes", LA), (1, LA), (None, LA)])
def test_ot_light_counts_only_as_exactly_true(tmp_path, ot, want):
    assert by_ip(handed(make_guard(tmp_path, ot_light=ot)))[OT]["tier"] == want


# --- what T7b reads before any entry_allowed call (pen 3 Dec) ------------------------------------------------------------------
def read_all_clean(g, ip, monkeypatch):
    """T7a-2 (pen Q3): the basis waits for every planned read of the device; each read here answers clean."""
    from scanengine.lightwire import LightAnswer
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    monkeypatch.setattr(guard_mod.lightwire, "tls_ready", lambda: True)
    monkeypatch.setattr(guard_mod, "_light_wait", lambda event, seconds: event.is_set())
    monkeypatch.setattr(guard_mod.lightwire, "read",
                        lambda ip, port, kind, **kw: LightAnswer(kind=kind, error=None, answered=True))
    for ip_, port, kind in sorted((k for k in g._light_plan if k[0] == ip),
                                  key=lambda k: (k[1], ["ssh", "tls", "http"].index(k[2]))):
        g.lightread(ip_, port, kind)


def tried(g, ip):
    """T7a-2 (pen Q3): mark every planned read of `ip`'s device tried, so the basis reaches its own checks."""
    key = next(k for k in g._tier_plan if ip in k)
    g._light_tried.update(k for k in g._light_plan if k[0] in key)


def test_the_template_basis_of_a_planned_device(g, monkeypatch):
    handed(g)
    read_all_clean(g, NET, monkeypatch)
    assert g.tier_template_basis(NET) == (INF, "Fortinet, Inc.", (), "network")


@pytest.mark.parametrize("ip", [TPL, CAM, OT, K8S, "198.51.100.9", "192.0.2.010", None])
def test_no_template_basis_off_the_template_tiers(g, ip):
    handed(g)
    with pytest.raises(Refused):
        g.tier_template_basis(ip)


def test_no_template_basis_without_a_plan(g):
    with pytest.raises(Refused):
        g.tier_template_basis(NET)


def test_no_template_basis_for_an_infrastructure_device_with_no_earning_class(tmp_path, monkeypatch):
    g = make_guard(tmp_path)
    handed(g)
    key = next(k for k in g._tier_plan if NET in k)
    g._tier_plan[key] = dataclasses.replace(g._tier_plan[key], earned=None)
    tried(g, NET)
    with pytest.raises(Refused, match="no one earning class"):
        g.tier_template_basis(NET)


@pytest.mark.parametrize("ip, earned, products, live", [
    (CAM, "printer", ("cam-hikvision-server",), True),      # the pen's pin: a camera product known, earned printer
    (NET, "network", ("hv-esxi",), False),
    (NET, "hypervisor", ("net-fortigate",), False),
])
def test_a_class_and_a_known_product_that_disagree_are_refused_before_any_entry_allowed(tmp_path, monkeypatch, ip,
                                                                                       earned, products, live):
    monkeypatch.setattr(tiers, "EMBEDDED_LIVE", live)
    calls = []
    monkeypatch.setattr(tiers, "entry_allowed", lambda *a, **k: calls.append(a) or True)
    g = make_guard(tmp_path)
    handed(g)
    key = next(k for k in g._tier_plan if ip in k)
    g._tier_plan[key] = dataclasses.replace(g._tier_plan[key], earned=earned, product_ids=products)
    tried(g, ip)
    with pytest.raises(Refused, match="earn"):
        g.tier_template_basis(ip)
    assert calls == []


# --- pins (NEXT 426) ------------------------------------------------------------------------------------------------------------
def _assigning_functions(tree, attr):
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(fn):
            targets = node.targets if isinstance(node, ast.Assign) else (
                [node.target] if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else [])
            if any(isinstance(n, ast.Attribute) and n.attr == attr for t in targets for n in ast.walk(t)):
                out.append(fn.name)
    return out


@pytest.mark.parametrize("attr, writers", [("_light_plan", ["__init__", "tier_plan_build"]),
                                           ("_tier_plan", ["__init__", "_tier_write", "tier_plan_build"]),
                                           ("_tier_reads", ["__init__", "tier_plan_build"]),
                                           ("_tier_index", ["__init__", "tier_plan_build"])])
def test_only_init_and_the_build_assign_the_plans(attr, writers):
    """NEXT 426; T7a-2 (pen pin 3): the light plan is never reassigned after the build; a tier-plan entry changes only
    through the one write path (`_tier_write`: mode cap, cap_tiers, ceiling last)."""
    tree = ast.parse((REPO / "scanengine" / "guard.py").read_text())
    assert sorted(set(_assigning_functions(tree, attr))) == writers
    for f in [*(REPO / "scanengine").rglob("*.py"), *(REPO / "app").rglob("*.py")]:
        text = f.read_text()
        assert f'"{attr}"' not in text and f"'{attr}'" not in text, f
        if f.name != "guard.py":
            assert attr not in text, f


# --- r0 builder mutants (briefs/next343-t7a1-mutants-0e76bb49.txt) ---------------------------------------------------------
def test_sources_of_another_type_are_refused_and_audited(tmp_path):
    """Mutant B06: the hypervisor sources (or anything not TierSources) never feed the tier plan."""
    run, csv = write_world(tmp_path)
    for odd in (HvSources(rules=RULES, site_rules=None, oui=csv, profile=STANDARD, ports_extra=()), {"rules": RULES}, "x"):
        g = make_guard(tmp_path / str(id(odd)))
        g.tier_sources = odd
        with pytest.raises(Refused, match="no tier sources"):
            handed(g)
        assert g._light_plan is None and "error" in g.tier_record()


def test_a_device_with_no_signature_says_so(g):
    """Mutant C04."""
    d = by_ip(handed(g, auto=AUTO | {K8S}))[K8S]
    assert d["tier"] == LA and "no signature" in d["why"]


def test_a_set_address_on_no_device_is_recorded_left_alone(g):
    """Mutant C11: an address of the set that no judged device holds (not in hosts.json at all)."""
    d = by_ip(handed(g, auto=AUTO | {"192.0.2.99"}))["192.0.2.99"]
    assert d["tier"] == LA and "no device" in d["why"] and d["earned"] is None


def test_a_decided_embedded_tier_is_held_even_when_no_signature_holds(g, monkeypatch):
    """Mutant D04: the third bullet of A.2 (the result is embedded) holds on its own."""
    monkeypatch.setattr(tiers, "embedded_hold", lambda *a, **k: None)
    d = by_ip(handed(g))[CAM]
    assert (d["tier"], d["held"], d["why"]) == (LA, "embedded", tiers.HOLD_WHY["embedded"])


def test_an_embedded_entry_gets_no_basis_while_the_ceiling_holds_even_unheld(g):
    """Mutant E05: the second wall behind the plan (A.4)."""
    handed(g)
    key = next(k for k in g._tier_plan if CAM in k)
    g._tier_plan[key] = dataclasses.replace(g._tier_plan[key], tier=EMB, held=None, earned="camera")
    with pytest.raises(Refused, match="embedded checks not switched on yet"):
        g.tier_template_basis(CAM)


def test_a_truly_fragile_device_is_refused_by_its_tier(g):
    """Mutant E06: the refusal names the tier (it never reaches the agreement check)."""
    handed(g)
    tried(g, TPL)
    with pytest.raises(Refused, match="truly_fragile: no tier template"):
        g.tier_template_basis(TPL)


def test_the_widen_after_the_hold_is_its_own_wall(g):
    """Mutant B03: held, never widened, the hand-off flag cleared some other way: still no plan."""
    g.hold_handoff()
    g._handoff = False                       # no code path does this today; the build must not rest on it alone
    with pytest.raises(Refused, match="held the hand-off and then widened"):
        g.tier_plan_build(exclude=frozenset())
    assert g._tier_plan is None and g._light_plan is None


def test_a_refused_widen_after_the_hold_is_not_a_widen(g):
    """Mutant B05: only a widen that took effect counts."""
    g.hold_handoff()
    with pytest.raises(Refused):
        g.widen_scope(make_scope(["198.51.100.0/24"]))
    g._handoff = False
    with pytest.raises(Refused, match="held the hand-off and then widened"):
        g.tier_plan_build(exclude=frozenset())
    assert g._tier_plan is None



@pytest.mark.parametrize("src", ["class G:\n    def f(self):\n        self._tier_plan, x = {}, 1\n",
                                 "class G:\n    def f(self):\n        (self._tier_plan, self.y) = ({}, 2)\n"])
def test_the_write_pin_sees_a_tuple_target(src):
    """r0 S4 MG."""
    assert _assigning_functions(ast.parse(src), "_tier_plan") == ["f"]


# --- r0 safety review (reviews-verbatim/next343-t7a1-r0-safety-0e76bb49.md) --------------------------------------------------
@pytest.mark.parametrize("exclude", [str(NET), {ipaddress.IPv4Address(NET)}, None, {NET: 1}, [NET, 7], b"x",
                                     {"192.0.2.010"}, {" " + NET}, {NET + "/32"}, {"192.0.2.0/24"}, {NET + "\n"}])
def test_an_exclude_set_not_of_address_strings_refuses_the_build(g, exclude):
    """S1: exclude only narrows; anything it cannot read refuses the whole plan (audited)."""
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    with pytest.raises(Refused, match="exclude"):
        g.tier_plan_build(exclude=exclude)
    assert g._tier_plan is None and g._light_plan is None and g.tier_of(NET) == LA
    assert "exclude" in g.tier_record()["error"]


@pytest.mark.parametrize("exclude", [[NET], (NET,), {NET}, frozenset({NET})])
def test_an_exclude_collection_of_strings_narrows(g, exclude):
    d = by_ip(handed(g, exclude=exclude))
    assert d[NET]["tier"] == LA and "exclude" in d[NET]["why"] and d[ZYX]["tier"] == INF


def test_a_second_widen_after_the_hand_off_refuses_the_build(g):
    """S2: the backstop's shape (a later widen adds an address with no hold)."""
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO - {NET}))
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    with pytest.raises(Refused, match="once each"):
        g.tier_plan_build(exclude=frozenset())
    assert g._tier_plan is None and g._light_plan is None


def test_hold_widen_hold_widen_refuses_the_build(g):
    """S2."""
    for _ in range(2):
        g.hold_handoff()
        g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    with pytest.raises(Refused, match="once each"):
        g.tier_plan_build(exclude=frozenset())


def test_a_refused_widen_after_the_hand_off_does_not_count(g):
    """S2: a widen that took no effect is not a widen; the plan builds."""
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    with pytest.raises(Refused):
        g.widen_scope(make_scope(["198.51.100.0/24"]))
    assert by_ip(g.tier_plan_build(exclude=frozenset()))[NET]["tier"] == INF


def test_a_refused_widen_before_the_hold_still_bars_the_plan(g):
    """S4 MB: any widen TRIED before the hold."""
    with pytest.raises(Refused):
        g.widen_scope(make_scope(["198.51.100.0/24"]))
    with pytest.raises(Refused, match="widened before the hand-off"):
        handed(g)


def test_the_plan_is_in_force_only_after_its_planned_line(g, monkeypatch):
    """S3: if the PLANNED line cannot be written there is no plan (and run.json's error is the truth)."""
    real = g._audit

    def fail_planned(entry):
        if entry.get("result") == "PLANNED":
            raise OSError("disk full")
        return real(entry)
    monkeypatch.setattr(g, "_audit", fail_planned)
    with pytest.raises(Refused, match="audit line"):
        handed(g)
    assert g._tier_plan is None and g._light_plan is None and g.tier_of(NET) == LA
    assert "audit line" in g.tier_record()["error"]
    assert [x["result"] for x in audit(g.audit_path.parent) if x.get("tool") == guard_mod.TIERPLAN] == ["REFUSED"]


def test_a_planned_line_comes_before_the_plan(g, monkeypatch):
    """S3: when the PLANNED line is written the plan is not yet in force."""
    real = g._audit
    seen = []

    def watch(entry):
        if entry.get("result") == "PLANNED":
            seen.append(g._tier_plan)
        return real(entry)
    monkeypatch.setattr(g, "_audit", watch)
    handed(g)
    assert seen == [None] and g._tier_plan is not None


def test_a_denied_address_in_the_set_is_left_alone(g):
    """S4 MA: the scope's deny wins over the auto set."""
    sc = g.ctx.scope
    g.ctx = dataclasses.replace(g.ctx, scope=make_scope(["192.0.2.0/24"], deny=[f"{NET}/32"], fragile=[f"{SITE}/32"]))
    assert sc.fragile == g.ctx.scope.fragile
    d = by_ip(handed(g))
    assert d[NET]["tier"] == LA and "does not allow" in d[NET]["why"] and d[ZYX]["tier"] == INF
    assert not [k for k in g._light_plan if k[0] == NET]


def test_a_device_judging_error_refuses_the_build_audited(g, monkeypatch):
    """N1: a TierError from decide is an audited refusal, and the record says why."""
    def boom(*a, **k):
        raise tiers.TierError("bad device")
    monkeypatch.setattr(tiers, "decide", boom)
    with pytest.raises(Refused, match="could not be judged"):
        handed(g)
    assert "could not be judged" in g.tier_record()["error"] and g._light_plan is None


def test_a_held_class_keeps_a_forced_reason(g):
    """N2: an excluded camera stays held, and its why names the exclusion."""
    d = by_ip(handed(g, exclude=frozenset({CAM})))[CAM]
    assert (d["tier"], d["held"]) == (LA, "camera") and "exclude" in d["why"]



def test_a_second_hold_before_the_widen_refuses_the_build(g):
    """r1 N1: hold, hold, widen: only the hold count refuses it."""
    g.hold_handoff()
    g.hold_handoff()
    g.widen_scope(g.ctx.scope.with_auto_fragile(AUTO))
    with pytest.raises(Refused, match="once each"):
        g.tier_plan_build(exclude=frozenset())
    assert g._tier_plan is None


def test_both_tier_plan_audit_lines_failing_leaves_no_plan(g, monkeypatch):
    """r1 N2: the PLANNED write and then the REFUSED write fail: the error propagates, there is no plan."""
    real = g._audit

    def fail(entry):
        if entry.get("tool") == guard_mod.TIERPLAN:
            raise OSError("disk full")
        return real(entry)
    monkeypatch.setattr(g, "_audit", fail)
    with pytest.raises(OSError):
        handed(g)
    assert g._tier_plan is None and g._light_plan is None and g.tier_of(NET) == LA
    assert "audit line" in g.tier_record()["error"]
