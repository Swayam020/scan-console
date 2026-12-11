"""hv5e rebased onto FIX 1 + FIX 2 (briefs/hv5e-rebase-plan.md §3, §6, §7; the pen's rulings, 30 Nov).

§3: the guard's hypervisor plan judges with FIX 1's two views, the same `extra_only` the pipeline's classify gets, which
it computes itself from its own sources (HvSources gains the run's profile and the site's extra ports, both required).
A device that a stripped view also marks as something else (a maker's BMC) is never a hypervisor-only read candidate,
unless no listed or bare view marks it (418 form F: the own-signature view runs only then).
§6 (S1): version_not_exact leaves out a (device, port, tcp) that carries VMSA rows: no "not matched" note beside them.
§7 (R4 Q4): run.json `hypervisor_signatures`, the built-in hypervisor signatures the hand-off judged with, written
once from the ruleset it loaded, read on or off; schema 1.6. Synthetic data only (RFC 5737, 00:00:5e:00:53:xx MACs,
CVE-2099-*, builds 99000xxx). UNKNOWN-ENV-30N: several makers' OUIs, every profile, naabu on and off.
"""
import dataclasses
import inspect
import json
import re
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

import test_autofragile as ta
import test_ports_site_fragile as tp
from helpers import FakeGuard, make_ctx, make_scope, tool_infos
from node_timeout import NODE_TIMEOUT
from scanengine import autofragile, cli, hvread, pipeline, rules, vulns
from scanengine.guard import Ctx, Guard, HvSources
from scanengine.run import RUN_SCHEMA, RunState, StageState
from scanengine.vulnkb import vmsa
from test_hvcheck_fixround import OffGuard
from test_hvcheck_step3_handoff import runs
from test_hvcheck_step5e import BUILDS, U1, U2, write as write_vmsa
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

ROOT = Path(__file__).resolve().parents[1]
CONFIG_RULES = ROOT / "config" / "rules.yml"
PROFILES = tp.PROFILES
ESXI = "192.0.2.20"          # hypervisor ports only: a read candidate
BMC = "192.0.2.21"           # a Dell NIC with ESXi's ports and 22: the stripped view also marks it bmc-maker
SCOPE = make_scope(["192.0.2.0/24"])
EXPECTED_SIGS = {"hypervisor-esxi-auth": {"ports_all": [902, 443]}, "hypervisor-esxi-slp": {"ports_all": [427, 443]},
                 "hypervisor-vcenter": {"ports_any": [5480]}, "hypervisor-proxmox": {"ports_any": [8006]}}


def oui_csv(tmp_path):
    csv = tmp_path / "oui.csv"
    if not csv.exists():
        csv.write_text("Registry,Assignment,Organization Name\n" + "".join(f'MA-L,{k},"{v}"\n' for k, v in ta.OUI.items()))
    return csv


def sources(tmp_path, profile, ports_extra=()):
    return HvSources(rules=CONFIG_RULES, site_rules=None, oui=oui_csv(tmp_path), profile=profile,
                     ports_extra=tuple(ports_extra))


def bmc_run(tmp_path):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    ta.write_run(run, [{"ip": ESXI, "family": "unix-like"}, {"ip": BMC, "mac": ta.mac("dell"), "family": "unix-like"}],
                 {ESXI: [902, 443], BMC: [22, 443, 902]})
    return run


def guard_for(tmp_path, run, profile, naabu, ports_extra=()):
    tools = {"nmap": "/bin/true", **({"naabu": "/bin/true"} if naabu else {})}
    return Guard(Ctx(SCOPE, run, tmp_path / "tpl"), tmp_path / "audit.jsonl", tools,
                 hv_sources=sources(tmp_path, profile, ports_extra))


def plan_ips(g):
    g.hold_handoff()
    return {ip for d in g.hv_plan() for ip in d.ips}


# --- §3: the guard's plan judges as classify does ----------------------------------------------------------------------

def test_hv_sources_needs_the_profile_and_the_site_extras():
    with pytest.raises(TypeError):
        HvSources(rules=CONFIG_RULES, site_rules=None, oui=CONFIG_RULES)
    with pytest.raises(TypeError):
        HvSources(rules=CONFIG_RULES, site_rules=None, oui=CONFIG_RULES, profile={})


def test_judged_devices_needs_extra_only(tmp_path):
    run = bmc_run(tmp_path)
    with pytest.raises(TypeError):
        autofragile.judged_devices(run, ta.OUI, SCOPE, ta.RULES)


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_a_bmc_that_the_stripped_view_marks_is_never_a_read_candidate(tmp_path, naabu):
    """quick lists 902 only through the signature extra call: without it the Dell NIC is [22, 443], a BMC. Judged on
    the listing alone it was hypervisor-only, so the guard would have read a maker's BMC."""
    run = bmc_run(tmp_path)
    got = plan_ips(guard_for(tmp_path, run, PROFILES["quick"], naabu))
    assert ESXI in got and BMC not in got, got
    only = autofragile.extra_ports(PROFILES["quick"], (), rules.load_layers(CONFIG_RULES, None), naabu)
    entry = dict(autofragile.judged_devices(run, ta.OUI, SCOPE, rules.load_layers(CONFIG_RULES, None),
                                            extra_only=only))[(BMC,)]
    assert entry["signatures"] == ["hypervisor-esxi-auth", "bmc-maker"], entry
    assert entry["signature"] == "hypervisor-esxi-auth"          # FIX 1: the order still names the first hit


PAIR_A, PAIR_B = "192.0.2.40", "192.0.2.41"


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_a_shared_mac_dell_pair_on_esxi_ports_is_fragile_and_never_planned_under_standard(tmp_path, naabu):
    """Review b31f366f SHOULD: the case the hvcheck fixtures moved off (a8025768). Two addresses with one Dell MAC, each on
    [902, 443]: the stripped view drops both signature ports, so bmc-maker's ports_only holds; the device is fragile on
    hypervisor-esxi-auth + bmc-maker and the guard never plans it, while a plain ESXi on the same run is planned."""
    run = tmp_path / "run"
    run.mkdir()
    ta.write_run(run, [{"ip": ESXI, "family": "unix-like"},
                       {"ip": PAIR_A, "mac": ta.mac("dell", 2), "family": "unix-like"},
                       {"ip": PAIR_B, "mac": ta.mac("dell", 2), "family": "unix-like"}],
                 {ESXI: [902, 443], PAIR_A: [902, 443], PAIR_B: [902, 443]})
    got = plan_ips(guard_for(tmp_path, run, PROFILES["standard"], naabu))
    assert ESXI in got and not got & {PAIR_A, PAIR_B}, got
    ruleset = rules.load_layers(CONFIG_RULES, None)
    only = autofragile.classify_strip_ports(PROFILES["standard"], (), ruleset, naabu)
    judged = dict(autofragile.judged_devices(run, ta.OUI, SCOPE, ruleset, extra_only=only))
    entry = judged[(PAIR_A, PAIR_B)]
    assert entry["signatures"] == ["hypervisor-esxi-auth", "bmc-maker"], entry


@pytest.mark.parametrize("profile", sorted(PROFILES))
@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
@pytest.mark.parametrize("extras", [(), (8443, 902)], ids=["no-extra", "site-extra"])
def test_the_guard_strips_exactly_what_the_pipeline_strips(tmp_path, monkeypatch, profile, naabu, extras):
    seen = []
    real = autofragile.judged_devices

    def spy(*a, **kw):
        seen.append(sorted(kw["extra_only"]))
        return real(*a, **kw)
    monkeypatch.setattr(autofragile, "judged_devices", spy)
    run = bmc_run(tmp_path)
    tools = tool_infos("nmap", "naabu") if naabu else tool_infos("nmap")
    ctx = replace(make_ctx(run, guard=FakeGuard(run), profile=PROFILES[profile], tools=tools, scope=SCOPE,
                           ports_extra=extras), config_dir=CONFIG_RULES.parent)
    found, why = pipeline._classified(ctx, ta.OUI)
    assert why is None, why
    plan = plan_ips(guard_for(tmp_path, run, PROFILES[profile], naabu, extras))
    assert len(seen) == 2 and seen[0] == seen[1], seen
    # 347: both strip the helper's set (the extra calls' ports, plus the NodePort range where that call can run)
    ruleset = rules.load_layers(CONFIG_RULES, None)
    assert seen[0] == sorted(autofragile.classify_strip_ports(PROFILES[profile], extras, ruleset, naabu))
    want = {ip for ip, e in found.items() if all(s in hvread.HYPERVISOR_SIGNATURES for s in e["signatures"])
            and not hvread.slp_only(tuple(e["signatures"]))}
    assert plan == want, (plan, want)


def test_cli_gives_the_guard_the_runs_profile_and_the_sites_extras():
    src = inspect.getsource(cli)
    call = src[src.index("hv_sources=(HvSources("):]
    call = call[:call.index("if site.hypervisor_read else None)")]
    assert "profile=profile" in call and "ports_extra=site.ports_extra()" in call, call


# --- §6 (S1): no "not matched" note beside VMSA rows ------------------------------------------------------------------

def _esxi(build, ip=ESXI):
    return {"id": ip, "ips": [ip], "ports": [
        {"port": 443, "proto": "tcp", "service": "https", "product": "VMware ESXi SOAP API", "version": "6.X - 8.X",
         "cpes": ["cpe:/o:vmware:esxi"]},
        {"port": 902, "proto": "tcp", "service": "vmware-auth", "product": "VMware Authentication Daemon",
         "version": "1.10 or earlier", "cpes": []}],
        "hypervisor": {"verdict": "confirmed", "kinds": ["vmware"], "why": "about",
                       "product": {"name": "VMware ESXi", "full_name": f"VMware ESXi 8.0.2 build-{build}",
                                   "version": "8.0.2", "build": str(build), "api_type": "HostAgent",
                                   "product_line": "embeddedEsx"}}}


def _vulns(tmp_path, monkeypatch, devices):
    from test_accuracy_or_earlier import _kb
    monkeypatch.setattr(vmsa, "VMSA_FILE", write_vmsa(tmp_path, [U1, U2], BUILDS))
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    res = vulns.run_vulns(run, devices, _kb(tmp_path / "kb.sqlite"))
    assert res.state == "done", res.reason
    return run, res, json.loads((run / "vulns.json").read_text())


def test_a_port_with_vmsa_rows_has_no_not_exact_row_and_another_port_keeps_its_own(tmp_path, monkeypatch):
    run, res, data = _vulns(tmp_path, monkeypatch, [_esxi(99000200)])
    assert any(r["source"] == "vmsa" and r["port"] == 443 for r in data["vulns"]), data["vulns"]
    assert data["version_not_exact"] == [{"device": ESXI, "port": 902, "proto": "tcp", "version": "1.10 or earlier"}]   # 274b keys rows on proto
    assert res.counts["versions_not_exact"] == 1


def test_an_esxi_host_with_no_vmsa_row_keeps_its_443_note(tmp_path, monkeypatch):
    run, res, data = _vulns(tmp_path, monkeypatch, [_esxi(99000700)])        # above every fixed build: no row
    assert not any(r["source"] == "vmsa" for r in data["vulns"])
    assert [r["port"] for r in data["version_not_exact"]] == [443, 902] and res.counts["versions_not_exact"] == 2


def test_the_vmsa_rows_of_one_host_never_drop_another_hosts_note(tmp_path, monkeypatch):
    other = {**_esxi(99000700, ip="192.0.2.22"), "hypervisor": None}
    run, res, data = _vulns(tmp_path, monkeypatch, [_esxi(99000200), other])
    assert [(r["device"], r["port"]) for r in data["version_not_exact"]] == [(ESXI, 902), ("192.0.2.22", 443),
                                                                             ("192.0.2.22", 902)]


def test_appendix_b_marks_no_note_on_the_vmsa_port(tmp_path, monkeypatch):
    from scanengine.report import _appendices
    devices = [_esxi(99000200)]
    run, _, _ = _vulns(tmp_path, monkeypatch, devices)
    _, versions, _ = _appendices(devices, vulns.load_version_not_exact(run))
    assert [(v["port"], v["not_exact"]) for v in versions if v["id"] == ESXI] == [(443, None), (902, "1.10 or earlier")]


DRAWER = r"""
const [, , root] = process.argv;
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
const ran = { coverage: { vulns: { word: 'checked' } }, not_exact_recorded: true };   // NEXT 278: the server's flag
const p = { port: 443, product: 'VMware ESXi SOAP API', version: '6.X - 8.X', cpes: [] };
console.log(JSON.stringify([M.portVersionNote(p, ran, { vulns: [{ port: 443, cve: 'CVE-2099-0061', source: 'vmsa' }], possible: [] }),
                            M.portVersionNote(p, ran, { vulns: [], possible: [] }),
                            M.portVersionNote({ ...p, proto: 'udp' }, ran, { vulns: [{ port: 443, cve: 'CVE-2099-0061', source: 'vmsa' }], possible: [] })]));
"""


@needs_node
def test_the_drawer_shows_no_note_beside_the_vmsa_rows(tmp_path):
    """S1: a vmsa row on the port hides the note on tcp only, as the engine's without_vmsa_ports (NEXT 291 N4: a udp port of the
    same number keeps its note, as Appendix B does)."""
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "h.mjs").write_text(DRAWER)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), (ROOT / "app" / "static" / "ui").as_uri()], env=env,
                       capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == ["", "version not exact (6.X - 8.X): not matched",
                                                          "version not exact (6.X - 8.X): not matched"]


# --- §7: run.json records the hypervisor signatures the hand-off judged with --------------------------------------------

def test_run_schema_1_6_puts_the_signatures_beside_the_record():
    """What 1.6 pinned still holds at 1.10: the record's fields, exactly after it, the signatures. 1.7 to 1.10 only
    append (fragile_tiers, listen, fragile + fragile_settings, self_fix), so the pair never moves."""
    assert RUN_SCHEMA == "1.10"
    names = [f.name for f in dataclasses.fields(RunState)]
    i = names.index("free_run_hours")
    assert names[i:i + 3] == ["free_run_hours", "hypervisor", "hypervisor_signatures"], names[i:]
    # NEXT 343 T8 (schema 1.9) appends `fragile` and `fragile_settings` after 1.8's `listen`; NEXT 624c2 (1.10) `self_fix`
    assert names[i + 3:] == ["fragile_tiers", "listen", "fragile", "fragile_settings", "self_fix"], names[i:]


def _hand_off(tmp_path, config_dir=CONFIG_RULES.parent, state=None):
    from test_hvcheck_step3_handoff import HOSTS, OUI, PORTS, write_run
    g = OffGuard(runs(tmp_path), [])                   # the read is off: L1 is about recognition, not the read
    write_run(g.run_dir, HOSTS, PORTS)
    ctx = replace(make_ctx(g.run_dir, guard=g, scope=SCOPE), config_dir=config_dir)
    state = state or RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                              scanner_ip="192.0.2.6", privileged=False,
                              stages={"ports": StageState(state="done"), "versions": StageState()})
    pipeline._hand_off(state, ctx, OUI, state.stages["ports"])
    return state, g.run_dir


def test_the_hand_off_records_the_built_in_hypervisor_signatures_with_the_read_off(tmp_path):
    state, run = _hand_off(tmp_path)
    builtin = {s.id: s.when for s in rules.load(CONFIG_RULES).fragile if s.id in hvread.HYPERVISOR_SIGNATURES}
    assert state.hypervisor_signatures == builtin == EXPECTED_SIGS
    assert json.loads((run / "run.json").read_text())["hypervisor_signatures"] == EXPECTED_SIGS
    assert RunState.load(run).hypervisor_signatures == EXPECTED_SIGS


def test_it_is_written_from_the_ruleset_the_hand_off_loaded_once(tmp_path, monkeypatch):
    calls = []
    real = rules.load_layers
    monkeypatch.setattr(rules, "load_layers", lambda *a, **k: calls.append(a) or real(*a, **k))
    _hand_off(tmp_path)
    assert len(calls) == 1, calls


def _changed_rules(tmp_path):
    conf = tmp_path / "conf"
    conf.mkdir()
    text = CONFIG_RULES.read_text().replace("when: { ports_all: [902, 443] }", "when: { ports_all: [902, 443, 9999] }")
    assert text != CONFIG_RULES.read_text()
    (conf / "rules.yml").write_text(text)
    return conf


def test_the_record_follows_the_rules_the_run_used(tmp_path):
    state, _ = _hand_off(tmp_path, config_dir=_changed_rules(tmp_path))
    assert state.hypervisor_signatures["hypervisor-esxi-auth"] == {"ports_all": [902, 443, 9999]}


def test_a_rules_change_after_the_run_leaves_the_record_as_it_was(tmp_path):
    state, run = _hand_off(tmp_path)
    conf = _changed_rules(tmp_path)
    again, _ = _hand_off(tmp_path, config_dir=conf, state=state)     # a resumed run's second hand-off
    assert again.hypervisor_signatures == EXPECTED_SIGS
    assert RunState.load(run).hypervisor_signatures == EXPECTED_SIGS


def test_no_record_when_classification_failed(tmp_path):
    state, _ = _hand_off(tmp_path, config_dir=tmp_path / "missing")          # no rules.yml: the fallback path
    assert state.hypervisor_signatures is None


def test_the_record_is_written_only_by_the_hand_off_after_a_finished_ports_stage():
    """Absent when the ports stage did not finish: _hand_off is called only for done or partial (review b077071e)."""
    src = inspect.getsource(pipeline)
    assert 'if name == "ports" and stage.state in ("done", "partial"):' in src
    assert src.count("hypervisor_signatures =") == 1 and "hypervisor_signatures =" in inspect.getsource(pipeline._hand_off)


def _saved(tmp_path, value, drop=False):
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={})
    state.save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    if drop:
        raw.pop("hypervisor_signatures", None)
        raw["schema_version"] = "1.5"
    else:
        raw["hypervisor_signatures"] = value
    (tmp_path / "run.json").write_text(json.dumps(raw))
    return RunState.load(tmp_path).signatures()          # NEXT 283: the fail-closed reading; the field keeps the raw value


def test_an_old_run_json_loads_without_it(tmp_path):
    assert _saved(tmp_path, None, drop=True) is None


@pytest.mark.parametrize("value", [
    "x", [], 5, True, {"x": {"ports_any": [1]}},
    {"hypervisor-esxi-auth": "902"}, {"hypervisor-esxi-auth": {}},
    {"hypervisor-esxi-auth": {"ports_all": [902, 443], "ports_any": [1]}},
    {"hypervisor-esxi-auth": {"vendor_regex": "x"}},
    {"hypervisor-esxi-auth": {"ports_all": []}}, {"hypervisor-esxi-auth": {"ports_all": "902"}},
    {"hypervisor-esxi-auth": {"ports_all": [902, "443"]}}, {"hypervisor-esxi-auth": {"ports_all": [902, True]}},
    {"hypervisor-esxi-auth": {"ports_all": [0]}}, {"hypervisor-esxi-auth": {"ports_all": [65536]}},
    {**EXPECTED_SIGS, "hypervisor-hyperv": {"ports_any": [2179]}},
])
def test_a_malformed_record_loads_as_none(tmp_path, value):
    assert _saved(tmp_path, value) is None


def test_a_well_formed_record_loads_as_written(tmp_path):
    assert _saved(tmp_path, EXPECTED_SIGS) == EXPECTED_SIGS
    assert _saved(tmp_path, {"hypervisor-proxmox": {"ports_any": [8006, 8007]}}) == {"hypervisor-proxmox": {"ports_any": [8006, 8007]}}
