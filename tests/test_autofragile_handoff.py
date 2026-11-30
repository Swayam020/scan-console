"""Z0 task Z5: the auto-fragile hand-off after `ports` (RZ-1), `Guard.widen_scope`, run.json 1.2.

Design: docs/plans/2026-11-20-z0-auto-fragile-signatures.md, "Build-ready revision" (Mechanism,
Failure rules, run.json) and the Rulings RZ-1 … RZ-12. Right after `ports` is saved done or partial,
the pipeline classifies the live hosts (scanengine/autofragile.py), joins the ports stage's own
fallback (`counts.auto_fragile_fallback`, Z3), records the set in run.json (`auto_fragile`), puts the
widened scope into `ctx.scope` and, through `Guard.widen_scope`, into the guard. Every later reader
(the stage filters, tls's own Ctx, the guard's #10 check, inventory and the report) reads one of
the two. Failures fail closed: classify raising makes every live host with an open port fragile and
`ports` partial; any other hand-off error skips the deep stages and the run is partial.
Synthetic RFC 5737 addresses and example.com only; no network: every tool is echo or a fake."""
import ast
import dataclasses
import ipaddress
import json
from pathlib import Path

import pytest

from helpers import ECHO, FakeGuard, make_ctx, make_scope
from scanengine import autofragile, grammar, rules
from scanengine import guard as _guard
from scanengine.grammar import Ctx, Refused
from scanengine.guard import FRAGILE_REFUSAL, Guard
from scanengine.intensity import TODAY
from scanengine.pipeline import HANDOFF_FAILED_SIEM, run_pipeline
from scanengine.run import RUN_SCHEMA, RunState, StageState
from scanengine.scope import NameMap, Scope
from scanengine.stages import StageResult
from test_guard_fragile import run_small, small_network

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config"
GOOD, GOOD2 = "192.0.2.2", "192.0.2.3"
PRINTER = "192.0.2.12"   # 9100 open: printer-ports; outside small_network()'s fragile /30
SITE_FRAG = "192.0.2.200"
DEEP = ("versions", "smb", "web", "tls", "ssh")


# --- 1. Guard.widen_scope: a superset only ---------------------------------------------------------

def base_scope():
    return make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"], fragile=[f"{SITE_FRAG}/32"])


def real_guard(tmp_path, scope=None, tools=None):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    scope = scope or base_scope()
    ctx = Ctx(scope, run, tmp_path / "tpl", names=scope.name_addresses)
    return Guard(ctx, tmp_path / "audit.jsonl", tools or {"nmap": ECHO}, intensity=TODAY)


def version_scan(g, target):
    return ["-sV", "-Pn", "-n", "-p", "22", "-oX", str(g.ctx.run_dir / "v.xml"), target]


def audit(tmp_path):
    path = tmp_path / "audit.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def test_widen_scope_swaps_the_guards_scope_and_keeps_the_rest_of_its_ctx(tmp_path):
    g = real_guard(tmp_path)
    old = g.ctx
    wider = old.scope.with_auto_fragile([PRINTER])
    g.widen_scope(wider)
    assert g.ctx.scope is wider and g.ctx is not old
    assert (g.ctx.run_dir, g.ctx.templates_dir, g.ctx.names) == \
        (old.run_dir, old.templates_dir, old.names)
    assert not old.scope.is_fragile(PRINTER)              # the old Ctx is not edited (frozen)


def test_after_widen_scope_the_real_guard_refuses_a_deep_call_to_the_auto_host(tmp_path):
    g = real_guard(tmp_path)
    assert g.call("nmap", version_scan(g, PRINTER), "v.log") == 0     # before: allowed
    g.widen_scope(g.ctx.scope.with_auto_fragile([PRINTER]))
    with pytest.raises(Refused, match="auto-fragile"):
        g.call("nmap", version_scan(g, PRINTER), "v.log")
    assert g.call("nmap", version_scan(g, GOOD), "v.log") == 0         # a plain host still passes


def test_widen_scope_writes_an_audit_line(tmp_path):
    g = real_guard(tmp_path)
    g.widen_scope(g.ctx.scope.with_auto_fragile([PRINTER, GOOD2]))
    line = audit(tmp_path)[-1]
    assert line["result"] == "WIDENED" and line["tool"] == "widen_scope"
    assert line["auto_fragile"] == [GOOD2, PRINTER]


def _changed(field):
    """A scope that differs from base_scope() in one field and is otherwise a superset."""
    s = base_scope().with_auto_fragile([PRINTER])
    if field == "allow":
        return dataclasses.replace(s, allow=(*s.allow, ipaddress.IPv4Network("198.51.100.0/24")))
    if field == "deny":
        return dataclasses.replace(s, deny=())
    if field == "limit":
        return s.narrowed(["192.0.2.0/25"])
    if field == "names":
        return s.with_names(NameMap((("app.example.com", (GOOD,)),)))
    if field == "fragile_nets":
        return dataclasses.replace(s, fragile=())                       # drops the site's net
    raise AssertionError(field)


@pytest.mark.parametrize("field", ["allow", "deny", "limit", "names", "fragile_nets"])
def test_widen_scope_refuses_a_scope_that_is_not_a_superset(tmp_path, field):
    g = real_guard(tmp_path)
    old = g.ctx
    with pytest.raises(Refused, match=field.split("_")[0]):
        g.widen_scope(_changed(field))
    assert g.ctx is old                                     # nothing swapped
    assert audit(tmp_path)[-1]["result"] == "REFUSED"


def test_widen_scope_refuses_a_scope_that_drops_an_auto_host(tmp_path):
    g = real_guard(tmp_path)
    g.widen_scope(g.ctx.scope.with_auto_fragile([PRINTER, GOOD2]))
    with pytest.raises(Refused, match="fragile"):
        g.widen_scope(base_scope().with_auto_fragile([PRINTER]))         # GOOD2 dropped
    assert g.ctx.scope.is_fragile(GOOD2)


def test_widen_scope_refuses_what_is_not_a_scope(tmp_path):
    g = real_guard(tmp_path)
    with pytest.raises(Refused):
        g.widen_scope(None)                                  # type: ignore[arg-type]


def test_widen_scope_with_the_same_scope_is_allowed(tmp_path):
    g = real_guard(tmp_path)
    g.widen_scope(g.ctx.scope)
    assert g.ctx.scope == base_scope()


def test_fake_guard_widen_scope_updates_what_it_vets_against(tmp_path):
    fake = FakeGuard(tmp_path)
    ctx = make_ctx(tmp_path, fake, scope=base_scope())
    fake.widen_scope(ctx.scope.with_auto_fragile([PRINTER]))
    assert fake.vet_scope.is_fragile(PRINTER)


@pytest.mark.parametrize("field", ["allow", "deny", "limit", "names", "fragile_nets"])
def test_fake_guard_widen_scope_refuses_a_non_superset_as_the_real_one_does(tmp_path, field):
    fake = FakeGuard(tmp_path)
    make_ctx(tmp_path, fake, scope=base_scope())
    with pytest.raises(Refused):
        fake.widen_scope(_changed(field))
    assert not fake.vet_scope.is_fragile(PRINTER)


# --- 2. the refusal text names an auto host as auto-fragile (Z1 review minor 4) -------------------

def test_a_site_fragile_refusal_keeps_its_text(tmp_path):
    g = real_guard(tmp_path)
    with pytest.raises(Refused) as exc:
        g.call("nmap", version_scan(g, SITE_FRAG), "v.log")
    assert str(exc.value) == FRAGILE_REFUSAL + SITE_FRAG


def test_an_auto_fragile_refusal_says_auto_fragile(tmp_path):
    g = real_guard(tmp_path)
    g.widen_scope(g.ctx.scope.with_auto_fragile([PRINTER]))
    with pytest.raises(Refused) as exc:
        g.call("nmap", version_scan(g, PRINTER), "v.log")
    assert str(exc.value) == _guard.AUTO_FRAGILE_REFUSAL + f"{PRINTER} (auto-fragile)"


def test_a_refusal_with_both_kinds_labels_each_address(tmp_path):
    g = real_guard(tmp_path)
    g.widen_scope(g.ctx.scope.with_auto_fragile([PRINTER]))
    args = ["-sV", "-Pn", "-n", "-p", "22", "-oX", str(g.ctx.run_dir / "v.xml"), PRINTER, SITE_FRAG]
    with pytest.raises(Refused) as exc:
        g.call("nmap", args, "v.log")
    assert str(exc.value) == _guard.AUTO_FRAGILE_REFUSAL + f"{PRINTER} (auto-fragile), {SITE_FRAG}"


# --- 3. the hand-off in run_pipeline (stub stages, FakeGuard) --------------------------------------

def new_state(stages):
    return RunState(id="20261123_200000", range="192.0.2.0/29", profile="standard",
                    started="2026-11-23T20:00:00+05:30", scanner_ip="192.0.2.6", privileged=False,
                    stages={s: StageState() for s in [*stages, "analyse"]})


def setup(tmp_path):
    run = tmp_path / "20261123_200000"
    run.mkdir()
    for name in ("rules.yml", "cdn.yml"):
        if (CONFIG / name).exists():
            (run / name).write_text((CONFIG / name).read_text())
    return run


def host(ip, mac=""):
    return {"ip": ip, "mac": mac, "seen_by": "tcp", "ttl": 64, "os_family_guess": "unix-like"}


def port(n, **kw):
    return {"port": n, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [],
            "scripts": {}, "cert_sha1": None, **kw}


TABLE = {GOOD: [port(22)], PRINTER: [port(9100), port(80)], GOOD2: []}


def ports_writer(table=TABLE, state="done", counts=None, reason=None):
    def ports_stage(ctx):
        (ctx.run_dir / "hosts.json").write_text(json.dumps([host(ip) for ip in table]))
        (ctx.run_dir / "ports.json").write_text(json.dumps(table))
        return StageResult(state, counts={"hosts": len(table), **(counts or {})}, reason=reason)
    return ports_stage


def recorder(seen, name):
    def stage(ctx):
        seen[name] = {ip: ctx.scope.is_fragile(ip) for ip in (GOOD, GOOD2, PRINTER)}
        seen[name + "_guard"] = {ip: ctx.guard.vet_scope.is_fragile(ip)
                                 for ip in (GOOD, GOOD2, PRINTER)}
        return StageResult("done")
    return stage


def registry(seen, ports_stage=None):
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": 3}),
           "ports": ports_stage or ports_writer(), "wazuh": recorder(seen, "wazuh")}
    return reg | {name: recorder(seen, name) for name in DEEP}


ALL = ["discover", "ports", *DEEP, "wazuh"]


def test_the_hand_off_widens_ctx_scope_and_the_guard_before_versions(tmp_path):
    run, seen = setup(tmp_path), {}
    fake = FakeGuard(run)
    state = run_pipeline(new_state(ALL), make_ctx(run, fake), {}, registry(seen))
    assert state.auto_fragile == {PRINTER: {"signature": "printer-ports", "why": "TCP 9100 open", "signatures": ["printer-ports"]}}
    for name in DEEP:
        assert seen[name] == {GOOD: False, GOOD2: False, PRINTER: True}, name
        assert seen[name + "_guard"] == {GOOD: False, GOOD2: False, PRINTER: True}, name
    counts = state.stages["ports"].counts
    assert counts["auto_fragile_count"] == 1 and isinstance(counts["auto_fragile_s"], float)
    assert state.stages["ports"].state == "done" and state.state == "done"
    saved = json.loads((run / "run.json").read_text())
    assert saved["auto_fragile"] == state.auto_fragile and saved["schema_version"] == RUN_SCHEMA


def test_the_inventory_marks_the_auto_host_fragile(tmp_path):
    run, seen = setup(tmp_path), {}
    run_pipeline(new_state(ALL), make_ctx(run), {}, registry(seen))
    devices = json.loads((run / "inventory.json").read_text())
    flag = {ip: d["fragile"] for d in devices for ip in d["ips"]}
    assert flag[PRINTER] is True and flag[GOOD] is False


def test_none_found_records_an_empty_set(tmp_path):
    run, seen = setup(tmp_path), {}
    table = {GOOD: [port(22)], GOOD2: []}
    state = run_pipeline(new_state(ALL), make_ctx(run), {}, registry(seen, ports_writer(table)))
    assert state.auto_fragile == {}
    assert state.stages["ports"].counts["auto_fragile_count"] == 0


def test_a_run_whose_ports_never_ran_records_none(tmp_path):
    run, seen = setup(tmp_path), {}
    reg = registry(seen) | {"discover": lambda ctx: StageResult("failed", reason="boom")}
    state = run_pipeline(new_state(ALL), make_ctx(run), {}, reg)
    assert state.auto_fragile is None
    assert json.loads((run / "run.json").read_text())["auto_fragile"] is None


def test_the_ports_fallback_joins_the_set(tmp_path):
    """Z3's counts.auto_fragile_fallback (the signature ports were not listed) is unioned in."""
    run, seen = setup(tmp_path), {}
    fallback = [{"ip": GOOD2, "reason": "signature ports not listed"}]
    stage = ports_writer(state="partial", reason="signature ports not listed (x)",
                         counts={"auto_fragile_fallback": fallback, "auto_fragile_fallback_count": 1})
    state = run_pipeline(new_state(ALL), make_ctx(run), {}, registry(seen, stage))
    assert state.auto_fragile[PRINTER]["signature"] == "printer-ports"
    assert state.auto_fragile[GOOD2] == {"signature": "ports-fallback",
                                         "why": "signature ports not listed"}
    assert seen["versions"] == {GOOD: False, GOOD2: True, PRINTER: True}
    assert state.stages["ports"].state == "partial"


def test_the_hand_off_runs_after_a_partial_ports_too(tmp_path):
    run, seen = setup(tmp_path), {}
    state = run_pipeline(new_state(ALL), make_ctx(run), {},
                         registry(seen, ports_writer(state="partial", reason="one group failed")))
    assert PRINTER in state.auto_fragile and seen["versions"][PRINTER] is True


def test_classify_raising_makes_every_open_port_host_fragile_and_ports_partial(tmp_path,
                                                                                monkeypatch):
    def broken(*a, **k):
        raise autofragile.AutoFragileError("no OUI table, and on-link hosts exist")
    monkeypatch.setattr(autofragile, "classify", broken)
    run, seen = setup(tmp_path), {}
    state = run_pipeline(new_state(ALL), make_ctx(run), {}, registry(seen))
    why = "classification failed: AutoFragileError: no OUI table, and on-link hosts exist"
    assert state.auto_fragile == {GOOD: {"signature": "classification-failed", "why": why},
                                  PRINTER: {"signature": "classification-failed", "why": why}}
    assert seen["versions"] == {GOOD: True, GOOD2: False, PRINTER: True}   # GOOD2: no open port
    ports_stage = state.stages["ports"]
    assert ports_stage.state == "partial" and "classification failed" in ports_stage.reason
    assert state.state == "partial"
    assert all(state.stages[n].state == "done" for n in DEEP)        # they run, and filter


def test_classify_raising_keeps_an_earlier_partial_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(autofragile, "classify",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("bad")))
    run, seen = setup(tmp_path), {}
    state = run_pipeline(new_state(ALL), make_ctx(run), {},
                         registry(seen, ports_writer(state="partial", reason="one group failed")))
    reason = state.stages["ports"].reason
    assert reason.startswith("one group failed; ") and "classification failed" in reason


def test_an_unconfirmed_open_port_counts_for_the_classify_failure_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(autofragile, "classify",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("bad")))
    run, seen = setup(tmp_path), {}
    table = {GOOD: [port(22)], GOOD2: [port(443, unconfirmed=True)]}
    state = run_pipeline(new_state(ALL), make_ctx(run), {}, registry(seen, ports_writer(table)))
    assert set(state.auto_fragile) == {GOOD, GOOD2}
    # the count is of addresses, not of live hosts (NEXT 52 minor)
    assert "2 address(es) with an open port are treated as fragile" in state.stages["ports"].reason


def test_a_broken_site_signature_is_a_classify_failure(tmp_path):
    """The ruleset is loaded as extra_ports_or_why loads it: config_dir/rules.yml + the site's."""
    run, seen = setup(tmp_path), {}
    site = tmp_path / "site-rules.yml"
    site.write_text(json.dumps({"fragile": [{"id": "printer-ports", "when": {"ports_any": [1]}}]}))
    state = run_pipeline(new_state(ALL), make_ctx(run, site_rules=site), {}, registry(seen))
    assert {v["signature"] for v in state.auto_fragile.values()} == {"classification-failed"}
    assert "built-in" in state.auto_fragile[GOOD]["why"]
    assert state.stages["ports"].state == "partial"


def test_a_site_rules_file_that_is_not_yaml_is_a_classify_failure(tmp_path):
    run, seen = setup(tmp_path), {}
    site = tmp_path / "site-rules.yml"
    site.write_text("fragile: [\n")
    state = run_pipeline(new_state(ALL), make_ctx(run, site_rules=site), {}, registry(seen))
    assert set(state.auto_fragile) == {GOOD, PRINTER}
    assert state.stages["ports"].state == "partial"


def _skipped_and_partial(state, words):
    for name in DEEP:
        stage = state.stages[name]
        assert stage.state == "skipped", name
        assert words in stage.reason, (name, stage.reason)
    assert state.state == "partial"


def test_a_widen_scope_refusal_skips_the_deep_stages_and_the_run_is_partial(tmp_path):
    run, seen = setup(tmp_path), {}
    fake = FakeGuard(run)

    def refuse(scope):
        raise Refused("scope change refused: allow differs")
    fake.widen_scope = refuse
    state = run_pipeline(new_state(ALL), make_ctx(run, fake), {}, registry(seen))
    _skipped_and_partial(state, "scope change refused: allow differs")
    assert not any(name in seen for name in DEEP)
    assert state.stages["wazuh"].state == "done"                 # no SIEM set: nothing to refuse, it runs (and says so)
    # HYPERVISOR-CHECK-30N S1 (a): with a SIEM set, the guard's flag stays held after a failed hand-off, so its read is
    # refused too, and the stage says why
    (tmp_path / "siem").mkdir()
    run2, seen2 = setup(tmp_path / "siem"), {}
    fake2 = FakeGuard(run2)
    fake2.widen_scope = refuse
    state2 = run_pipeline(new_state(ALL), make_ctx(run2, fake2, siem=object()), {}, registry(seen2))
    assert (state2.stages["wazuh"].state, state2.stages["wazuh"].reason) == ("skipped", HANDOFF_FAILED_SIEM)
    assert "wazuh" not in seen2
    assert state.stages["ports"].state == "partial"
    assert "hand-off failed" in state.stages["ports"].reason


def test_a_guard_without_widen_scope_fails_closed(tmp_path):
    run, seen = setup(tmp_path), {}

    class OldGuard:            # a guard that cannot take the widened scope
        stopped = False
        vet_scope = None

        def hold_handoff(self):    # HYPERVISOR-CHECK-30N: held first (a guard without it fails closed there too)
            pass
    state = run_pipeline(new_state(ALL), make_ctx(run, OldGuard()), {}, registry(seen))
    _skipped_and_partial(state, "widen_scope")


def test_a_fallback_that_cannot_read_ports_json_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(autofragile, "classify",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("bad")))
    run, seen = setup(tmp_path), {}

    def no_files(ctx):
        return StageResult("done", counts={"hosts": 0})
    state = run_pipeline(new_state(ALL), make_ctx(run), {}, registry(seen, no_files))
    _skipped_and_partial(state, "auto-fragile hand-off failed")


def test_a_non_ipv4_fallback_entry_fails_closed(tmp_path):
    run, seen = setup(tmp_path), {}
    stage = ports_writer(state="partial", reason="x",
                         counts={"auto_fragile_fallback": [{"ip": "gw.example.com",
                                                            "reason": "signature ports not listed"}]})
    state = run_pipeline(new_state(ALL), make_ctx(run), {}, registry(seen, stage))
    _skipped_and_partial(state, "auto-fragile hand-off failed")


# --- 4. a recorded set is applied before the first stage (a future resume) -------------------------

def test_a_recorded_set_is_applied_before_the_first_stage(tmp_path):
    run, seen = setup(tmp_path), {}
    st = new_state(ALL)
    st.auto_fragile = {GOOD2: {"signature": "camera-ports", "why": "TCP 554 open"}}
    reg = registry(seen) | {"discover": lambda ctx: recorder(seen, "discover")(ctx)}
    state = run_pipeline(st, make_ctx(run), {}, reg)
    assert seen["discover"][GOOD2] is True and seen["discover_guard"][GOOD2] is True
    assert seen["versions"] == {GOOD: False, GOOD2: True, PRINTER: True}
    assert state.auto_fragile[GOOD2] == {"signature": "camera-ports", "why": "TCP 554 open"}
    assert PRINTER in state.auto_fragile                           # the hand-off adds, never drops


def test_a_recorded_set_that_cannot_be_applied_skips_the_deep_stages(tmp_path):
    run, seen = setup(tmp_path), {}
    st = new_state(ALL)
    st.auto_fragile = {"192.0.2.010": {"signature": "x", "why": "y"}}       # not a strict quad
    state = run_pipeline(st, make_ctx(run), {}, registry(seen))
    _skipped_and_partial(state, "recorded auto-fragile set")


# --- 5. run.json 1.2 -------------------------------------------------------------------------------

def test_run_schema_is_1_3():
    assert RUN_SCHEMA.startswith("1.")          # 1.2 added auto_fragile; 1.3 authorisation (D-24a)


@pytest.mark.parametrize("value", [None, {}, {PRINTER: {"signature": "printer-ports",
                                                         "why": "TCP 9100 open"}}])
def test_auto_fragile_round_trips(tmp_path, value):
    st = new_state(["discover"])
    assert st.auto_fragile is None                       # the default: never classified
    st.auto_fragile = value
    st.save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    assert raw["schema_version"] == RUN_SCHEMA and raw["auto_fragile"] == value
    assert RunState.load(tmp_path).auto_fragile == value


def test_an_older_run_json_loads_as_never_classified(tmp_path):
    new_state(["discover"]).save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    del raw["auto_fragile"]
    raw["schema_version"] = "1.1"
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path).auto_fragile is None


def test_a_1_1_reader_ignores_the_key(tmp_path):
    """An older engine's load keeps only the fields it knows (run.py's `known`), so 1.2's key is
    dropped by it, not misread: shown with the same rule over 1.1's fields."""
    st = new_state(["discover"])
    st.auto_fragile = {PRINTER: {"signature": "printer-ports", "why": "TCP 9100 open", "signatures": ["printer-ports"]}}
    st.save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    known_1_1 = {f.name for f in dataclasses.fields(RunState)} - {"auto_fragile"}
    assert "auto_fragile" in raw and RunState(**{k: v for k, v in raw.items()
                                                 if k in known_1_1 and k != "stages"},
                                              stages={}).auto_fragile is None


# --- 6. a whole fake run, the real Guard and the real stages (RZ-1 tests 1-3, RZ-5) ---------------

def printer_network():
    net = small_network()
    net.live.append(PRINTER)
    net.naabu[PRINTER] = [22, 80, 443, 445]          # ssh, web, TLS and SMB open
    net.extra[PRINTER] = [9100]                      # found by the signature-port call (Z3)
    net.confirmed[PRINTER] = [22, 80, 443, 445, 9100]
    return net


def _deep(lines):
    return [x for x in lines if x["result"] == "ALLOWED"
            and grammar.probe_depth(x["tool"], x["args"]) == "deep"]


def _names(line):
    return _guard._call_ips(line["args"], line["targets"])


def test_rz1_1_an_auto_host_gets_no_deep_call_in_a_whole_run(tmp_path, monkeypatch):
    net, state, lines = run_small(tmp_path, monkeypatch, printer_network())
    assert state.auto_fragile == {PRINTER: {"signature": "printer-ports", "why": "TCP 9100 open", "signatures": ["printer-ports"]}}
    deep = _deep(lines)
    assert {x["tool"] for x in deep} >= {"nmap", "nxc", "httpx", "nuclei", "testssl-mass",
                                         "ssh-audit"}
    assert not [x for x in deep if PRINTER in _names(x)]
    assert not [x for x in lines if x["result"] == "REFUSED"]     # the stages filtered first
    reached = {x["tool"] for x in lines if x["result"] == "ALLOWED" and PRINTER in _names(x)}
    assert reached == {"nmap", "naabu", "ping"}                    # discovery and ports only
    assert state.stages["versions"].counts["fragile_skipped"] == 3   # 2 site + the printer
    assert state.state == "done"


def test_rz1_2_the_real_guard_refuses_the_auto_host_after_the_hand_off(tmp_path, monkeypatch):
    seen = {}
    run_small(tmp_path, monkeypatch, printer_network(), seen=seen)
    g = seen["guard"]
    assert g.ctx.scope.is_fragile(PRINTER) and seen["ctx"].scope.is_fragile(PRINTER)
    args = ["-sV", "-Pn", "-n", "-p", "22", "-oX", str(seen["run_dir"] / "late.xml"), PRINTER]
    with pytest.raises(Refused) as exc:
        g.call("nmap", args, "late.log")
    assert str(exc.value) == _guard.AUTO_FRAGILE_REFUSAL + f"{PRINTER} (auto-fragile)"


def test_rz1_3_the_inventory_flags_the_auto_host(tmp_path, monkeypatch):
    seen = {}
    run_small(tmp_path, monkeypatch, printer_network(), seen=seen)
    devices = json.loads((seen["run_dir"] / "inventory.json").read_text())
    flag = {ip: d["fragile"] for d in devices for ip in d["ips"]}
    assert flag[PRINTER] is True and flag["192.0.2.2"] is False


def test_tls_builds_its_own_ctx_from_the_widened_scope(tmp_path, monkeypatch):
    net, state, lines = run_small(tmp_path, monkeypatch, printer_network())
    tls = [x for x in lines if x["tool"] == "testssl-mass" and x["result"] == "ALLOWED"]
    assert tls and not [x for x in tls if PRINTER in _names(x)]
    run_dir = tmp_path / "runs" / "site" / "20261123_000000"
    targets = "".join(p.read_text() for p in (run_dir / "tls").glob("*") if p.is_file())
    assert PRINTER not in targets


def test_rz5_quick_httpx_skips_the_auto_host(tmp_path, monkeypatch):
    net, state, lines = run_small(tmp_path, monkeypatch, printer_network(), profile_name="quick")
    httpx = [x for x in lines if x["tool"] == "httpx" and x["result"] == "ALLOWED"]
    assert httpx and not [x for x in httpx if PRINTER in _names(x)]
    assert PRINTER in state.auto_fragile


def test_the_old_whole_run_is_unchanged_and_records_an_empty_set(tmp_path, monkeypatch):
    net, state, lines = run_small(tmp_path, monkeypatch)
    assert state.auto_fragile == {}


# --- 7. Z1 review minor 3: no Scope is built with a raw auto set outside with_auto_fragile --------

def _scope_calls_with_auto(tree):
    """(line, enclosing function) of every call that could set Scope.auto_fragile directly: a call
    named Scope or replace with an `auto_fragile=` keyword, a `**` keyword (it could hold one), or
    a 6th positional argument or a `*args` to Scope; and any setattr / object.__setattr__ naming
    the field."""
    hits = []

    def visit(node, func):
        for child in ast.iter_child_nodes(node):
            inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                else func
            if isinstance(child, ast.Call):
                f = child.func
                name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) \
                    else ""
                kws = [k.arg for k in child.keywords]
                if name in ("Scope", "replace") and ("auto_fragile" in kws or None in kws):
                    hits.append((child.lineno, func))
                if name == "Scope" and (len(child.args) > 5
                                        or any(isinstance(a, ast.Starred) for a in child.args)):
                    hits.append((child.lineno, func))       # a 6th positional, or `*args`
                if name in ("setattr", "__setattr__") and any(
                        isinstance(a, ast.Constant) and a.value == "auto_fragile"
                        for a in child.args):
                    hits.append((child.lineno, func))
            visit(child, inner)
    visit(tree, None)
    return hits


def test_no_engine_or_console_code_builds_a_scope_with_a_raw_auto_set():
    """Pins: in scanengine/ and app/, the only place that hands Scope an auto set is
    Scope.with_auto_fragile (a union with the old set, so it only grows); `Scope.load`, `narrowed`
    and `with_names` never name the field, so they keep whatever set the scope had. A new caller
    that writes `Scope(..., auto_fragile=...)` or `replace(scope, auto_fragile=...)` (which could
    shrink or replace the set) fails here and has to go through with_auto_fragile."""
    bad = []
    for path in sorted([*(ROOT / "scanengine").rglob("*.py"), *(ROOT / "app").rglob("*.py")]):
        for line, func in _scope_calls_with_auto(ast.parse(path.read_text())):
            if path.name == "scope.py" and func == "with_auto_fragile":
                continue
            bad.append(f"{path.relative_to(ROOT)}:{line} ({func})")
    assert bad == []


def test_the_source_check_catches_each_raw_form():
    src = ("def f(s):\n"
           "    Scope(a, b, c, auto_fragile=frozenset())\n"
           "    replace(s, auto_fragile=frozenset())\n"
           "    dataclasses.replace(s, **kw)\n"
           "    Scope(a, b, c, None, n, frozenset())\n"
           "    object.__setattr__(s, 'auto_fragile', x)\n"
           "    replace(s, limit=())\n"
           "    Scope(*parts)\n")
    assert [line for line, _ in _scope_calls_with_auto(ast.parse(src))] == [2, 3, 4, 5, 6, 8]


# --- 8. Z2 finding 6: a site rules file that is not YAML fails closed -------------------------------

def test_load_layers_turns_a_site_yaml_error_into_a_fragile_error(tmp_path):
    site = tmp_path / "site-rules.yml"
    site.write_text("fragile: [\n")
    rs = rules.load_layers(CONFIG / "rules.yml", site)
    assert rs.fragile_errors and rs.fragile_errors[-1].startswith("site: site-rules.yml: not YAML")
    assert rs.fragile_errors[-1] in rs.errors
    base = rules.load(CONFIG / "rules.yml")
    assert [r.id for r in rs.rules] == [r.id for r in base.rules]   # the product layer stands
    with pytest.raises(autofragile.AutoFragileError, match="not YAML"):
        autofragile.classify(tmp_path, {}, make_scope(["192.0.2.0/24"]), rs, extra_only=())


# --- 9. fix round 1 (review of 131fe43) ------------------------------------------------------------

def test_every_stage_after_ports_but_wazuh_is_blocked_by_construction(monkeypatch):
    """Item 1: a probe stage added after `ports` is skipped when the set is not in place, with no
    list to keep by hand: only NO_PROBE_STAGES (the SIEM read) is let through."""
    from scanengine import pipeline
    assert pipeline.NO_PROBE_STAGES == ("wazuh",)
    order = ("discover", "ports", "versions", "newprobe", "smb", "web", "tls", "ssh", "wazuh")
    monkeypatch.setattr(pipeline, "STAGE_ORDER", order)
    assert [n for n in order if pipeline._blocks(n)] == ["versions", "newprobe", "smb", "web",
                                                         "tls", "ssh"]


def test_a_new_stage_after_ports_is_skipped_when_the_hand_off_fails(tmp_path, monkeypatch):
    from scanengine import pipeline
    monkeypatch.setattr(pipeline, "STAGE_ORDER", (*pipeline.STAGE_ORDER[:2], "newprobe",
                                                  *pipeline.STAGE_ORDER[2:]))
    run, seen = setup(tmp_path), {}
    fake = FakeGuard(run)

    def refuse(scope):
        raise Refused("scope change refused: allow differs")
    fake.widen_scope = refuse
    reg = registry(seen) | {"newprobe": recorder(seen, "newprobe")}
    state = run_pipeline(new_state([*ALL, "newprobe"]), make_ctx(run, fake), {}, reg)
    assert state.stages["newprobe"].state == "skipped" and "newprobe" not in seen
    assert state.stages["wazuh"].state == "done" and state.state == "partial"


def test_rz1_1_at_pipeline_entry_a_recorded_host_gets_no_deep_call(tmp_path, monkeypatch):
    """Item 2: a run that starts with a recorded set (a resume) on a host the classifier would not
    flag: the real Guard and stages send it nothing deep, from the first stage on."""
    recorded = {GOOD: {"signature": "camera-ports", "why": "TCP 554 open"}}
    net, state, lines = run_small(tmp_path, monkeypatch, recorded=recorded)
    assert state.auto_fragile == recorded                 # the classifier adds nothing here
    # applied at entry: the guard took the set before the first tool started, not only after ports
    first = lines[0]
    assert (first["result"], first["tool"], first["auto_fragile"]) == ("WIDENED", "widen_scope",
                                                                        [GOOD])
    deep = _deep(lines)
    tools = {x["tool"] for x in deep}
    # nxc: .2 is the only non-site-fragile host with 445, so no SMB call is left at all
    assert tools >= {"nmap", "httpx", "ssh-audit"} and tools & {"testssl", "testssl-mass"}
    assert state.stages["smb"].counts.get("hosts", 0) == 0
    assert not [x for x in deep if GOOD in _names(x)]
    assert not [x for x in lines if x["result"] == "REFUSED"]
    assert state.state == "done"


def test_analyse_runs_on_the_product_rules_when_the_site_file_is_not_yaml(tmp_path):
    """Item 3: the new analyse result is pinned: done, the product rules, the error recorded."""
    run, seen = setup(tmp_path), {}
    site = tmp_path / "site-rules.yml"
    site.write_text("rules: [\n")
    state = run_pipeline(new_state(ALL), make_ctx(run, site_rules=site), {}, registry(seen))
    assert state.stages["analyse"].state == "done"
    errors = json.loads((run / "findings.json").read_text())["rule_errors"]
    assert any(e.startswith("site: site-rules.yml: not YAML") for e in errors)


def _unreadable(tmp_path, kind):
    site = tmp_path / "site-rules.yml"
    if kind == "missing":
        return site
    if kind == "directory":
        site.mkdir()
        return site
    site.write_bytes(b"fragile: \xff\xfe\n")               # not UTF-8
    return site


@pytest.mark.parametrize("kind,err", [("missing", "FileNotFoundError"),
                                      ("directory", "IsADirectoryError"),
                                      ("not utf-8", "UnicodeDecodeError")])
def test_load_layers_turns_an_unreadable_site_file_into_a_fragile_error(tmp_path, kind, err):
    rs = rules.load_layers(CONFIG / "rules.yml", _unreadable(tmp_path, kind))
    assert rs.fragile_errors[-1].startswith(f"site: site-rules.yml: unreadable: {err}")
    assert rs.fragile_errors[-1] in rs.errors
    assert [r.id for r in rs.rules] == [r.id for r in rules.load(CONFIG / "rules.yml").rules]
    with pytest.raises(autofragile.AutoFragileError, match="unreadable"):
        autofragile.classify(tmp_path, {}, make_scope(["192.0.2.0/24"]), rs, extra_only=())


def test_a_range_touching_a_site_net_and_an_auto_host_is_marked_auto(tmp_path):
    """Item 4: 192.0.2.0/24 holds the site's .200 and the auto .12: the refusal says auto-fragile."""
    ctx = Ctx(base_scope().with_auto_fragile([PRINTER]), tmp_path, tmp_path / "tpl")
    anything = {"anything": grammar.Grammar(positional=lambda value, ctx: value)}
    g = Guard(ctx, tmp_path / "audit.jsonl", {"anything": ECHO}, anything, intensity=TODAY)
    with pytest.raises(Refused) as exc:
        g.call("anything", ["192.0.2.0/24"], "a.log")
    assert str(exc.value) == _guard.AUTO_FRAGILE_REFUSAL + "192.0.2.0/24" + _guard.AUTO_MARK


def test_a_range_holding_only_site_fragile_hosts_keeps_the_site_text(tmp_path):
    ctx = Ctx(base_scope().with_auto_fragile([PRINTER]), tmp_path, tmp_path / "tpl")
    anything = {"anything": grammar.Grammar(positional=lambda value, ctx: value)}
    g = Guard(ctx, tmp_path / "audit.jsonl", {"anything": ECHO}, anything, intensity=TODAY)
    with pytest.raises(Refused) as exc:
        g.call("anything", ["192.0.2.192/26"], "a.log")       # .200 only
    assert str(exc.value) == FRAGILE_REFUSAL + "192.0.2.192/26"


def test_the_hand_off_never_crashes_on_counts_none(tmp_path):
    """Item 5: counts become a dict before anything is written into them."""
    from scanengine import pipeline
    run = setup(tmp_path)
    stage = StageState(state="done", counts=None)
    ctx = make_ctx(run)                                      # no hosts.json: the hand-off fails
    blocked = pipeline._hand_off(new_state(ALL), ctx, {}, stage)
    assert blocked is not None and isinstance(stage.counts["auto_fragile_s"], float)
    assert stage.state == "partial"


def test_widen_refusal_refuses_a_scope_subclass(tmp_path):
    """Item 6: exactly a Scope; a subclass could answer is_fragile its own way."""
    class LooseScope(Scope):
        def is_fragile(self, ip):
            return False
    s = base_scope()
    loose = LooseScope(s.allow, s.deny, s.fragile, s.limit, s.name_addresses,
                       frozenset({PRINTER}))
    assert _guard.widen_refusal(s, loose) is not None
    g = real_guard(tmp_path)
    with pytest.raises(Refused, match="LooseScope"):
        g.widen_scope(loose)
