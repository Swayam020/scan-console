"""NEXT 300 (GO-RECS-30N; spec briefs/next300/SPEC.md, pen OK 30 Nov with `fragile_ok: [network-maker]` ONLY): network gear is
named even when fragile, and a VMware card with nothing open reads "VMware virtual machine or host" (pen r3, review N3).

S4 keeps every maker-only likely rule off a fragile device. rules.yml's `network-maker` signature makes every on-link network
maker's device fragile, so the table's `network-gear` rule could never fire (Juniper x2, Palo Alto, Ruckus sat in "Not
identified" at 21:53). A maker-only rule may now carry `fragile_ok`: it labels a fragile device only when the fragile judgement
is in place and EVERY one of the device's addresses has an `auto_fragile` entry whose signatures meet the list, so the label
agrees with the scanner's own reason. A device with any address on the site's own fragile list keeps S4, auto entry or not
(review 6c31d070 B1: autofragile.classify judges site-listed addresses too; the site's list wins). A label only:
`role`, the fragile set, counts, findings, the probe plan and run.json are unchanged (pinned on a replay), and the report (served on
LAN, `role_or_guess`) never shows it. Synthetic addresses (RFC 5737) and MACs only; no network."""
import copy
import json
import shutil
from pathlib import Path

import pytest
import yaml

from helpers import make_scope
from scanengine import likely_roles
from scanengine.analyse import analyse
from scanengine.roles import role_or_guess
from test_report_context import site  # noqa: F401  (pytest fixture)

REPO = Path(__file__).resolve().parents[1]
TABLE = REPO / "config" / "likely-roles.yml"
GEAR = "Network equipment or IP phone (switch, router, access point or desk phone)"
VM = "VMware virtual machine or host"      # pen DECIDE-NIGHT-30N item 5 (N3): ESXi's VMkernel card is VMware's too


def dev(ports=(), vendor="", ips=("192.0.2.50",), fragile=False, role="unknown"):
    return {"id": ips[0], "ips": list(ips), "macs": ["00:11:22:33:44:55"], "vendor": vendor, "role": role, "fragile": fragile,
            "ports": [{"port": p, "proto": "tcp"} for p in ports]}


def entry(*sigs):
    return {"signature": sigs[0], "why": "test", "signatures": list(sigs)}


def table():
    rules, errors = likely_roles.load(TABLE)
    assert errors == []
    return rules


NOSITE = ()          # the site's own fragile list, empty


def label(d, auto=None, judged=True, site=NOSITE):
    likely_roles.assign([d], table(), judged=judged, auto_fragile=auto, site_fragile=site)
    return (d.get("role_likely") or {}).get("rule")


def live(d, auto=None, judged=True, site=NOSITE):
    hint = likely_roles.provisional([d], done={"ports"}, fragile_judged=judged, rules=table(), role_rules=None,
                                    auto_fragile=auto, site_fragile=site)[d["id"]]
    return (hint or {}).get("rule")


# --- the table --------------------------------------------------------------------------------------------------------------

def test_the_table_lifts_s4_for_network_gear_by_network_maker_only_and_has_the_vmware_row():
    rules = {r.id: r for r in table()}
    assert rules["network-gear"].fragile_ok == ("network-maker",)                      # pen: the narrowest lift
    assert all(r.fragile_ok == () for i, r in rules.items() if i != "network-gear")
    vm = rules["vmware-guest"]
    assert (vm.label, vm.when) == (VM, {"vendor_any": ["VMware"], "ports_only": []})
    ids = list(rules)
    assert ids.index("vmware-guest") < ids.index("personal-private-mac")


@pytest.mark.parametrize("extra, why", [
    ({"fragile_ok": []}, "fragile_ok must be a list of words"),
    ({"fragile_ok": "network-maker"}, "fragile_ok must be a list of words"),
    ({"fragile_ok": ["network-maker", 3]}, "fragile_ok must be a list of words"),
    ({"fragile_ok": ["network-maker"], "when": {"vendor_any": ["Cisco"], "ports_any": [22]}},
     "fragile_ok only on a rule with no positive port condition"),
])
def test_the_loader_refuses_a_bad_fragile_ok(tmp_path, extra, why):
    shutil.copy(REPO / "config" / "rules.yml", tmp_path / "rules.yml")
    item = {"id": "x", "label": "X", "why": "w", "source": "s", "when": {"vendor_any": ["Cisco"]}, **extra}
    p = tmp_path / "likely-roles.yml"
    p.write_text(yaml.safe_dump({"likely": [item]}))
    rules, errors = likely_roles.load(p)
    assert rules == [] and errors == [f"likely-roles.yml entry 1: {why}"]


# --- a) .. e): the offline path and the live path -----------------------------------------------------------------------------

@pytest.mark.parametrize("run", [label, live], ids=["analyse", "live"])
def test_a_network_makers_device_fragile_by_network_maker_is_named(run):
    for vendor in ("Juniper Networks", "Palo Alto Networks", "Ruckus Wireless", "Cisco Systems, Inc"):
        assert run(dev((), vendor, fragile=True), {"192.0.2.50": entry("network-maker")}) == "network-gear"
    # with more signatures too (HYPERVISOR-CHECK-30N records every match): network-maker among them is enough
    assert run(dev((22, 443), "Juniper Networks", fragile=True),
               {"192.0.2.50": entry("embedded-ttl", "network-maker")}) == "network-gear"


@pytest.mark.parametrize("run", [label, live], ids=["analyse", "live"])
def test_b_c_d_every_other_fragile_case_keeps_s4(run):
    gear = dev((), "Juniper Networks", fragile=True)
    assert run(copy.deepcopy(gear), {}) is None                                         # b: the site's own list, no auto entry
    assert run(copy.deepcopy(gear), None) is None                                       # no map at all
    assert run(copy.deepcopy(gear), {"192.0.2.50": entry("embedded-ttl")}) is None       # pen: ttl / bgp lift nothing
    assert run(copy.deepcopy(gear), {"192.0.2.50": entry("network-bgp")}) is None
    assert run(copy.deepcopy(gear), {"192.0.2.50": entry("network-maker")}, judged=False) is None   # c: ruling B
    two = dev((), "Juniper Networks", ips=("192.0.2.50", "192.0.2.51"), fragile=True)
    assert run(copy.deepcopy(two), {"192.0.2.50": entry("network-maker")}) is None        # d: one address not judged so
    assert run(copy.deepcopy(two), {"192.0.2.50": entry("network-maker"), "192.0.2.51": entry("network-maker")}) == "network-gear"
    # another maker-only rule on a device fragile by network-maker stays off: only network-gear carries the lift
    assert run(dev((), "Intel Corporate", fragile=True), {"192.0.2.50": entry("network-maker")}) is None
    # odd entries fail closed
    for odd in ({"192.0.2.50": "network-maker"}, {"192.0.2.50": {"signatures": "network-maker"}}, {"192.0.2.50": {}}, ["x"]):
        assert run(copy.deepcopy(gear), odd) is None


@pytest.mark.parametrize("run", [label, live], ids=["analyse", "live"])
def test_b1_an_address_on_the_sites_fragile_list_keeps_s4_even_with_a_network_maker_entry(run):
    """Review 6c31d070 B1: classify writes an entry for a site-listed address too; the site's list wins (report.fragile_reason)."""
    from ipaddress import IPv4Network as Net
    gear = dev((), "Cisco Systems, Inc", fragile=True)
    auto = {"192.0.2.50": entry("network-maker")}
    assert run(copy.deepcopy(gear), auto) == "network-gear"                                     # the scanner's reason only
    assert run(copy.deepcopy(gear), auto, site=(Net("192.0.2.50/32"),)) is None                 # listed by the site
    assert run(copy.deepcopy(gear), auto, site=(Net("192.0.2.0/24"),)) is None                  # inside a listed network
    assert run(copy.deepcopy(gear), auto, site=(Net("198.51.100.0/24"),)) == "network-gear"     # another network: no effect
    two = dev((), "Cisco Systems, Inc", ips=("192.0.2.50", "192.0.2.51"), fragile=True)
    both = {"192.0.2.50": entry("network-maker"), "192.0.2.51": entry("network-maker")}
    assert run(copy.deepcopy(two), both, site=(Net("192.0.2.51/32"),)) is None                  # any one address listed
    assert run(copy.deepcopy(gear), auto, site=None) is None                                    # the list unreadable: S4
    assert run(copy.deepcopy(gear), auto, site=3) is None                                       # odd: S4


@pytest.mark.parametrize("run", [label, live], ids=["analyse", "live"])
def test_n1_every_address_meets_the_list_on_its_own(run):
    """Review 6c31d070 N1: per address, not the union (address A network-maker + address B another reason: no label)."""
    two = dev((), "Juniper Networks", ips=("192.0.2.50", "192.0.2.51"), fragile=True)
    assert run(copy.deepcopy(two), {"192.0.2.50": entry("network-maker"), "192.0.2.51": entry("ports-fallback")}) is None
    assert run(copy.deepcopy(two), {"192.0.2.50": entry("network-maker"),
                                    "192.0.2.51": entry("embedded-ttl", "network-maker")}) == "network-gear"


def test_b_an_old_entry_with_only_its_first_signature_still_counts():
    assert label(dev((), "Juniper Networks", fragile=True), {"192.0.2.50": {"signature": "network-maker", "why": "w"}}) == "network-gear"
    assert label(dev((), "Juniper Networks", fragile=True), {"192.0.2.50": {"signature": "power-maker", "why": "w"}}) is None


@pytest.mark.parametrize("run", [label, live], ids=["analyse", "live"])
def test_e_vmware_with_nothing_open_is_a_virtual_machine(run):
    assert run(dev((), "VMware, Inc.")) == "vmware-guest"
    assert run(dev((22,), "VMware, Inc.")) is None
    assert run(dev((), "VMware, Inc.", fragile=True), {"192.0.2.50": entry("network-maker")}) is None   # maker-only: S4 holds
    if run is label:                       # the live path finds roles itself (role_rules), it reads no stored `role`
        assert run(dev((), "VMware, Inc.", role="linux")) is None


def test_a_role_rule_still_wins_and_the_role_is_never_set():
    d = dev((), "Juniper Networks", fragile=True)
    label(d, {"192.0.2.50": entry("network-maker")})
    assert d["role"] == "unknown" and d["fragile"] is True
    assert label(dev((), "Juniper Networks", fragile=True, role="switch"), {"192.0.2.50": entry("network-maker")}) is None


# --- the pen's pins: (1) replay byte-identical but the labels, (2) a Cisco MAC on the site's fragile list, (3) the report ----------

HOSTS = {  # ip -> (mac, ports)
    "192.0.2.70": ("00:05:85:00:00:70", []),             # Juniper, fragile by network-maker (the scanner's classify)
    "192.0.2.71": ("00:1b:54:00:00:71", []),             # Cisco, on the SITE's fragile list AND judged network-maker by classify
    "192.0.2.72": ("00:50:56:00:00:72", []),             # VMware, nothing open
    "192.0.2.73": ("00:50:56:00:00:73", [22]),           # VMware, ssh open
    "192.0.2.74": ("00:1b:21:00:00:74", []),             # Intel NIC
}
OUI = {"000585": "Juniper Networks", "001B54": "Cisco Systems, Inc", "005056": "VMware, Inc.", "001B21": "Intel Corporate"}


def _config(tmp_path, with_table):
    cfg = tmp_path / ("cfg-with" if with_table else "cfg-without")
    cfg.mkdir()
    for f in ("rules.yml", "cdn.yml"):
        shutil.copy(REPO / "config" / f, cfg / f)
    if with_table:
        shutil.copy(TABLE, cfg / "likely-roles.yml")
    return cfg


SITE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.71/32"])     # the site's own list: the Cisco only


def _plant(run_dir):
    """The run as the pipeline leaves it: the auto map is what autofragile.classify writes on these stage files (review 6c31d070:
    never hand-made), and run.json holds it."""
    from scanengine import autofragile, rules as rules_mod
    run_dir.mkdir(parents=True)
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": m, "seen_by": "arp"} for ip, (m, _) in HOSTS.items()]))
    (run_dir / "ports.json").write_text(json.dumps({ip: [{"port": p, "proto": "tcp", "state": "open"} for p in ps]
                                                    for ip, (_, ps) in HOSTS.items()}))
    auto = autofragile.classify(run_dir, OUI, SITE, rules_mod.load(REPO / "config" / "rules.yml"), extra_only=frozenset())
    assert auto["192.0.2.70"]["signatures"] == ["network-maker"] and "network-maker" in auto["192.0.2.71"]["signatures"]
    (run_dir / "run.json").write_text(json.dumps({"stages": {"ports": {"state": "done", "reason": None,
                                                                        "counts": {"auto_fragile_count": len(auto)}}},
                                                  "auto_fragile": auto}))
    return run_dir, auto


def test_pins_1_2_3_labels_only_on_the_replay(tmp_path):
    # the pipeline puts the auto set into the scope (pipeline._hand_off); the site's own fragile list holds the Cisco only
    out, before = {}, {}
    for with_table in (False, True):
        run, auto = _plant(tmp_path / f"with-{with_table}" / "run")
        scope = SITE.with_auto_fragile(frozenset(auto))
        assert scope.fragile == SITE.fragile
        before[with_table] = (run / "run.json").read_bytes()
        analyse(run, _config(tmp_path, with_table), scope, OUI, "192.0.2.0/24", "standard")
        assert (run / "run.json").read_bytes() == before[with_table]                    # (1) run.json untouched
        out[with_table] = {f: json.loads((run / f).read_text()) for f in ("inventory.json", "findings.json", "rule-stats.json", "diff.json")}
        out[with_table]["rule-stats.json"].pop("generated")
    after = copy.deepcopy(out[True])
    labelled = {d["id"]: d.pop("role_likely")["rule"] for d in after["inventory.json"] if "role_likely" in d}
    assert labelled == {"192.0.2.70": "network-gear", "192.0.2.72": "vmware-guest", "192.0.2.74": "pc-nic"}   # (2): no .71
    assert after == out[False]                                    # (1) roles, fragile flags, findings, counts: byte for byte
    inv = {d["id"]: d for d in out[True]["inventory.json"]}
    assert inv["192.0.2.70"]["fragile"] is True and inv["192.0.2.71"]["fragile"] is True
    assert inv["192.0.2.70"]["role"] == inv["192.0.2.72"]["role"] == "unknown"
    # (3) the report's cell (served on LAN) never shows the guess: the same with and without the table
    assert [role_or_guess(d) for d in out[True]["inventory.json"]] == [role_or_guess(d) for d in out[False]["inventory.json"]]
    assert not any(GEAR in role_or_guess(d) or VM in role_or_guess(d) for d in out[True]["inventory.json"])


def _analysed(tmp_path):
    """Pen 1 Dec (merge into feat/report-v3): the report shows whatever the engine assigned and runs no rule of its own. A real
    analyse pass on the pins' stage files: .70 is fragile by the scanner's own classify (network-maker), .71 is on the SITE's
    fragile list (300 B1: never labelled)."""
    inv = {}
    for with_table in (False, True):
        run, auto = _plant(tmp_path / f"with-{with_table}" / "run")
        analyse(run, _config(tmp_path, with_table), SITE.with_auto_fragile(frozenset(auto)), OUI, "192.0.2.0/24", "standard")
        inv[with_table] = json.loads((run / "inventory.json").read_text())
    by = {d["id"]: d for d in inv[True]}
    assert by["192.0.2.70"]["fragile"] is True and by["192.0.2.70"]["role_likely"]["rule"] == "network-gear"
    assert by["192.0.2.71"]["fragile"] is True and "role_likely" not in by["192.0.2.71"]
    return inv, by


def _page(tmp_path, site, devs, where):
    import test_report_context as trc
    from scanengine import report
    return report.render_main(trc.build_ctx(tmp_path / where, site, over={"inventory.json": devs}))


def test_pin_3_the_lan_report_shows_the_engines_label_on_an_auto_fragile_device(tmp_path, site, monkeypatch):
    """As R2 left it (LIKELY-IN-REPORT-30N; pen 1 Dec): with report.SHOW_LIKELY_ON_MAIN off the LAN page is byte-identical to the
    run analysed without the table; on, the auto-fragile Juniper's cell shows the engine's guess (name + why), never its rule id
    or source."""
    from scanengine import report
    from test_next168_r2_guess import p6_row, text
    inv, by = _analysed(tmp_path)
    monkeypatch.setattr(report, "SHOW_LIKELY_ON_MAIN", False)
    assert _page(tmp_path, site, inv[True], "a") == _page(tmp_path, site, inv[False], "b")
    monkeypatch.setattr(report, "SHOW_LIKELY_ON_MAIN", True)
    on = _page(tmp_path, site, inv[True], "c")
    gear = " ".join(p6_row(on, "192.0.2.70"))
    assert "Partially identified" in gear and "Network gear" in gear and by["192.0.2.70"]["role_likely"]["why"] in gear
    assert by["192.0.2.70"]["role_likely"]["source"] not in text(on)        # unescaped: a source holds quotes and apostrophes
    assert "network-gear" not in on and GEAR not in text(on)


def test_pin_3b_a_site_listed_fragile_device_gets_no_maker_guess_on_the_lan_report(tmp_path, site):
    """Pen 1 Dec: which devices get a label is the engine's rule (300 B1): the Cisco on the site's own fragile list, judged
    network-maker by classify too, gets no maker-table guess, so the report shows none after a real analyse pass, switch on.
    (A 302 earlier-scan label can still reach it: pin 3c, review a3a6ec11 NIT-3.)"""
    from scanengine import report
    from test_next168_r2_guess import p6_row
    assert report.SHOW_LIKELY_ON_MAIN is True
    inv, _ = _analysed(tmp_path)
    cisco = " ".join(p6_row(_page(tmp_path, site, inv[True], "c"), "192.0.2.71"))
    assert "Partially identified" not in cisco and "Network gear" not in cisco and "Not identified yet" in cisco


def test_pin_3c_a_site_listed_fragile_device_shows_an_earlier_scans_label_as_the_engine_assigned(tmp_path, site):
    """Review a3a6ec11 NIT-3, pen 1 Dec (the report shows what the engine assigned, 302 Q1): the site-listed Cisco, confirmed a
    switch in an earlier run of the site, carries the engine's earlier: label; the LAN page shows its name + why only, the role
    stays unknown, and neither the rule id nor the earlier run's id is printed."""
    from scanengine import report
    from test_next168_r2_guess import p6_row, text
    run, auto = _plant(tmp_path / "runs" / "20261201_090000")
    earlier = run.parent / "20261130_152600"
    earlier.mkdir()
    (earlier / "inventory.json").write_text(json.dumps([{"id": "192.0.2.71", "ips": ["192.0.2.71"], "macs": ["00:1b:54:00:00:71"],
                                                          "role": "switch", "fragile": True, "ports": []}]))
    (earlier / "run.json").write_text(json.dumps({"id": earlier.name, "range": "192.0.2.0/24"}))
    analyse(run, _config(tmp_path, True), SITE.with_auto_fragile(frozenset(auto)), OUI, "192.0.2.0/24", "standard")
    cisco = {d["id"]: d for d in json.loads((run / "inventory.json").read_text())}["192.0.2.71"]
    assert cisco["fragile"] is True and cisco["role"] == "unknown" and cisco["role_likely"]["rule"] == "earlier:switch"
    page = _page(tmp_path, site, [cisco], "c")
    row = " ".join(p6_row(page, "192.0.2.71"))
    assert "Partially identified" in row and cisco["role_likely"]["why"] in row
    assert "earlier:" not in page and "20261130_152600" not in page and cisco["role_likely"]["source"] not in text(page)


def test_the_live_feed_passes_run_jsons_map_so_the_hint_agrees_with_the_record(tmp_path):
    """Mutant m8 (feedview not passing auto_fragile) survived the pure tests: the feed's own pass, on a run on disk (NEXT 275's
    stage-by-stage fixture), names the Juniper fragile by network-maker and leaves the one fragile by another signature alone."""
    import test_next275_gradual_roles as g
    for sig, want in (("network-maker", "network-gear"), ("power-maker", None)):
        root = tmp_path / sig
        auto = {"192.0.2.23": {"signature": sig, "why": "test", "signatures": [sig]}}
        run_dir = g.plant(root, g.upto("versions"), auto=auto)
        got = g.labels(g.snap(root, run_dir)).get("192.0.2.23")
        assert (got[0] if got else None) == want, (sig, got)


def test_b1_on_the_live_feed_the_sites_list_blocks_the_lift_and_a_list_change_recomputes(tmp_path):
    """Review 6c31d070 B1, live path: the feed reads the site's own fragile list (scope.fragile) itself; the same memo, once the
    site lists the Juniper, drops the label (its scope files' stats are in the hint key)."""
    import os
    import test_next275_gradual_roles as g
    from app.feedview import FileMemo
    auto = {"192.0.2.23": {"signature": "network-maker", "why": "test", "signatures": ["network-maker"]}}
    run_dir = g.plant(tmp_path, g.upto("versions"), auto=auto)
    memo = FileMemo()
    got = g.labels(g.snap(tmp_path, run_dir, memo=memo)).get("192.0.2.23")
    assert got and got[0] == "network-gear"
    frag = tmp_path / "sites" / g.ui_fixture.SITE / "scope.fragile"
    frag.write_text(frag.read_text() + "192.0.2.23/32\n", encoding="utf-8")
    st = frag.stat()
    os.utime(frag, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
    s = g.snap(tmp_path, run_dir, memo=memo)
    assert g.labels(s).get("192.0.2.23") is None


@pytest.mark.parametrize("ids, bad", [(["network_maker"], "network_maker"), (["network-maker", "nonesuch"], "nonesuch")])
def test_n2_an_unknown_signature_id_in_fragile_ok_refuses_the_entry(tmp_path, ids, bad):
    """Pen DECIDE-NIGHT-30N item 5 (review 6c31d070 N2): a misspelt id refuses the entry at load through the refused-entry path
    (the console's findings page, never the report), never a silent no-op. The ids are the fragile signatures of the product
    rules.yml beside the table."""
    shutil.copy(REPO / "config" / "rules.yml", tmp_path / "rules.yml")
    good = {"id": "ok", "label": "OK", "why": "w", "source": "s", "when": {"vendor_any": ["Juniper"]}, "fragile_ok": ["network-maker"]}
    item = {**good, "id": "x", "fragile_ok": ids}
    p = tmp_path / "likely-roles.yml"
    p.write_text(yaml.safe_dump({"likely": [good, item]}))
    rules, errors = likely_roles.load(p)
    assert [r.id for r in rules] == ["ok"]
    assert errors == [f"likely-roles.yml entry 2: fragile_ok names no fragile signature of rules.yml: {bad!r}"]


def test_n2_no_readable_rules_yml_beside_the_table_refuses_every_fragile_ok(tmp_path):
    item = {"id": "x", "label": "X", "why": "w", "source": "s", "when": {"vendor_any": ["Juniper"]}, "fragile_ok": ["network-maker"]}
    plain = {**item, "id": "y"}
    plain.pop("fragile_ok")
    p = tmp_path / "likely-roles.yml"
    p.write_text(yaml.safe_dump({"likely": [item, plain]}))
    rules, errors = likely_roles.load(p)                    # fails closed: no lift, said so; a rule without fragile_ok loads
    assert [r.id for r in rules] == ["y"] and errors == ["likely-roles.yml entry 1: fragile_ok names no fragile signature of rules.yml: 'network-maker'"]
