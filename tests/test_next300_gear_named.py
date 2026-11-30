"""NEXT 300 (GO-RECS-30N; spec briefs/next300/SPEC.md, pen OK 30 Nov with `fragile_ok: [network-maker]` ONLY): network gear is
named even when fragile, and a VMware card with nothing open reads "Virtual machine (VMware)".

S4 keeps every maker-only likely rule off a fragile device. rules.yml's `network-maker` signature makes every on-link network
maker's device fragile, so the table's `network-gear` rule could never fire (Juniper x2, Palo Alto, Ruckus sat in "Not
identified" at 21:53). A maker-only rule may now carry `fragile_ok`: it labels a fragile device only when the fragile judgement
is in place and EVERY one of the device's addresses has an `auto_fragile` entry whose signatures meet the list, so the label
agrees with the scanner's own reason. A device on the site's own fragile list (no auto entry) keeps S4. A label only:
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
VM = "Virtual machine (VMware)"


def dev(ports=(), vendor="", ips=("192.0.2.50",), fragile=False, role="unknown"):
    return {"id": ips[0], "ips": list(ips), "macs": ["00:11:22:33:44:55"], "vendor": vendor, "role": role, "fragile": fragile,
            "ports": [{"port": p, "proto": "tcp"} for p in ports]}


def entry(*sigs):
    return {"signature": sigs[0], "why": "test", "signatures": list(sigs)}


def table():
    rules, errors = likely_roles.load(TABLE)
    assert errors == []
    return rules


def label(d, auto=None, judged=True):
    likely_roles.assign([d], table(), judged=judged, auto_fragile=auto)
    return (d.get("role_likely") or {}).get("rule")


def live(d, auto=None, judged=True):
    hint = likely_roles.provisional([d], done={"ports"}, fragile_judged=judged, rules=table(), role_rules=None,
                                    auto_fragile=auto)[d["id"]]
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
    "192.0.2.70": ("00:05:85:00:00:70", []),             # Juniper, fragile by network-maker (auto)
    "192.0.2.71": ("00:1b:54:00:00:71", []),             # Cisco, on the SITE's fragile list only (no auto entry)
    "192.0.2.72": ("00:50:56:00:00:72", []),             # VMware, nothing open
    "192.0.2.73": ("00:50:56:00:00:73", [22]),           # VMware, ssh open
    "192.0.2.74": ("00:1b:21:00:00:74", []),             # Intel NIC
}
OUI = {"000585": "Juniper Networks", "001B54": "Cisco Systems, Inc", "005056": "VMware, Inc.", "001B21": "Intel Corporate"}
AUTO = {"192.0.2.70": {"signature": "network-maker", "why": "maker", "signatures": ["network-maker"]}}


def _config(tmp_path, with_table):
    cfg = tmp_path / ("cfg-with" if with_table else "cfg-without")
    cfg.mkdir()
    for f in ("rules.yml", "cdn.yml"):
        shutil.copy(REPO / "config" / f, cfg / f)
    if with_table:
        shutil.copy(TABLE, cfg / "likely-roles.yml")
    return cfg


def _plant(run_dir):
    run_dir.mkdir(parents=True)
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": m, "seen_by": "arp"} for ip, (m, _) in HOSTS.items()]))
    (run_dir / "ports.json").write_text(json.dumps({ip: [{"port": p, "proto": "tcp", "state": "open"} for p in ps]
                                                    for ip, (_, ps) in HOSTS.items()}))
    (run_dir / "run.json").write_text(json.dumps({"stages": {"ports": {"state": "done", "reason": None,
                                                                        "counts": {"auto_fragile_count": 1}}},
                                                  "auto_fragile": AUTO}))
    return run_dir


def test_pins_1_2_3_labels_only_on_the_replay(tmp_path):
    # the pipeline puts the auto set into the scope (pipeline._hand_off); the site's own fragile list holds the Cisco
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.70/32", "192.0.2.71/32"])
    out, before = {}, {}
    for with_table in (False, True):
        run = _plant(tmp_path / f"with-{with_table}" / "run")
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


def test_pin_3_the_lan_report_is_byte_identical_with_a_network_gear_label(tmp_path, site):
    import test_report_context as trc
    from scanengine.report import render_html

    def html(with_label, where):
        devs = copy.deepcopy(trc.DEVICES) + [trc.device("192.0.2.75", macs=["00:05:85:00:00:75"], vendor="Juniper Networks")]
        devs[-1]["fragile"] = True
        if with_label:
            devs[-1]["role_likely"] = {"rule": "network-gear", "label": GEAR, "why": "w", "source": "s"}
        return render_html(trc.build_ctx(where, site, over={"inventory.json": devs}))
    a, b = html(False, tmp_path / "a"), html(True, tmp_path / "b")
    assert GEAR not in b and a == b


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
