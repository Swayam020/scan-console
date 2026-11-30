"""NEXT 270 step 1 (Swayam 30 Nov "Yes, send it"; pen brief): fewer "Not identified yet", from data the scan already holds and no
new packets. A device no role rule named gets `role_likely` ({rule, label, why, source}): always a guess with its reason, never
its `role`, which stays "unknown", so every count, filter, finding rule, the fragile set and the probe plan read what they read
before (labels only; pinned below). The rules are data (config/likely-roles.yml), each with its source, first match wins: port
hints, then the network card's maker, then a private (locally administered) MAC with no service open. General rules, not one
office's layout (UNKNOWN-ENV-30N): fixtures from several makers; a locally administered MAC on a server (a cloud or VM address,
an open service) is no "personal device". Synthetic addresses (RFC 5737) and MACs only; no network."""
import copy
import json
import shutil
from pathlib import Path

import pytest

from helpers import make_scope
from scanengine import likely_roles
from scanengine.analyse import analyse
from scanengine.roles import role_or_guess

REPO = Path(__file__).resolve().parents[1]
TABLE = REPO / "config" / "likely-roles.yml"


def dev(ports=(), vendor="", macs=("00:11:22:33:44:55",), role="unknown", **kw):
    return {"id": "192.0.2.50", "ips": ["192.0.2.50"], "macs": list(macs), "vendor": vendor, "role": role, "fragile": False,
            "ports": [{"port": p, "proto": "tcp"} for p in ports], **kw}


def likely(d):
    rules, errors = likely_roles.load(TABLE)
    assert errors == []
    likely_roles.assign([d], rules)
    return d.get("role_likely")


PRIVATE = "Private MAC (randomized)"
CASES = [
    # (ports, vendor, macs) -> rule id; several makers and shapes (UNKNOWN-ENV-30N)
    ((62078,), "Apple, Inc.", None, "apple-mobile"),
    ((49152, 62078), PRIVATE, ("a6:11:22:33:44:55",), "apple-mobile"),
    ((5000, 7000), PRIVATE, ("2a:11:22:33:44:55",), "apple-airplay"),
    ((8008, 8009), "Google, Inc.", None, "google-cast"),
    ((135, 2179, 5800, 5900), "Intel Corporate", None, "hyperv-host"),
    ((135, 139), "Dell Inc.", None, "windows-rpc"),
    ((53, 80, 443), "zte corporation", None, "dns-appliance"),
    ((53, 443), "TP-LINK TECHNOLOGIES CO.,LTD.", None, "dns-appliance"),
    ((), "Apple, Inc.", None, "apple-vendor"),
    ((), "Juniper Networks", None, "network-gear"),
    ((), "Cisco Systems, Inc", None, "network-gear"),
    ((), "Ubiquiti Inc", None, "network-gear"),
    ((), "Intel Corporate", None, "pc-nic"),
    ((), "CLOUD NETWORK TECHNOLOGY SINGAPORE PTE. LTD.", None, "pc-nic"),
    ((), "REALTEK SEMICONDUCTOR CORP.", None, "pc-nic"),
    ((), "AzureWave Technology Inc.", None, "pc-nic"),
    ((), "Hon Hai Precision Ind. Co.,Ltd.", None, "pc-nic"),
    ((), "Samsung Electronics Co.,Ltd", None, "phone-or-tv"),
    ((), "Xiaomi Communications Co Ltd", None, "phone-or-tv"),
    ((), PRIVATE, ("da:11:22:33:44:55",), "personal-private-mac"),
    ((49152,), PRIVATE, ("06:11:22:33:44:55",), "personal-private-mac"),
]


@pytest.mark.parametrize("ports, vendor, macs, rule", CASES, ids=[f"{c[3]}: {c[1] or '-'} {list(c[0])}" for c in CASES])
def test_each_rule_names_its_device_as_likely_with_a_reason_and_a_source(ports, vendor, macs, rule):
    got = likely(dev(ports, vendor, macs or ("00:11:22:33:44:55",)))
    assert got is not None and got["rule"] == rule, got
    assert got["label"] and got["why"] and got["source"]


STAYS_UNKNOWN = [
    ((49152,), "Unknown vendor", None),                                 # UPnP alone: too generic (the plan)
    ((), "Unknown vendor", None),
    ((), "", ()),                                                       # no MAC at all (routed)
    ((8009,), "Unknown vendor", None),                                  # 8009 alone is Tomcat's AJP as often as Cast
    ((135, 445), "Unknown vendor", None),                               # 135 with 445: the windows rule's case, not this one
    ((22,), PRIVATE, ("02:11:22:33:44:55",)),                           # a locally administered MAC with a service: a cloud/VM server
    ((), PRIVATE, ("52:54:00:12:34:56",)),                              # QEMU/KVM's own prefix
    ((), PRIVATE, ("02:42:ac:11:00:02",)),                              # Docker's own prefix
    ((), "Intelbras", None),                                            # a camera maker, not Intel (word boundary)
    ((), "Opportunity Systems", None),                                  # not Oppo
]


@pytest.mark.parametrize("ports, vendor, macs", STAYS_UNKNOWN, ids=[f"{v or '-'} {list(p)}" for p, v, _ in STAYS_UNKNOWN])
def test_no_rule_guesses_from_too_little(ports, vendor, macs):
    assert likely(dev(ports, vendor, ("00:11:22:33:44:55",) if macs is None else macs)) is None


def test_a_device_a_role_rule_named_gets_no_guess_and_a_stale_one_is_dropped():
    d = dev((62078,), "Apple, Inc.", role="windows", role_likely={"rule": "x", "label": "old", "why": "", "source": ""})
    assert likely(d) is None and "role_likely" not in d


def test_port_hints_come_before_the_maker_and_the_maker_before_the_private_mac():
    rules, _ = likely_roles.load(TABLE)
    ids = [r.id for r in rules]
    assert ids.index("hyperv-host") < ids.index("pc-nic") < ids.index("personal-private-mac")
    assert ids.index("apple-mobile") < ids.index("apple-vendor")


def test_the_guess_never_sets_the_role():
    d = dev((), "Intel Corporate")
    likely(d)
    assert d["role"] == "unknown" and role_or_guess(d) == "Likely PC or laptop"


def test_the_report_cell_prefers_the_likely_label_over_the_ttl_hint():
    assert role_or_guess(dev((), "Intel Corporate", os_family_guess="windows",
                             role_likely={"rule": "pc-nic", "label": "PC or laptop", "why": "w", "source": "s"})) == "Likely PC or laptop"
    assert role_or_guess(dev((), "", os_family_guess="windows")) == "Windows family (TTL guess)"            # as before
    assert role_or_guess(dev((), "", role="printer", role_likely={"label": "PC or laptop"})) == "printer"


def test_every_rule_in_the_table_has_a_source_and_the_loader_refuses_a_bad_one(tmp_path):
    rules, errors = likely_roles.load(TABLE)
    assert rules and errors == [] and all(r.source and r.why and r.label for r in rules)
    bad = tmp_path / "bad.yml"
    bad.write_text("likely:\n  - id: a\n    label: A\n    why: w\n    when: {ports_any: [1]}\n"          # no source
                   "  - id: b\n    label: B\n    why: w\n    source: s\n    when: {colour: red}\n"     # unknown condition
                   "  - id: c\n    label: C\n    why: w\n    source: s\n    when: {ports_any: [80]}\n")
    rules, errors = likely_roles.load(bad)
    assert [r.id for r in rules] == ["c"] and len(errors) == 2
    assert likely_roles.load(tmp_path / "absent.yml") == ([], [])                    # no table: no guesses, no error
    (tmp_path / "broken.yml").write_text("likely: [")
    rules, errors = likely_roles.load(tmp_path / "broken.yml")
    assert rules == [] and len(errors) == 1                                             # fails closed: no guess


# --- labels only: the pin (pen brief) ---------------------------------------------------------------------------

def _config(tmp_path, with_table):
    cfg = tmp_path / ("cfg-with" if with_table else "cfg-without")
    cfg.mkdir()
    for f in ("rules.yml", "cdn.yml"):
        shutil.copy(REPO / "config" / f, cfg / f)
    if with_table:
        shutil.copy(TABLE, cfg / "likely-roles.yml")
    return cfg


HOSTS = {  # ip -> (mac, ports): several makers; the OUI table below names them
    "192.0.2.61": ("00:1b:21:00:00:01", [135, 2179]),       # Intel, Hyper-V
    "192.0.2.62": ("a6:00:00:00:00:02", []),                # private MAC, no service
    "192.0.2.63": ("00:1b:21:00:00:03", []),                # Intel NIC
    "192.0.2.64": ("f0:18:98:00:00:04", [62078]),           # Apple
    "192.0.2.65": ("00:05:85:00:00:05", []),                # Juniper
    "192.0.2.66": ("00:1b:21:00:00:06", [22, 80]),          # Intel, a Linux server the role rules name
}
OUI = {"001B21": "Intel Corporate", "F01898": "Apple, Inc.", "000585": "Juniper Networks"}


def _plant(run_dir):
    run_dir.mkdir(parents=True)
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": m, "seen_by": "arp"} for ip, (m, _) in HOSTS.items()]))
    ports = {ip: [{"port": p, "proto": "tcp", "state": "open"} for p in ps] for ip, (_, ps) in HOSTS.items()}
    (run_dir / "ports.json").write_text(json.dumps(ports))
    return run_dir


def test_labels_only_every_other_byte_the_analyse_writes_is_the_same(tmp_path):
    out = {}
    for with_table in (False, True):
        run = _plant(tmp_path / f"with-{with_table}" / "run")       # one run name, so rule-stats names the same run
        analyse(run, _config(tmp_path, with_table), make_scope(["192.0.2.0/24"]), OUI, "192.0.2.0/24", "standard")
        out[with_table] = {f: json.loads((run / f).read_text()) for f in ("inventory.json", "findings.json", "rule-stats.json", "diff.json")}
        out[with_table]["rule-stats.json"].pop("generated")                # a clock stamp, not a decision
    after = copy.deepcopy(out[True])
    labelled = {d["id"]: d.pop("role_likely")["rule"] for d in after["inventory.json"] if "role_likely" in d}
    assert labelled == {"192.0.2.61": "hyperv-host", "192.0.2.62": "personal-private-mac", "192.0.2.63": "pc-nic",
                        "192.0.2.64": "apple-mobile", "192.0.2.65": "network-gear"}
    assert after == out[False]                                    # roles, fragile flags, findings, counts: byte for byte
    assert [d["fragile"] for d in out[True]["inventory.json"]] == [d["fragile"] for d in out[False]["inventory.json"]]
    assert all("role_likely" not in d for d in out[False]["inventory.json"])
