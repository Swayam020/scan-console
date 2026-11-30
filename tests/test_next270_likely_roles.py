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
from test_report_context import site  # noqa: F401  (pytest fixture)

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
    ((), "Hon Hai Precision Ind. Co.,Ltd.", None, "pc-nic"),
    ((), "Samsung Electronics Co.,Ltd", None, "phone-or-tv"),
    ((), "OnePlus Technology (Shenzhen) Co., Ltd", None, "phone-or-tv"),
    ((), "NETGEAR", None, "network-gear"),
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
    # S2 (review dd80035e): makers whose cards ship in many kinds of device name nothing
    ((), "REALTEK SEMICONDUCTOR CORP.", None),
    ((), "AzureWave Technology Inc.", None),
    ((), "Qualcomm Inc.", None),
    ((), "HUAWEI TECHNOLOGIES CO.,LTD", None),
    ((), "Sony Interactive Entertainment Inc.", None),
    ((), "Motorola Mobility LLC, a Lenovo Company", None),
    ((), "Xiaomi Communications Co Ltd", None),
    # item 7 vectors: the private bit is the first octet's second-lowest bit, every MAC must have it, every prefix form is caught
    ((), PRIVATE, ("20:11:22:33:44:55",)),                              # 0x20: bit 1 clear, a global MAC
    ((), PRIVATE, ("da:11:22:33:44:55", "00:11:22:33:44:66")),          # one private, one global: not "private"
    ((), PRIVATE, ("02-42-ac-11-00-02",)),                              # Docker's prefix written with dashes
    ((), PRIVATE, ("52-54-00-12-34-56",)),                              # QEMU/KVM's, with dashes
    ((), PRIVATE, ("02:42:AC:11:00:02",)),                              # upper case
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
    assert d["role"] == "unknown" and d["role_likely"]["label"] == "PC or laptop"


def test_m1_role_or_guess_is_as_it_was_the_report_hosts_page_and_analyst_never_read_the_guess():
    """M1 (pen 30 Nov): the report (served on LAN), the old hosts page and the analyst keep the cell as on 889d1fe5: a real role,
    then the TTL hint. Only the console reads the guess, through its own helper."""
    lk = {"rule": "pc-nic", "label": "PC or laptop", "why": "w", "source": "s"}
    assert role_or_guess(dev((), "Intel Corporate", os_family_guess="windows", role_likely=lk)) == "Windows family (TTL guess)"
    assert role_or_guess(dev((), "Intel Corporate", role_likely=lk)) == "unknown"
    assert role_or_guess(dev((), "", role="printer", role_likely=lk)) == "printer"


@pytest.mark.parametrize("value, want", [
    ({"rule": "pc-nic", "label": "PC or laptop", "why": "w", "source": "s"},
     {"rule": "pc-nic", "label": "PC or laptop", "why": "w", "source": "s"}),
    ({"label": "PC or laptop", "why": 3}, {"rule": "", "label": "PC or laptop", "why": "", "source": ""}),
    ({"label": ""}, None), ({"label": 5}, None), ("PC", None), (None, None),
], ids=["whole", "torn-fields", "empty-label", "label-not-text", "not-a-mapping", "none"])
def test_m1_the_consoles_own_helper_passes_a_whole_guess_on_unknown_devices_only(value, want):
    from scanengine.roles import likely_role
    assert likely_role(dev((), "", role_likely=value)) == want
    assert likely_role(dev((), "", role="printer", role_likely=value)) is None


def test_s4_a_maker_only_rule_never_labels_a_fragile_device_but_a_port_hint_still_does():
    assert likely(dev((80,), "CLOUD NETWORK TECHNOLOGY SINGAPORE PTE. LTD.", fragile=True)) is None
    assert likely(dev((), "Apple, Inc.", fragile=True)) is None
    assert likely(dev((62078,), "Apple, Inc.", fragile=True))["rule"] == "apple-mobile"
    assert likely(dev((), "Intel Corporate", fragile=False))["rule"] == "pc-nic"


def test_wording_round_dd80035e_the_table_says_what_the_review_asked():
    rules = {r.id: r for r in likely_roles.load(TABLE)[0]}
    assert "no service open other than 49152" in rules["personal-private-mac"].why                       # M2
    assert "virtual machine" in rules["personal-private-mac"].why                                         # N3
    assert rules["network-gear"].label.startswith("Network equipment or IP phone")                         # S2
    assert "judgement:" in rules["pc-nic"].source and "judgement:" in rules["dns-appliance"].source        # S3
    assert "nmap-services: 8009 ajp13" in rules["google-cast"].source and "IANA 8009" not in rules["google-cast"].source  # S5
    assert "Chromecast" in rules["google-cast"].source and "network requirements" in rules["google-cast"].source.lower()
    assert "Apple TV" in rules["apple-vendor"].label and "Watch" in rules["apple-vendor"].label           # N2
    header = TABLE.read_text().split("likely:")[0]
    assert "unconfirmed" in header                                                                        # N4
    for gone in ("Huawei", "Sony", "Motorola", "Xiaomi"):
        assert gone not in rules["phone-or-tv"].when["vendor_any"], gone
    for gone in ("Realtek", "Qualcomm", "AzureWave"):
        assert gone not in rules["pc-nic"].when["vendor_any"], gone
    assert "Netgear" in rules["network-gear"].when["vendor_any"]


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


# --- M1 / S1 / N1 (review dd80035e): the report, the analyst and the report's gaps ---------------------------------------------

LIKELY = {"rule": "pc-nic", "label": "PC or laptop", "why": "its network card was made by a maker of PC network cards", "source": "s"}


def _report_devices(with_label):
    import test_report_context as trc
    devs = copy.deepcopy(trc.DEVICES) + [trc.device("192.0.2.11", macs=["aa:00:00:00:00:04"], vendor="Intel Corporate",
                                                    ports=[trc.port(135)]),
                                         {**trc.device("192.0.2.12", macs=["aa:00:00:00:00:05"]), "os_family_guess": "windows"}]
    if with_label:
        devs[3]["role_likely"] = dict(LIKELY)
        devs[4]["role_likely"] = dict(LIKELY, rule="windows-rpc", label="Windows computer")
    return devs


def _report(tmp_path, site, with_label, findings=None):
    import test_report_context as trc
    from scanengine.report import render_html
    over = {"inventory.json": _report_devices(with_label)}
    if findings is not None:
        over["findings.json"] = findings
    return render_html(trc.build_ctx(tmp_path, site, over=over))


def test_m1_the_report_for_devices_with_a_likely_role_is_byte_identical_to_the_report_without(tmp_path, site):
    """The report is served on LAN (security.LAN_ROUTE_PATTERNS): it keeps 889d1fe5's cell, so the label changes no byte."""
    a, b = _report(tmp_path / "a", site, False), _report(tmp_path / "b", site, True)
    assert "Likely" not in b and "PC or laptop" not in b
    assert a == b


def test_s1_the_analyst_counts_a_finding_by_real_roles_only(tmp_path, site):
    import test_report_context as trc
    from scanengine.analyst import build_facts
    hit = {"rule": "rpc-open", "severity": "low", "title": "RPC open", "action": "Close it.",
           "devices": [{"id": "192.0.2.11", "name": "192.0.2.11"}, {"id": "192.0.2.12", "name": "192.0.2.12"},
                       {"id": "192.0.2.9", "name": "ADMIN"}]}
    over = {"inventory.json": _report_devices(True), "findings.json": {"findings": [hit], "rule_errors": []}}
    pack = build_facts(trc.plant(tmp_path, artefacts=trc.run_files(over)), site, trc.NOW)
    assert pack["index"]["F:rpc-open"]["data"]["by_role"] == {"unknown": 2, "workstation": 1}       # no guess, no TTL hint
    assert all("Likely" not in json.dumps(f) for f in pack["facts"])


def test_n1_a_table_that_would_not_read_is_in_the_reports_gaps_the_way_rule_errors_are(tmp_path, site):
    import test_report_context as trc
    err = "likely-roles.yml: not valid YAML (ScannerError); no likely roles"
    page = _report(tmp_path, site, False, {"findings": trc.FINDINGS, "rule_errors": [], "likely_role_errors": [err]})
    assert err in page and "could not be read" in page
    clean = _report(tmp_path / "c", site, False, {"findings": trc.FINDINGS, "rule_errors": []})
    assert "likely-roles" not in clean
