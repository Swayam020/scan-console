"""NEXT 343 T3 (spec v6 §2.1, §2.5, I12, I19): the guard-owned read table and never-ports in scanengine/tiers.py, and the
pure `read_plan` that turns one device's CONFIRMED ports into (ip, port, kind) light reads. T7a calls it; nothing calls it
in T3.

- READ_TABLE is frozen and exactly the §2.1 pairs (I19): tls-then-http ports carry a tls and an http pair, tls-only ports a
  tls pair alone (never an http GET), http-only ports an http pair alone, 22 an ssh pair.
- A service name adds only two things: 8008 as http when ports.json names it exactly "http", and ssh on a port ports.json
  names exactly "ssh". No other port is ever added from a name.
- Never-ports (§2.5) are never planned, on any kind: the fixed list, every OT/medical signature port of the built-in
  ruleset's ot_medical rows, and any port of the device whose service name is jetdirect, ipp, printer or pdl-datastream.
  161 and 162 are never in any plan (no UDP, no SNMP).
- Fail closed: a device record read_plan cannot read raises TierError (the caller makes no plan for it), and so does a
  ruleset tiers cannot judge with.
- tiers.py imports nothing from the web or tls stages, and an edit to their lists does not change the plan (I19, MF2).
Documentation addresses only."""
import ast
import random

import pytest

from scanengine import tiers
from scanengine.rules import load
from scanengine.tiers import TierError
from test_next343_tiers import CONFIG_RULES, REPO, RS, _imports

IP, IP2 = "192.0.2.10", "192.0.2.11"

TLS_THEN_HTTP = {443, 8443, 8006, 5480, 4443, 9443, 10443}
TLS_ONLY = {636, 3269, 465, 993, 995, 990}
HTTP_ONLY = {80, 3000, 5000, 8000, 8080, 8888, 11434, 7860, 8188, 6274, 6333}
FIXED_NEVER = {9100, 9101, 9102, 9103, 515, 631, 21, 23, 69, 161, 162, 554, 5060, 8291, 4786}
OT_MEDICAL = {502, 102, 44818, 20000, 2404, 1911, 4911, 9600, 789, 18245, 18246, 4840, 1962, 2455, 1217, 20547, 5094,
              5006, 5007, 104, 2575, 11112, 2761, 2762}


def row(port, service="", proto="tcp", **extra):
    return {"port": port, "proto": proto, "service": service, "product": "", "version": "", "cpes": [], "scripts": {},
            "cert_sha1": None, **extra}


def plan(*ports, ip=IP):
    return tiers.read_plan({ip: [p if isinstance(p, dict) else row(p) for p in ports]}, RS)


# --- the table (I19) ---------------------------------------------------------------------------------------------------

def test_the_read_table_is_exactly_the_section_2_1_pairs():
    want = ({(p, "tls") for p in TLS_THEN_HTTP} | {(p, "http") for p in TLS_THEN_HTTP}
            | {(p, "tls") for p in TLS_ONLY} | {(p, "http") for p in HTTP_ONLY} | {(22, "ssh")})
    assert tiers.READ_TABLE == frozenset(want)
    assert type(tiers.READ_TABLE) is frozenset


def test_the_read_kinds_are_ssh_tls_and_http():
    assert set(tiers.READ_KINDS) == {"ssh", "tls", "http"}
    assert {k for _, k in tiers.READ_TABLE} == {"ssh", "tls", "http"}


def test_no_http_get_on_a_tls_only_port():
    for port in TLS_ONLY:
        assert (port, "http") not in tiers.READ_TABLE
        assert not tiers.table_allows(port, "http")
        assert tiers.table_allows(port, "tls")


def test_no_tls_handshake_on_an_http_only_port():
    for port in HTTP_ONLY | {8008}:
        assert (port, "tls") not in tiers.READ_TABLE
        assert not tiers.table_allows(port, "tls")


def test_table_allows_takes_8008_http_and_ssh_on_22_or_a_named_port_and_nothing_else():
    """r1 (pen ruling): ssh passes only on 22 or on a port the device's ports.json names exactly "ssh"."""
    assert tiers.table_allows(8008, "http")
    assert tiers.table_allows(22, "ssh")
    assert not tiers.table_allows(2222, "ssh")
    assert tiers.table_allows(2222, "ssh", frozenset({2222}))
    assert not tiers.table_allows(2223, "ssh", frozenset({2222}))
    assert not tiers.table_allows(2222, "ssh", {2222})                      # a mutable set is not read
    assert not tiers.table_allows(2222, "tls", frozenset({2222}))           # NEXT 426 NIT-A: ssh_named adds ssh only
    assert not tiers.table_allows(8081, "http", frozenset({8081}))           # ssh_named adds ssh only
    assert not tiers.table_allows(8081, "http") and not tiers.table_allows(8081, "tls")
    for bad in [(443, "https"), (443, "TLS"), (True, "ssh"), ("22", "ssh"), (443, None), (0, "ssh"), (65536, "ssh")]:
        assert not tiers.table_allows(*bad), bad


def test_a_ssh_named_set_holding_a_bool_or_a_non_int_allows_nothing():
    """NEXT 426 NIT-B: True == 1 and hashes as 1, so frozenset({True}) would pass port 1 by membership alone."""
    assert not tiers.table_allows(1, "ssh", frozenset({True}))
    assert not tiers.table_allows(2222, "ssh", frozenset({2222, True}))
    assert not tiers.table_allows(22, "ssh", frozenset({False}))                 # 22 itself is refused with the bad set
    for bad in (frozenset({2222.0}), frozenset({"2222"}), frozenset({2222, None}), frozenset({0}), frozenset({65536})):
        assert not tiers.table_allows(2222, "ssh", bad), bad


def test_the_never_ports_are_the_fixed_list_and_the_ot_medical_signature_ports():
    assert FIXED_NEVER <= tiers.NEVER_PORTS
    assert OT_MEDICAL <= tiers.NEVER_PORTS
    assert tiers.NEVER_PORTS == frozenset(FIXED_NEVER | OT_MEDICAL)
    assert tiers.NEVER_SERVICES == frozenset({"jetdirect", "ipp", "printer", "pdl-datastream"})


def test_the_ot_medical_snapshot_is_exactly_the_built_in_ot_medical_rows_ports():
    """The fixed snapshot (the door's floor) and the built-in ruleset's ot_medical rows say the same: a port added to an
    OT/medical row in rules.yml without the snapshot fails here."""
    assert tiers.ot_medical_ports(RS) == tiers.OT_MEDICAL_PORTS == frozenset(OT_MEDICAL)


def test_no_never_port_and_no_snmp_port_is_on_the_read_table():
    ports = {p for p, _ in tiers.READ_TABLE}
    assert not ports & tiers.NEVER_PORTS
    assert not ports & {161, 162}


# --- read_plan ----------------------------------------------------------------------------------------------------------

def test_a_tls_then_http_port_plans_tls_then_http():
    assert plan(443) == ((IP, 443, "tls"), (IP, 443, "http"))


def test_a_tls_only_port_plans_tls_alone():
    for port in TLS_ONLY:
        assert plan(port) == ((IP, port, "tls"),)


def test_an_http_only_port_plans_http_alone():
    for port in HTTP_ONLY:
        assert plan(port) == ((IP, port, "http"),)


def test_22_plans_ssh():
    assert plan(22) == ((IP, 22, "ssh"),)


def test_8008_is_http_only_when_named_exactly_http():
    assert plan(row(8008, "http")) == ((IP, 8008, "http"),)
    for name in ("", "http-alt", "HTTP", "https", "http ", "ssl/http", None):
        assert plan(row(8008, name)) == (), name


def test_no_other_port_is_added_from_a_service_name():
    for port in (81, 8081, 8009, 9000, 7547, 49152):
        for name in ("http", "https", "http-alt", "http-proxy", "ssl/http", "ssl", "imaps", "ldaps"):
            assert plan(row(port, name)) == (), (port, name)


def test_a_port_named_exactly_ssh_plans_ssh_alone():
    assert plan(row(2222, "ssh")) == ((IP, 2222, "ssh"),)
    assert plan(row(2222, "SSH")) == () and plan(row(2222, "ssh ")) == () and plan(row(2222, "openssh")) == ()


def test_a_table_port_named_ssh_gets_the_ssh_read_only():
    """[J] fewer packets: a port the scanner named ssh gets no ClientHello and no GET it cannot parse."""
    assert plan(row(443, "ssh")) == ((IP, 443, "ssh"),)
    assert plan(row(80, "ssh")) == ((IP, 80, "ssh"),)


def test_an_unconfirmed_port_is_never_planned():
    assert plan(row(443, unconfirmed=True), row(22, unconfirmed=True), row(80, unconfirmed="yes")) == ()
    assert plan(row(80, unconfirmed=False), row(22, unconfirmed=None)) == ((IP, 22, "ssh"), (IP, 80, "http"))


def test_a_udp_or_unnamed_proto_port_is_never_planned():
    assert plan(row(443, proto="udp"), row(80, proto="sctp"), row(22, proto="")) == ()
    no_proto = row(22)
    del no_proto["proto"]
    assert plan(no_proto) == ()


def test_the_plan_is_ordered_by_address_then_port_with_tls_before_http():
    p = tiers.read_plan({IP2: [row(443), row(22)], IP: [row(8080), row(443), row(22)]}, RS)
    assert p == ((IP, 22, "ssh"), (IP, 443, "tls"), (IP, 443, "http"), (IP, 8080, "http"),
                 (IP2, 22, "ssh"), (IP2, 443, "tls"), (IP2, 443, "http"))


def test_a_port_listed_twice_is_planned_once():
    assert plan(443, 443, row(443, "https")) == ((IP, 443, "tls"), (IP, 443, "http"))


def test_an_empty_device_plans_nothing():
    assert tiers.read_plan({}, RS) == ()
    assert tiers.read_plan({IP: []}, RS) == ()


# --- never-ports ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("port", sorted(FIXED_NEVER | OT_MEDICAL))
def test_a_never_port_is_never_planned_whatever_its_name(port):
    for name in ("", "http", "ssh"):
        assert plan(row(port, name)) == (), (port, name)


@pytest.mark.parametrize("service", ["jetdirect", "ipp", "printer", "pdl-datastream", "IPP", " jetdirect "])
def test_a_port_named_for_printing_is_never_planned(service):
    assert plan(row(443, service)) == ()
    assert plan(row(80, service), row(22)) == ((IP, 22, "ssh"),)


def test_a_printing_name_on_one_address_or_an_unconfirmed_row_bars_that_port_on_the_whole_device():
    p = tiers.read_plan({IP: [row(443)], IP2: [row(443, "ipp", unconfirmed=True), row(22)]}, RS)
    assert p == ((IP2, 22, "ssh"),)
    p = tiers.read_plan({IP: [row(80), row(80, "jetdirect", proto="udp")]}, RS)
    assert p == ()


def test_never_ports_of_a_device_names_its_printing_ports():
    got = tiers.never_ports({IP: [row(443, "ipp"), row(8080)], IP2: [row(10443, "pdl-datastream")]}, RS)
    assert {443, 10443} <= got and 8080 not in got
    assert tiers.NEVER_PORTS <= got


def test_161_and_162_are_never_in_any_plan():
    for port in (161, 162):
        for name in ("snmp", "http", "ssh", ""):
            for proto in ("tcp", "udp"):
                assert plan(row(port, name, proto=proto)) == ()


def test_a_random_device_never_gets_a_never_port_or_an_off_table_pair():
    rng = random.Random(343)
    pool = sorted(TLS_THEN_HTTP | TLS_ONLY | HTTP_ONLY | FIXED_NEVER | OT_MEDICAL | {22, 8008, 2222, 8081, 3389, 445})
    names = ["", "http", "ssh", "ipp", "jetdirect", "printer", "pdl-datastream", "https", "snmp"]
    for _ in range(400):
        rows = {ip: [row(rng.choice(pool), rng.choice(names), proto=rng.choice(["tcp", "tcp", "udp"]),
                         unconfirmed=rng.random() < 0.2) for _ in range(rng.randint(0, 8))] for ip in (IP, IP2)}
        named = {r["port"] for rs in rows.values() for r in rs if r["service"].strip().lower() in tiers.NEVER_SERVICES}
        for ip, port, kind in tiers.read_plan(rows, RS):
            assert port not in tiers.NEVER_PORTS and port not in named and port not in (161, 162)
            assert tiers.table_allows(port, kind, tiers.ssh_named_ports(rows))      # r1: ssh only on 22 or a named port
            assert kind != "http" or (port, "http") in tiers.READ_TABLE or port == 8008
            assert kind != "tls" or (port, "tls") in tiers.READ_TABLE


# --- fail closed ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("device", [
    None, [], "192.0.2.10", {IP: None}, {IP: "443"}, {IP: [443]}, {IP: [{"port": "443", "proto": "tcp"}]},
    {IP: [{"port": True, "proto": "tcp"}]}, {IP: [{"port": 0, "proto": "tcp"}]}, {IP: [{"port": 65536, "proto": "tcp"}]},
    {IP: [{"proto": "tcp"}]}, {IP: [{"port": 443, "proto": "tcp", "service": 7}]},
    {"example.com": [row(443)]}, {"192.0.2.010": [row(443)]}, {"192.0.2.1 ": [row(443)]}, {"::1": [row(443)]},
    {None: [row(443)]}, {"192.0.2.256": [row(443)]},
], ids=lambda d: repr(d)[:40])
def test_a_device_record_it_cannot_read_raises(device):
    with pytest.raises(TierError):
        tiers.read_plan(device, RS)


def test_a_ruleset_tiers_cannot_judge_with_raises(tmp_path):
    with pytest.raises(TierError):
        tiers.read_plan({IP: [row(443)]}, None)
    site = tmp_path / "site.yml"
    site.write_text("fragile: []\n")
    from scanengine.rules import load_layers
    with pytest.raises(TierError):
        tiers.read_plan({IP: [row(443)]}, load_layers(CONFIG_RULES, site))


def test_read_plan_does_not_change_its_input():
    device = {IP: [row(443), row(22, unconfirmed=True)]}
    before = repr(device)
    plan_ = tiers.read_plan(device, RS)
    assert repr(device) == before and plan_ == ((IP, 443, "tls"), (IP, 443, "http"))


# --- the stage lists never reach the plan (I19, MF2) ----------------------------------------------------------------

STAGE_MODULES = {"scanengine.stages.web", "scanengine.stages.tls", "scanengine.stages"}


@pytest.mark.parametrize("module", ["tiers.py", "guard.py", "lightwire.py"])
def test_the_guard_side_modules_import_nothing_from_the_web_or_tls_stage(module):
    path = REPO / "scanengine" / module
    got = _imports(path)
    bad = {m for m in got if m.startswith(("scanengine.stages.web", "scanengine.stages.tls"))
           or m in ("scanengine.stages.web", "scanengine.stages.tls")}
    assert not bad, bad
    names = {n.id for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.Name)} | \
        {n.attr for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.Attribute)}
    assert not names & {"WEB_PORTS", "TLS_FIRST_PORTS", "IMPLICIT_TLS_PORTS", "_candidates", "web", "tls_stage"}


def test_tiers_still_imports_only_its_pure_modules():
    assert _imports(REPO / "scanengine" / "tiers.py", members=False) <= {"dataclasses", "re", "scanengine.rules"}


def test_widening_the_web_and_tls_stage_lists_does_not_change_the_plan(monkeypatch):
    from scanengine.stages import tls as tls_stage
    from scanengine.stages import web
    device = {IP: [row(9999, "http"), row(9998), row(443), row(4433, "ssl/http")]}
    before = tiers.read_plan(device, RS)
    monkeypatch.setattr(web, "WEB_PORTS", web.WEB_PORTS | {9999, 9998, 4433})
    monkeypatch.setattr(web, "TLS_FIRST_PORTS", web.TLS_FIRST_PORTS | {9998, 4433})
    monkeypatch.setattr(tls_stage, "IMPLICIT_TLS_PORTS", tls_stage.IMPLICIT_TLS_PORTS | {9999})
    assert tiers.read_plan(device, RS) == before == ((IP, 443, "tls"), (IP, 443, "http"))


def test_only_the_guard_calls_read_plan():
    """T3: T7a is its first caller (T7a-1: Guard.tier_plan_build), and the only one."""
    callers = []
    for root in ("scanengine", "app"):
        for path in (REPO / root).rglob("*.py"):
            if path.name == "tiers.py":
                continue
            tree = ast.parse(path.read_text())
            if any(isinstance(n, ast.Attribute) and n.attr == "read_plan" or isinstance(n, ast.Name)
                   and n.id == "read_plan" for n in ast.walk(tree)):
                callers.append(path.name)
    assert callers == ["guard.py"]


def test_a_fresh_load_of_the_built_in_rules_gives_the_same_ot_medical_ports():
    assert tiers.ot_medical_ports(load(CONFIG_RULES)) == tiers.OT_MEDICAL_PORTS


# --- r1 (safety r0 36158915; pen ruling on the ssh backstop, NIT-2) ----------------------------------------------------

def test_ssh_named_ports_are_the_confirmed_tcp_ports_named_exactly_ssh():
    device = {IP: [row(2222, "ssh"), row(2223, "SSH"), row(2224, "ssh", unconfirmed=True), row(2225, "ssh", proto="udp"),
                   row(22, "ssh")],
              IP2: [row(8022, "ssh"), row(80, "http")]}
    assert tiers.ssh_named_ports(device) == frozenset({2222, 22, 8022})
    assert tiers.ssh_named_ports({}) == frozenset()
    assert type(tiers.ssh_named_ports(device)) is frozenset


@pytest.mark.parametrize("device", [None, {IP: [{"port": "22", "proto": "tcp", "service": "ssh"}]},
                                    {"example.com": [row(22, "ssh")]}], ids=repr)
def test_ssh_named_ports_of_a_record_it_cannot_read_raises(device):
    with pytest.raises(TierError):
        tiers.ssh_named_ports(device)


def test_every_planned_read_passes_the_table_with_the_devices_ssh_named_ports():
    """The plan and the table are two gates over one rule: each planned read passes table_allows(…, ssh_named)."""
    rng = random.Random(3431)
    pool = sorted(TLS_THEN_HTTP | TLS_ONLY | HTTP_ONLY | {22, 8008, 2222, 2200, 8081})
    for _ in range(300):
        rows = {ip: [row(rng.choice(pool), rng.choice(["", "ssh", "http", "SSH"]), unconfirmed=rng.random() < 0.2)
                     for _ in range(rng.randint(0, 6))] for ip in (IP, IP2)}
        named = tiers.ssh_named_ports(rows)
        for _, port, kind in tiers.read_plan(rows, RS):
            assert tiers.table_allows(port, kind, named), (port, kind, named)


class _LyingStr(str):
    def __eq__(self, other):
        return True

    __hash__ = str.__hash__


def test_a_str_subclass_is_no_address():
    assert not tiers._ipv4_ok(_LyingStr("192.0.2.10"))
    with pytest.raises(TierError):
        tiers.read_plan({_LyingStr("192.0.2.10"): [row(22)]}, RS)
