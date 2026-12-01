"""NEXT 332 (1 Dec laptop QA gap #2): the four iPhones and iPads on the office LAN stayed "Likely Apple iPhone or iPad" with TCP
62078 (Apple's lockdown service) open. Pen ruling (1 Dec, from the run's own counts: all four have 62078 and 49152 and nothing
else; three have a private MAC, one a global MAC whose OUI nmap's table does not name): a confirmed role `apple-mobile`,
"Apple iPhone or iPad", when 62078 is open AND the only other open ports are among {49152} (the iOS shape) AND the card is
Apple's (OUI) OR every MAC is private (iOS gives each Wi-Fi network its own locally administered address by default).
Anything else keeps config/likely-roles.yml's `apple-mobile` guess. No UDP and no mDNS reader exist, so no mDNS signal.

Role rules get two role-only conditions for it, as NEXT 315 added `ports_none`: `ports_only` (every open port, any protocol,
is in the list, as likely-roles reads it; a fragile signature's reads TCP only) and `mac_private` (true: the device has a
MAC and every MAC has the locally administered bit, likely_roles' own reading). The role is no probe input: no fragile
signature, finding rule or stage reads it. For the console it is an endpoint; for the coverage section it is a host listed
by itself, as camera and printer are (no one installs a monitoring agent on a phone). Addresses RFC 5737, MACs invented."""
import re
from pathlib import Path

import pytest

from scanengine import earlier_roles, likely_roles, report
from scanengine.rules import assign_roles, load, matches
from test_rules import CONFIG_RULES, device, rules_file

FEED_JS = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "feed.js"
LIKELY = Path(__file__).resolve().parents[1] / "config" / "likely-roles.yml"
PRIVATE = "da:a1:19:00:00:01"        # 2nd hex digit a: locally administered
PRIVATE_2 = "f2:00:00:00:00:02"      # 2: locally administered
GLOBAL = "3c:22:fb:00:00:03"         # 2nd hex digit c: a global (vendor-assigned) address


def _dev(ports=(62078, 49152), macs=(PRIVATE,), vendor="", unconfirmed=(), udp=()):
    d = device("192.0.2.70", ports=ports, vendor=vendor)
    d["macs"] = list(macs)
    for p in d["ports"]:
        if p["port"] in unconfirmed:
            p["unconfirmed"] = True
    d["ports"] += [{"port": p, "proto": "udp", "service": "", "product": ""} for p in udp]
    return d


def _role(**kw):
    d = _dev(**kw)
    assign_roles([d], load(CONFIG_RULES).roles)
    return d


def _likely(d):
    rules, errors = likely_roles.load(LIKELY)
    assert not errors
    return next((r.id for r in rules if likely_roles.matches(d, r.when)), None)


# --- the pen's four fixtures ------------------------------------------------------------------------------------------------

def test_pin_the_ios_shape_with_a_private_mac_is_confirmed():
    assert _role()["role"] == "apple-mobile"


def test_pin_a_global_mac_no_table_names_stays_likely():
    d = _role(macs=(GLOBAL,))
    assert d["role"] == "unknown" and _likely(d) == "apple-mobile"


def test_pin_62078_with_ssh_is_not_confirmed():
    """62078 + 22: not the iOS shape. The SSH box reads linux, as it did before this rule (an earlier role never shadows it)."""
    d = _role(ports=(62078, 22))
    assert d["role"] == "linux"


def test_pin_an_apple_card_is_confirmed_whatever_its_mac_bit():
    assert _role(macs=(GLOBAL,), vendor="Apple, Inc.")["role"] == "apple-mobile"
    assert _role(ports=(62078,), macs=(GLOBAL,), vendor="Apple, Inc.")["role"] == "apple-mobile"


# --- both sides of each condition -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kw", [
    {"ports": (62078,)},                                   # 49152 is allowed, not required
    {"macs": (PRIVATE, PRIVATE_2)},                        # two private addresses (two networks' worth)
    {"vendor": "Apple, Inc.", "macs": ()},                 # an Apple card read without a MAC list (an older inventory)
], ids=["62078-alone", "two-private", "apple-no-macs"])
def test_confirmed(kw):
    assert _role(**kw)["role"] == "apple-mobile"


@pytest.mark.parametrize("kw", [
    {"ports": (49152,)},                                   # no lockdown port
    {"ports": (62078, 8080)},                              # another port: not the iOS shape
    {"ports": (62078, 49152), "udp": (5353,)},             # any protocol counts, as for every role rule
    {"macs": (PRIVATE, GLOBAL)},                           # not every MAC private
    {"macs": ()},                                          # no MAC at all: private cannot be read
    {"macs": ("da:a1:19",)},                               # a torn MAC is not private
    {"vendor": "Applied Materials", "macs": (GLOBAL,)},    # not Apple's card (whole word, the IEEE name)
    {"vendor": "Pineapple Tech", "macs": (GLOBAL,)},
], ids=["no-62078", "other-port", "udp-port", "mixed-macs", "no-macs", "torn-mac", "applied", "pineapple"])
def test_not_confirmed_and_still_likely_where_62078_is_open(kw):
    d = _role(**kw)
    assert d["role"] != "apple-mobile"
    if 62078 in [p["port"] for p in d["ports"]] and d["role"] == "unknown":
        assert _likely(d) == "apple-mobile"


def test_an_unconfirmed_lockdown_port_is_marked_as_the_one_the_role_leans_on():
    d = _role(unconfirmed=(62078,))
    assert d["role"] == "apple-mobile" and d["role_confirmed"] == "unknown" and d["role_unconfirmed_ports"] == [62078]


def test_an_unconfirmed_extra_port_keeps_the_device_unconfirmed():
    """The full port set chooses, as for every role rule: an extra port, even unconfirmed, is not the iOS shape."""
    d = _role(ports=(62078, 49152, 8080), unconfirmed=(8080,))
    assert d["role"] == "unknown"


def test_no_earlier_role_rule_shadows_it_and_it_shadows_none():
    """It sits before `windows`; its ports_only means a device it takes has no port another rule reads but camera's maker
    regex, printer's ports and the name rules, which all come first."""
    roles = load(CONFIG_RULES).roles
    at = [i for i, r in enumerate(roles) if r.role == "apple-mobile"]
    assert len(at) == 2 and at[1] == at[0] + 1
    windows = next(i for i, r in enumerate(roles) if r.role == "windows")
    assert at[1] < windows
    for r in roles[at[0]:at[1] + 1]:
        assert r.when["ports_any"] == [62078] and r.when["ports_only"] == [62078, 49152]


# --- the two new role-only conditions ---------------------------------------------------------------------------------------

def test_ports_only_and_mac_private_read_as_likely_roles_reads_them():
    assert matches(_dev(), {"ports_only": [62078, 49152]})
    assert not matches(_dev(ports=(62078, 22)), {"ports_only": [62078, 49152]})
    assert matches(_dev(ports=()), {"ports_only": [62078]})              # none open holds, as likely-roles reads it
    assert matches(_dev(), {"mac_private": True})
    assert not matches(_dev(macs=(GLOBAL,)), {"mac_private": True})
    for macs in [(PRIVATE,), (GLOBAL,), (PRIVATE, GLOBAL), (), ("da-a1-19-00-00-01",), ("DA:A1:19:00:00:01",), ("x",)]:
        d = _dev(macs=macs)
        assert matches(d, {"mac_private": True}) == likely_roles.matches(d, {"mac_private": True}), macs


@pytest.mark.parametrize("when, error", [
    ("{ports_any: [62078], mac_private: false}", "mac_private must be true"),
    ("{ports_any: [62078], mac_private: yes-ish}", "mac_private must be true"),
    ("{ports_any: [62078], ports_only: []}", "ports_only must be a non-empty list of ports 1-65535"),
    ("{ports_any: [62078], ports_only: [70000]}", "ports_only must be a non-empty list of ports 1-65535"),
])
def test_bad_values_are_refused(tmp_path, when, error):
    rs = load(rules_file(tmp_path, "rules.yml", f"roles:\n  - role: x\n    when: {when}\n"))
    assert rs.roles == [] and error in rs.errors[0]


@pytest.mark.parametrize("key", ["ports_only: [62078]", "mac_private: true"])
def test_a_finding_rule_refuses_them(tmp_path, key):
    rs = load(rules_file(tmp_path, "rules.yml", "rules:\n  - id: r1\n    severity: low\n    title: t\n"
                                   f"    when: {{ports_any: [62078], {key}}}\n    action: a\n"))
    assert rs.rules == [] and "role-rule condition only" in rs.errors[0]


# --- what the role means to the rest of the product -------------------------------------------------------------------------

def _js_tuple(name):
    m = re.search(rf"const {name} = \[([^\]]*)\]", FEED_JS.read_text())
    return tuple(re.findall(r"'([^']+)'", m.group(1)))


def test_its_words_in_python_and_js():
    assert earlier_roles.ROLE_LABEL["apple-mobile"] == "Apple iPhone or iPad"
    assert "'apple-mobile': 'Apple iPhone or iPad'" in FEED_JS.read_text()


def test_it_is_an_endpoint_in_python_and_js():
    assert "apple-mobile" in likely_roles.ENDPOINT_ROLES and likely_roles.ENDPOINT_ROLES == _js_tuple("ENDPOINT_ROLES")   # 344: + Mac
    assert likely_roles.class_word("apple-mobile", _dev()) == likely_roles.CLASS_WORD["endpoint"]
    assert "if (ENDPOINT_ROLES.includes(role)) return 'endpoint';" in FEED_JS.read_text()


def test_coverage_lists_it_as_a_host_not_under_a_role():
    assert "apple-mobile" in report.OTHER_ROLES


def test_no_fragile_signature_or_finding_rule_reads_it():
    rs = load(CONFIG_RULES)
    assert not any("apple-mobile" in (r.when.get("role_in") or []) for r in rs.rules)
    assert "apple-mobile" not in CONFIG_RULES.read_text().split("\nfragile:")[1]


def test_a_stop_in_versions_never_holds_it(tmp_path):
    """Review 892f29da MUST 1 + SHOULD 2 (pen: (a)+(b)): the Stop-in-versions hold lists every condition a role or finding rule
    may carry in exactly one set, the two new role-only ones as safe (they read the ports listing and discover's MACs, data
    collected before versions), so a confirmed iPhone keeps its role after such a Stop. A role-only condition added later and
    not listed safe would be held (fails closed: _held_by reads SAFE alone), and the partition assert names it."""
    from app import feedview
    from scanengine import rules
    assert {"ports_only", "mac_private"} <= feedview.SAFE_CONDITIONS
    assert set(rules.ROLE_CONDITIONS) - {"role_in"} == feedview.SAFE_CONDITIONS | feedview.HELD_CONDITIONS
    _, safe_roles = feedview._rules_without_products(tmp_path / "sites", "lab")
    assert "apple-mobile" in safe_roles
