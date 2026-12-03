"""The unknown-device module (M7 Task 17): which devices a run gave no role to, and what a person
could write for one of them.

`unknown` is the role layer's own rule (`scanengine/roles.py` role, the one the old hosts table applied
before NEXT 458a removed it), so the number on a KPI and the row a filter keeps can never
disagree about what "no role" means: the word `unknown`, a null, an empty string and an inventory
written before roles existed are all one fact.

`suggest` is deterministic and code-free. It reads the shipped `RoleRule.when` mappings and reports
the ones a device nearly satisfied — a single missing port for a `ports_all`, a `vendor_regex` that
matched a role this device did not get, a `name_regex` whose text is one character from matching, and
an open port no rule in either layer mentions (highest port first, after every near miss). It writes
nothing and never names a role the shipped rules do not contain: a suggestion is a candidate for a
person to paste into `sites/NAME/rules.yml`, not a guess the console acts on. `site_rule_stub` prints
suggestions as the YAML block that paste is, which is why every test here parses one through
`scanengine/rules.py:143-148` and asks for zero errors.

Everything is the product's own role layer, `config/rules.yml` with no site file on top, so each
expectation is a role and a port that ship today: 554 and the camera vendor list
(`config/rules.yml:22-26`), 22 and `linux` (`:31-32`), the domain-controller's four ports
(`:12-13`). No scanner, no socket, no site folder other than a `rules.yml` under tmp_path.
"""
import copy
from pathlib import Path

from scanengine.roles import role as _role
from scanengine import rules, unclassified

REPO = Path(__file__).resolve().parents[1]
PRODUCT_RULES = REPO / "config" / "rules.yml"

ROLES = rules.load(PRODUCT_RULES).roles          # the shipped role layer, exactly as it ships
ROLE_NAMES = {r.role for r in ROLES}
CAMERA_VENDOR = next(r for r in ROLES if "vendor_regex" in r.when)
VENDOR_REGEX = CAMERA_VENDOR.when["vendor_regex"]
VENDOR = "hikvision"                             # a maker the shipped list names (`:26`)


def device(ip, *, role=None, ports=(), vendor="", netbios=None) -> dict:
    """One inventory record in the shape `scanengine.rules.matches` reads. `ports` is a list of port
    numbers, all tcp and all answering with nothing, which is all a suggestion looks at."""
    return {"id": ip, "ips": [ip], "macs": [], "vendor": vendor,
            "names": {"netbios": netbios, "rdp": None, "tls": []},
            "ports": [{"port": p, "proto": "tcp", "service": "", "product": ""} for p in ports],
            "smb_signing": None, "wazuh": None, "wazuh_checked": True, "web": [],
            "fragile": False, "role": role, "evidence": []}


def paste(tmp_path: Path, suggestions, name: str = "rules.yml"):
    """What a person does with a stub: the lines, pasted under `roles:` in a site's own `rules.yml`.
    Returns the stub's text and the layer it parsed to, so a test can read both."""
    stub = unclassified.site_rule_stub(suggestions)
    path = tmp_path / name
    path.write_text("roles:\n" + stub, encoding="utf-8")
    return stub, rules.load(path)


# --- which devices have no role --------------------------------------------------------------------

def test_a_device_with_no_role_of_any_kind_is_one_of_the_unknown_ones():
    """The word, a null and an empty string are the same answer, and a device the rules did label is
    not in the list at all."""
    devices = [device("192.0.2.5", role="unknown", ports=[554]),
               device("192.0.2.6", role=None, ports=[22]),
               device("192.0.2.7", role="", ports=[22]),
               device("192.0.2.8", role="printer", ports=[9100])]
    assert [d["id"] for d in unclassified.unknown(devices)] == ["192.0.2.5", "192.0.2.6",
                                                               "192.0.2.7"]
    assert unclassified.unknown([]) == []


def test_the_unknown_rule_is_the_one_the_role_layer_applies():
    """One rule, two readers: a role key that is absent altogether — an inventory written before
    devices carried roles — is unknown here exactly as `scanengine.roles.role` reads it (the rule the
    old hosts table applied too, gone with NEXT 458a), so the KPI's count and every role filter count
    the same devices."""
    no_key = {k: v for k, v in device("192.0.2.9", role="camera", ports=[554]).items()
              if k != "role"}
    devices = [device("192.0.2.5", role="unknown"), device("192.0.2.6", role=None),
               device("192.0.2.7", role=""), device("192.0.2.8", role="linux"), no_key]
    assert [d["id"] for d in unclassified.unknown(devices)] == \
        [d["id"] for d in devices if _role(d) == "unknown"]
    assert no_key["id"] in [d["id"] for d in unclassified.unknown(devices)]


# --- what a person could write for one -------------------------------------------------------------

def test_a_device_with_554_open_is_suggested_as_a_camera_by_the_shipped_port_rule():
    """The suggestion is the shipped rule itself, whole: the same role, the same `when`, in the shape
    a site layer takes. Nothing is invented and nothing is dropped."""
    got = unclassified.suggest(device("192.0.2.5", role="unknown", ports=[554]), ROLES)
    assert [(s["role"], s["when"]) for s in got] == [("camera", {"ports_any": [554]})]
    assert set(got[0]) == {"role", "when", "evidence", "because"}
    assert got[0]["evidence"] and got[0]["because"]


def test_a_camera_vendor_that_was_given_no_role_is_suggested_quoting_the_regex_it_matched():
    """A vendor string the shipped list names is a suggestion even with nothing open on the device:
    the evidence quotes the regex it matched, so a reader can see why this role was offered."""
    host = device("192.0.2.6", role=None, vendor=VENDOR)
    got = unclassified.suggest(host, ROLES)
    assert [(s["role"], s["when"]) for s in got] == [("camera", {"vendor_regex": VENDOR_REGEX})]
    words = got[0]["evidence"] + got[0]["because"]
    assert VENDOR_REGEX in words                     # the rule is shown, not just a role name
    assert host["vendor"] in words                   # and the text of this device that matched it


def test_a_device_with_only_22_open_becomes_the_linux_host_the_shipped_rule_names(tmp_path):
    """`suggest` never invents a role: the only role offered for 22 is the one config/rules.yml's `linux` rule
    already gives it, and the stub a person pastes parses as that rule. NEXT 308: network-device also reads 22, but only
    with a network maker's card; this device has no maker, so it is not offered."""
    got = unclassified.suggest(device("192.0.2.7", role="", ports=[22]), ROLES)
    assert [(s["role"], s["when"]) for s in got] == [("linux", {"ports_any": [22]})]
    stub, loaded = paste(tmp_path, got)
    assert loaded.errors == []                       # a human can paste this as it stands
    assert [r.role for r in loaded.roles] == ["linux"]
    assert "ports_any: [22]" in stub


def test_a_port_no_rule_in_the_shipped_file_mentions_is_a_stub_and_no_invented_role(tmp_path):
    """8888 belongs to no shipped role and no shipped finding, so the stub asks about it rather than
    naming a role for it: the port is there, the `when` is the port, and the layer still parses."""
    got = unclassified.suggest(device("192.0.2.8", role="unknown", ports=[8888]), ROLES)
    assert [s["when"] for s in got] == [{"ports_any": [8888]}]
    assert got[0]["role"] in ROLE_NAMES | {"unknown"}
    stub, loaded = paste(tmp_path, got)
    assert loaded.errors == []
    assert "ports_any: [8888]" in stub


def test_a_near_miss_sorts_before_a_port_no_rule_explains(tmp_path):
    """Three of the domain-controller's four ports plus one nobody mentions: the near miss is the
    more specific answer and comes first, naming the port that is missing; the unexplained port
    follows it, and both parse as site roles."""
    got = unclassified.suggest(device("192.0.2.9", role=None, ports=[53, 88, 389, 8888]), ROLES)
    assert len(got) == 2, got
    assert got[0]["role"] == "domain-controller"
    assert got[0]["when"] == {"ports_all": [53, 88, 389, 445]}
    assert "445" in got[0]["evidence"] + got[0]["because"]     # the port that is missing, by number
    assert got[1]["when"] == {"ports_any": [8888]}
    stub, loaded = paste(tmp_path, got)
    assert loaded.errors == [] and len(loaded.roles) == 2


def test_two_ports_no_rule_explains_are_listed_highest_port_first():
    """Two silent ports, neither named by any rule: the higher one first, so a person pastes the one
    most likely to matter first."""
    got = unclassified.suggest(device("192.0.2.10", role="unknown", ports=[7777, 8888]), ROLES)
    assert [s["when"] for s in got] == [{"ports_any": [8888]}, {"ports_any": [7777]}]


def test_suggesting_writes_nothing_and_reads_the_same_device_the_same_way_twice():
    """Deterministic, and code-free: no file, no device field changed, and the same device gives the
    same list — a suggestion is an answer about the inventory, not an edit to it."""
    host = device("192.0.2.11", role=None, ports=[554], vendor=VENDOR)
    before = copy.deepcopy(host)
    first = unclassified.suggest(host, ROLES)
    assert unclassified.suggest(host, ROLES) == first
    assert host == before


def test_a_stub_of_nothing_at_all_is_nothing_to_paste():
    """A device with no suggestion and no unexplained port gives a human no lines, which the page
    prints as no block at all rather than as an empty `roles:` header."""
    assert unclassified.site_rule_stub([]) == ""
