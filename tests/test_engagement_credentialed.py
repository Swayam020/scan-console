"""The engagement's optional `credentialed:` clause (M6b-win Task 2): which hosts of an approved
range the scanner may log into, and how. Shape rules, the write-time narrowing check, the checksum
that only changes when a clause exists, the run-time `cred_hosts` brake, the gate that refuses only
a stage named on the command line, and the CLI flags that write the block.

Synthetic data only (RFC 5737 ranges); nothing resolves and no tool runs.
"""
import hashlib
import json

import pytest
import yaml

from scanengine import cli
from scanengine.engagement import (CRED_METHODS, Credentialed, EngagementError, check,
                                   cred_hosts, engagement_checksum, load_engagement)
from scanengine.site import load_site
from test_cli import (APPROVER, COVERS, EID, NOW, RANGE, SITE, approve, stub_pipeline, use_site)
from test_engagement import (APPROVED, END, START, base_doc, edited, load_doc, new,  # noqa: F401
                             site, write_doc)
from test_site import make_site


def _cred(hosts=("192.0.2.4/32",), methods=("smb-registry",), **kw):
    return Credentialed(hosts=tuple(hosts), methods=tuple(methods), **kw)


def _clause_doc(site, hosts=("192.0.2.4/32",), methods=("smb-registry",), **kw):
    return edited(base_doc(site), [("credentialed", {"hosts": list(hosts),
                                                     "methods": list(methods), **kw})])


# --- the shape rules ---------------------------------------------------------------

def test_a_clause_round_trips_through_new_and_load(site):
    path = new(site, credentialed=_cred(timeout_s=90, max_hosts=5))
    eng = load_engagement(site, EID)
    assert eng.credentialed == Credentialed(hosts=("192.0.2.4/32",),
                                            methods=("smb-registry",), timeout_s=90, max_hosts=5)
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert list(doc)[-2:] == ["credentialed", "checksum"]      # the block, before the checksum


def test_a_network_in_the_clause_keeps_its_cidr(site):
    path = new(site, eid="2026-11-cidr", credentialed=_cred(hosts=("192.0.2.0/30",)))
    eng = load_engagement(site, "2026-11-cidr")
    assert eng.credentialed.hosts == ("192.0.2.0/30",) and path.is_file()


def test_present_but_null_is_no_clause(site):
    write_doc(site, edited(base_doc(site), [("credentialed", None)]))
    assert load_engagement(site, EID).credentialed is None


def test_a_clauseless_engagement_hashes_exactly_as_the_nine_key_payload(site):
    """Every engagement written before this clause existed keeps its checksum: the payload is the
    nine keys main hashed, recomputed here from a fixed document."""
    eng = load_doc(site)
    payload = {"id": eng.id, "site": eng.site,
               "approver": {"name": eng.approver_name, "role": eng.approver_role,
                            "email": eng.approver_email},
               "approved_on": eng.approved_on.isoformat(), "ranges": list(eng.ranges),
               "profiles": list(eng.profiles),
               "window": {"start": eng.start.isoformat(), "end": eng.end.isoformat()},
               "scope_sha256": eng.scope_sha256, "intensity": None}
    want = hashlib.sha256(json.dumps(payload, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()
    assert engagement_checksum(eng) == want


def test_a_clause_joins_the_checksum(site):
    plain = load_doc(site)
    write_doc(site, _clause_doc(site))
    hashed = load_engagement(site, EID)
    assert hashed.credentialed is not None and engagement_checksum(hashed) != engagement_checksum(plain)


def test_editing_the_hosts_after_approval_refuses(site):
    new(site, credentialed=_cred())
    path = site.engagements_dir() / f"{EID}.yml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["credentialed"]["hosts"] = ["192.0.2.5/32"]          # one host widened after the signature
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    with pytest.raises(EngagementError, match="was edited after approval"):
        load_engagement(site, EID)


@pytest.mark.parametrize("block, field", [
    (["192.0.2.4"], "credentialed"),                         # not a mapping
    ({"hosts": ["192.0.2.4/32"], "methods": ["smb-registry"], "timeout": 60}, "timeout"),
    ({"methods": ["smb-registry"]}, "hosts"),                # missing
    ({"hosts": ["192.0.2.4/32"]}, "methods"),                # missing
    ({"hosts": "192.0.2.4/32", "methods": ["smb-registry"]}, "hosts"),   # not a list
    ({"hosts": [], "methods": ["smb-registry"]}, "hosts"),   # empty
    ({"hosts": ["a.example.com"], "methods": ["smb-registry"]}, "hosts"),
    ({"hosts": ["2001:db8::1"], "methods": ["smb-registry"]}, "hosts"),
    ({"hosts": ["192.0.2.4/23"], "methods": ["smb-registry"]}, "hosts"),   # host bits set
    ({"hosts": ["192.0.2.4-192.0.2.6"], "methods": ["smb-registry"]}, "hosts"),
    ({"hosts": ["192.0.2.4/32"], "methods": []}, "methods"),  # empty
    ({"hosts": ["192.0.2.4/32"], "methods": ["ssh"]}, "methods"),   # not in the closed list
    ({"hosts": ["192.0.2.4/32"], "methods": ["smb-registry", "smb-registry"]}, "methods"),
    ({"hosts": ["192.0.2.4/32"], "methods": ["smb-registry"], "timeout_s": 9}, "timeout_s"),
    ({"hosts": ["192.0.2.4/32"], "methods": ["smb-registry"], "timeout_s": 301}, "timeout_s"),
    ({"hosts": ["192.0.2.4/32"], "methods": ["smb-registry"], "timeout_s": True}, "timeout_s"),
    ({"hosts": ["192.0.2.4/32"], "methods": ["smb-registry"], "max_hosts": 0}, "max_hosts"),
    ({"hosts": ["192.0.2.4/32"], "methods": ["smb-registry"], "max_hosts": 201}, "max_hosts"),
    ({"hosts": ["192.0.2.4/32"], "methods": ["smb-registry"], "max_hosts": False}, "max_hosts")])
def test_bad_forms_are_refused_naming_the_field(site, block, field):
    write_doc(site, edited(base_doc(site), [("credentialed", block)]))
    with pytest.raises(EngagementError) as got:
        load_engagement(site, EID)
    assert field in str(got.value)


def test_the_closed_method_list_is_smb_registry_today():
    assert CRED_METHODS == ("smb-registry",)


def test_a_host_outside_the_ranges_is_refused_at_write_time(site):
    with pytest.raises(EngagementError, match="not inside this engagement's ranges"):
        new(site, credentialed=_cred(hosts=("198.51.100.5/32",)))


def _scoped_site(tmp_path, deny="192.0.2.250/32\n", fragile="192.0.2.50/32\n"):
    """The lab site with scope.deny / scope.fragile chosen by the test, so an address can be inside
    the engagement's ranges and still denied or fragile."""
    make_site(tmp_path, name="scoped",
              scopes={"scope.allow": "192.0.2.0/24\n", "scope.deny": deny,
                      "scope.fragile": fragile})
    return load_site("scoped", root=tmp_path)


def test_a_denied_address_inside_the_clause_cannot_be_approved(tmp_path):
    """NEXT 623a minor 6: spec §3.3 refuses a clause host inside scope.deny at write time, not only
    the run-time drop."""
    site = _scoped_site(tmp_path, deny="192.0.2.5/32\n")
    with pytest.raises(EngagementError, match="scope.deny"):
        new(site, credentialed=_cred(hosts=("192.0.2.4/30",)))


def test_a_fragile_address_inside_the_clause_cannot_be_approved(tmp_path):
    site = _scoped_site(tmp_path, fragile="192.0.2.5/32\n")
    with pytest.raises(EngagementError, match="scope.fragile"):
        new(site, credentialed=_cred(hosts=("192.0.2.4/30",)))


def test_a_clause_over_the_address_cap_is_refused(site):
    """NEXT 623a minor 5: `cred_hosts` expands address by address, so the clause's total address
    count is capped before it can cost minutes and gigabytes (a /21 is 2048). The clause is parsed
    before any range check, so a network outside the ranges still reaches the cap. 198.18.0.0/21 is
    RFC 2544 benchmark space, the range ruling R24 gives for tests."""
    write_doc(site, _clause_doc(site, hosts=("198.18.0.0/21",)))
    with pytest.raises(EngagementError, match="cap of 1024"):
        load_engagement(site, EID)


# --- cred_hosts: the run-time brake ------------------------------------------------

def test_cred_hosts_expands_a_cidr_and_drops_what_is_outside_the_ranges(site):
    write_doc(site, _clause_doc(site, hosts=("192.0.2.4/30", "192.0.2.250/32",
                                             "192.0.2.50/32", "198.51.100.5/32")))
    eng = load_engagement(site, EID)
    # the /30 expands to its two usable hosts .5 and .6; .250, .50 and the last are all outside
    # eng.ranges (192.0.2.0/25). The default site's deny/fragile hosts sit outside every range, so
    # the deny and fragile drops are tested below, inside one.
    assert cred_hosts(eng, site.scope(), "smb-registry") == ["192.0.2.5", "192.0.2.6"]


def test_cred_hosts_deny_wins_for_an_address_inside_the_range_and_the_clause(tmp_path):
    """NEXT 623a must-fix 5: with the denied address inside both the ranges and the clause, only the
    deny check can drop it. A cred_hosts that ignored `scope.allows` would return .5 as well."""
    site = _scoped_site(tmp_path, deny="192.0.2.5/32\n")
    write_doc(site, _clause_doc(site, hosts=("192.0.2.4/30",)))
    eng = load_engagement(site, EID)
    assert cred_hosts(eng, site.scope(), "smb-registry") == ["192.0.2.6"]


def test_cred_hosts_fragile_wins_for_an_address_inside_the_range_and_the_clause(tmp_path):
    site = _scoped_site(tmp_path, fragile="192.0.2.5/32\n")
    write_doc(site, _clause_doc(site, hosts=("192.0.2.4/30",)))
    eng = load_engagement(site, EID)
    assert cred_hosts(eng, site.scope(), "smb-registry") == ["192.0.2.6"]


def test_cred_hosts_all_dropped_is_an_empty_list_not_none(site):
    write_doc(site, _clause_doc(site, hosts=("192.0.2.250/32",)))
    eng = load_engagement(site, EID)
    assert cred_hosts(eng, site.scope(), "smb-registry") == []


def test_cred_hosts_no_clause_is_none(site):
    eng = load_doc(site)
    assert cred_hosts(eng, site.scope(), "smb-registry") is None


def test_cred_hosts_a_method_not_in_the_clause_is_none(site):
    write_doc(site, _clause_doc(site))
    eng = load_engagement(site, EID)
    assert cred_hosts(eng, site.scope(), "ssh") is None


# --- the gate: refused only when a stage is named ---------------------------------

def test_check_needs_credentialed_on_a_clauseless_engagement_names_winreg(site):
    eng = load_doc(site)
    problems = check(eng, site, "192.0.2.16/28", "quick", NOW, needs_credentialed="smb-registry")
    assert problems == [f"engagement {EID} has no credentialed clause with smb-registry; "
                        "the winreg stage cannot run"]


def test_check_needs_credentialed_with_a_clause_is_quiet(site):
    write_doc(site, _clause_doc(site))
    eng = load_engagement(site, EID)
    assert check(eng, site, "192.0.2.16/28", "quick", NOW,
                 needs_credentialed="smb-registry") == []


def test_check_without_the_keyword_is_quiet(site):
    eng = load_doc(site)
    assert check(eng, site, "192.0.2.16/28", "quick", NOW) == []


# --- the CLI -----------------------------------------------------------------------

def test_engagement_new_writes_the_clause(tmp_path, monkeypatch):
    site = use_site(tmp_path, monkeypatch)
    assert cli.main(["engagement", "new", "--site", SITE, "--id", EID,
                     "--approver-name", APPROVER[0], "--approver-role", APPROVER[1],
                     "--approver-email", APPROVER[2], "--ranges", COVERS,
                     "--profiles", "quick,standard", "--from", START.isoformat(),
                     "--to", END.isoformat(), "--approved-on", APPROVED.isoformat(),
                     "--cred-hosts", "192.0.2.20", "--cred-methods", "smb-registry"]) == 0
    doc = yaml.safe_load((site.engagements_dir() / f"{EID}.yml").read_text(encoding="utf-8"))
    assert doc["credentialed"] == {"hosts": ["192.0.2.20/32"], "methods": ["smb-registry"],
                                   "timeout_s": 60, "max_hosts": 20}
    assert load_engagement(site, EID).credentialed.timeout_s == 60


def test_engagement_new_refuses_half_a_clause(tmp_path, monkeypatch):
    use_site(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as got:
        cli.main(["engagement", "new", "--site", SITE, "--id", EID,
                  "--approver-name", APPROVER[0], "--approver-role", APPROVER[1],
                  "--approver-email", APPROVER[2], "--ranges", COVERS,
                  "--profiles", "quick,standard", "--from", START.isoformat(),
                  "--to", END.isoformat(), "--cred-hosts", "192.0.2.20"])
    assert got.value.code == 2


def test_a_standard_run_on_a_clauseless_engagement_still_runs(tmp_path, monkeypatch):
    """F1: a profile's own stage list never asks for the clause; the winreg stage skips itself.
    The pipeline is stubbed, so only the gate runs."""
    site = use_site(tmp_path, monkeypatch)
    approve(site, profiles=("quick", "standard"))
    stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--no-baseline"]) == 0
