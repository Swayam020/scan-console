"""The CVEs a distro backport rules out: kept, under their own key, beside the vulns.

A distro 'fixed' decision is the KB saying the release shipped the fix in a backport, so the
service is not affected: never a finding, never a rule input, never a risk total. It is still worth
recording — with the release and the fixed version the OVAL row named — as the negative that was
looked up and decided. Synthetic data only: documentation addresses, invented products and CVE ids,
a KB built in tmp_path. No network, no real knowledge base.
"""
import json
from pathlib import Path

import pytest

import scanengine.vulnkb.http as vulnkb_http
from helpers import make_scope
from scanengine import inventory, rules, vulns
from scanengine.report_vulns import vulns_context
from scanengine.vulnkb.model import RuledOut, analyse_vulns, analyse_vulns_all
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import (CpeMatch, CveRecord, EpssRecord, KevRecord, OvalPackageState,
                                     VulnStore)
from vuln_fixture import EXPECTED, HOSTS, build_store, plant_run

SCOPE = make_scope(["192.0.2.0/24"])
CONFIG = Path(__file__).resolve().parents[1] / "config"
FIXED = "fixed by distro backport"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("the lookup must not touch the network")
    monkeypatch.setattr("socket.socket", blocked)
    monkeypatch.setattr(vulnkb_http, "https_get", blocked)


# --- a KB whose OVAL rows say two of the CVEs are backported --------------------------------------

WIDGET = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"


def _cpe(cve):
    return CpeMatch(cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
                    parent_operator=None, criteria=WIDGET, vulnerable=True,
                    version_end_including="99.0")


@pytest.fixture
def store(tmp_path):
    """One Ubuntu banner, three CVEs the NVD layer matches: two the distro fixed by a backport,
    one still below its fix."""
    s = VulnStore(tmp_path / "kb.sqlite")
    s.initialize()
    for cve, score, version in (("CVE-0000-3001", 9.0, "3.1"), ("CVE-0000-3002", 5.0, "4.0"),
                                ("CVE-0000-3003", 7.5, "3.1")):
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", score, version, None))
        s.replace_cpe_matches(cve, [_cpe(cve)])
    for cve, fixed in (("CVE-0000-3001", "1:9.9p9-1ubuntu0.5"),
                       ("CVE-0000-3002", "1:9.9p9-1ubuntu0.4"),
                       ("CVE-0000-3003", "1:9.9p9-1ubuntu0.9")):
        s.upsert_oval(OvalPackageState("jammy", "widgetd", cve, fixed, "USN-0001-1", "vulnerable"))
    s.upsert_kev(KevRecord("CVE-0000-3001", None, None, None, None))
    s.upsert_epss(EpssRecord("CVE-0000-3001", 0.4, 0.8, "v0", None))
    yield s
    s.close()


def _ubuntu(device, port=22):
    return ObservedService(device=device, port=port, banner="WidgetD 9.9p9 Ubuntu-1ubuntu0.5",
                           cpe=None, cpes=("cpe:/a:acme:widget:9.9p9",), version="9.9p9",
                           package="widgetd", distro_release="jammy")


def test_a_backport_moves_the_cve_out_of_the_findings_into_its_own_list(store):
    findings, ruled_out = analyse_vulns_all([_ubuntu("192.0.2.52"), _ubuntu("192.0.2.51")], store)
    assert [(f.device, f.port, f.cve) for f in findings] == [
        ("192.0.2.51", 22, "CVE-0000-3003"), ("192.0.2.52", 22, "CVE-0000-3003")]
    assert [(r.device, r.port, r.cve) for r in ruled_out] == [
        ("192.0.2.51", 22, "CVE-0000-3001"), ("192.0.2.51", 22, "CVE-0000-3002"),
        ("192.0.2.52", 22, "CVE-0000-3001"), ("192.0.2.52", 22, "CVE-0000-3002")]
    assert not ({(f.device, f.port, f.cve) for f in findings}
                & {(r.device, r.port, r.cve) for r in ruled_out})


def test_a_ruled_out_row_carries_the_release_and_the_fixed_version_and_the_join(store):
    _, ruled_out = analyse_vulns_all([_ubuntu("192.0.2.51")], store)
    by_cve = {r.cve: r for r in ruled_out}
    kev_row = by_cve["CVE-0000-3001"]
    assert (kev_row.release, kev_row.fixed_version) == ("jammy", "1:9.9p9-1ubuntu0.5")
    assert (kev_row.cvss, kev_row.cvss_version) == (9.0, "3.1")
    assert (kev_row.kev, kev_row.epss) == (True, 0.4)
    other = by_cve["CVE-0000-3002"]
    assert other.fixed_version == "1:9.9p9-1ubuntu0.4"
    assert (other.cvss, other.cvss_version, other.kev, other.epss) == (5.0, "4.0", False, None)


def test_analyse_vulns_is_still_the_first_answer_of_the_pair(store):
    """`analyse_vulns` hands over the findings of the same lookup, sorted, whatever order the
    services came in: compared against the list spelled out here, not against the other half of the
    same call, which is the same answer twice and no check at all."""
    services = [_ubuntu("192.0.2.52"), _ubuntu("192.0.2.51")]
    pair = analyse_vulns_all(services, store)
    assert isinstance(pair, tuple) and len(pair) == 2
    # the one CVE the distro leaves vulnerable on both hosts, in (device, port, cve) order
    findings = [("192.0.2.51", 22, "CVE-0000-3003"), ("192.0.2.52", 22, "CVE-0000-3003")]
    got = [(f.device, f.port, f.cve) for f in analyse_vulns(services, store)]
    assert got == findings
    assert [(f.device, f.port, f.cve)
            for f in analyse_vulns(list(reversed(services)), store)] == findings   # still sorted


def test_a_ruled_out_row_says_who_ruled_it_out():
    r = RuledOut(device="192.0.2.51", port=22, cve="CVE-0000-3001", release="jammy",
                 fixed_version="1:9.9p9-1ubuntu0.5", cvss=9.0, kev=True, epss=0.4,
                 cvss_version="3.1")
    assert r.to_json() == {
        "device": "192.0.2.51", "port": 22, "cve": "CVE-0000-3001", "release": "jammy",
        "fixed_version": "1:9.9p9-1ubuntu0.5", "cvss": 9.0, "kev": True, "epss": 0.4,
        "cvss_version": "3.1", "status": FIXED, "source": "oval"}


# --- the group a report builds from those rows says every version, not one (review #2) -----------

def _context(store, device="192.0.2.51"):
    """The report's CVE context over this KB's own ruled-out rows and nothing else: the two fixtures'
    CVEs, one service, so the group below is the only thing the context has to say."""
    _, ruled_out = analyse_vulns_all([_ubuntu(device)], store)
    return vulns_context([], [], stage=None, hide_low_nofix=True,
                         ruled_out=[r.to_json() for r in ruled_out])


def test_a_group_of_two_backports_states_both_fixed_versions(store):
    """One service, two CVEs the distro backported at two different versions (the fixture's 0.5 and
    0.4): the group is not fixed at one version, so it lists both, each with the CVE ids that
    version decided, and the single version of the whole group is gone (review #2)."""
    group = _context(store)["hosts"]["rows"][0]["services"][0]["ruled_out"]
    assert group["count"] == 2
    assert group["fixed"] == [
        # one entry per (release, fixed_version), by release then version, its own CVE ids sorted
        {"release": "jammy", "fixed_version": "1:9.9p9-1ubuntu0.4", "cves": ["CVE-0000-3002"]},
        {"release": "jammy", "fixed_version": "1:9.9p9-1ubuntu0.5", "cves": ["CVE-0000-3001"]}]
    assert group["cves"] == ["CVE-0000-3001", "CVE-0000-3002"]
    assert "fixed_version" not in group and "release" not in group


def test_the_appendix_walk_carries_the_same_two_version_group(store):
    """The appendix is the uncapped walk of the same hosts, so it states the same group — and a
    single-backport service still reads as one entry, the way it always did."""
    group = _context(store)["appendix_ruled"]["rows"][0]
    assert group["id"] == "192.0.2.51" and group["port"] == 22
    assert [f["fixed_version"] for f in group["ruled_out"]["fixed"]] == [
        "1:9.9p9-1ubuntu0.4", "1:9.9p9-1ubuntu0.5"]
    one = vulns_context([], [], stage=None, hide_low_nofix=True, ruled_out=[RULED_OUT_ROW])
    assert one["appendix_ruled"]["rows"][0]["ruled_out"]["fixed"] == [
        {"release": "jammy", "fixed_version": "1:9.9p9-1ubuntu0.5", "cves": ["CVE-0000-0204"]}]


# --- the step's own document: the same vulns rows, one more key -----------------------------------

# the fixture's 192.0.2.21: CVE-0000-0204 is fixed at exactly the banner's package version
RULED_OUT_ROW = {"device": "192.0.2.21", "port": 22, "cve": "CVE-0000-0204", "release": "jammy",
                 "fixed_version": "1:9.9p9-1ubuntu0.5", "cvss": 9.0, "kev": False, "epss": None,
                 "cvss_version": "3.1", "status": FIXED, "source": "oval"}


def _row(cve, **kw):
    return dict({"device": "192.0.2.21", "port": 22, "cve": cve, "cvss": 7.5, "kev": False,
                 "epss": None, "confidence": "distro", "status": "vulnerable", "source": "oval"},
                **kw)


def _doc(run_dir, rows, ruled_out=None):
    """A run whose vulns.json holds these rows, the ruled_out key only when it was given one."""
    run = plant_run(run_dir)
    body = {"knowledge_base": {}, "vulns": rows}
    if ruled_out is not None:
        body["ruled_out"] = ruled_out
    (run / "vulns.json").write_text(json.dumps(body))
    return run


def test_the_step_writes_the_ruled_out_rows_beside_the_vulns_ones(tmp_path):
    run = plant_run(tmp_path / "run")
    kb = build_store(tmp_path / "kb.sqlite")
    res = vulns.run_vulns(run, inventory.build(run, {}, SCOPE), kb)
    assert res.state == "done"
    data = json.loads((run / "vulns.json").read_text())
    # the findings are exactly the ones this fixture always yielded: 0204 is not one of them
    assert [(r["device"], r["port"], r["cve"], r["confidence"], r["status"])
            for r in data["vulns"]] == EXPECTED
    assert data["ruled_out"] == [RULED_OUT_ROW]
    assert res.counts["ruled_out"] == 1                   # the step counts them, for the run page
    assert vulns.load_ruled_out(run) == [RULED_OUT_ROW]


def test_the_step_writes_the_rows_the_model_returns(tmp_path):
    run = plant_run(tmp_path / "run")
    kb = build_store(tmp_path / "kb.sqlite")
    devices = inventory.build(run, {}, SCOPE)
    services = vulns.observed_services(devices)
    store = VulnStore.open_readonly(kb)
    try:
        findings, ruled_out = analyse_vulns_all(services, store)
        # every earlier caller still gets exactly the findings this fixture always produced, read
        # off the fixture's own expected list and not off the other half of the same call
        assert [(f.device, f.port, f.cve, f.confidence, f.status)
                for f in analyse_vulns(services, store)] == EXPECTED
    finally:
        store.close()
    vulns.run_vulns(run, devices, kb)
    data = json.loads((run / "vulns.json").read_text())
    assert data["vulns"] == [f.to_json() for f in findings]
    assert data["ruled_out"] == [r.to_json() for r in ruled_out]


def test_a_run_that_rules_nothing_out_writes_the_key_anyway(tmp_path):
    run = plant_run(tmp_path / "run", {"192.0.2.10": HOSTS["192.0.2.10"]})
    kb = build_store(tmp_path / "kb.sqlite")
    res = vulns.run_vulns(run, inventory.build(run, {}, SCOPE), kb)
    assert res.state == "done"
    assert json.loads((run / "vulns.json").read_text())["ruled_out"] == []
    assert res.counts["ruled_out"] == 0
    assert vulns.load_ruled_out(run) == []


def test_an_older_run_has_nothing_ruled_out_to_read(tmp_path):
    assert vulns.load_ruled_out(tmp_path) is None                  # no vulns.json at all: no claim
    _doc(tmp_path, [])                                             # a run from before the key
    assert vulns.load_ruled_out(tmp_path) is None
    (tmp_path / "vulns.json").write_text(json.dumps([_row("CVE-0000-0201")]))
    assert vulns.load_ruled_out(tmp_path) is None                  # the earliest bare-array form
    (tmp_path / "vulns.json").write_text('{"vulns": [], "ruled_out": [{"cve": "CVE-00')
    assert vulns.load_ruled_out(tmp_path) is None                  # unreadable is not "nothing"


def test_the_rules_read_the_vulns_rows_only(tmp_path):
    """A KEV row the distro backported is the row a reader could most want to count, so the rules
    must not see it: the same devices, the same rules, a document that differs by one key."""
    kev = _row("CVE-0000-0201", kev=True, epss=0.02)
    backport = dict(RULED_OUT_ROW, device="192.0.2.30", kev=True)    # KEV, and backported away
    with_key = _fired(_doc(tmp_path, [kev], ruled_out=[backport]))
    without = _fired(_doc(tmp_path, [kev]))
    assert with_key == without
    assert ("vuln-kev-confirmed", ("192.0.2.21",)) in with_key
    # ... and the check would have noticed: read as a vuln row, it brings its device in
    merged = _fired(_doc(tmp_path, [kev, dict(backport, confidence="distro")]))
    assert ("vuln-kev-confirmed", ("192.0.2.21", "192.0.2.30")) in merged


def _fired(run):
    """What the product rules fire over this run's devices, once its vulns.json has been read."""
    devices = inventory.build(run, {}, SCOPE)
    vulns.attach(devices, vulns.load_vulns(run))
    ruleset = rules.load(CONFIG / "rules.yml")
    rules.assign_roles(devices, ruleset.roles)
    return sorted((f["rule"], tuple(sorted(d["id"] for d in f["devices"])))
                  for f in rules.evaluate(devices, ruleset.rules))
