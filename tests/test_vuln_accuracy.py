"""VULN-ACCURACY-29N (Swayam 29 Nov, "Yes, fix tonight"): three data reasons a matched CVE does not
count against a service, and none of them deletes the row.

- a client-side OpenSSH CVE (the reviewed list scanengine/vulnkb/not_server.yml) on an SSH server;
- a banner-only match (no distro build string, no package data): never critical or high, for any
  product; a known-exploited one is listed first in the possible group;
- an NVD-disputed CVE, read by strict description markers only.

Synthetic KB, documentation addresses; the real CVE ids are public. No network."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from scanengine import evalcorpus, rules as rules_mod
from scanengine.report_vulns import (POSSIBLE_REASONS, possible_by_reason, reason_of, tier,
                                     vuln_totals, vulns_context)
from scanengine.vulnkb import accuracy
from scanengine.vulnkb.model import (BANNER_ONLY, DISPUTED, NOT_SERVER, UNVERIFIED,
                                     WARN_DISPUTED, WARN_NOT_SERVER, analyse_vulns)
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import (CpeMatch, CveRecord, KevRecord, OvalPackageState,
                                     VulnStore)

CLIENT = "CVE-2026-60002"        # "(This outcome occurs only on the client side.)"
CLIENT_KEV = "CVE-2023-38408"    # ssh-agent; made KEV in this synthetic KB only
SERVER = "CVE-2026-60000"        # sshd, MaxAuthTries
DISPUTED_ID = "CVE-2023-51767"   # "this is disputed by the Supplier"
VENDOR_NR = "CVE-2016-20012"     # "the vendor does not recognize"
PLAIN_OLD = "CVE-2007-2768"      # no marker: not disputed, whatever its age
KEV_SERVER = "CVE-0000-9001"     # a synthetic sshd CVE, KEV
KEV_DISPUTED = "CVE-0000-9002"   # a synthetic disputed CVE, KEV

DESCRIPTIONS = {
    CLIENT: "ssh in OpenSSH before 10.4 can have a use-after-free when a server changes its host "
            "key during a key re-exchange. (This outcome occurs only on the client side.)",
    CLIENT_KEV: "The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently "
                "trustworthy search path.",
    SERVER: "sshd in OpenSSH before 10.4 allows remote attackers to cause a denial of service.",
    DISPUTED_ID: "OpenSSH through 10.0 might allow row hammer attacks. NOTE: this is disputed by "
                 "the Supplier, who states \"we do not consider it ...\"",
    VENDOR_NR: "OpenSSH through 8.7 allows remote attackers ... NOTE: the vendor does not "
               "recognize user enumeration as a vulnerability for this product",
    PLAIN_OLD: "OpenSSH, when using OPIE for PAM, allows remote attackers to determine the "
               "existence of certain user accounts.",
    KEV_SERVER: "sshd in OpenSSH before 10.4 has a synthetic flaw.",
    KEV_DISPUTED: "** DISPUTED ** A synthetic OpenSSH flaw the vendor disputes.",
}
CVSS = {CLIENT: 9.4, CLIENT_KEV: 9.8, SERVER: 7.5, DISPUTED_ID: 7.0, VENDOR_NR: 5.3,
        PLAIN_OLD: 4.3, KEV_SERVER: 9.0, KEV_DISPUTED: 8.0}
KEV = {CLIENT_KEV, KEV_SERVER, KEV_DISPUTED}
UBUNTU_BUILD = "1:9.6p1-3ubuntu13.15"


@pytest.fixture
def store(tmp_path):
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    for cve, text in DESCRIPTIONS.items():
        s.upsert_cve(CveRecord(cve, None, None, text, CVSS[cve], "3.1", None))
        s.replace_cpe_matches(cve, [CpeMatch(
            cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
            parent_operator=None, criteria="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            vulnerable=True, version_end_excluding="10.5")])
        s.upsert_oval(OvalPackageState("noble", "openssh-server", cve, "1:9.6p1-3ubuntu13.16",
                                       None, "vulnerable"))
    # one CVE this exact build carries a fix for: the release is inferred from it
    s.upsert_cve(CveRecord("CVE-2024-6387", None, None, "sshd race", 8.1, "3.1", None))
    s.upsert_oval(OvalPackageState("noble", "openssh-server", "CVE-2024-6387", UBUNTU_BUILD, None,
                                   "vulnerable"))
    for cve in KEV:
        s.upsert_kev(KevRecord(cve, None, None, None, None))
    yield s
    s.close()


def ubuntu(port=22, service="ssh"):
    """Today's Ubuntu 24.04 host: the banner carries the exact package build."""
    return ObservedService(
        device="192.0.2.4", port=port,
        banner="OpenSSH 9.6p1 Ubuntu 3ubuntu13.15 Ubuntu Linux; protocol 2.0",
        cpe=None, cpes=("cpe:/a:openbsd:openssh:9.6p1", "cpe:/o:linux:linux_kernel"),
        version="9.6p1 Ubuntu 3ubuntu13.15", service=service)


def rhel():
    """Today's RHEL-family host: "OpenSSH 8.7 protocol 2.0", no distro build string."""
    return ObservedService(device="192.0.2.5", port=22, banner="OpenSSH 8.7 protocol 2.0",
                           cpe=None, cpes=("cpe:/a:openbsd:openssh:8.7",), version="8.7",
                           service="ssh")


def by_cve(findings, device):
    return {f.cve: f for f in findings if f.device == device}


# --- the reviewed list --------------------------------------------------------------------------

def test_every_not_server_entry_carries_a_component_a_source_and_a_review():
    doc = yaml.safe_load(accuracy.NOT_SERVER_FILE.read_text(encoding="utf-8"))
    entries = doc["entries"]
    assert entries and all(e.get("component") and e.get("source") and e.get("review")
                           for e in entries)
    assert len({e["cve"] for e in entries}) == len(entries)            # no id twice
    assert accuracy.not_server_ids() == frozenset(e["cve"] for e in entries)


def test_terrapin_and_both_sided_cves_stay_off_the_list():
    ids = accuracy.not_server_ids()
    # Terrapin is a protocol flaw on both ends; the others name sshd and ssh together
    for both in ("CVE-2023-48795", "CVE-2026-35387", "CVE-2026-106582", "CVE-2026-106585",
                 SERVER, "CVE-2024-6387"):
        assert both not in ids


def test_an_entry_without_a_source_is_a_load_error(tmp_path):
    bad = tmp_path / "not_server.yml"
    bad.write_text("entries:\n  - {cve: CVE-2026-60002, component: ssh, review: pending}\n")
    with pytest.raises(ValueError, match="needs a component, a source and a review"):
        accuracy.not_server_ids(bad)


# --- disputed markers, each pinned ----------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "** DISPUTED ** something",
    "  **DISPUTED** something",
    "NOTE: this is disputed by the Supplier, who states",
    "this issue is disputed by the vendor",
    "NOTE: the vendor does not recognize user enumeration as a vulnerability",
    "a flaw; the vendor disputes this report",
])
def test_each_disputed_marker_reads_disputed(text):
    assert accuracy.is_disputed(text)


@pytest.mark.parametrize("text", [
    DESCRIPTIONS[PLAIN_OLD], "", None, "the vendor points out that this is fine",
    "an undisputed flaw", "DISPUTED appears only later ** DISPUTED **",
])
def test_anything_else_is_not_disputed(text):
    assert not accuracy.is_disputed(text)


# --- the Ubuntu host: distro matches, client-only CVEs apart --------------------------------------

def test_a_client_only_cve_on_an_ubuntu_ssh_server_is_listed_apart_never_counted(store):
    f = by_cve(analyse_vulns([ubuntu()], store), "192.0.2.4")
    assert (f[CLIENT].confidence, f[CLIENT].status) == ("distro", NOT_SERVER)
    assert tier(f[CLIENT].to_json()) == "possible"
    assert reason_of(f[CLIENT].to_json()) == "not_server"
    # the sshd flaw on the same build stays a confirmed vulnerability
    assert (f[SERVER].confidence, f[SERVER].status) == ("distro", "vulnerable")
    assert tier(f[SERVER].to_json()) == "confirmed"


def test_the_client_list_applies_only_to_an_ssh_server(store):
    """The same CVE matched on a port that is no SSH server keeps its verdict."""
    web = ObservedService(device="192.0.2.6", port=8080, banner="Acme console 1.0", cpe=None,
                          cpes=("cpe:/a:openbsd:openssh:9.6p1",), version="9.6p1", service="http")
    assert not accuracy.ssh_server(web) and accuracy.ssh_server(ubuntu()) and accuracy.ssh_server(rhel())
    f = by_cve(analyse_vulns([web], store), "192.0.2.6")
    assert f[CLIENT].status == BANNER_ONLY          # still apart, but for its banner, not as client-only


def test_a_known_exploited_client_only_cve_stays_counted_with_a_warning(store):
    f = by_cve(analyse_vulns([ubuntu()], store), "192.0.2.4")[CLIENT_KEV]
    assert (f.status, f.kev, f.warning) == ("vulnerable", True, WARN_NOT_SERVER)
    assert f.to_json()["warning"] == WARN_NOT_SERVER and tier(f.to_json()) == "confirmed"


def test_a_disputed_cve_leaves_the_counts_and_a_kev_one_stays_with_a_warning(store):
    f = by_cve(analyse_vulns([ubuntu()], store), "192.0.2.4")
    assert f[DISPUTED_ID].status == DISPUTED and tier(f[DISPUTED_ID].to_json()) == "possible"
    assert f[VENDOR_NR].status == DISPUTED
    assert f[PLAIN_OLD].status == "vulnerable"       # old is not disputed
    assert (f[KEV_DISPUTED].status, f[KEV_DISPUTED].warning) == ("vulnerable", WARN_DISPUTED)
    assert "warning" not in f[SERVER].to_json()      # a row with nothing to warn keeps its shape


# --- the RHEL-family host: banner only, never critical or high ------------------------------------

def test_every_banner_only_match_on_openssh_8_7_is_possible_with_its_reason(store):
    rows = [f.to_json() for f in analyse_vulns([rhel()], store)]
    assert rows and all(tier(r) == "possible" for r in rows)
    reasons = {r["cve"]: reason_of(r) for r in rows}
    assert reasons[CLIENT] == "not_server"           # the more specific reason is the one shown
    assert reasons[DISPUTED_ID] == reasons[VENDOR_NR] == "disputed"
    assert reasons[SERVER] == reasons[PLAIN_OLD] == "banner_only"
    # a KEV row is never set apart by a list, but a banner alone still makes it possible, first
    assert reasons[KEV_SERVER] == reasons[CLIENT_KEV] == reasons[KEV_DISPUTED] == "kev_banner_only"
    t = vuln_totals(rows, [{"id": "192.0.2.5"}], [])
    assert (t["matches"], t["kev"], sum(t["by_severity"].values())) == (0, 0, 0)
    assert (t["possible"], t["possible_kev"]) == (len(rows), 3)


def test_known_exploited_banner_rows_lead_the_possible_list(store):
    rows = [f.to_json() for f in analyse_vulns([rhel()], store)]
    device = {"id": "192.0.2.5", "ports": [{"port": 22, "product": "OpenSSH 8.7 protocol 2.0"}]}
    v = vulns_context(rows, [device], stage=None, ruled_out=[])
    groups = v["appendix_unverified"]["rows"]
    assert groups[0]["reason"] == POSSIBLE_REASONS["kev_banner_only"]
    assert sorted(groups[0]["cves"]) == sorted(KEV)
    assert [g["reason"] for g in groups] == [POSSIBLE_REASONS[k] for k in
                                             ("kev_banner_only", "banner_only", "not_server",
                                              "disputed")]
    assert v["possible_by_reason"] == possible_by_reason(rows)
    assert v["possible_by_reason"]["kev_banner_only"] == 3


def test_an_older_vulns_json_banner_row_reads_possible_too():
    old = {"device": "192.0.2.5", "port": 22, "cve": SERVER, "cvss": 7.5, "kev": False,
           "confidence": "banner", "status": "vulnerable", "source": "nvd"}
    assert tier(old) == "possible" and reason_of(old) == "banner_only"
    assert tier({**old, "kev": True}) == "possible" and reason_of({**old, "kev": True}) == "kev_banner_only"


# --- rules: a banner never makes a critical or a high ---------------------------------------------

def _dev(row):
    return {"id": "192.0.2.5", "ips": ["192.0.2.5"], "names": {"netbios": None, "rdp": None,
            "tls": []}, "ports": [], "vulns": [row], "role": "server", "vendor": ""}


@pytest.mark.parametrize("severity", ["critical", "high"])
def test_no_critical_or_high_rule_fires_on_a_banner_row(severity):
    row = {"cve": SERVER, "kev": True, "confidence": "banner", "status": BANNER_ONLY}
    assert rules_mod.evaluate([_dev(row)], [rules_mod.Rule("r", severity, "t", {"vuln_kev": True},
                                                           "a")]) == []


@pytest.mark.parametrize("status", [NOT_SERVER, DISPUTED, UNVERIFIED])
def test_a_set_apart_row_fires_no_rule_at_all(status):
    row = {"cve": CLIENT, "kev": True, "confidence": "distro", "status": status}
    assert rules_mod.evaluate([_dev(row)], [rules_mod.Rule("r", "low", "t", {"vuln_kev": True},
                                                           "a")]) == []


def test_a_high_rule_naming_banner_confidence_is_a_load_error(tmp_path):
    f = tmp_path / "rules.yml"
    f.write_text("rules:\n  - id: kev-any\n    severity: high\n    title: t\n    action: a\n"
                 "    when: { vuln_kev: true, vuln_confidence_in: [banner] }\n")
    rs = rules_mod.load(f)
    assert rs.rules == [] and "never makes a critical or a high" in rs.errors[0]


def test_the_shipped_banner_kev_rule_is_medium_and_says_check_first():
    rs = rules_mod.load(Path(rules_mod.__file__).resolve().parents[1] / "config" / "rules.yml")
    [rule] = [r for r in rs.rules if r.id == "vuln-kev-banner"]
    assert rule.severity == "medium" and "check first" in rule.title


# --- the eval corpus catches a regression ---------------------------------------------------------

def test_scan_eval_fails_when_the_client_list_is_ignored(tmp_path, monkeypatch):
    """Step 1 of the fix: today's two real cases are corpus cases, so an engine that counts a
    client-only CVE against a server again moves a frozen number."""
    root = tmp_path / "corpus"
    for case in ("ssh-ubuntu-client-only", "ssh-banner-only"):
        shutil.copytree(evalcorpus.CASES / case, root / case)
    assert all(not r.diffs and not r.problems for r in evalcorpus.run_cases(None, root=root))
    monkeypatch.setattr("scanengine.vulnkb.model.not_server_ids", lambda: frozenset())
    ubuntu_case, banner_case = evalcorpus.run_cases(["ssh-ubuntu-client-only", "ssh-banner-only"],
                                                    root=root)
    assert any("vulns" in d for d in ubuntu_case.diffs)
    assert any("vulns" in d for d in banner_case.diffs)


def test_the_two_ssh_cases_count_nothing_critical_or_high_from_a_banner():
    banner = json.loads((evalcorpus.CASES / "ssh-banner-only" / "expected.json").read_text())
    assert banner["vulns"] and all(k.startswith("possible ") for k in banner["vulns"])
    ubuntu_case = json.loads((evalcorpus.CASES / "ssh-ubuntu-client-only" / "expected.json")
                             .read_text())["vulns"]
    counted = {k: n for k, n in ubuntu_case.items() if k.startswith("confirmed ")}
    assert counted == {"confirmed high": 1, "confirmed medium": 1}          # the two sshd flaws
    assert ubuntu_case["possible critical (SSH client-side only)"] == 1      # CVE-2026-60002


# --- critical-reviewer round 1 (29 Nov): V7 KEV first, V4 warning shown, V1 review done, V9 parity --

def test_a_known_exploited_unverified_group_leads_a_plain_banner_only_one():
    """A KEV row the distro most likely patched still leads every non-KEV group (as on main)."""
    plain = {"device": "192.0.2.5", "port": 22, "cve": SERVER, "cvss": 9.0, "kev": False,
             "confidence": "banner", "status": BANNER_ONLY, "source": "nvd"}
    kev_unv = {**plain, "cve": PLAIN_OLD, "cvss": 4.3, "kev": True, "status": UNVERIFIED,
               "source": "oval"}
    device = {"id": "192.0.2.5", "ports": [{"port": 22, "product": "OpenSSH 8.7"}]}
    v = vulns_context([plain, kev_unv], [device], stage=None, ruled_out=[])
    groups = v["appendix_unverified"]["rows"]
    assert [g["reason"] for g in groups] == [POSSIBLE_REASONS["unverified"], POSSIBLE_REASONS["banner_only"]]
    assert v["possible_kev"] == 1
    from scanengine.report_vulns import summary_point
    assert "1 of them known exploited: check those first" in summary_point(v)


def test_the_console_sorts_a_known_exploited_possible_row_first_too():
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "catalog.js").read_text()
    assert "(!!b.kev - !!a.kev) || (POSSIBLE_ORDER.indexOf(possibleWhy(a))" in js


def test_a_counted_kev_row_with_a_warning_shows_it_in_the_report_host_table(store):
    from scanengine.report_vulns import vulns_context as ctx_of
    rows = [f.to_json() for f in analyse_vulns([ubuntu()], store)]
    device = {"id": "192.0.2.4", "ports": [{"port": 22, "product": "OpenSSH 9.6p1"}]}
    v = ctx_of(rows, [device], stage=None, ruled_out=[])
    shown = {r["cve"]: r for h in v["hosts"]["rows"] for s in h["services"] for r in s["rows"]}
    assert shown[CLIENT_KEV]["warning"] == WARN_NOT_SERVER
    assert shown[KEV_DISPUTED]["warning"] == WARN_DISPUTED and shown[SERVER]["warning"] is None
    tpl = (Path(__file__).resolve().parents[1] / "scanengine" / "templates" / "report-annex.html").read_text()   # 168 R1: v2 annex
    assert '{% if r.warning %}<br><span class="quiet">{{ r.warning }}</span>{% endif %}' in tpl


def test_a_pending_review_is_a_load_error(tmp_path):
    bad = tmp_path / "not_server.yml"
    bad.write_text("entries:\n  - {cve: CVE-2026-60002, component: ssh, source: x, review: pending}\n")
    with pytest.raises(ValueError, match="needs a component, a source and a review"):
        accuracy.not_server_ids(bad)


def test_the_console_short_reasons_match_the_report():
    from scanengine.report_vulns import POSSIBLE_SHORT
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "catalog.js").read_text()
    for code, words in POSSIBLE_SHORT.items():
        assert f"{code}: '{words}'" in js, code


# --- NEXT 223: the client-side list applies before the unverified early return ---------------------------------

@pytest.fixture
def store_no_oval_for(tmp_path):
    """The same KB with no OVAL row for CLIENT, CLIENT_KEV and DISPUTED_ID: the Ubuntu build cannot be decided, so they reach
    the unverified status (distro named, no distro answer)."""
    s = VulnStore(tmp_path / "vulnkb-nooval.sqlite")
    s.initialize()
    for cve, text in DESCRIPTIONS.items():
        s.upsert_cve(CveRecord(cve, None, None, text, CVSS[cve], "3.1", None))
        s.replace_cpe_matches(cve, [CpeMatch(
            cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
            parent_operator=None, criteria="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            vulnerable=True, version_end_excluding="10.5")])
        if cve not in (CLIENT, CLIENT_KEV, DISPUTED_ID):
            s.upsert_oval(OvalPackageState("noble", "openssh-server", cve, "1:9.6p1-3ubuntu13.16",
                                           None, "vulnerable"))
    s.upsert_cve(CveRecord("CVE-2024-6387", None, None, "sshd race", 8.1, "3.1", None))
    s.upsert_oval(OvalPackageState("noble", "openssh-server", "CVE-2024-6387", UBUNTU_BUILD, None,
                                   "vulnerable"))
    for cve in KEV:
        s.upsert_kev(KevRecord(cve, None, None, None, None))
    yield s
    s.close()


def test_an_unverified_client_only_cve_on_an_ssh_server_reads_as_client_side(store_no_oval_for):
    f = by_cve(analyse_vulns([ubuntu()], store_no_oval_for), "192.0.2.4")[CLIENT]
    assert (f.confidence, f.status, f.warning) == ("banner", NOT_SERVER, None)
    assert tier(f.to_json()) == "possible" and reason_of(f.to_json()) == "not_server"


def test_an_unverified_known_exploited_client_only_cve_keeps_its_status_with_the_warning(store_no_oval_for):
    f = by_cve(analyse_vulns([ubuntu()], store_no_oval_for), "192.0.2.4")[CLIENT_KEV]
    assert (f.status, f.kev, f.warning) == (UNVERIFIED, True, WARN_NOT_SERVER)
    assert tier(f.to_json()) == "possible"



def test_an_unverified_disputed_cve_stays_unverified(store_no_oval_for):
    """Only the client-side list moves ahead of the early return (NEXT 223; review db43f3a9 SHOULD 1)."""
    f = by_cve(analyse_vulns([ubuntu()], store_no_oval_for), "192.0.2.4")[DISPUTED_ID]
    assert (f.status, f.warning) == (UNVERIFIED, None) and reason_of(f.to_json()) == "unverified"


def test_an_unverified_client_only_cve_off_an_ssh_server_stays_unverified(store_no_oval_for):
    """Review db43f3a9 SHOULD 3: the moved check still needs an SSH server."""
    other = ObservedService(device="192.0.2.4", port=2222, banner="Acme gateway 9.6p1 Ubuntu 3ubuntu13.15", cpe=None,
                            cpes=ubuntu().cpes,
                            version=ubuntu().version, service="http")
    assert not accuracy.ssh_server(other)
    f = by_cve(analyse_vulns([other], store_no_oval_for), "192.0.2.4").get(CLIENT)
    assert f is not None and (f.status, f.warning) == (UNVERIFIED, None)
