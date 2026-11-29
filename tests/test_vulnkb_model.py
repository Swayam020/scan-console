"""Confidence model and vulns.json tests. Synthetic data, 192.0.2.0/24 only; no network."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

import scanengine.vulnkb.http as http
from scanengine.vulnkb import hints
from scanengine.vulnkb.model import VulnFinding, analyse_vulns, write_vulns_json
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import (
    CpeMatch,
    CveRecord,
    EpssRecord,
    KevRecord,
    OvalPackageState,
    VulnStore,
)

FX = Path(__file__).resolve().parent / "fixtures" / "m5b"
EXPECTED = FX / "output" / "vulns.expected.json"
KEYS = {"device", "port", "cve", "source", "confidence", "cvss", "kev", "epss"}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("analyse must not touch the network")

    monkeypatch.setattr("socket.socket", blocked)
    monkeypatch.setattr(http, "https_get", blocked)


def _cpe(cve, criteria, **bounds):
    return CpeMatch(cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
                    parent_operator=None, criteria=criteria, vulnerable=True, **bounds)


@pytest.fixture
def store(tmp_path):
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    any_widget = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
    for cve, score, version in (("CVE-0000-0001", 7.5, "3.1"), ("CVE-0000-2001", 9.8, "4.0"),
                                ("CVE-0000-2002", 5.0, "2.0")):
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", score, version, None))
        s.replace_cpe_matches(cve, [_cpe(cve, any_widget, version_end_including="9.9p9")])
    s.upsert_oval(OvalPackageState("jammy", "widgetd", "CVE-0000-2001", "1:9.9p9-1ubuntu0.5",
                                   "USN-0002-1", "vulnerable"))
    s.upsert_oval(OvalPackageState("jammy", "widgetd", "CVE-0000-2002", "1:9.9p9-1ubuntu0.9",
                                   "USN-0002-3", "vulnerable"))
    s.upsert_kev(KevRecord("CVE-0000-2002", None, None, None, None))
    s.upsert_epss(EpssRecord("CVE-0000-0001", 0.25, 0.9, "v0", None))
    hints.load_nuclei_cve_index(FX / "nuclei" / "cves.json", s)
    yield s
    s.close()


def _services():
    plain = ObservedService(device="192.0.2.10", port=443, banner="Acme Widget 1.2.3", cpe=None,
                            cpes=("cpe:/a:acme:widget:1.2.3",), version="1.2.3")
    ubuntu = ObservedService(device="192.0.2.21", port=22, banner="WidgetD 9.9p9 Ubuntu-1ubuntu0.5",
                             cpe=None, cpes=("cpe:/a:acme:widget:9.9p9",), version="9.9p9",
                             package="widgetd", distro_release="jammy")
    debian = ObservedService(device="192.0.2.30", port=80, banner="Acme Widget 2.0 Debian-1",
                             cpe=None, cpes=("cpe:/a:acme:widget:2.0",), version="2.0")
    return [debian, ubuntu, plain]


def test_banner_only_finding_has_confidence_banner_and_is_not_confirmed(store):
    findings = [f for f in analyse_vulns(_services(), store) if f.device == "192.0.2.10"]
    # VULN-ACCURACY-29N: a banner alone is "possible, version banner only", never vulnerable
    assert {(f.source, f.confidence, f.status) for f in findings} == {
        ("nvd", "banner", "possible, version banner only")}
    assert all("confirmed" not in f.to_json() for f in findings)


def test_analyse_backport_fixture_emits_no_nvd_finding(store, tmp_path):
    out = tmp_path / "vulns.json"
    write_vulns_json(analyse_vulns(_services(), store), out)
    data = json.loads(out.read_text())
    backport = [f for f in data if f["device"] == "192.0.2.21" and f["cve"] == "CVE-0000-2001"]
    assert backport == []


def test_distro_vulnerable_finding_has_confidence_distro_not_banner(store):
    [f] = [f for f in analyse_vulns(_services(), store)
           if f.device == "192.0.2.21" and f.cve == "CVE-0000-2002"]
    assert (f.source, f.confidence, f.status, f.kev) == ("oval", "distro", "vulnerable", True)
    assert (f.cvss, f.cvss_version) == (5.0, "2.0")


def test_unverified_distro_named_banner_not_reported_from_nvd(store):
    findings = [f for f in analyse_vulns(_services(), store) if f.device == "192.0.2.30"]
    assert findings and all(f.source == "oval" and f.status == "distro-patched, unverified"
                            and f.confidence == "banner" for f in findings)
    assert len({(f.device, f.port, f.cve) for f in findings}) == len(findings)


def test_vulns_json_schema_keys(store, tmp_path):
    out = tmp_path / "vulns.json"
    write_vulns_json(analyse_vulns(_services(), store), out)
    for obj in json.loads(out.read_text()):
        assert KEYS <= obj.keys()
        assert obj["confidence"] in ("banner", "distro", "authenticated")
        assert obj["confidence"] != "authenticated"


def test_matches_expected_output_fixture(store, tmp_path):
    out = tmp_path / "vulns.json"
    write_vulns_json(analyse_vulns(_services(), store), out)
    assert json.loads(out.read_text()) == json.loads(EXPECTED.read_text())


def test_write_is_deterministic_given_same_inputs(store, tmp_path):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    write_vulns_json(analyse_vulns(_services(), store), a)
    write_vulns_json(list(reversed(analyse_vulns(list(reversed(_services())), store))), b)
    assert a.read_bytes() == b.read_bytes()


def test_analyse_does_not_call_https_get(store):
    analyse_vulns(_services(), store)   # the autouse fixture makes any call fail


def test_hint_never_raises_confidence(store):
    [f] = [f for f in analyse_vulns(_services(), store)
           if f.device == "192.0.2.10" and f.cve == "CVE-0000-0001"]
    assert f.nuclei_hint is True and f.confidence == "banner" and f.epss == 0.25


def test_analyse_does_not_invoke_nuclei(store, monkeypatch):
    def no_process(*_a, **_k):
        raise AssertionError("analyse must not spawn a process")

    for name in ("Popen", "run", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, no_process)
    assert analyse_vulns(_services(), store)


def test_to_json_round_trip():
    f = VulnFinding("192.0.2.1", None, "CVE-0000-0001", "nvd", "banner", None, False, None)
    assert f.to_json()["port"] is None and f.to_json()["status"] == "vulnerable"
